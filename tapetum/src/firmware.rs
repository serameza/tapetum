//! Firmware image scan. Walks a blob for container headers (ELF, PE, DEX,
//! uImage, FDT, Android boot, SquashFS, gzip, xz, zip) and reports the offset.
//! A magic alone is not a hit: each header is checked past its magic (gzip
//! method and reserved flags, ELF class and byte order, uImage header CRC, FDT
//! and SquashFS versions, …), so random bytes in compressed data rarely match.
//! `--base` on a raw load places that blob at a real address.

pub struct Hit {
    pub offset: u64,
    pub kind: &'static str,
    /// Zip: local file headers in this run of consecutive entries. Others: 1.
    pub entries: u32,
}

/// Hits stop here; `report` says so when it happens.
pub const MAX_HITS: usize = 4096;

pub fn scan(data: &[u8]) -> Vec<Hit> {
    let central = central_sizes(data);
    let mut out: Vec<Hit> = Vec::new();
    let mut i = 0;
    while i + 4 <= data.len() && out.len() < MAX_HITS {
        let Some(kind) = magic_at(data, i) else {
            i += 1;
            continue;
        };
        if kind == "zip" {
            // Entries of one archive follow each other: one region, counted.
            match out.last_mut() {
                Some(h) if h.kind == "zip" => h.entries += 1,
                _ => out.push(Hit { offset: i as u64, kind, entries: 1 }),
            }
            // Skip compressed bytes (random-looking, false magics) when the header
            // gives their size. Stored entries are scanned: they may nest images.
            i = zip_entry_end(data, i, &central).unwrap_or(i + 4);
            continue;
        }
        out.push(Hit { offset: i as u64, kind, entries: 1 });
        i += 4;
    }
    out
}

fn le32(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// Compressed size of each entry listed in the last zip central directory of
/// `data`, keyed by the absolute offset of its local header. Data prepended
/// before the archive is accounted for by comparing where the directory sits
/// with where the end record says it starts.
fn central_sizes(data: &[u8]) -> std::collections::HashMap<usize, usize> {
    let mut out = std::collections::HashMap::new();
    let tail = data.len().saturating_sub(0xFFFF + 22);
    let Some(eocd) = (tail..data.len().saturating_sub(21)).rev().find(|&i| data[i..].starts_with(b"PK\x05\x06")) else {
        return out;
    };
    let (Some(cd_size), Some(cd_off)) = (le32(data, eocd + 12), le32(data, eocd + 16)) else { return out };
    let Some(shift) = eocd.checked_sub(cd_size).and_then(|s| s.checked_sub(cd_off)) else { return out };
    let mut at = eocd - cd_size;
    while data.get(at..at + 4) == Some(b"PK\x01\x02") {
        let (Some(csize), Some(n), Some(x), Some(c), Some(local)) =
            (le32(data, at + 20), le16(data, at + 28), le16(data, at + 30), le16(data, at + 32), le32(data, at + 42))
        else {
            break;
        };
        if csize != 0xFFFF_FFFF && local != 0xFFFF_FFFF {
            out.insert(shift + local, csize); // zip64 sizes live elsewhere: skipped
        }
        at += 46 + n as usize + x as usize + c as usize;
    }
    out
}

/// End of a zip local entry (header, name, extra, data), its size taken from
/// the local header or, with a data descriptor (bit 3), the central directory.
/// Stored entries return None so their bytes are scanned.
fn zip_entry_end(data: &[u8], i: usize, central: &std::collections::HashMap<usize, usize>) -> Option<usize> {
    if le16(data, i + 8)? == 0 {
        return None;
    }
    let csize = if le16(data, i + 6)? & 8 != 0 { *central.get(&i)? } else { le32(data, i + 18)? };
    let name = le16(data, i + 26)? as usize;
    let extra = le16(data, i + 28)? as usize;
    let end = i.checked_add(30 + name + extra)?.checked_add(csize)?;
    (end <= data.len()).then_some(end)
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn magic_at(data: &[u8], i: usize) -> Option<&'static str> {
    let w = data.get(i..i + 4)?;
    let at = |k: usize| data.get(i + k).copied();
    match w {
        // EI_CLASS 1|2, EI_DATA 1|2, EI_VERSION 1
        b"\x7fELF" if matches!(at(4), Some(1 | 2)) && matches!(at(5), Some(1 | 2)) && at(6) == Some(1) => Some("elf"),
        // "dex\n" + 3 digits + NUL
        b"dex\n" if data.get(i + 4..i + 8).is_some_and(|v| v[..3].iter().all(u8::is_ascii_digit) && v[3] == 0) => {
            Some("dex")
        }
        // local file header: version needed <= 6.3, method stored/deflate/bzip2/lzma/zstd/xz
        b"PK\x03\x04"
            if le16(data, i + 4).is_some_and(|v| v <= 63)
                && le16(data, i + 8).is_some_and(|m| matches!(m, 0 | 8 | 9 | 12 | 14 | 93 | 95)) =>
        {
            Some("zip")
        }
        b"\xfd7zX" if data.get(i + 4..i + 6) == Some(b"Z\0") => Some("xz"),
        // SquashFS 4.x superblock: s_major at +28
        b"hsqs" if le16(data, i + 28) == Some(4) => Some("squashfs"),
        b"sqsh" if data.get(i + 28..i + 30) == Some(&[0, 4]) => Some("squashfs"),
        b"\xd0\x0d\xfe\xed" if fdt_ok(data, i) => Some("fdt"),
        b"\x27\x05\x19\x56" if uimage_ok(data, i) => Some("uimage"),
        _ if data.get(i..i + 8) == Some(b"ANDROID!") => Some("android-boot"),
        // RFC 1952: CM = 8 (deflate), reserved FLG bits clear, XFL 0/2/4
        _ if w[..3] == *b"\x1f\x8b\x08" && at(3).is_some_and(|f| f & 0xe0 == 0) && matches!(at(8), Some(0 | 2 | 4)) => {
            Some("gzip")
        }
        _ if w[..2] == *b"MZ" && pe_at(data, i) => Some("pe"),
        _ => None,
    }
}

fn fdt_ok(data: &[u8], i: usize) -> bool {
    let total = be32(data, i + 4).unwrap_or(0) as usize;
    let version = be32(data, i + 20).unwrap_or(0);
    total >= 40 && i.checked_add(total).is_some_and(|end| end <= data.len()) && (1..=17).contains(&version)
}

/// The legacy U-Boot header carries a CRC-32 of itself (with that field zeroed).
fn uimage_ok(data: &[u8], i: usize) -> bool {
    let Some(hdr) = data.get(i..i + 64) else { return false };
    let mut h = [0u8; 64];
    h.copy_from_slice(hdr);
    let want = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    h[4..8].fill(0);
    crc32(&h) == want
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in bytes {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

fn pe_at(data: &[u8], i: usize) -> bool {
    let Some(e) = data.get(i + 0x3c..i + 0x40) else { return false };
    let Ok(bytes) = <[u8; 4]>::try_from(e) else { return false };
    let off = u32::from_le_bytes(bytes) as usize;
    if off > 0x400 {
        return false;
    }
    data.get(i + off..i + off + 4) == Some(b"PE\0\0")
}

pub fn report(path: &str) -> Result<String, String> {
    let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let hits = scan(&data);
    let mut out = format!("firmware {}  {} byte(s)  {} region(s)\n", path, data.len(), hits.len());
    if hits.is_empty() {
        out.push_str("no container header\n");
    }
    for h in &hits {
        if h.kind == "zip" {
            out.push_str(&format!("{:#x}  zip  {} entr{}\n", h.offset, h.entries, if h.entries == 1 { "y" } else { "ies" }));
        } else {
            out.push_str(&format!("{:#x}  {}\n", h.offset, h.kind));
        }
    }
    if hits.len() == MAX_HITS {
        out.push_str(&format!("stopped after {MAX_HITS} regions at {:#x}\n", hits[MAX_HITS - 1].offset));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_elf_dex_and_uimage() {
        let mut b = vec![0u8; 160];
        b[8..15].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[20..28].copy_from_slice(b"dex\n035\0");
        let mut u = [0u8; 64];
        u[..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        u[32..36].copy_from_slice(b"boot");
        let crc = crc32(&u);
        u[4..8].copy_from_slice(&crc.to_be_bytes());
        b[40..104].copy_from_slice(&u);
        let hits = scan(&b);
        let kinds: Vec<_> = hits.iter().map(|h| (h.offset, h.kind)).collect();
        assert!(kinds.contains(&(8, "elf")), "{kinds:?}");
        assert!(kinds.contains(&(20, "dex")), "{kinds:?}");
        assert!(kinds.contains(&(40, "uimage")), "{kinds:?}");
    }

    #[test]
    fn bare_magics_are_not_hits() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let mut b = vec![0u8; 128];
        b[0..2].copy_from_slice(b"\x1f\x8b"); // gzip magic, method 0
        b[10..14].copy_from_slice(&0x2705_1956u32.to_be_bytes()); // uImage, bad CRC
        b[80..84].copy_from_slice(b"\x7fELF"); // class 0
        assert!(scan(&b).is_empty());
        b[2] = 8;
        assert_eq!(scan(&b).iter().map(|h| h.kind).collect::<Vec<_>>(), ["gzip"]);
    }

    #[test]
    fn zip_entries_collapse_and_compressed_bytes_are_skipped() {
        let entry = |data: &[u8]| {
            let mut e = b"PK\x03\x04".to_vec();
            e.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            e.extend_from_slice(&(data.len() as u32).to_le_bytes());
            e.extend_from_slice(&(data.len() as u32).to_le_bytes());
            e.extend_from_slice(&[1, 0, 0, 0, b'x']);
            e.extend_from_slice(data);
            e
        };
        // deflated data that happens to contain a gzip header
        let mut b = entry(b"\x1f\x8b\x08\x00\0\0\0\0\0\0");
        b.extend(entry(b"abc"));
        b.extend(entry(b"def"));
        let hits = scan(&b);
        assert_eq!(hits.len(), 1, "{:?}", hits.iter().map(|h| h.kind).collect::<Vec<_>>());
        assert_eq!((hits[0].kind, hits[0].entries), ("zip", 3));
    }
}
