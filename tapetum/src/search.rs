//! Masked byte-pattern search over the RVA-mapped image.

use crate::image::Image;

enum Pat {
    Byte(u8),
    Any,
}

fn parse_pattern(pattern: &str) -> Result<Vec<Pat>, String> {
    let mut out = Vec::new();
    for tok in pattern.split_whitespace() {
        if tok == "??" || tok == "?" {
            out.push(Pat::Any);
        } else if tok.len() == 2 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push(Pat::Byte(u8::from_str_radix(tok, 16).map_err(|e| e.to_string())?));
        } else {
            return Err(format!("bad pattern token {tok:?} (want hex byte or ??)"));
        }
    }
    if out.is_empty() {
        return Err("empty pattern".into());
    }
    Ok(out)
}

/// Find masked byte patterns like "48 8B ?? ?? 89" in the RVA-mapped image.
/// Returns matching VAs.
pub fn find_pattern(img: &Image, pattern: &str) -> Result<Vec<u64>, String> {
    find_pattern_within(img, pattern, usize::MAX).map(|(hits, _)| hits)
}

/// `find_pattern` stopped after `max` matches: the matches, and whether
/// there are more (a short pattern matches a large image millions of times).
pub fn find_pattern_within(img: &Image, pattern: &str, max: usize) -> Result<(Vec<u64>, bool), String> {
    let pat = parse_pattern(pattern)?;
    let data = &img.mapped;
    let mut hits = Vec::new();
    if pat.len() > data.len() || max == 0 {
        return Ok((hits, false));
    }
    let n = pat.len();
    for i in 0..=(data.len() - n) {
        if pat
            .iter()
            .zip(&data[i..i + n])
            .all(|(p, b)| match p {
                Pat::Any => true,
                Pat::Byte(x) => x == b,
            })
        {
            hits.push(img.image_base + i as u64);
            if hits.len() >= max {
                return Ok((hits, i < data.len() - n));
            }
        }
    }
    Ok((hits, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Image, Section};

    fn tiny_image() -> Image {
        let mut mapped = vec![0u8; 16];
        mapped[4..8].copy_from_slice(&[0x48, 0x8b, 0xff, 0x89]);
        Image {
            path: "test".into(),
            image_base: 0x1000,
            entry: 0,
            sections: vec![Section {
                name: ".text".into(),
                va_start: 0x1000,
                va_end: 0x1010,
                executable: true,
                file_offset: 0,
            }],
            exports: vec![],
            imports: vec![],
            data: mapped.clone(),
            mapped,
            architecture: None,
            is_pe: false, symbols: Vec::new(),
        }
    }

    #[test]
    fn finds_with_wildcards() {
        let img = tiny_image();
        let hits = find_pattern(&img, "48 8B ?? 89").unwrap();
        assert_eq!(hits, vec![0x1004]);
        // trailing wildcard consumes the zero byte after the pattern
        assert_eq!(find_pattern(&img, "48 8B ?? 89 ??").unwrap(), vec![0x1004]);
        assert!(find_pattern(&img, "99 99 99 99").unwrap().is_empty());
        assert!(find_pattern(&img, "zz").is_err());
    }
}
