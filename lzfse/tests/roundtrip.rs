use lzfse::{decode_buffer, encode_buffer};

fn roundtrip(data: &[u8]) {
    let max_size = data.len().max(4 * data.len()) + 4096;
    let enc = encode_buffer(max_size, data);
    assert!(!enc.is_empty(), "encode failed for len {}", data.len());
    let dec = decode_buffer(max_size, &enc);
    assert_eq!(dec, data, "roundtrip mismatch for len {}", data.len());
}

#[test]
fn roundtrip_uncompressed_path() {
    // < 8 bytes: stored uncompressed block
    roundtrip(b"");
    roundtrip(b"a");
    roundtrip(b"1234567");
}

#[test]
fn roundtrip_lzvn_path() {
    // 8..4095: LZVN blocks
    let mut text = Vec::new();
    for i in 0..3000u32 {
        text.extend_from_slice(format!("line {} of some text\n", i % 97).as_bytes());
    }
    roundtrip(&text[..100]);
    roundtrip(&text[..4095]);
}

#[test]
fn roundtrip_lzfse_path() {
    // >= 4096: FSE blocks
    let mut text = Vec::new();
    for i in 0..200000u32 {
        text.extend_from_slice(format!("entry {:06} value {:08x}\n", i % 12345, i.wrapping_mul(2654435761)).as_bytes());
    }
    roundtrip(&text[..4096]);
    roundtrip(&text[..50000]);
    roundtrip(&text);
}

#[test]
fn roundtrip_random() {
    // xorshift corpus across sizes
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut data = vec![0u8; 70000];
    for chunk in data.chunks_mut(8) {
        let v = next().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    for len in [8usize, 64, 1000, 4096, 65536, 70000] {
        roundtrip(&data[..len]);
    }
}
