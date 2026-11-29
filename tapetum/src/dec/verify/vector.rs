//! 128-bit SSE data movement and integer lane operations, from the Intel
//! SDM, for both sides of the check: the machine runs the instruction, the
//! interpreter the `__<mnemonic>` intrinsic the lifter made of it. The
//! operands come in the lifter's order: the destination first when the
//! instruction reads it, then the sources, then the immediate. Checked
//! against the processor in `tests/verify.rs`.

fn lane(v: u128, bits: u32, i: u32) -> u128 { (v >> (bits * i)) & ((1u128 << bits) - 1) }
fn q(v: u128, i: u32) -> u128 { lane(v, 64, i) }
fn d(v: u128, i: u32) -> u128 { lane(v, 32, i) }

/// Lane-wise operation on `bits`-wide lanes.
fn lanes(a: u128, b: u128, bits: u32, f: impl Fn(u128, u128) -> u128) -> u128 {
    let m = (1u128 << bits) - 1;
    (0..128 / bits).fold(0, |acc, i| acc | ((f(lane(a, bits, i), lane(b, bits, i)) & m) << (bits * i)))
}

/// `name`: the mnemonic in lower case, without a `v` prefix. `w`: the
/// result width in bytes. None when not modelled.
pub fn op(name: &str, a: &[u128], w: u8) -> Option<u128> {
    let x = *a.first()?;
    let y = a.get(1).copied();
    let imm = |k: usize| a.get(k).map(|v| *v as u32);
    Some(match (name, a.len()) {
        ("punpcklqdq" | "unpcklpd" | "movlhps", 2) => q(x, 0) | q(y?, 0) << 64,
        ("punpckhqdq" | "unpckhpd", 2) => q(x, 1) | q(y?, 1) << 64,
        ("movhlps", 2) => q(y?, 1) | q(x, 1) << 64,
        ("punpckldq" | "unpcklps", 2) => { let y = y?; d(x, 0) | d(y, 0) << 32 | d(x, 1) << 64 | d(y, 1) << 96 }
        ("punpckhdq" | "unpckhps", 2) => { let y = y?; d(x, 2) | d(y, 2) << 32 | d(x, 3) << 64 | d(y, 3) << 96 }
        // a 64-bit memory half into the high or low quadword, or out of it
        ("movhps" | "movhpd", 2) => q(x, 0) | q(y?, 0) << 64,
        ("movhps" | "movhpd", 1) if w == 8 => q(x, 1),
        ("movlps" | "movlpd", 2) => q(y?, 0) | q(x, 1) << 64,
        ("movlps" | "movlpd", 1) if w == 8 => q(x, 0),
        ("pshufd", 2) => { let i = imm(1)?; (0..4).fold(0, |acc, k| acc | d(x, (i >> (2 * k)) & 3) << (32 * k)) }
        ("pshuflw", 2) => { let i = imm(1)?; (0..4).fold(q(x, 1) << 64, |acc, k| acc | lane(x, 16, (i >> (2 * k)) & 3) << (16 * k)) }
        ("pshufhw", 2) => { let i = imm(1)?; (0..4).fold(q(x, 0), |acc, k| acc | lane(x, 16, 4 + ((i >> (2 * k)) & 3)) << (64 + 16 * k)) }
        ("shufps", 3) => { let (y, i) = (y?, imm(2)?); d(x, i & 3) | d(x, (i >> 2) & 3) << 32 | d(y, (i >> 4) & 3) << 64 | d(y, (i >> 6) & 3) << 96 }
        ("shufpd", 3) => { let (y, i) = (y?, imm(2)?); q(x, i & 1) | q(y, (i >> 1) & 1) << 64 }
        ("psrldq", 2) => { let n = imm(1)?.min(16); if n == 16 { 0 } else { x >> (8 * n) } }
        ("pslldq", 2) => { let n = imm(1)?.min(16); if n == 16 { 0 } else { x << (8 * n) } }
        ("psrlq" | "psllq" | "psrld" | "pslld" | "psraw" | "psrad" | "psrlw" | "psllw", 2) => {
            let bits = match &name[name.len() - 1..] { "q" => 64, "d" => 32, _ => 16 };
            let n = (y? as u64).min(u64::from(u32::MAX)) as u32;
            let right = name.starts_with("psr");
            let arith = name.starts_with("psra");
            let m = (1u128 << bits) - 1;
            (0..128 / bits).fold(0, |acc, k| {
                let v = lane(x, bits, k);
                let r = if arith {
                    let s = n.min(bits - 1);
                    let neg = (v >> (bits - 1)) & 1 == 1;
                    let sh = v >> s;
                    if neg && s > 0 { sh | (m << (bits - s) & m) } else { sh }
                } else if n >= bits { 0 } else if right { v >> n } else { (v << n) & m };
                acc | r << (bits * k)
            })
        }
        ("paddq", 2) => lanes(x, y?, 64, |p, r| p.wrapping_add(r)),
        ("psubq", 2) => lanes(x, y?, 64, |p, r| p.wrapping_sub(r)),
        ("paddd", 2) => lanes(x, y?, 32, |p, r| p.wrapping_add(r)),
        ("psubd", 2) => lanes(x, y?, 32, |p, r| p.wrapping_sub(r)),
        ("pcmpeqb", 2) => lanes(x, y?, 8, |p, r| if p == r { u128::MAX } else { 0 }),
        ("pcmpeqw", 2) => lanes(x, y?, 16, |p, r| if p == r { u128::MAX } else { 0 }),
        ("pcmpeqd", 2) => lanes(x, y?, 32, |p, r| if p == r { u128::MAX } else { 0 }),
        ("pcmpeqq", 2) => lanes(x, y?, 64, |p, r| if p == r { u128::MAX } else { 0 }),
        ("pand" | "andps" | "andpd", 2) => x & y?,
        ("por" | "orps" | "orpd", 2) => x | y?,
        ("pxor" | "xorps" | "xorpd", 2) => x ^ y?,
        ("pandn" | "andnps" | "andnpd", 2) => !x & y?,
        ("movmskpd", 1) => (x >> 63 & 1) | (x >> 126 & 2),
        ("movmskps", 1) => (0..4).fold(0, |acc, k| acc | ((x >> (32 * k + 31)) & 1) << k),
        ("pmovmskb", 1) => (0..16).fold(0, |acc, k| acc | ((x >> (8 * k + 7)) & 1) << k),
        // scalar compare: predicate 0..7 on the low lane, the rest kept
        ("cmpsd" | "cmpss", 3) => {
            let dbl = name == "cmpsd";
            let (y, p) = (y?, imm(2)? & 7);
            let (fx, fy) = if dbl { (f64::from_bits(x as u64), f64::from_bits(y as u64)) } else { (f32::from_bits(x as u32) as f64, f32::from_bits(y as u32) as f64) };
            let un = fx.is_nan() || fy.is_nan();
            let t = match p { 0 => fx == fy, 1 => fx < fy, 2 => fx <= fy, 3 => un, 4 => !(fx == fy), 5 => !(fx < fy), 6 => !(fx <= fy), _ => !un };
            let lw = if dbl { 64 } else { 32 };
            let m = (1u128 << lw) - 1;
            (x & !m) | if t { m } else { 0 }
        }
        _ => return None,
    } & if w >= 16 { u128::MAX } else { (1u128 << (8 * w as u32)) - 1 })
}
