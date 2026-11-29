//! LZFSE block-level codec — faithful port of lzfse_encode_base.c /
//! lzfse_decode_base.c plus the buffer APIs from lzfse_encode.c / lzfse_decode.c.

use crate::fse;
use crate::lzvn;
use crate::tables::*;

pub const ENCODE_HASH_BITS: usize = 14;
pub const ENCODE_HASH_VALUES: usize = 1 << ENCODE_HASH_BITS;
pub const ENCODE_HASH_WIDTH: usize = 4;
pub const ENCODE_GOOD_MATCH: u32 = 40;
pub const ENCODE_LZVN_THRESHOLD: usize = 4096;

pub const MATCHES_PER_BLOCK: usize = 10000;
pub const LITERALS_PER_BLOCK: usize = 4 * MATCHES_PER_BLOCK;

const ENDOFSTREAM_BLOCK_MAGIC: u32 = 0x24787662; // bvx$
const UNCOMPRESSED_BLOCK_MAGIC: u32 = 0x2d787662; // bvx-
const COMPRESSEDV1_BLOCK_MAGIC: u32 = 0x31787662; // bvx1
const COMPRESSEDV2_BLOCK_MAGIC: u32 = 0x32787662; // bvx2
const COMPRESSEDLZVN_BLOCK_MAGIC: u32 = 0x6e787662; // bvxn

const ENCODE_MAX_MATCH_LENGTH: u32 = 100 * MAX_M_VALUE as u32;

const STATUS_OK: i32 = 0;
const STATUS_SRC_EMPTY: i32 = -1;
const STATUS_DST_FULL: i32 = -2;
const STATUS_ERROR: i32 = -3;

fn load4(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn hash_x(x: u32) -> usize {
    ((x.wrapping_mul(2654435761)) >> (32 - ENCODE_HASH_BITS)) as usize
}

// ===============================================================
// Headers

#[derive(Clone, Debug)]
struct BlockHeaderV1 {
    n_raw_bytes: u32,
    n_payload_bytes: u32,
    n_literals: u32,
    n_matches: u32,
    n_literal_payload_bytes: u32,
    n_lmd_payload_bytes: u32,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    l_freq: Vec<u16>,
    m_freq: Vec<u16>,
    d_freq: Vec<u16>,
    literal_freq: Vec<u16>,
}

impl BlockHeaderV1 {
    fn new() -> Self {
        BlockHeaderV1 {
            n_raw_bytes: 0,
            n_payload_bytes: 0,
            n_literals: 0,
            n_matches: 0,
            n_literal_payload_bytes: 0,
            n_lmd_payload_bytes: 0,
            literal_bits: 0,
            literal_state: [0; 4],
            lmd_bits: 0,
            l_state: 0,
            m_state: 0,
            d_state: 0,
            l_freq: vec![0; L_SYMBOLS],
            m_freq: vec![0; M_SYMBOLS],
            d_freq: vec![0; D_SYMBOLS],
            literal_freq: vec![0; LITERAL_SYMBOLS],
        }
    }
}

fn set_field(v: u32, offset: u32, nbits: u32) -> u64 {
    ((v as u64) & ((1u64 << nbits) - 1)) << offset
}

fn get_field(v: u64, offset: u32, nbits: u32) -> u32 {
    if nbits == 32 {
        (v >> offset) as u32
    } else {
        ((v >> offset) as u32) & ((1u32 << nbits) - 1)
    }
}

/// Port of lzfse_encode_v1_freq_value.
fn encode_freq_value(value: i32) -> (u32, i32) {
    match value {
        0 => (0, 2),
        1 => (2, 2),
        2 => (1, 3),
        3 => (5, 3),
        4 => (3, 5),
        5 => (11, 5),
        6 => (19, 5),
        7 => (27, 5),
        _ => {
            if value < 24 {
                (7 + (((value - 8) as u32) << 4), 8)
            } else {
                ((((value - 24) as u32) << 4) + 15, 14)
            }
        }
    }
}

const FREQ_NBITS_TABLE: [i8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2,
    14,
];
const FREQ_VALUE_TABLE: [i8; 32] = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3,
    1, -1,
];

/// Port of lzfse_decode_v1_freq_value.
fn decode_freq_value(bits: u32) -> Result<(i32, i32), ()> {
    let b = (bits & 31) as usize;
    let n = FREQ_NBITS_TABLE[b] as i32;
    match n {
        8 => Ok((8 + ((bits >> 4) & 0xf) as i32, n)),
        14 => Ok((24 + ((bits >> 4) & 0x3ff) as i32, n)),
        _ => Ok((FREQ_VALUE_TABLE[b] as i32, n)),
    }
}

/// Port of lzfse_encode_v1_freq_table: builds the v2 wire header bytes
/// (magic + n_raw_bytes + packed[0..2] + freq stream). packed_fields[2]
/// bits [0,32) receive the final header size.
fn encode_v1_freq_table(header1: &BlockHeaderV1) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[0..4].copy_from_slice(&COMPRESSEDV2_BLOCK_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&header1.n_raw_bytes.to_le_bytes());

    let tables: [&[u16]; 4] = [
        &header1.l_freq,
        &header1.m_freq,
        &header1.d_freq,
        &header1.literal_freq,
    ];

    let mut accum: u32 = 0;
    let mut accum_nbits: i32 = 0;
    for t in tables {
        for &v in t.iter() {
            let (bits, nbits) = encode_freq_value(v as i32);
            accum |= bits << accum_nbits;
            accum_nbits += nbits;
            while accum_nbits >= 8 {
                out.push((accum & 0xff) as u8);
                accum >>= 8;
                accum_nbits -= 8;
            }
        }
    }
    if accum_nbits > 0 {
        out.push((accum & 0xff) as u8);
    }
    let header_size = out.len() as u32;
    let v2 = u64::from_le_bytes(out[24..32].try_into().unwrap()) & !0xffff_ffffu64;
    out[24..32].copy_from_slice(&(v2 | header_size as u64).to_le_bytes());
    out
}

/// Port of lzfse_decode_v1: decode the v2 wire header (in `src`, whose first
/// byte is the header start; freq stream ends at `header_size`).
fn decode_v1_from_v2(src: &[u8], header_size: usize) -> Result<BlockHeaderV1, ()> {
    let mut out = BlockHeaderV1::new();
    let v0 = u64::from_le_bytes(src[8..16].try_into().unwrap());
    let v1 = u64::from_le_bytes(src[16..24].try_into().unwrap());
    let v2 = u64::from_le_bytes(src[24..32].try_into().unwrap());
    out.n_raw_bytes = load4(src, 4);

    out.n_literals = get_field(v0, 0, 20);
    out.n_literal_payload_bytes = get_field(v0, 20, 20);
    out.literal_bits = get_field(v0, 60, 3) as i32 - 7;
    out.literal_state[0] = get_field(v1, 0, 10) as u16;
    out.literal_state[1] = get_field(v1, 10, 10) as u16;
    out.literal_state[2] = get_field(v1, 20, 10) as u16;
    out.literal_state[3] = get_field(v1, 30, 10) as u16;

    out.n_matches = get_field(v0, 40, 20);
    out.n_lmd_payload_bytes = get_field(v1, 40, 20);
    out.lmd_bits = get_field(v1, 60, 3) as i32 - 7;
    out.l_state = get_field(v2, 32, 10) as u16;
    out.m_state = get_field(v2, 42, 10) as u16;
    out.d_state = get_field(v2, 52, 10) as u16;
    out.n_payload_bytes = out.n_literal_payload_bytes + out.n_lmd_payload_bytes;

    let mut src_pos = 32usize;
    let src_end = header_size;
    let mut accum: u32 = 0;
    let mut accum_nbits: i32 = 0;

    if src_end == src_pos {
        return Ok(out); // freq tables omitted
    }

    for i in 0..(L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LITERAL_SYMBOLS) {
        while src_pos < src_end && accum_nbits + 8 <= 32 {
            accum |= (src[src_pos] as u32) << accum_nbits;
            accum_nbits += 8;
            src_pos += 1;
        }
        let (val, nbits) = decode_freq_value(accum)?;
        if nbits > accum_nbits {
            return Err(());
        }
        let val = val as u16;
        if i < L_SYMBOLS {
            out.l_freq[i] = val;
        } else if i < L_SYMBOLS + M_SYMBOLS {
            out.m_freq[i - L_SYMBOLS] = val;
        } else if i < L_SYMBOLS + M_SYMBOLS + D_SYMBOLS {
            out.d_freq[i - L_SYMBOLS - M_SYMBOLS] = val;
        } else {
            out.literal_freq[i - L_SYMBOLS - M_SYMBOLS - D_SYMBOLS] = val;
        }
        accum >>= nbits;
        accum_nbits -= nbits;
    }
    if accum_nbits >= 8 || src_pos != src_end {
        return Err(());
    }
    Ok(out)
}

/// Sanity checks (port of lzfse_check_block_header_v1).
fn check_block_header_v1(h: &BlockHeaderV1) -> bool {
    if h.n_literals as usize > LITERALS_PER_BLOCK {
        return false;
    }
    if h.n_matches as usize > MATCHES_PER_BLOCK {
        return false;
    }
    for s in &h.literal_state {
        if *s as usize >= LITERAL_STATES {
            return false;
        }
    }
    if h.l_state as usize >= L_STATES
        || h.m_state as usize >= M_STATES
        || h.d_state as usize >= D_STATES
    {
        return false;
    }
    fse::check_freq(&h.l_freq, L_STATES)
        && fse::check_freq(&h.m_freq, M_STATES)
        && fse::check_freq(&h.d_freq, D_STATES)
        && fse::check_freq(&h.literal_freq, LITERAL_STATES)
}

// ===============================================================
// Encoder

#[derive(Clone, Copy)]
struct LzfseMatch {
    pos: i64,
    ref_: i64,
    length: u32,
}

impl Default for LzfseMatch {
    fn default() -> Self {
        LzfseMatch { pos: 0, ref_: 0, length: 0 }
    }
}

const INVALID_POS: i32 = -4 * MAX_D_VALUE;

#[derive(Clone, Copy)]
struct HistorySet {
    pos: [i32; ENCODE_HASH_WIDTH],
    value: [u32; ENCODE_HASH_WIDTH],
}

struct EncoderState<'a> {
    src: &'a [u8], // current window (advanced by translate on huge inputs)
    src_end: i64,
    src_literal: i64,
    dst: Vec<u8>,
    dst_capacity: usize,
    pending: LzfseMatch,
    n_matches: usize,
    n_literals: usize,
    l_values: Vec<u32>,
    m_values: Vec<u32>,
    d_values: Vec<u32>,
    literals: Vec<u8>,
    history_table: Vec<HistorySet>,
}

fn new_history_table() -> Vec<HistorySet> {
    vec![
        HistorySet {
            pos: [INVALID_POS; ENCODE_HASH_WIDTH],
            value: [0; ENCODE_HASH_WIDTH],
        };
        ENCODE_HASH_VALUES
    ]
}

fn revert(s: &mut EncoderState, dst0: usize, n_literals0: usize) -> i32 {
    let mut d_prev: u32 = 0;
    for i in 0..s.n_matches {
        let d = s.d_values[i];
        if d == 0 {
            s.d_values[i] = d_prev;
        } else {
            d_prev = d;
        }
    }
    s.n_literals = n_literals0;
    s.dst.truncate(dst0);
    STATUS_DST_FULL
}

/// Port of lzfse_encode_matches: emit the pending block as bvx2.
fn encode_matches(s: &mut EncoderState) -> i32 {
    if s.n_literals == 0 && s.n_matches == 0 {
        return STATUS_OK;
    }

    let dst0 = s.dst.len();
    let n_literals0 = s.n_literals;

    // Pad literals to a multiple of 4 with zero bytes.
    while s.n_literals & 3 != 0 {
        s.literals[s.n_literals] = 0;
        s.n_literals += 1;
    }

    // Encode previous distance.
    let mut d_prev: u32 = 0;
    for i in 0..s.n_matches {
        let d = s.d_values[i];
        if d == d_prev {
            s.d_values[i] = 0;
        } else {
            d_prev = d;
        }
    }

    let mut l_occ = vec![0u32; L_SYMBOLS];
    let mut m_occ = vec![0u32; M_SYMBOLS];
    let mut d_occ = vec![0u32; D_SYMBOLS];
    let mut literal_occ = vec![0u32; LITERAL_SYMBOLS];

    let mut l_sum: u32 = 0;
    let mut m_sum: u32 = 0;
    for i in 0..s.n_matches {
        let l = s.l_values[i];
        l_sum = l_sum.wrapping_add(l);
        l_occ[l_base_from_value(l as i32) as usize] += 1;
    }
    for i in 0..s.n_matches {
        let m = s.m_values[i];
        m_sum = m_sum.wrapping_add(m);
        m_occ[m_base_from_value(m as i32) as usize] += 1;
    }
    for i in 0..s.n_matches {
        d_occ[d_base_from_value(s.d_values[i] as i32) as usize] += 1;
    }
    for i in 0..s.n_literals {
        literal_occ[s.literals[i] as usize] += 1;
    }

    // Reserve room for a full v2 header (4+4+24 + 2*720 = 752 bytes).
    if s.dst.len() + 752 > s.dst_capacity {
        return revert(s, dst0, n_literals0);
    }

    let mut header1 = BlockHeaderV1::new();
    header1.n_raw_bytes = m_sum.wrapping_add(l_sum);
    header1.n_matches = s.n_matches as u32;
    header1.n_literals = s.n_literals as u32;

    header1.l_freq = fse::normalize_freq(L_STATES, &l_occ);
    header1.m_freq = fse::normalize_freq(M_STATES, &m_occ);
    header1.d_freq = fse::normalize_freq(D_STATES, &d_occ);
    header1.literal_freq = fse::normalize_freq(LITERAL_STATES, &literal_occ);

    let header2 = encode_v1_freq_table(&header1);
    let h2_len = header2.len();
    s.dst.extend_from_slice(&header2);

    let l_encoder = fse::init_encoder_table(L_STATES, &header1.l_freq);
    let m_encoder = fse::init_encoder_table(M_STATES, &header1.m_freq);
    let d_encoder = fse::init_encoder_table(D_STATES, &header1.d_freq);
    let literal_encoder = fse::init_encoder_table(LITERAL_STATES, &header1.literal_freq);

    // Encode literals: 4 interleaved streams, from the last literal backwards.
    {
        let mut out = fse::OutStream::new();
        let mut state: [u16; 4] = [0; 4];

        let mut i = s.n_literals; // multiple of 4
        while i > 0 {
            if s.dst.len() + 16 > s.dst_capacity {
                return revert(s, dst0, n_literals0);
            }
            i -= 4;
            fse::encode_symbol(&mut state[3], &literal_encoder, &mut out, s.literals[i + 3]);
            fse::encode_symbol(&mut state[2], &literal_encoder, &mut out, s.literals[i + 2]);
            fse::encode_symbol(&mut state[1], &literal_encoder, &mut out, s.literals[i + 1]);
            fse::encode_symbol(&mut state[0], &literal_encoder, &mut out, s.literals[i + 0]);
            out.flush(&mut s.dst);
        }
        out.finish(&mut s.dst);

        header1.literal_bits = out.accum_nbits; // [-7, 0]
        header1.n_literal_payload_bytes = (s.dst.len() - (dst0 + h2_len)) as u32;
        header1.literal_state = state;
    }

    // Encode L, M, D (with 8 leading padding bytes).
    {
        let mut out = fse::OutStream::new();
        let mut l_state: u16 = 0;
        let mut m_state: u16 = 0;
        let mut d_state: u16 = 0;

        let lmd_start = s.dst.len();
        if s.dst.len() + 8 > s.dst_capacity {
            return revert(s, dst0, n_literals0);
        }
        s.dst.extend_from_slice(&[0u8; 8]);

        let mut i = s.n_matches;
        while i > 0 {
            if s.dst.len() + 16 > s.dst_capacity {
                return revert(s, dst0, n_literals0);
            }
            i -= 1;

            let d_value = s.d_values[i] as i32;
            let d_symbol = d_base_from_value(d_value) as usize;
            out.push(D_EXTRA_BITS[d_symbol] as i32, (d_value - D_BASE_VALUE[d_symbol]) as u64);
            fse::encode_symbol(&mut d_state, &d_encoder, &mut out, d_symbol as u8);

            let m_value = s.m_values[i] as i32;
            let m_symbol = m_base_from_value(m_value) as usize;
            out.push(M_EXTRA_BITS[m_symbol] as i32, (m_value - M_BASE_VALUE[m_symbol]) as u64);
            fse::encode_symbol(&mut m_state, &m_encoder, &mut out, m_symbol as u8);

            let l_value = s.l_values[i] as i32;
            let l_symbol = l_base_from_value(l_value) as usize;
            out.push(L_EXTRA_BITS[l_symbol] as i32, (l_value - L_BASE_VALUE[l_symbol]) as u64);
            fse::encode_symbol(&mut l_state, &l_encoder, &mut out, l_symbol as u8);
            out.flush(&mut s.dst);
        }
        out.finish(&mut s.dst);

        header1.n_lmd_payload_bytes = (s.dst.len() - lmd_start) as u32;
        header1.lmd_bits = out.accum_nbits;
        header1.l_state = l_state;
        header1.m_state = m_state;
        header1.d_state = d_state;
    }

    s.n_literals = 0;
    s.n_matches = 0;
    header1.n_payload_bytes = header1.n_literal_payload_bytes + header1.n_lmd_payload_bytes;

    // Patch the v2 header state fields (lzfse_encode_v1_state).
    {
        let h = dst0;
        let pf0 = set_field(header1.n_literals, 0, 20)
            | set_field(header1.n_literal_payload_bytes, 20, 20)
            | set_field(header1.n_matches, 40, 20)
            | set_field((7 + header1.literal_bits) as u32, 60, 3);
        let pf1 = set_field(header1.literal_state[0] as u32, 0, 10)
            | set_field(header1.literal_state[1] as u32, 10, 10)
            | set_field(header1.literal_state[2] as u32, 20, 10)
            | set_field(header1.literal_state[3] as u32, 30, 10)
            | set_field(header1.n_lmd_payload_bytes, 40, 20)
            | set_field((7 + header1.lmd_bits) as u32, 60, 3);
        let existing = u64::from_le_bytes(s.dst[h + 24..h + 32].try_into().unwrap());
        let pf2 = existing
            | set_field(header1.l_state as u32, 32, 10)
            | set_field(header1.m_state as u32, 42, 10)
            | set_field(header1.d_state as u32, 52, 10);
        s.dst[h + 8..h + 16].copy_from_slice(&pf0.to_le_bytes());
        s.dst[h + 16..h + 24].copy_from_slice(&pf1.to_le_bytes());
        s.dst[h + 24..h + 32].copy_from_slice(&pf2.to_le_bytes());
    }

    STATUS_OK
}

/// Port of lzfse_push_lmd.
fn push_lmd(s: &mut EncoderState, l: u32, m: u32, d: u32) -> i32 {
    if s.n_matches + 1 + 8 > MATCHES_PER_BLOCK {
        return STATUS_DST_FULL;
    }
    if s.n_literals + l as usize + 16 > LITERALS_PER_BLOCK {
        return STATUS_DST_FULL;
    }
    let n = s.n_matches;
    s.l_values[n] = l;
    s.m_values[n] = m;
    s.d_values[n] = d;
    s.n_matches += 1;

    let start = s.n_literals;
    let src_off = s.src_literal as usize;
    let l_u = l as usize;
    for i in 0..l_u {
        s.literals[start + i] = s.src[src_off + i];
    }
    s.n_literals += l_u;
    s.src_literal += l as i64 + m as i64;
    STATUS_OK
}

/// Port of lzfse_push_match: split into LMD parts and push.
fn push_match(s: &mut EncoderState, m: &LzfseMatch) -> i32 {
    let n_matches0 = s.n_matches;
    let n_literals0 = s.n_literals;
    let src_literals0 = s.src_literal;

    let fail = |s: &mut EncoderState| {
        s.n_matches = n_matches0;
        s.n_literals = n_literals0;
        s.src_literal = src_literals0;
        STATUS_DST_FULL
    };

    let mut l = (m.pos - s.src_literal) as u32;
    let mut mm = m.length;
    let d = (m.pos - m.ref_) as u32;

    while l > MAX_L_VALUE as u32 {
        if push_lmd(s, MAX_L_VALUE as u32, 0, 1) != STATUS_OK {
            return fail(s);
        }
        l -= MAX_L_VALUE as u32;
    }
    while mm > MAX_M_VALUE as u32 {
        if push_lmd(s, l, MAX_M_VALUE as u32, d) != STATUS_OK {
            return fail(s);
        }
        l = 0;
        mm -= MAX_M_VALUE as u32;
    }
    if l > 0 || mm > 0 {
        if push_lmd(s, l, mm, d) != STATUS_OK {
            return fail(s);
        }
    }
    STATUS_OK
}

fn backend_match(s: &mut EncoderState, m: &LzfseMatch) -> i32 {
    if push_match(s, m) == STATUS_OK {
        return STATUS_OK;
    }
    if encode_matches(s) != STATUS_OK {
        return STATUS_DST_FULL;
    }
    push_match(s, m)
}

fn backend_literals(s: &mut EncoderState, l: i64) -> i32 {
    let m = LzfseMatch {
        pos: s.src_literal + l,
        ref_: s.src_literal + l - 1,
        length: 0,
    };
    backend_match(s, &m)
}

fn backend_end_of_stream(s: &mut EncoderState) -> i32 {
    if encode_matches(s) != STATUS_OK {
        return STATUS_DST_FULL;
    }
    if s.dst.len() + 4 > s.dst_capacity {
        return STATUS_DST_FULL;
    }
    s.dst.extend_from_slice(&ENDOFSTREAM_BLOCK_MAGIC.to_le_bytes());
    STATUS_OK
}

/// Port of lzfse_encode_base for the window in s.src[0..s.src_end].
fn encode_base(s: &mut EncoderState) -> i32 {
    let src_encode_end = s.src_end - 8;
    let mut i: i64 = 0;
    while i < src_encode_end {
        let pos = i as usize;
        let x = load4(s.src, pos);
        let hash = hash_x(x);
        let h = s.history_table[hash];

        let new_h = HistorySet {
            pos: {
                let mut p = [0i32; ENCODE_HASH_WIDTH];
                p[0] = pos as i32;
                p[1..].copy_from_slice(&h.pos[..ENCODE_HASH_WIDTH - 1]);
                p
            },
            value: {
                let mut v = [0u32; ENCODE_HASH_WIDTH];
                v[0] = x;
                v[1..].copy_from_slice(&h.value[..ENCODE_HASH_WIDTH - 1]);
                v
            },
        };

        if pos as i64 >= s.src_literal {
            let mut incoming = LzfseMatch { pos: i, ref_: 0, length: 0 };

            for k in 0..ENCODE_HASH_WIDTH {
                if h.value[k] ^ x != 0 {
                    continue;
                }
                let ref_ = h.pos[k] as i64;
                if (ref_ + MAX_D_VALUE as i64) < i {
                    continue;
                }
                let src_ref = ref_ as usize;
                let mut length: u32 = 4;
                let max_length = (s.src_end - i - 8) as u32;
                while length < max_length {
                    let off = length as usize;
                    let a: [u8; 8] = s.src[src_ref + off..src_ref + off + 8].try_into().unwrap();
                    let b: [u8; 8] = s.src[pos + off..pos + off + 8].try_into().unwrap();
                    let diff = u64::from_le_bytes(a) ^ u64::from_le_bytes(b);
                    if diff == 0 {
                        length += 8;
                        continue;
                    }
                    length += diff.trailing_zeros() >> 3;
                    break;
                }
                if length > incoming.length {
                    incoming.length = length;
                    incoming.ref_ = ref_;
                }
            }

            if incoming.length == 0 {
                let n_literals = i - s.src_literal;
                if n_literals > 8 * MAX_L_VALUE as i64 {
                    if s.pending.length > 0 {
                        let p = s.pending;
                        if backend_match(s, &p) != STATUS_OK {
                            return STATUS_DST_FULL;
                        }
                        s.pending = LzfseMatch::default();
                    } else if backend_literals(s, MAX_L_VALUE as i64) != STATUS_OK {
                        return STATUS_DST_FULL;
                    }
                }
            } else {
                if incoming.length > ENCODE_MAX_MATCH_LENGTH {
                    incoming.length = ENCODE_MAX_MATCH_LENGTH;
                }
                while incoming.pos > s.src_literal
                    && incoming.ref_ > 0
                    && s.src[(incoming.ref_ - 1) as usize] == s.src[(incoming.pos - 1) as usize]
                {
                    incoming.pos -= 1;
                    incoming.ref_ -= 1;
                }
                incoming.length += (i - incoming.pos) as u32;

                if incoming.length >= ENCODE_GOOD_MATCH {
                    if backend_match(s, &incoming) != STATUS_OK {
                        return STATUS_DST_FULL;
                    }
                    s.pending = LzfseMatch::default();
                } else if s.pending.length == 0 {
                    s.pending = incoming;
                } else if s.pending.pos + s.pending.length as i64 <= incoming.pos {
                    let p = s.pending;
                    if backend_match(s, &p) != STATUS_OK {
                        return STATUS_DST_FULL;
                    }
                    s.pending = incoming;
                } else {
                    if incoming.length > s.pending.length {
                        if backend_match(s, &incoming) != STATUS_OK {
                            return STATUS_DST_FULL;
                        }
                    } else {
                        let p = s.pending;
                        if backend_match(s, &p) != STATUS_OK {
                            return STATUS_DST_FULL;
                        }
                    }
                    s.pending = LzfseMatch::default();
                }
            }
        }

        s.history_table[hash] = new_h;
        i += 1;
    }
    STATUS_OK
}

fn encode_finish(s: &mut EncoderState) -> i32 {
    if s.pending.length > 0 {
        let p = s.pending;
        if backend_match(s, &p) != STATUS_OK {
            return STATUS_DST_FULL;
        }
        s.pending = LzfseMatch::default();
    }
    let l = s.src_end - s.src_literal;
    if l > 0 && backend_literals(s, l) != STATUS_OK {
        return STATUS_DST_FULL;
    }
    backend_end_of_stream(s)
}

/// Port of lzfse_encode_translate: advance the window by delta bytes.
fn translate_state(s: &mut EncoderState, delta: i64) {
    if delta == 0 {
        return;
    }
    let full = s.src;
    s.src = &full[delta as usize..];
    s.src_end -= delta;
    s.src_literal -= delta;
    s.pending.pos -= delta;
    s.pending.ref_ -= delta;
    for line in s.history_table.iter_mut() {
        for p in line.pos.iter_mut() {
            let new_pos = *p as i64 - delta;
            *p = if new_pos < INVALID_POS as i64 { INVALID_POS } else { new_pos as i32 };
        }
    }
}

/// Port of lzfse_encode_buffer. Returns the compressed stream, or an empty
/// Vec on failure (caller falls back / reports error like the C CLI).
pub fn encode_buffer(dst_size: usize, src: &[u8]) -> Vec<u8> {
    let original_size = src.len();

    let uncompressed = |out: &mut Vec<u8>| -> bool {
        if original_size + 12 <= dst_size && original_size < i32::MAX as usize {
            out.extend_from_slice(&UNCOMPRESSED_BLOCK_MAGIC.to_le_bytes());
            out.extend_from_slice(&(original_size as u32).to_le_bytes());
            out.extend_from_slice(src);
            out.extend_from_slice(&ENDOFSTREAM_BLOCK_MAGIC.to_le_bytes());
            true
        } else {
            false
        }
    };

    let mut out: Vec<u8> = Vec::new();

    if original_size < lzvn::ENCODE_MIN_SRC_SIZE {
        if uncompressed(&mut out) {
            return out;
        }
        return Vec::new();
    }

    if original_size < ENCODE_LZVN_THRESHOLD {
        let extra_size = 4 + 12;
        if dst_size <= extra_size {
            if uncompressed(&mut out) {
                return out;
            }
            return Vec::new();
        }
        let payload = lzvn::lzvn_encode_buffer(dst_size - extra_size, src);
        if payload.is_empty() || payload.len() >= original_size {
            if uncompressed(&mut out) {
                return out;
            }
            return Vec::new();
        }
        out.extend_from_slice(&COMPRESSEDLZVN_BLOCK_MAGIC.to_le_bytes());
        out.extend_from_slice(&(original_size as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out.extend_from_slice(&ENDOFSTREAM_BLOCK_MAGIC.to_le_bytes());
        return out;
    }

    // LZFSE path
    let mut state = EncoderState {
        src,
        src_end: 0,
        src_literal: 0,
        dst: Vec::with_capacity(dst_size.min(1 << 20)),
        dst_capacity: dst_size,
        pending: LzfseMatch::default(),
        n_matches: 0,
        n_literals: 0,
        l_values: vec![0; MATCHES_PER_BLOCK + 8],
        m_values: vec![0; MATCHES_PER_BLOCK + 8],
        d_values: vec![0; MATCHES_PER_BLOCK + 8],
        literals: vec![0; LITERALS_PER_BLOCK + 64],
        history_table: new_history_table(),
    };

    let ok = if original_size >= 0xffffffff {
        // Chunked encoding with translation (huge inputs, mirrors the C API).
        let block = 262144usize;
        state.src_end = block as i64;
        let mut ok = encode_base(&mut state) == STATUS_OK;
        let mut remaining = original_size - block;
        while ok && remaining >= block {
            state.src_end = 2 * block as i64;
            ok = encode_base(&mut state) == STATUS_OK;
            translate_state(&mut state, block as i64);
            remaining -= block;
        }
        if ok {
            state.src_end = block as i64 + remaining as i64;
            ok = encode_base(&mut state) == STATUS_OK && encode_finish(&mut state) == STATUS_OK;
        }
        ok
    } else {
        state.src_end = original_size as i64;
        encode_base(&mut state) == STATUS_OK && encode_finish(&mut state) == STATUS_OK
    };

    if ok {
        return state.dst;
    }
    let mut out = Vec::new();
    if uncompressed(&mut out) {
        return out;
    }
    Vec::new()
}

// ===============================================================
// Decoder

struct CompressedBlockState {
    n_matches: u32,
    n_lmd_payload_bytes: u32,
    literals: Vec<u8>,
    current_literal: usize,
    l_value: i32,
    m_value: i32,
    d_value: i32,
    lmd_in: fse::InStream,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    l_decoder: Vec<fse::ValueDecoderEntry>,
    m_decoder: Vec<fse::ValueDecoderEntry>,
    d_decoder: Vec<fse::ValueDecoderEntry>,
    literal_decoder: Vec<fse::DecoderEntry>,
}

struct DecoderState<'a> {
    src: &'a [u8],
    src_pos: usize,
    dst: Vec<u8>,
    dst_capacity: usize,
    block_magic: u32,
    compressed: CompressedBlockState,
    lzvn_n_raw: u32,
    lzvn_n_payload: u32,
    lzvn_d_prev: u32,
    uncompressed_n_raw: u32,
}

fn new_compressed_state() -> CompressedBlockState {
    CompressedBlockState {
        n_matches: 0,
        n_lmd_payload_bytes: 0,
        literals: vec![0u8; LITERALS_PER_BLOCK + 64],
        current_literal: 0,
        l_value: 0,
        m_value: 0,
        d_value: -1,
        lmd_in: fse::InStream { accum: 0, accum_nbits: 0, pos: 0 },
        l_state: 0,
        m_state: 0,
        d_state: 0,
        l_decoder: Vec::new(),
        m_decoder: Vec::new(),
        d_decoder: Vec::new(),
        literal_decoder: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn save_lmd_state(
    s: &mut DecoderState,
    l: i32,
    m: i32,
    d: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    input: fse::InStream,
    symbols: u32,
) {
    let bs = &mut s.compressed;
    bs.l_value = l;
    bs.m_value = m;
    bs.d_value = d;
    bs.l_state = l_state;
    bs.m_state = m_state;
    bs.d_state = d_state;
    bs.lmd_in = input;
    bs.n_matches = symbols;
}

/// Forward match copy equivalent to the C 8-byte-stepped copy used when
/// D >= 8 or D >= M (each step reads 8 then writes 8).
fn copy_match_forward(dst: &mut Vec<u8>, d: usize, m: usize) {
    let base = dst.len();
    let mut i = 0usize;
    while i < m {
        for j in 0..8 {
            dst.push(dst[base + i - d + j]);
        }
        i += 8;
    }
    if m % 8 != 0 {
        dst.truncate(base + m); // drop the over-copy beyond M
    }
}

/// Port of lzfse_decode_lmd.
fn decode_lmd(s: &mut DecoderState) -> i32 {
    let mut l_state = s.compressed.l_state;
    let mut m_state = s.compressed.m_state;
    let mut d_state = s.compressed.d_state;
    let mut input = s.compressed.lmd_in;
    let mut symbols = s.compressed.n_matches;
    let mut l = s.compressed.l_value;
    let mut m = s.compressed.m_value;
    let mut d = s.compressed.d_value;

    // Signed remaining margin like the C ptrdiff_t (may go negative).
    let mut remaining_bytes: i64 = s.dst_capacity as i64 - s.dst.len() as i64 - 32;
    let mut resume = l != 0 || m != 0;

    while symbols > 0 {
        if !resume {
            // C refills against the whole input buffer start.
            if input.refill(s.src, 0).is_err() {
                return STATUS_ERROR;
            }
            l = fse::value_decode(&mut l_state, &s.compressed.l_decoder, &mut input);
            if s.compressed.current_literal + l as usize >= LITERALS_PER_BLOCK + 64 {
                return STATUS_ERROR;
            }
            m = fse::value_decode(&mut m_state, &s.compressed.m_decoder, &mut input);
            let new_d = fse::value_decode(&mut d_state, &s.compressed.d_decoder, &mut input);
            d = if new_d != 0 { new_d } else { d };
            symbols -= 1;
        }
        resume = false;

        if d as u32 as i64 > (s.dst.len() + l as usize) as i64 {
            return STATUS_ERROR;
        }

        let l_u = l.max(0) as usize;
        let m_u = m.max(0) as usize;

        if (l_u + m_u) as i64 <= remaining_bytes {
            remaining_bytes -= (l_u + m_u) as i64;
            let cl = s.compressed.current_literal;
            s.dst.extend_from_slice(&s.compressed.literals[cl..cl + l_u]);
            s.compressed.current_literal = cl + l_u;
            if d >= 8 || d as usize >= m_u {
                copy_match_forward(&mut s.dst, d as usize, m_u);
            } else {
                let base = s.dst.len();
                for i in 0..m_u {
                    let b = s.dst[base + i - d as usize];
                    s.dst.push(b);
                }
            }
        } else {
            remaining_bytes += 32;
            let dst_len = s.dst_capacity - s.dst.len();
            if l_u <= dst_len {
                let cl = s.compressed.current_literal;
                s.dst.extend_from_slice(&s.compressed.literals[cl..cl + l_u]);
                s.compressed.current_literal = cl + l_u;
                remaining_bytes -= l_u as i64;
                l = 0;
            } else {
                let cl = s.compressed.current_literal;
                let n = dst_len; // dst_len < l_u here
                s.dst.extend_from_slice(&s.compressed.literals[cl..cl + n]);
                s.compressed.current_literal = cl + n;
                l -= n as i32;
                save_lmd_state(s, l, m, d, l_state, m_state, d_state, input, symbols);
                return STATUS_DST_FULL;
            }
            let dst_len = s.dst_capacity - s.dst.len();
            if m_u <= dst_len {
                let base = s.dst.len();
                for i in 0..m_u {
                    let b = s.dst[base + i - d as usize];
                    s.dst.push(b);
                }
                m = 0;
            } else {
                let n = dst_len;
                let base = s.dst.len();
                for i in 0..n {
                    let b = s.dst[base + i - d as usize];
                    s.dst.push(b);
                }
                m -= n as i32;
                save_lmd_state(s, l, m, d, l_state, m_state, d_state, input, symbols);
                return STATUS_DST_FULL;
            }
            remaining_bytes -= 32;
        }
    }
    STATUS_OK
}

fn parse_v1(src: &[u8]) -> BlockHeaderV1 {
    let mut h = BlockHeaderV1::new();
    h.n_raw_bytes = load4(src, 4);
    h.n_payload_bytes = load4(src, 8);
    h.n_literals = load4(src, 12);
    h.n_matches = load4(src, 16);
    h.n_literal_payload_bytes = load4(src, 20);
    h.n_lmd_payload_bytes = load4(src, 24);
    h.literal_bits = i32::from_le_bytes(src[28..32].try_into().unwrap());
    for i in 0..4 {
        h.literal_state[i] = u16::from_le_bytes(src[32 + 2 * i..34 + 2 * i].try_into().unwrap());
    }
    h.lmd_bits = i32::from_le_bytes(src[40..44].try_into().unwrap());
    h.l_state = u16::from_le_bytes(src[44..46].try_into().unwrap());
    h.m_state = u16::from_le_bytes(src[46..48].try_into().unwrap());
    h.d_state = u16::from_le_bytes(src[48..50].try_into().unwrap());
    let mut off = 50;
    for t in [&mut h.l_freq, &mut h.m_freq, &mut h.d_freq, &mut h.literal_freq] {
        for v in t.iter_mut() {
            *v = u16::from_le_bytes(src[off..off + 2].try_into().unwrap());
            off += 2;
        }
    }
    h
}

/// Port of lzfse_decode: returns STATUS_*.
fn decode(s: &mut DecoderState) -> i32 {
    loop {
        let magic = s.block_magic;
        match magic {
            0 => {
                if s.src_pos + 4 > s.src.len() {
                    return STATUS_SRC_EMPTY;
                }
                let m = load4(s.src, s.src_pos);

                if m == ENDOFSTREAM_BLOCK_MAGIC {
                    s.src_pos += 4;
                    return STATUS_OK;
                }

                if m == UNCOMPRESSED_BLOCK_MAGIC {
                    if s.src_pos + 8 > s.src.len() {
                        return STATUS_SRC_EMPTY;
                    }
                    s.uncompressed_n_raw = load4(s.src, s.src_pos + 4);
                    s.src_pos += 8;
                    s.block_magic = m;
                    continue;
                }

                if m == COMPRESSEDLZVN_BLOCK_MAGIC {
                    if s.src_pos + 12 > s.src.len() {
                        return STATUS_SRC_EMPTY;
                    }
                    s.lzvn_n_raw = load4(s.src, s.src_pos + 4);
                    s.lzvn_n_payload = load4(s.src, s.src_pos + 8);
                    s.lzvn_d_prev = 0;
                    s.src_pos += 12;
                    s.block_magic = m;
                    continue;
                }

                if m == COMPRESSEDV1_BLOCK_MAGIC || m == COMPRESSEDV2_BLOCK_MAGIC {
                    let header1: BlockHeaderV1;
                    let header_size: usize;

                    if m == COMPRESSEDV2_BLOCK_MAGIC {
                        if s.src_pos + 32 > s.src.len() {
                            return STATUS_SRC_EMPTY;
                        }
                        let hs = get_field(
                            u64::from_le_bytes(
                                s.src[s.src_pos + 24..s.src_pos + 32].try_into().unwrap(),
                            ),
                            0,
                            32,
                        ) as usize;
                        if s.src_pos + hs > s.src.len() {
                            return STATUS_SRC_EMPTY;
                        }
                        match decode_v1_from_v2(&s.src[s.src_pos..], hs) {
                            Ok(h) => {
                                header1 = h;
                                header_size = hs;
                            }
                            Err(_) => return STATUS_ERROR,
                        }
                    } else {
                        if s.src_pos + 770 > s.src.len() {
                            return STATUS_SRC_EMPTY;
                        }
                        header1 = parse_v1(&s.src[s.src_pos..]);
                        header_size = 770;
                    }

                    if s.src_pos + header_size
                        + header1.n_literal_payload_bytes as usize
                        + header1.n_lmd_payload_bytes as usize
                        > s.src.len()
                    {
                        return STATUS_SRC_EMPTY;
                    }
                    if !check_block_header_v1(&header1) {
                        return STATUS_ERROR;
                    }
                    s.src_pos += header_size;

                    {
                        let bs = &mut s.compressed;
                        bs.n_lmd_payload_bytes = header1.n_lmd_payload_bytes;
                        bs.n_matches = header1.n_matches;
                        // check_block_header_v1 validated the freq sums, so
                        // init cannot overrun (C ignores the return value).
                        bs.literal_decoder =
                            fse::init_decoder_table(LITERAL_STATES, &header1.literal_freq)
                                .unwrap_or_default();
                        bs.l_decoder = fse::init_value_decoder_table(
                            L_STATES,
                            &header1.l_freq,
                            &L_EXTRA_BITS,
                            &L_BASE_VALUE,
                        );
                        bs.m_decoder = fse::init_value_decoder_table(
                            M_STATES,
                            &header1.m_freq,
                            &M_EXTRA_BITS,
                            &M_BASE_VALUE,
                        );
                        bs.d_decoder = fse::init_value_decoder_table(
                            D_STATES,
                            &header1.d_freq,
                            &D_EXTRA_BITS,
                            &D_BASE_VALUE,
                        );
                    }

                    // Decode literals (4 interleaved streams).
                    {
                        s.src_pos += header1.n_literal_payload_bytes as usize;
                        let end = s.src_pos;
                        let mut in_stream =
                            match fse::InStream::init(header1.literal_bits, s.src, end, 0) {
                                Ok(v) => v,
                                Err(_) => return STATUS_ERROR,
                            };
                        let mut states = header1.literal_state;

                        let n = header1.n_literals & !3;
                        let mut i = 0usize;
                        while i < n as usize {
                            if in_stream.refill(s.src, 0).is_err() {
                                return STATUS_ERROR;
                            }
                            let ld = &s.compressed.literal_decoder;
                            let lits = &mut s.compressed.literals;
                            lits[i] = fse::decode_symbol(&mut states[0], ld, &mut in_stream);
                            lits[i + 1] = fse::decode_symbol(&mut states[1], ld, &mut in_stream);
                            lits[i + 2] = fse::decode_symbol(&mut states[2], ld, &mut in_stream);
                            lits[i + 3] = fse::decode_symbol(&mut states[3], ld, &mut in_stream);
                            i += 4;
                        }
                        s.compressed.current_literal = 0;
                    }

                    // Initialize the LMD stream (lower bound = payload start).
                    {
                        let end = s.src_pos + header1.n_lmd_payload_bytes as usize;
                        let in_stream =
                            match fse::InStream::init(header1.lmd_bits, s.src, end, s.src_pos) {
                                Ok(v) => v,
                                Err(_) => return STATUS_ERROR,
                            };
                        let bs = &mut s.compressed;
                        bs.l_state = header1.l_state;
                        bs.m_state = header1.m_state;
                        bs.d_state = header1.d_state;
                        bs.lmd_in = in_stream;
                        bs.l_value = 0;
                        bs.m_value = 0;
                        bs.d_value = -1;
                    }

                    s.block_magic = m;
                    continue;
                }

                return STATUS_ERROR; // invalid magic
            }

            UNCOMPRESSED_BLOCK_MAGIC => {
                let mut copy_size = s.uncompressed_n_raw as usize;
                if copy_size == 0 {
                    s.block_magic = 0;
                    continue;
                }
                if s.src.len() <= s.src_pos {
                    return STATUS_SRC_EMPTY;
                }
                let src_space = s.src.len() - s.src_pos;
                if copy_size > src_space {
                    copy_size = src_space;
                }
                if s.dst_capacity <= s.dst.len() {
                    return STATUS_DST_FULL;
                }
                let dst_space = s.dst_capacity - s.dst.len();
                if copy_size > dst_space {
                    copy_size = dst_space;
                }
                let p = s.src_pos;
                s.dst.extend_from_slice(&s.src[p..p + copy_size]);
                s.src_pos += copy_size;
                s.uncompressed_n_raw -= copy_size as u32;
                continue;
            }

            COMPRESSEDV1_BLOCK_MAGIC | COMPRESSEDV2_BLOCK_MAGIC => {
                if s.src.len() <= s.src_pos
                    || s.compressed.n_lmd_payload_bytes as usize > s.src.len() - s.src_pos
                {
                    return STATUS_SRC_EMPTY;
                }
                let status = decode_lmd(s);
                if status != STATUS_OK {
                    return status;
                }
                s.block_magic = 0;
                s.src_pos += s.compressed.n_lmd_payload_bytes as usize;
                continue;
            }

            COMPRESSEDLZVN_BLOCK_MAGIC => {
                if s.lzvn_n_payload > 0 && s.src.len() <= s.src_pos {
                    return STATUS_SRC_EMPTY;
                }
                let payload_end = (s.src_pos + s.lzvn_n_payload as usize).min(s.src.len());
                let old_len = s.dst.len();
                let dst_limit = (old_len + s.lzvn_n_raw as usize).min(s.dst_capacity);

                let mut window = std::mem::take(&mut s.dst);
                window.resize(dst_limit, 0);
                let (src_used, dst_pos, eos, dprev);
                {
                    let src_slice = &s.src[s.src_pos..payload_end];
                    let mut dec = lzvn::LzvnDecoder {
                        src: src_slice,
                        src_pos: 0,
                        dst: &mut window,
                        dst_pos: old_len,
                        l: 0,
                        m: 0,
                        d: 0,
                        d_prev: s.lzvn_d_prev as i64,
                        end_of_stream: false,
                    };
                    dec.decode();
                    src_used = dec.src_pos;
                    dst_pos = dec.dst_pos;
                    eos = dec.end_of_stream;
                    dprev = dec.d_prev;
                }
                let dst_used = dst_pos - old_len;
                s.dst = window;
                s.dst.truncate(dst_pos);

                if src_used > s.lzvn_n_payload as usize || dst_used > s.lzvn_n_raw as usize {
                    return STATUS_ERROR;
                }
                s.src_pos += src_used;
                s.lzvn_n_payload -= src_used as u32;
                s.lzvn_n_raw -= dst_used as u32;
                s.lzvn_d_prev = dprev as u32;

                if s.lzvn_n_payload == 0 && s.lzvn_n_raw == 0 && eos {
                    s.block_magic = 0;
                    continue;
                }
                if s.lzvn_n_payload == 0 || s.lzvn_n_raw == 0 || eos {
                    return STATUS_ERROR;
                }
                return STATUS_DST_FULL;
            }

            _ => return STATUS_ERROR,
        }
    }
}

/// Port of lzfse_decode_buffer. On DST_FULL the returned Vec is exactly
/// dst_capacity long (mirroring the C contract of returning dst_size).
pub fn decode_buffer(dst_capacity: usize, src: &[u8]) -> Vec<u8> {
    let mut s = DecoderState {
        src,
        src_pos: 0,
        dst: Vec::with_capacity(dst_capacity),
        dst_capacity,
        block_magic: 0,
        compressed: new_compressed_state(),
        lzvn_n_raw: 0,
        lzvn_n_payload: 0,
        lzvn_d_prev: 0,
        uncompressed_n_raw: 0,
    };
    let status = decode(&mut s);
    if status == STATUS_DST_FULL {
        s.dst.resize(dst_capacity, 0);
        return s.dst;
    }
    if status != STATUS_OK {
        return Vec::new();
    }
    s.dst
}
