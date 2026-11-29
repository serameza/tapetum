//! LZVN codec — faithful port of lzvn_decode_base.c / lzvn_encode_base.c.

pub const ENCODE_HASH_BITS: usize = 14;
pub const ENCODE_HASH_VALUES: usize = 1 << ENCODE_HASH_BITS;
pub const ENCODE_MAX_DISTANCE: i64 = 0xffff;
pub const ENCODE_MIN_MARGIN: i64 = 8;
pub const ENCODE_MAX_LITERAL_BACKLOG: i64 = 400;
pub const ENCODE_MIN_SRC_SIZE: usize = 8;
pub const ENCODE_MAX_SRC_SIZE: usize = 0xffffffff;
pub const ENCODE_MIN_DST_SIZE: usize = 8;

#[derive(Clone, Copy, Debug, Default)]
struct EncodeEntry {
    indices: [i32; 4],
    values: [u32; 4],
}

#[derive(Clone, Copy, Debug, Default)]
struct MatchInfo {
    m_begin: i64,
    m_end: i64,
    m: i64,
    d: i64,
    k: i64,
}

fn load4(src: &[u8], i: usize) -> u32 {
    debug_assert!(i + 4 <= src.len());
    let mut b = [0u8; 4];
    b.copy_from_slice(&src[i..i + 4]);
    u32::from_le_bytes(b)
}

fn trailing_zero_bytes(x: u32) -> i64 {
    if x == 0 {
        4
    } else {
        (x.trailing_zeros() >> 3) as i64
    }
}

fn nmatch4(src: &[u8], i: i64, j: i64) -> i64 {
    trailing_zero_bytes(load4(src, i as usize) ^ load4(src, j as usize))
}

fn hash3i(mut i: u32) -> usize {
    i &= 0xffffff;
    let h = (i.wrapping_mul(1 + (1 << 6) + (1 << 12))) >> 12;
    (h & (ENCODE_HASH_VALUES as u32 - 1)) as usize
}

// ===============================================================
// Decoder — iterative port of lzvn_decode()

#[derive(Clone, Copy, PartialEq)]
enum Op {
    SmlD,
    MedD,
    LrgD,
    PreD,
    SmlM,
    LrgM,
    SmlL,
    LrgL,
    Nop,
    Eos,
    Udef,
}

const fn build_op_table() -> [Op; 256] {
    use Op::*;
    let mut t = [Udef; 256];
    let mut i = 0usize;
    while i < 224 {
        let row = i / 8;
        let col = i % 8;
        t[i] = if col < 6 {
            match row {
                14 | 15 | 26 | 27 => Udef,
                20..=23 => MedD,
                _ => SmlD,
            }
        } else if col == 6 {
            match row {
                0 => Eos,
                1 | 2 => Nop,
                7..=13 | 16..=19 | 24 | 25 => PreD,
                _ => Udef,
            }
        } else {
            match row {
                14 | 15 | 26 | 27 => Udef,
                _ => LrgD,
            }
        };
        i += 1;
    }
    let mut j = 224usize;
    while j < 256 {
        t[j] = match j {
            224 => LrgL,
            225..=239 => SmlL,
            240 => LrgM,
            _ => SmlM,
        };
        j += 1;
    }
    t
}

const OP_TABLE: [Op; 256] = build_op_table();

/// Resumable LZVN decoder operating on a shared output window.
/// `dst` is the full destination buffer (capacity), `dst_pos` the current
/// write position (matches may reference bytes before it).
pub struct LzvnDecoder<'a> {
    pub src: &'a [u8],
    pub src_pos: usize,
    pub dst: &'a mut [u8],
    pub dst_pos: usize,
    /// Partially expanded match state (L, M, D).
    pub l: usize,
    pub m: usize,
    pub d: usize,
    pub d_prev: i64,
    pub end_of_stream: bool,
}

enum Step {
    Continue,
    Stop,
}

impl<'a> LzvnDecoder<'a> {
    pub fn decode(&mut self) {
        if self.src_pos >= self.src.len() || self.dst_pos >= self.dst.len() {
            return;
        }
        // D carried across instructions (starts at d_prev from state)
        let mut cur_d: usize = self.d_prev as usize;

        // Resume a partially expanded match (opc_len = 0)
        if self.l != 0 || self.m != 0 {
            let l = self.l;
            let m = self.m;
            cur_d = self.d;
            self.l = 0;
            self.m = 0;
            self.d = 0;
            if m == 0 {
                if let Step::Stop = self.do_copy_literal(0, l) {
                    return;
                }
            } else if l == 0 {
                if let Step::Stop = self.do_copy_match(m, cur_d) {
                    return;
                }
            } else if let Step::Stop = self.do_copy_literal_and_match(0, l, m, cur_d) {
                return;
            }
        }

        loop {
            if self.src_pos >= self.src.len() {
                return;
            }
            let opc = self.src[self.src_pos];
            // Every opcode handler begins with UPDATE_GOOD: persist current D.
            self.d_prev = cur_d as i64;
            match OP_TABLE[opc as usize] {
                Op::SmlD => {
                    let l = ((opc >> 6) & 3) as usize;
                    let m = (((opc >> 3) & 7) as usize) + 3;
                    if self.src.len() - self.src_pos <= 2 + l {
                        return; // source truncated
                    }
                    cur_d = (((opc & 7) as usize) << 8) | self.src[self.src_pos + 1] as usize;
                    if let Step::Stop = self.do_copy_literal_and_match(2, l, m, cur_d) {
                        return;
                    }
                }
                Op::MedD => {
                    let l = ((opc >> 3) & 3) as usize;
                    if self.src.len() - self.src_pos <= 3 + l {
                        return;
                    }
                    let opc23 =
                        self.src[self.src_pos + 1] as u32 | ((self.src[self.src_pos + 2] as u32) << 8);
                    let m = ((((opc & 7) as usize) << 2) | (opc23 as usize & 3)) + 3;
                    cur_d = (opc23 >> 2) as usize;
                    if let Step::Stop = self.do_copy_literal_and_match(3, l, m, cur_d) {
                        return;
                    }
                }
                Op::LrgD => {
                    let l = ((opc >> 6) & 3) as usize;
                    let m = (((opc >> 3) & 7) as usize) + 3;
                    if self.src.len() - self.src_pos <= 3 + l {
                        return;
                    }
                    cur_d = self.src[self.src_pos + 1] as usize
                        | ((self.src[self.src_pos + 2] as usize) << 8);
                    if let Step::Stop = self.do_copy_literal_and_match(3, l, m, cur_d) {
                        return;
                    }
                }
                Op::PreD => {
                    let l = ((opc >> 6) & 3) as usize;
                    let m = (((opc >> 3) & 7) as usize) + 3;
                    if self.src.len() - self.src_pos <= 1 + l {
                        return;
                    }
                    // cur_d unchanged (previous distance)
                    if let Step::Stop = self.do_copy_literal_and_match(1, l, m, cur_d) {
                        return;
                    }
                }
                Op::SmlM => {
                    if self.src.len() - self.src_pos <= 1 {
                        return;
                    }
                    let m = (opc & 0xf) as usize;
                    self.src_pos += 1;
                    if let Step::Stop = self.do_copy_match(m, cur_d) {
                        return;
                    }
                }
                Op::LrgM => {
                    if self.src.len() - self.src_pos <= 2 {
                        return;
                    }
                    let m = self.src[self.src_pos + 1] as usize + 16;
                    self.src_pos += 2;
                    if let Step::Stop = self.do_copy_match(m, cur_d) {
                        return;
                    }
                }
                Op::SmlL => {
                    let l = (opc & 0xf) as usize;
                    if let Step::Stop = self.do_copy_literal(1, l) {
                        return;
                    }
                }
                Op::LrgL => {
                    if self.src.len() - self.src_pos <= 2 {
                        return;
                    }
                    let l = self.src[self.src_pos + 1] as usize + 16;
                    if let Step::Stop = self.do_copy_literal(2, l) {
                        return;
                    }
                }
                Op::Nop => {
                    if self.src.len() - self.src_pos <= 1 {
                        return;
                    }
                    self.src_pos += 1;
                }
                Op::Eos => {
                    if self.src.len() - self.src_pos < 8 {
                        return;
                    }
                    self.src_pos += 8;
                    self.end_of_stream = true;
                    // UPDATE_GOOD
                    self.d_prev = cur_d as i64;
                    return;
                }
                Op::Udef => return,
            }
        }
    }

    /// C label copy_literal_and_match. opc_len bytes already validated.
    fn do_copy_literal_and_match(&mut self, opc_len: usize, l: usize, m: usize, d: usize) -> Step {
        self.src_pos += opc_len;
        let dst_len = self.dst.len() - self.dst_pos;
        let src_len = self.src.len() - self.src_pos;
        if dst_len >= 4 && src_len >= 4 {
            let v = load4(self.src, self.src_pos);
            self.dst[self.dst_pos..self.dst_pos + 4].copy_from_slice(&v.to_le_bytes());
        } else if l <= dst_len {
            for i in 0..l {
                self.dst[self.dst_pos + i] = self.src[self.src_pos + i];
            }
        } else {
            for i in 0..dst_len {
                self.dst[self.dst_pos + i] = self.src[self.src_pos + i];
            }
            self.src_pos += dst_len;
            self.dst_pos += dst_len;
            self.l = l - dst_len;
            self.m = m;
            self.d = d;
            return Step::Stop; // destination truncated
        }
        self.dst_pos += l;
        self.src_pos += l;
        if d > self.dst_pos || d == 0 {
            return Step::Stop; // invalid match distance
        }
        self.do_copy_match(m, d)
    }

    /// C label copy_match (also reached directly from sml_m/lrg_m without a
    /// distance validation, exactly like the C goto).
    fn do_copy_match(&mut self, m: usize, d: usize) -> Step {
        let dst_len = self.dst.len() - self.dst_pos;
        if dst_len >= m + 7 && d >= 8 {
            let mut i = 0usize;
            while i < m {
                let base = self.dst_pos + i;
                for j in 0..8 {
                    self.dst[base + j] = self.dst[base - d + j];
                }
                i += 8;
            }
        } else if m <= dst_len {
            for i in 0..m {
                self.dst[self.dst_pos + i] = self.dst[self.dst_pos + i - d];
            }
        } else {
            for i in 0..dst_len {
                self.dst[self.dst_pos + i] = self.dst[self.dst_pos + i - d];
            }
            self.dst_pos += dst_len;
            self.l = 0;
            self.m = m - dst_len;
            self.d = d;
            return Step::Stop; // destination truncated
        }
        self.dst_pos += m;
        Step::Continue
    }

    /// C label copy_literal for literal-only opcodes.
    fn do_copy_literal(&mut self, opc_len: usize, l: usize) -> Step {
        if self.src.len() - self.src_pos <= opc_len + l {
            return Step::Stop; // source truncated
        }
        self.src_pos += opc_len;
        let dst_len = self.dst.len() - self.dst_pos;
        let src_len = self.src.len() - self.src_pos;
        if dst_len >= l + 7 && src_len >= l + 7 {
            let mut i = 0usize;
            while i < l {
                self.dst[self.dst_pos + i..self.dst_pos + i + 8]
                    .copy_from_slice(&self.src[self.src_pos + i..self.src_pos + i + 8]);
                i += 8;
            }
        } else if l <= dst_len {
            for i in 0..l {
                self.dst[self.dst_pos + i] = self.src[self.src_pos + i];
            }
        } else {
            for i in 0..dst_len {
                self.dst[self.dst_pos + i] = self.src[self.src_pos + i];
            }
            self.src_pos += dst_len;
            self.dst_pos += dst_len;
            self.l = l - dst_len;
            self.m = 0;
            // D preserved across instructions (cur_d lives in the caller)
            return Step::Stop; // destination truncated
        }
        self.dst_pos += l;
        self.src_pos += l;
        Step::Continue
    }
}

// ===============================================================
// Encoder

struct LzvnEncoderState<'a> {
    src: &'a [u8],
    src_begin: i64,
    src_end: i64,
    src_current: i64,
    src_current_end: i64,
    src_literal: i64,
    dst: Vec<u8>,
    dst_end_capacity: usize, // effective dst_end (reserves 8 bytes for eos)
    pending: MatchInfo,
    d_prev: i64,
    table: Vec<EncodeEntry>,
}

impl<'a> LzvnEncoderState<'a> {
    fn dst_full(&self) -> bool {
        self.dst.len() >= self.dst_end_capacity
    }

    /// Port of emit_literal(). Returns false (state untouched) when out full.
    fn emit_literal_instr(&mut self, mut l: usize) -> bool {
        let start_len = self.dst.len();
        let mut p = self.src_literal as usize;
        while l > 15 {
            let x = l.min(271);
            if self.dst.len() + x + 10 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            let v = (0xE0u16 + (((x - 16) as u16) << 8)).to_le_bytes();
            self.dst.extend_from_slice(&v);
            self.dst.extend_from_slice(&self.src[p..p + x]);
            p += x;
            l -= x;
        }
        if l > 0 {
            if self.dst.len() + l + 10 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            self.dst.push(0xE0 + l as u8);
            self.dst.extend_from_slice(&self.src[p..p + l]);
        }
        true
    }

    /// Port of emit() for (L, M, D) with M >= 3.
    fn emit_instr(&mut self, l0: usize, m0: usize, d: usize, d_prev: usize) -> bool {
        let start_len = self.dst.len();
        let mut p = self.src_literal as usize;
        let mut l = l0;
        let mut m = m0;

        while l > 15 {
            let x = l.min(271);
            if self.dst.len() + x + 10 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            let v = (0xE0u16 + (((x - 16) as u16) << 8)).to_le_bytes();
            self.dst.extend_from_slice(&v);
            // C uses lzvn_copy64 (over-copy); exact copy produces identical bytes
            self.dst.extend_from_slice(&self.src[p..p + x]);
            p += x;
            l -= x;
        }
        if l > 3 {
            if self.dst.len() + l + 10 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            self.dst.push(0xE0 + l as u8);
            self.dst.extend_from_slice(&self.src[p..p + l]);
            p += l;
            l = 0;
        }

        let mut x: i64 = if (m as i64) <= 10 - 2 * (l as i64) {
            m as i64
        } else {
            10 - 2 * (l as i64)
        };
        m -= x as usize;
        x -= 3;

        // Read 4 literal bytes at p (l < 4 here; source has >= 4 bytes left
        // when reached from a match context, else zero-pad like a safe load).
        let mut lit = [0u8; 4];
        let avail = (self.src.len() - p).min(4);
        lit[..avail].copy_from_slice(&self.src[p..p + avail]);

        if self.dst.len() + 8 >= self.dst_end_capacity {
            self.dst.truncate(start_len);
            return false;
        }

        if d == d_prev {
            if l == 0 {
                self.dst.push(0xF0 + (x + 3) as u8);
            } else {
                self.dst.push(((l << 6) + ((x as usize) << 3) + 6) as u8);
            }
            self.dst.extend_from_slice(&lit[..l]);
        } else if d < 2048 - 2 * 256 {
            self.dst.push(((d >> 8) + (l << 6) + ((x as usize) << 3)) as u8);
            self.dst.push((d & 0xFF) as u8);
            self.dst.extend_from_slice(&lit[..l]);
        } else if d >= (1 << 14) || m == 0 || (x + 3) as usize + m > 34 {
            self.dst.push(((l << 6) + ((x as usize) << 3) + 7) as u8);
            self.dst.extend_from_slice(&(d as u16).to_le_bytes());
            self.dst.extend_from_slice(&lit[..l]);
        } else {
            x += m as i64;
            m = 0;
            self.dst.push((0xA0 + ((x >> 2) as usize) + (l << 3)) as u8);
            self.dst.extend_from_slice(&((((d as u16) << 2) | (x as u16 & 3)).to_le_bytes()));
            self.dst.extend_from_slice(&lit[..l]);
        }

        while m > 15 {
            if self.dst.len() + 2 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            let x = m.min(271);
            self.dst
                .extend_from_slice(&(0xF0u16 + (((x - 16) as u16) << 8)).to_le_bytes());
            m -= x;
        }
        if m > 0 {
            if self.dst.len() + 1 >= self.dst_end_capacity {
                self.dst.truncate(start_len);
                return false;
            }
            self.dst.push(0xF0 + m as u8);
        }
        true
    }
}

/// Port of lzvn_find_match / lzvn_find_matchN (identical bodies once n known).
fn find_match_n(
    src: &[u8],
    src_begin: i64,
    src_end: i64,
    l_begin: i64,
    mut m0_begin: i64,
    mut m_begin: i64,
    n: i64,
) -> Option<MatchInfo> {
    if n < 3 {
        return None;
    }
    let d = m_begin - m0_begin;
    if d <= 0 || d > ENCODE_MAX_DISTANCE {
        return None;
    }
    let mut n = n;
    let mut m_end = m_begin + n;
    while n == 4 && m_end + 4 < src_end {
        n = nmatch4(src, m_end, m_end - d);
        m_end += n;
    }
    while m0_begin > src_begin
        && m_begin > l_begin
        && src[(m_begin - 1) as usize] == src[(m0_begin - 1) as usize]
    {
        m0_begin -= 1;
        m_begin -= 1;
    }
    let m = m_end - m_begin;
    Some(MatchInfo {
        m_begin,
        m_end,
        k: m - if d < 0x600 { 2 } else { 3 },
        m,
        d,
    })
}

fn init_table(state: &mut LzvnEncoderState) {
    let mut index: i64 = -ENCODE_MAX_DISTANCE;
    if index < state.src_begin {
        index = state.src_begin;
    }
    let value = load4(state.src, index as usize);
    let e = EncodeEntry {
        indices: [index as i32; 4],
        values: [value; 4],
    };
    for item in state.table.iter_mut() {
        *item = e;
    }
}

fn update_best(best: &mut MatchInfo, candidate: MatchInfo) {
    if candidate.k > best.k || (candidate.k == best.k && candidate.m_end > best.m_end + 1) {
        *best = candidate;
    }
}

fn lzvn_encode(state: &mut LzvnEncoderState) {
    let no_match = MatchInfo::default();
    while state.src_current < state.src_current_end {
        let cur = state.src_current as usize;
        let vi = load4(state.src, cur);
        let h = hash3i(vi);
        let e = state.table[h];

        let updated_e = EncodeEntry {
            indices: [state.src_current as i32, e.indices[0], e.indices[1], e.indices[2]],
            values: [vi, e.values[0], e.values[1], e.values[2]],
        };

        if state.src_current < state.src_literal {
            state.table[h] = updated_e;
            state.src_current += 1;
            continue;
        }

        let mut incoming = no_match;
        for k in 0..4 {
            let ik = e.indices[k] as i64;
            let nk = trailing_zero_bytes(e.values[k] ^ vi);
            if let Some(m1) = find_match_n(
                state.src,
                state.src_begin,
                state.src_end,
                state.src_literal,
                ik,
                state.src_current,
                nk,
            ) {
                update_best(&mut incoming, m1);
            }
        }

        // Candidate at previous distance (lzvn_find_match computes n itself)
        if state.d_prev != 0 {
            let n = nmatch4(state.src, state.src_current, state.src_current - state.d_prev);
            if let Some(mut m1) = find_match_n(
                state.src,
                state.src_begin,
                state.src_end,
                state.src_literal,
                state.src_current - state.d_prev,
                state.src_current,
                n,
            ) {
                m1.k = m1.m - 1; // fix K for D_prev
                update_best(&mut incoming, m1);
            }
        }

        if incoming.m == 0 {
            if state.src_current - state.src_literal >= ENCODE_MAX_LITERAL_BACKLOG {
                if state.pending.m != 0 {
                    let p = state.pending;
                    if !emit_match(state, p) {
                        return;
                    }
                    state.pending = no_match;
                } else if !emit_literal_len(state, 271) {
                    return;
                }
            }
            state.table[h] = updated_e;
            state.src_current += 1;
            continue;
        }

        if state.pending.m == 0 {
            state.pending = incoming;
        } else if state.pending.m_end <= incoming.m_begin {
            let p = state.pending;
            if !emit_match(state, p) {
                return;
            }
            state.pending = incoming;
        } else {
            if incoming.k > state.pending.k {
                state.pending = incoming;
            }
            let p = state.pending;
            if !emit_match(state, p) {
                return;
            }
            state.pending = no_match;
        }

        state.table[h] = updated_e;
        state.src_current += 1;
    }
}

fn emit_match(state: &mut LzvnEncoderState, m: MatchInfo) -> bool {
    let l = (m.m_begin - state.src_literal) as usize;
    let ok = state.emit_instr(l, m.m as usize, m.d as usize, state.d_prev as usize);
    if !ok || state.dst_full() {
        return false;
    }
    state.d_prev = m.d;
    state.src_literal = m.m_end;
    true
}

fn emit_literal_len(state: &mut LzvnEncoderState, n: i64) -> bool {
    let ok = state.emit_literal_instr(n as usize);
    if !ok || state.dst_full() {
        return false;
    }
    state.src_literal += n;
    true
}

/// Port of lzvn_encode_buffer: one-shot full encode. Returns the raw LZVN
/// payload (empty Vec = failure).
pub fn lzvn_encode_buffer(dst_size: usize, src: &[u8]) -> Vec<u8> {
    if dst_size < ENCODE_MIN_DST_SIZE {
        return Vec::new();
    }
    let mut src_size = src.len();
    if src_size > ENCODE_MAX_SRC_SIZE {
        src_size = ENCODE_MAX_SRC_SIZE;
    }
    let src = &src[..src_size];

    let mut state = LzvnEncoderState {
        src,
        src_begin: 0,
        src_end: src_size as i64,
        src_literal: 0,
        src_current: 0,
        src_current_end: 0,
        dst: Vec::with_capacity(dst_size),
        dst_end_capacity: dst_size - 8, // reserve 8 bytes for end-of-stream
        pending: MatchInfo::default(),
        d_prev: 0,
        table: vec![EncodeEntry::default(); ENCODE_HASH_VALUES],
    };

    if src_size >= ENCODE_MIN_SRC_SIZE {
        state.src_current_end = src_size as i64 - ENCODE_MIN_MARGIN;
        init_table(&mut state);
        lzvn_encode(&mut state);
    }

    let final_lit = state.src_end - state.src_literal;
    let _ = emit_literal_len(&mut state, final_lit);

    // Restore full capacity and emit end-of-stream marker.
    state.dst_end_capacity = dst_size;
    if state.dst.len() + 8 <= state.dst_end_capacity {
        state.dst.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);
    }

    if state.src_literal as usize != src_size {
        return Vec::new(); // could not encode entire input
    }
    state.dst
}
