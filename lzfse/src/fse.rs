//! FSE (Finite State Entropy, tANS) primitives — port of lzfse_fse.h / lzfse_fse.c.
//! Uses the 64-bit I/O stream variant, matching the x86_64 build of lzfse.exe.

pub const fn mask_lsb64(x: u64, nbits: i32) -> u64 {
    if nbits == 0 {
        0
    } else if nbits >= 64 {
        x
    } else {
        x & ((1u64 << nbits) - 1)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OutStream {
    pub accum: u64,
    pub accum_nbits: i32,
}

impl OutStream {
    pub fn new() -> Self {
        OutStream { accum: 0, accum_nbits: 0 }
    }

    /// Append `n` bits `b` (must satisfy b < 2^n and n + accum_nbits <= 64).
    pub fn push(&mut self, n: i32, b: u64) {
        debug_assert!(n >= 0 && (self.accum_nbits + n) <= 64);
        self.accum |= b << self.accum_nbits;
        self.accum_nbits += n;
    }

    /// Write full bytes to `out`, leaving accum_nbits in [0, 7].
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        let nbits = self.accum_nbits & !7; // multiple of 8
        let nbytes = (nbits >> 3) as usize;
        // C writes 8 raw LE bytes and advances by nbytes; net effect equals
        // emitting only the completed low bytes.
        let le = self.accum.to_le_bytes();
        out.extend_from_slice(&le[..nbytes]);
        self.accum = self.accum.checked_shr(nbits as u32).unwrap_or(0);
        self.accum_nbits -= nbits;
        debug_assert!((0..=7).contains(&self.accum_nbits));
    }

    /// Write the last bytes (zero-padded), leaving accum_nbits in [-7, 0].
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        let nbits = (self.accum_nbits + 7) & !7;
        let nbytes = (nbits >> 3) as usize;
        let le = self.accum.to_le_bytes();
        out.extend_from_slice(&le[..nbytes]);
        self.accum = 0;
        self.accum_nbits -= nbits;
        debug_assert!((-7..=0).contains(&self.accum_nbits));
    }
}

/// Checked input stream reading bits backwards from the end of a buffer,
/// keeping accum_nbits in [56, 63] (64-bit variant).
#[derive(Clone, Copy, Debug)]
pub struct InStream {
    pub accum: u64,
    pub accum_nbits: i32,
    /// Next byte position to consume going backwards (exclusive lower bound cursor).
    pub pos: usize,
}

impl InStream {
    /// Initialize from `buf[0..end]`, reading backwards from index `end`.
    /// `n` is the encoder's final accum_nbits in [-7, 0] (0 uses the 7-byte path).
    pub fn init(n: i32, buf: &[u8], end: usize, start: usize) -> Result<InStream, ()> {
        let mut s = InStream { accum: 0, accum_nbits: 0, pos: end };
        if n != 0 {
            if end < start + 8 {
                return Err(());
            }
            s.pos = end - 8;
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[s.pos..s.pos + 8]);
            s.accum = u64::from_le_bytes(b);
            s.accum_nbits = n + 64;
        } else {
            if end < start + 7 {
                return Err(());
            }
            s.pos = end - 7;
            let mut b = [0u8; 8];
            b[..7].copy_from_slice(&buf[s.pos..s.pos + 7]);
            s.accum = u64::from_le_bytes(b) & 0x00ff_ffff_ffff_ffff;
            s.accum_nbits = n + 56;
        }
        if !(56..64).contains(&s.accum_nbits) || (s.accum >> s.accum_nbits) != 0 {
            return Err(());
        }
        Ok(s)
    }

    /// Refill so accum_nbits is back in [56, 63].
    pub fn refill(&mut self, buf: &[u8], start: usize) -> Result<(), ()> {
        let nbits = (63 - self.accum_nbits) & !7;
        let nbytes = (nbits >> 3) as usize;
        if self.pos < start + nbytes {
            return Err(());
        }
        self.pos -= nbytes;
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[self.pos..self.pos + 8]);
        let incoming = u64::from_le_bytes(b);
        self.accum = (self.accum << nbits) | mask_lsb64(incoming, nbits);
        self.accum_nbits += nbits;
        Ok(())
    }

    /// Pull n bits (n <= accum_nbits) from the top of the accumulator.
    pub fn pull(&mut self, n: i32) -> u64 {
        debug_assert!(n >= 0 && n <= self.accum_nbits);
        self.accum_nbits -= n;
        let result = self.accum >> self.accum_nbits;
        self.accum = mask_lsb64(self.accum, self.accum_nbits);
        result
    }
}

/// Encoder table entry for one symbol (lzfse_fse.h `fse_encoder_entry`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EncoderEntry {
    pub s0: i16,
    pub k: i16,
    pub delta0: i16,
    pub delta1: i16,
}

/// Decoder table entry for one state (`fse_value_decoder_entry`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ValueDecoderEntry {
    pub total_bits: u8,
    pub value_bits: u8,
    pub delta: i16,
    pub vbase: i32,
}

/// Packed int32 decoder entry used for the literal stream (`fse_decoder_entry`).
#[derive(Clone, Copy, Debug, Default)]
pub struct DecoderEntry {
    pub k: u8,      // number of bits to read
    pub symbol: u8, // emitted symbol
    pub delta: i16, // signed state increment
}

pub fn check_freq(freq: &[u16], number_of_states: usize) -> bool {
    let sum: u32 = freq.iter().map(|&f| f as u32).sum();
    sum <= number_of_states as u32
}

/// Port of fse_init_encoder_table.
pub fn init_encoder_table(nstates: usize, freq: &[u16]) -> Vec<EncoderEntry> {
    let mut t = vec![EncoderEntry::default(); freq.len()];
    let mut offset: i32 = 0;
    let n_clz = (nstates as u32).leading_zeros() as i32;
    for i in 0..freq.len() {
        let f = freq[i] as i32;
        if f == 0 {
            continue;
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        t[i].s0 = ((f << k) - nstates as i32) as i16;
        t[i].k = k as i16;
        t[i].delta0 = (offset - f + ((nstates as i32) >> k)) as i16;
        // k == 0 is the single-symbol table: s0 == 0, so the delta1
        // branch is unreachable. Do not evaluate a negative shift in Rust.
        t[i].delta1 = if k == 0 { 0 } else {
            (offset - f + ((nstates as i32) >> (k - 1))) as i16
        };
        offset += f;
    }
    t
}

/// Port of fse_init_decoder_table (packed as DecoderEntry). Err on overrun.
pub fn init_decoder_table(nstates: usize, freq: &[u16]) -> Result<Vec<DecoderEntry>, ()> {
    debug_assert!(check_freq(freq, nstates));
    let mut t = Vec::with_capacity(nstates);
    let n_clz = (nstates as u32).leading_zeros() as i32;
    let mut sum_of_freq: i32 = 0;
    for (i, &f16) in freq.iter().enumerate() {
        let f = f16 as i32;
        if f == 0 {
            continue;
        }
        sum_of_freq += f;
        if sum_of_freq > nstates as i32 {
            return Err(());
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        let j0 = ((2 * nstates as i32) >> k) - f;
        for j in 0..f {
            let e = if j < j0 {
                DecoderEntry { k: k as u8, symbol: i as u8, delta: (((f + j) << k) - nstates as i32) as i16 }
            } else {
                DecoderEntry { k: (k - 1) as u8, symbol: i as u8, delta: ((j - j0) << (k - 1)) as i16 }
            };
            t.push(e);
        }
    }
    Ok(t)
}

/// Port of fse_init_value_decoder_table.
pub fn init_value_decoder_table(
    nstates: usize,
    freq: &[u16],
    symbol_vbits: &[u8],
    symbol_vbase: &[i32],
) -> Vec<ValueDecoderEntry> {
    debug_assert!(check_freq(freq, nstates));
    let mut t = Vec::with_capacity(nstates);
    let n_clz = (nstates as u32).leading_zeros() as i32;
    for (i, &f16) in freq.iter().enumerate() {
        let f = f16 as i32;
        if f == 0 {
            continue;
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        let j0 = ((2 * nstates as i32) >> k) - f;
        for j in 0..f {
            let vb = symbol_vbits[i];
            let e = if j < j0 {
                ValueDecoderEntry {
                    total_bits: (k as u8) + vb,
                    value_bits: vb,
                    delta: (((f + j) << k) - nstates as i32) as i16,
                    vbase: symbol_vbase[i],
                }
            } else {
                ValueDecoderEntry {
                    total_bits: ((k - 1) as u8) + vb,
                    value_bits: vb,
                    delta: ((j - j0) << (k - 1)) as i16,
                    vbase: symbol_vbase[i],
                }
            };
            t.push(e);
        }
    }
    t
}

/// Port of fse_encode: encode `symbol`, update `*pstate` and push bits to `out`.
pub fn encode_symbol(pstate: &mut u16, table: &[EncoderEntry], out: &mut OutStream, symbol: u8) {
    let s = *pstate as i32;
    let e = table[symbol as usize];
    let hi = s >= e.s0 as i32;
    let nbits = if hi { e.k as i32 } else { e.k as i32 - 1 };
    let delta = if hi { e.delta0 as i32 } else { e.delta1 as i32 };
    out.push(nbits, mask_lsb64(s as u64, nbits));
    *pstate = (delta + (s >> nbits)) as u16;
}

/// Port of fse_decode for the packed literal decoder table.
pub fn decode_symbol(pstate: &mut u16, table: &[DecoderEntry], input: &mut InStream) -> u8 {
    let e = table[*pstate as usize];
    *pstate = (e.delta as i32 + input.pull(e.k as i32) as i32) as u16;
    e.symbol
}

/// Port of fse_value_decode.
pub fn value_decode(pstate: &mut u16, table: &[ValueDecoderEntry], input: &mut InStream) -> i32 {
    let entry = table[*pstate as usize];
    let sv = input.pull(entry.total_bits as i32) as u32;
    *pstate = (entry.delta as i32 + (sv >> entry.value_bits) as i32) as u16;
    entry.vbase + mask_lsb64(sv as u64, entry.value_bits as i32) as i32
}

/// Port of fse_adjust_freqs.
fn adjust_freqs(freq: &mut [u16], mut overrun: i32, nsymbols: usize) {
    let mut shift = 3;
    while overrun != 0 {
        for sym in 0..nsymbols {
            if freq[sym] > 1 {
                let mut n = ((freq[sym] as i32 - 1) >> shift) as i32;
                if n > overrun {
                    n = overrun;
                }
                freq[sym] = (freq[sym] as i32 - n) as u16;
                overrun -= n;
                if overrun == 0 {
                    break;
                }
            }
        }
        shift -= 1;
    }
}

/// Port of fse_normalize_freq: occurrences t[] -> normalized freq[].
pub fn normalize_freq(nstates: usize, t: &[u32]) -> Vec<u16> {
    let nsymbols = t.len();
    let mut freq = vec![0u16; nsymbols];
    let mut s_count: u32 = 0;
    let mut remaining: i32 = nstates as i32;
    let mut max_freq: i32 = 0;
    let mut max_freq_sym = 0usize;
    let shift = (nstates as u32).leading_zeros() as i32 - 1;

    for &ti in t.iter() {
        s_count = s_count.wrapping_add(ti);
    }
    let highprec_step: u32 = if s_count == 0 { 0 } else { (1u32 << 31) / s_count };

    for i in 0..nsymbols {
        // C: f = ((t[i] * highprec_step) >> shift) + 1) >> 1  (u32 arithmetic)
        let f_u32 = ((t[i].wrapping_mul(highprec_step)) >> shift).wrapping_add(1) >> 1;
        let f = f_u32 as i32;
        let f = if f == 0 && t[i] != 0 { 1 } else { f };
        freq[i] = f as u16;
        remaining -= f;
        if f > max_freq {
            max_freq = f;
            max_freq_sym = i;
        }
    }

    if -remaining < (max_freq >> 2) {
        freq[max_freq_sym] = (freq[max_freq_sym] as i32 + remaining) as u16;
    } else {
        adjust_freqs(&mut freq, -remaining, nsymbols);
    }
    freq
}
