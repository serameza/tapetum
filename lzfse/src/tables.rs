//! L, M, D symbol encoding constants (port of lzfse_internal.h tables and
//! lzfse_encode_tables.h inverse lookups).

pub const L_SYMBOLS: usize = 20;
pub const M_SYMBOLS: usize = 20;
pub const D_SYMBOLS: usize = 64;
pub const LITERAL_SYMBOLS: usize = 256;

pub const L_STATES: usize = 64;
pub const M_STATES: usize = 64;
pub const D_STATES: usize = 256;
pub const LITERAL_STATES: usize = 1024;

pub const MAX_L_VALUE: i32 = 315;
pub const MAX_M_VALUE: i32 = 2359;
pub const MAX_D_VALUE: i32 = 262139;

pub const L_EXTRA_BITS: [u8; L_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
pub const L_BASE_VALUE: [i32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
pub const M_EXTRA_BITS: [u8; M_SYMBOLS] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
pub const M_BASE_VALUE: [i32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
pub const D_EXTRA_BITS: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7,
    7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13,
    14, 14, 14, 14, 15, 15, 15, 15,
];
pub const D_BASE_VALUE: [i32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188,
    220, 252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580,
    4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956,
    49148, 57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Inverse mapping value -> symbol, equivalent to l_base_from_value's table:
/// the largest s with base[s] <= value.
pub fn l_base_from_value(value: i32) -> u8 {
    let mut s = 0usize;
    while s + 1 < L_SYMBOLS && L_BASE_VALUE[s + 1] <= value {
        s += 1;
    }
    s as u8
}

pub fn m_base_from_value(value: i32) -> u8 {
    let mut s = 0usize;
    while s + 1 < M_SYMBOLS && M_BASE_VALUE[s + 1] <= value {
        s += 1;
    }
    s as u8
}

pub fn d_base_from_value(value: i32) -> u8 {
    let mut s = 0usize;
    while s + 1 < D_SYMBOLS && D_BASE_VALUE[s + 1] <= value {
        s += 1;
    }
    s as u8
}
