//! Pure-Rust rewrite of Apple's LZFSE compression codec (BSD-3-Apple),
//! byte-compatible with the `lzfse.exe` native tool shipped in Ghidra's
//! FileFormats module.

pub mod fse;
pub mod lzfse;
pub mod lzvn;
pub mod tables;

pub use lzfse::{decode_buffer, encode_buffer};
