//! Rust rewrite of lzfse_main.c — the CLI of Apple's LZFSE tool as shipped
//! in Ghidra's FileFormats module. Mirrors option parsing, exit codes,
//! stderr messages, buffer growth and binary stdin/stdout handling.

use std::io::{Read, Write};
use std::process::exit;

const LZFSE_ENCODE: i32 = 0;
const LZFSE_DECODE: i32 = 1;

fn usage(argv0: &str) {
    eprintln!(
        "Usage: {} -encode|-decode [-i input_file] [-o output_file] [-h] [-v]",
        argv0
    );
}

fn usage_exit(argv0: &str) -> ! {
    usage(argv0);
    exit(0);
}

fn usage_msg_exit(argv0: &str, msg: &str) -> ! {
    usage(argv0);
    eprint!("{}", msg);
    exit(1);
}

/// QueryPerformanceCounter-based timing like the Windows build of get_time().
fn get_time() -> f64 {
    use std::time::Instant;
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_secs_f64()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let argv0 = args.get(0).cloned().unwrap_or_default();

    let mut in_file: Option<String> = None;
    let mut out_file: Option<String> = None;
    let mut op: i32 = -1;
    let mut verbosity = 0;

    // Parse options (same order and semantics as lzfse_main.c)
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].clone();
        i += 1;
        if a == "-h" {
            usage_exit(&argv0);
        }
        if a == "-v" {
            verbosity += 1;
            continue;
        }
        if a == "-encode" {
            op = LZFSE_ENCODE;
            continue;
        }
        if a == "-decode" {
            op = LZFSE_DECODE;
            continue;
        }

        let mut arg_var: Option<&mut Option<String>> = None;
        if a == "-i" && in_file.is_none() {
            arg_var = Some(&mut in_file);
        } else if a == "-o" && out_file.is_none() {
            arg_var = Some(&mut out_file);
        }
        if let Some(var) = arg_var {
            if i == args.len() {
                usage_msg_exit(&argv0, &format!("Error: Missing arg after {}\n", a));
            }
            *var = Some(args[i].clone());
            i += 1;
            continue;
        }

        usage_msg_exit(&argv0, &format!("Error: invalid flag {}\n", a));
    }
    if op < 0 {
        usage_msg_exit(&argv0, "Error: -encode|-decode required\n");
    }

    if verbosity > 0 {
        if op == LZFSE_ENCODE {
            eprintln!("LZFSE encode");
        }
        if op == LZFSE_DECODE {
            eprintln!("LZFSE decode");
        }
        eprintln!("Input: {}", in_file.as_deref().unwrap_or("stdin"));
        eprintln!("Output: {}", out_file.as_deref().unwrap_or("stdout"));
    }

    // Load input (whole file, or stdin to EOF)
    let mut input: Vec<u8> = Vec::new();
    match &in_file {
        Some(path) => match std::fs::File::open(path) {
            Ok(mut f) => {
                if f.read_to_end(&mut input).is_err() {
                    eprintln!("{}: No such file or directory", path);
                    exit(1);
                }
            }
            Err(_) => {
                eprintln!("{}: No such file or directory", path);
                exit(1);
            }
        },
        None => {
            let stdin = std::io::stdin();
            let mut lock = stdin.lock();
            let _ = lock.read_to_end(&mut input);
        }
    }

    if verbosity > 0 {
        eprintln!("Input size: {} B", input.len());
    }

    // Encode/decode with the same growth policy as the C tool.
    let in_size = input.len();
    let mut out_allocated = if op == LZFSE_ENCODE { in_size } else { 4 * in_size };

    let c0 = get_time();
    let out: Vec<u8>;
    loop {
        let result = if op == LZFSE_ENCODE {
            lzfse::encode_buffer(out_allocated, &input)
        } else {
            lzfse::decode_buffer(out_allocated, &input)
        };

        // Same retry condition as lzfse_main.c. Empty input never makes
        // progress: the C tool's realloc(p, 0) double-free aborts the process
        // with STATUS_HEAP_CORRUPTION (0xC0000374) and no stderr output.
        // We reproduce the observed exit status exactly.
        if result.is_empty()
            || (op == LZFSE_DECODE && result.len() == out_allocated && out_allocated != 0)
        {
            if out_allocated == 0 {
                std::process::exit(-1073740940); // 0xC0000374
            }
            if verbosity > 0 {
                eprintln!("Output buffer was too small, increasing size...");
            }
            out_allocated <<= 1;
            continue;
        }
        out = result;
        break;
    }
    let c1 = get_time();

    if verbosity > 0 {
        eprintln!("Output size: {} B", out.len());
        let raw_size = if op == LZFSE_ENCODE { in_size } else { out.len() };
        let compressed_size = if op == LZFSE_ENCODE { out.len() } else { in_size };
        eprintln!(
            "Compression ratio: {:.3}",
            raw_size as f64 / compressed_size as f64
        );
        let ns_per_byte = 1.0e9 * (c1 - c0) / raw_size as f64;
        let mb_per_s = raw_size as f64 / 1024.0 / 1024.0 / (c1 - c0);
        eprintln!("Speed: {:.2} ns/B, {:.2} MB/s", ns_per_byte, mb_per_s);
    }

    // Write output
    match &out_file {
        Some(path) => match std::fs::File::create(path) {
            Ok(mut f) => {
                if f.write_all(&out).is_err() {
                    eprintln!("Failed to write to output file");
                    exit(1);
                }
            }
            Err(_) => {
                eprintln!("{}: Permission denied", path);
                exit(1);
            }
        },
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            if lock.write_all(&out).is_err() {
                eprintln!("Failed to write to output file");
                exit(1);
            }
            let _ = lock.flush();
        }
    }
}
