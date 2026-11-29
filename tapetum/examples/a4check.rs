//! Analysis statistics for one binary, for the architectures that have an
//! analysis (`cargo run --release --example a4check -- <file> [n]`): what
//! was found and how long it took; how many recorded functions the walk
//! reached to the end of, and what the last instruction of the others is.
//! The first `n` functions (20) are listed.
use tapetum::aarch64::{decode, Flow};
use tapetum::analysis::Analysis;
use tapetum::image::Image;

fn word(img: &Image, va: u64) -> Option<u32> {
    let b = img.rva_slice(usize::try_from(va.checked_sub(img.image_base)?).ok()?, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).unwrap_or_else(|| panic!("usage: a4check <file> [n]"));
    let t0 = std::time::Instant::now();
    let img = Image::load(path).unwrap();
    let t1 = std::time::Instant::now();
    let an = Analysis::of(&img).unwrap();
    let t2 = std::time::Instant::now();
    let count = |f: &dyn Fn(&tapetum::analysis::Func) -> bool| an.functions.iter().filter(|x| f(x)).count();
    println!("file            : {path}");
    println!("arch            : {} ({}-bit)", img.arch(), img.bitness());
    println!("load            : {:.3} s", (t1 - t0).as_secs_f64());
    println!("analysis        : {:.3} s", (t2 - t1).as_secs_f64());
    println!("functions       : {} ({} from the file's records, {} named, {} thunks)", an.functions.len(),
        count(&|f| f.from_metadata), count(&|f| img.name_at(f.va).is_some()), count(&|f| f.thunk.is_some()));
    println!("no-return       : {}", count(&|f| f.noreturn));
    println!("incomplete      : {}", count(&|f| f.incomplete));
    println!("code references : {} targets, {} sites", an.code_refs.len(), an.code_refs.values().map(Vec::len).sum::<usize>());
    println!("data references : {} targets, {} sites", an.data_refs.len(), an.data_refs.values().map(Vec::len).sum::<usize>());
    println!("strings         : {}", an.strings.len());
    if img.arch() == "arm64" {
        // a recorded function whose graph stops well before its recorded end has code the walk did not reach
        let ranges = img.function_ranges();
        let (mut full, mut short) = (0, 0);
        let mut why = std::collections::BTreeMap::<&str, usize>::new();
        for f in an.functions.iter().filter(|f| f.from_metadata) {
            let Some(&end) = ranges.get(&f.va) else { continue };
            if f.end + 16 >= end { full += 1; continue; }
            short += 1;
            let last = f.blocks.iter().filter_map(|b| b.instructions.last()).max().and_then(|&ip| word(&img, ip).map(|w| decode(w, ip).flow));
            let kind = match last {
                Some(Flow::Call(_)) | Some(Flow::CallReg(_)) => "ends in a call",
                Some(Flow::Indirect(_)) => "ends in a br",
                Some(Flow::Jump(_)) => "ends in a b",
                Some(Flow::Trap) => "ends in a trap",
                Some(Flow::Return) => "ends in a ret",
                _ => "other",
            };
            *why.entry(kind).or_default() += 1;
            if std::env::var_os("A4_SHORT").is_some() && why[kind] <= 5 {
                let last_ip = f.blocks.iter().filter_map(|b| b.instructions.last()).max().copied().unwrap_or(0);
                let after: Vec<String> = (f.end..end.min(f.end + 24)).step_by(4).filter_map(|va| word(&img, va).map(|w| format!("{va:#x}:{w:#010x}"))).collect();
                println!("  {kind} {:#x}: last instruction at {last_ip:#x}, then {}", f.va, after.join(" "));
            }
        }
        println!("recorded ranges : {full} reached to their end, {short} stopped short: {why:?}");
    }
    for f in an.functions.iter().take(args.get(2).and_then(|n| n.parse().ok()).unwrap_or(20)) {
        println!("{:#018x}  {:6}  {} blocks={}{}{}", f.va, f.code_size(), img.name_at(f.va).unwrap_or("-"),
            f.blocks.len(), if f.incomplete { " incomplete" } else { "" }, if f.noreturn { " noreturn" } else { "" });
    }
}
