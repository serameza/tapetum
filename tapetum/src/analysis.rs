//! x86/x64 analysis with explicit basic blocks and metadata-backed boundaries.
use crate::image::Image;
use crate::realmode::{call_target, jump_target};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Code};
use std::collections::{BTreeMap, BTreeSet};
use serde::{Serialize, Deserialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start: u64,
    pub end: u64,
    pub instructions: Vec<u64>,
    /// Includes external/tail targets; an indirect edge is explicitly marked.
    pub successors: Vec<u64>,
    pub indirect: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Func {
    pub va: u64,
    pub end: u64,
    pub from_entry: bool,
    pub from_call: bool,
    pub from_metadata: bool,
    pub blocks: Vec<BasicBlock>,
    pub incomplete: bool,
    /// No path returns: every path ends in a call to a no-return function
    /// (`exit`, `abort`, a throw…), `ud2`, `int3`, `hlt` or `int 29h`.
    #[serde(default)]
    pub noreturn: bool,
    /// The whole function is one jump: its target (a function, or the import
    /// slot of `jmp [rip+X]`): a thunk, named `j_<target>`.
    #[serde(default)]
    pub thunk: Option<u64>,
}
impl Func {
    pub fn contains(&self, va: u64) -> bool {
        self.blocks.iter().any(|b| va >= b.start && va < b.end)
    }
    pub fn code_size(&self) -> u64 { self.blocks.iter().map(|b| b.end - b.start).sum() }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Analysis {
    pub functions: Vec<Func>,
    pub code_refs: BTreeMap<u64, Vec<(u64, RefKind)>>,
    pub data_refs: BTreeMap<u64, Vec<u64>>,
    pub strings: Vec<StrItem>,
    /// Switches resolved while building function graphs.
    #[serde(default)]
    pub switches: Vec<crate::jumptable::JumpTable>,
    /// Where the scan of the uncovered bytes stopped, its budget of
    /// instructions (`MAX_GAP_INSTRUCTIONS`) spent: the bytes past it were
    /// not looked at for functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gaps_left: Option<u64>,
    /// The blocks by start address — `(end, the function it is a block of)`,
    /// built at the first `function_containing`.
    #[serde(skip, default)]
    blocks: std::sync::OnceLock<BTreeMap<u64, (u64, usize)>>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RefKind { Call, Jump }
impl Analysis {
    pub fn new(functions: Vec<Func>, code_refs: BTreeMap<u64, Vec<(u64, RefKind)>>, data_refs: BTreeMap<u64, Vec<u64>>, strings: Vec<StrItem>, switches: Vec<crate::jumptable::JumpTable>) -> Self {
        Self { functions, code_refs, data_refs, strings, switches, gaps_left: None, blocks: std::sync::OnceLock::new() }
    }
    /// What `gaps_left` says, for a report.
    pub fn gaps_left_note(&self) -> Option<String> {
        self.gaps_left.map(|at| format!("the scan of the uncovered bytes stopped at {at:#x}, {MAX_GAP_INSTRUCTIONS} instructions decoded: code past it was not looked for"))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StrItem { pub va: u64, pub len: usize, pub text: String, pub utf16: bool }
const MIN_STR: usize = 4;
pub const MAX_FUNCTION_INSTRUCTIONS: usize = 20_000;
/// Instructions the scan of the uncovered bytes may decode in all (the
/// largest legitimate file seen decodes 134 000 there: a DOS program, which
/// has no metadata).
pub const MAX_GAP_INSTRUCTIONS: usize = 2_000_000;

impl Analysis {
    /// The analysis of an image for its own architecture: x86, x86-64 and
    /// x86-16 here, AArch64 in `crate::aarch64`. `Err` for an architecture
    /// that has disassembly only.
    pub fn of(img: &Image) -> Result<Self, String> {
        match img.arch() {
            "x86" | "x64" | "16" => Ok(Self::run(img)),
            "arm64" => Ok(crate::aarch64::analyze(img)),
            other => Err(format!("no analysis for {other}: disassembly only")),
        }
    }

    pub fn try_run(img: &Image) -> Result<Self, String> {
        if !matches!(img.arch(), "x86" | "x64" | "16") {
            return Err(format!("analysis requires x86/x64, got {}", img.arch()));
        }
        Ok(Self::run(img))
    }
    /// Low-level x86 decoder; callers accepting arbitrary inputs should use try_run.
    pub fn run(img: &Image) -> Self {
        Self::run_named(img, &BTreeMap::new())
    }

    /// `run` with extra names for addresses (e.g. FLIRT matches), used to
    /// recognise no-return library functions. `REA_AN_TIMES=1` prints the
    /// time of each phase and round.
    pub fn run_named(img: &Image, extra: &BTreeMap<u64, String>) -> Self {
        let clock = std::time::Instant::now();
        let mut noret = NoReturn::from_names(img, extra);
        let metadata = img.function_ranges();
        let tails = img.function_tails();
        let in_tail = |va: u64| tails.values().flatten().any(|&(s, e)| s <= va && va < e);
        let mut seeds: BTreeSet<u64> = metadata.keys().copied().collect();
        seeds.insert(img.entry);
        seeds.extend(img.exports.iter().map(|(va, _)| *va));
        // symbol-table names (PLT stubs, Mach-O nlist); data symbols drop out below
        seeds.extend(img.symbols.iter().map(|(va, _)| *va));
        let mut code_refs: BTreeMap<u64, Vec<(u64, RefKind)>> = BTreeMap::new();
        let mut data_refs: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for sec in img.exec_sections() {
            let Some(bytes) = img.rva_slice((sec.va_start - img.image_base) as usize, (sec.va_end - sec.va_start) as usize) else { continue };
            let mut decoder = Decoder::with_ip(img.bitness(), bytes, sec.va_start, DecoderOptions::NONE);
            for mut ins in decoder.iter() {
                if ins.code() == Code::INVALID { continue; }
                img.fix_branch(&mut ins);
                if let Some(t) = call_target(&ins) {
                    code_refs.entry(t).or_default().push((ins.ip(), RefKind::Call));
                    seeds.insert(t);
                } else if let Some(t) = jump_target(&ins).or_else(|| ins.is_jcc_short_or_near().then(|| ins.near_branch_target())) {
                    code_refs.entry(t).or_default().push((ins.ip(), RefKind::Jump));
                    // 32-bit code: a jump to a frame setup (`push ebp; mov ebp,
                    // esp`, hot-patchable or not) is a tail call to a function
                    // (16-bit code: `push bp; mov bp, sp`, the same bytes)
                    if img.bitness() != 64 && img.va_bytes(t, 5).is_some_and(|b| b.starts_with(&[0x55, 0x8b, 0xec]) || b == [0x8b, 0xff, 0x55, 0x8b, 0xec]) {
                        seeds.insert(t);
                    }
                }
                if ins.is_ip_rel_memory_operand() {
                    let t = ins.ip_rel_memory_address();
                    if img.section_of(t).is_some() { data_refs.entry(t).or_default().push(ins.ip()); }
                }
                for oi in 0..ins.op_count() {
                    if matches!(ins.op_kind(oi), iced_x86::OpKind::Immediate64 | iced_x86::OpKind::Immediate32) {
                        let t = ins.immediate(oi);
                        if img.section_of(t).is_some() { data_refs.entry(t).or_default().push(ins.ip()); }
                    }
                }
            }
        }
        // stored code pointers (vtables, callback tables)
        seeds.extend(img.code_pointers());
        seeds.extend(img.far_code_pointers());
        let admissible = |s: &u64| img.section_of(*s).is_some_and(|sec| sec.executable) && !in_tail(*s)
            // Unwind/symbol ranges take precedence over speculative candidates.
            && (metadata.contains_key(s) || !metadata.range(..=*s).next_back().is_some_and(|(&a, &b)| a < *s && *s < b));
        seeds.retain(admissible);
        // REA_AN_TIMES: the time of each phase (a slow image is located by them)
        let times = std::env::var_os("REA_AN_TIMES").is_some();
        let lap = |what: &str| { if times { eprintln!("analysis {what}: {} ms", clock.elapsed().as_millis()); } };
        lap(&format!("seeds and references ({} seeds)", seeds.len()));
        // Rounds: a `lea reg,[rip+X]` to code inside a discovered function takes
        // the address of a function (callbacks, vtable-less leaf functions).
        // Targets that fall inside a known body are labels, not functions.
        let mut functions;
        let mut switches;
        let mut round = 0;
        loop {
            let (f, s, taken) = Self::build(img, &seeds, &metadata, &tails, &mut code_refs, &noret);
            functions = f;
            switches = s;
            round += 1;
            lap(&format!("round {round}: {} functions, {} switches, {} addresses taken", functions.len(), switches.len(), taken.len()));
            let fresh: Vec<u64> = taken.into_iter()
                .filter(|t| !seeds.contains(t) && admissible(t) && !functions.iter().any(|f: &Func| f.va != *t && f.contains(*t)))
                .collect();
            // a function none of whose paths returns is a no-return target too
            let stops: Vec<u64> = functions.iter()
                .filter(|f| !noret.targets.contains(&f.va) && !returns(img, f, &noret))
                .map(|f| f.va)
                .collect();
            lap(&format!("round {round}: {} fresh seeds, {} no-return targets", fresh.len(), stops.len()));
            if (fresh.is_empty() && stops.is_empty()) || round == 6 { break; }
            seeds.extend(fresh);
            noret.targets.extend(stops);
        }
        let gaps_left = Self::fill_gaps(img, &mut seeds, &mut functions, &mut switches, &tails, &metadata, &noret);
        lap(&format!("gaps: {} functions", functions.len()));
        for f in &mut functions {
            f.noreturn = noret.targets.contains(&f.va) || !returns(img, f, &noret);
            f.thunk = thunk_target(img, f);
        }
        lap("no-return and thunks");
        // one jump can sit in several graphs: keep the bounded reading
        switches.sort_by_key(|s| (s.switch_va, !s.bounded));
        switches.dedup_by_key(|s| s.switch_va);
        crate::jumptable::trim_overlaps(&mut switches);
        let strings = refine_strings(img, scan_strings(img), &functions, &data_refs);
        lap("strings");
        let mut an = Self::new(functions, code_refs, data_refs, strings, switches);
        an.gaps_left = gaps_left;
        an
    }

    /// Last pass over executable bytes no function or switch table covers:
    /// skip alignment padding (`int3`, `nop`, zero bytes), then accept a
    /// function at the next byte only if its whole graph decodes, every path
    /// ends (no unresolved jump, no invalid instruction) and it overlaps
    /// nothing known. This recovers leaf functions reached only through
    /// tables the analysis cannot see (no `.pdata`, no call, no stored pointer).
    /// Returns where its budget stopped the scan, if it did.
    fn fill_gaps(img: &Image, seeds: &mut BTreeSet<u64>, functions: &mut Vec<Func>,
        switches: &mut Vec<crate::jumptable::JumpTable>, tails: &BTreeMap<u64, Vec<(u64, u64)>>, metadata: &BTreeMap<u64, u64>,
        noret: &NoReturn) -> Option<u64> {
        // what the functions, the tables and the file's records cover, as
        // disjoint ranges (overlapping or touching ones merged)
        let mut covered: BTreeMap<u64, u64> = BTreeMap::new();
        // unwind ranges belong to their function even where the graph cannot
        // reach (exception landing pads): never a new function start
        for (s, e) in functions.iter().flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end)))
            .chain(switches.iter().map(|s| (s.table_va, s.table_va + s.entries.len() as u64 * u64::from(s.entry_size.max(1)))))
            .chain(switches.iter().filter_map(|s| s.index_table))
            .chain(tails.values().flatten().copied())
            .chain(metadata.iter().map(|(&s, &e)| (s, e)))
        {
            cover(&mut covered, s, e);
        }
        // a target a known function branches to but does not contain is a cut
        // piece of that function (or a tail call to a seed): not a new start
        let branched: BTreeSet<u64> = functions.iter()
            .flat_map(|f| f.blocks.iter().flat_map(move |b| b.successors.iter().copied().filter(move |s| !f.contains(*s))))
            .collect();
        let is_covered = |covered: &BTreeMap<u64, u64>, va: u64| covered.range(..=va).next_back().is_some_and(|(_, &e)| va < e);
        // A section that lies about its extent turns data into code: every
        // byte of it is tried as a start, and each try decodes a long run.
        // Past the budget the gaps are left as they are.
        let mut budget = MAX_GAP_INSTRUCTIONS;
        let mut stopped = None;
        'sections: for sec in img.exec_sections() {
            let Some(bytes) = img.rva_slice((sec.va_start - img.image_base) as usize, (sec.va_end - sec.va_start) as usize) else { continue };
            let mut va = sec.va_start;
            // the section may be longer than the bytes the file maps
            let sec_end = sec.va_end.min(sec.va_start + bytes.len() as u64);
            while va < sec_end {
                if let Some(e) = covered.range(..=va).next_back().filter(|(_, &e)| va < e).map(|(_, &e)| e) {
                    // jump to the end of the covering range
                    va = e;
                    continue;
                }
                let off = (va - sec.va_start) as usize;
                let ins = img.decode_x86(&bytes[off..], va);
                // `lea esp,[esp+0]`: MSVC's multi-byte no-op
                let lea_nop = ins.mnemonic() == iced_x86::Mnemonic::Lea && ins.memory_index() == iced_x86::Register::None
                    && ins.memory_displacement64() == 0 && ins.memory_base() == ins.op0_register();
                let padding = bytes[off] == 0 || lea_nop || matches!(ins.mnemonic(), iced_x86::Mnemonic::Int3 | iced_x86::Mnemonic::Nop);
                if padding || ins.code() == Code::INVALID {
                    va += if padding && ins.code() != Code::INVALID { ins.len() as u64 } else { 1 };
                    continue;
                }
                if branched.contains(&va) {
                    va = ins.next_ip();
                    continue;
                }
                let graph = collect_function_with(img, va, seeds, None, &[], noret);
                let Some(left) = budget.checked_sub(graph.instructions.len()) else {
                    if std::env::var_os("REA_AN_TIMES").is_some() {
                        eprintln!("analysis gaps: {MAX_GAP_INSTRUCTIONS} instructions decoded at {va:#x}, the rest of the gaps is left as it is");
                    }
                    stopped = Some(va);
                    break 'sections;
                };
                budget = left;
                // x86-16 (Watcom -ox): the function's own switch table sits
                // just before it; a start decoded in the table is not the
                // function's: resume after the table
                if img.bitness() == 16 {
                    let table_end = graph.switches.iter().map(|s| (s.table_va, s.table_va + s.entries.len() as u64 * u64::from(s.entry_size.max(1))))
                        .filter(|&(s, e)| s < ins.next_ip() && e > va).map(|(_, e)| e).max();
                    if let Some(e) = table_end { va = e; continue; }
                }
                // an unresolved indirect jump is accepted: it ends the function
                // like a tail call; anything else that is incomplete is not
                let outside = |i: &&Instruction| !is_covered(&covered, i.ip()) && !is_covered(&covered, i.next_ip() - 1);
                // x86-16 (Watcom -ox): functions share their tails (`mov ax,
                // -2; jmp epilogue` of the function before): the body lies in
                // the gap, the code it jumps to is another function's
                let gap_end = covered.range(va + 1..).next().map_or(sec_end, |(&s, _)| s);
                // (a body of its own, not a dead branch an unoptimized build
                // leaves, `jmp L` or `add [bp-4], 1; jmp L`; every other
                // instruction is another function's, from its first byte)
                let own = graph.instructions.values().filter(|i| outside(i)).count() >= 4 && !matches!(ins.flow_control(), FlowControl::UnconditionalBranch);
                let shared = img.bitness() == 16 && own && graph.instructions.values().all(|i| outside(&i) || is_covered(&covered, i.ip()));
                let clean = !graph.broken && !graph.instructions.is_empty()
                    && (graph.instructions.values().all(|i| outside(&i)) || shared);
                // REA_GAPS: why a gap candidate is refused
                if !clean && std::env::var_os("REA_GAPS").is_some() {
                    eprintln!("gap {va:#x}: broken {} own {own} shared {shared} gap_end {gap_end:#x} covered {:?}", graph.broken,
                        graph.instructions.values().filter(|i| !outside(i)).map(|i| i.ip()).collect::<Vec<_>>());
                }
                if !clean {
                    // not a function start: resume after this instruction
                    va = ins.next_ip();
                    continue;
                }
                // resume after its own body in the gap: code it reaches
                // further on (a far branch, another function's shared tail)
                // must not skip the gap's next functions (x64: leaf methods
                // that only a vtable reaches)
                let end = graph.instructions.values().filter(|i| outside(i)).map(|i| i.next_ip()).filter(|&e| e <= gap_end).max().unwrap_or(va);
                for b in &graph.blocks { cover(&mut covered, b.start, b.end); }
                seeds.insert(va);
                switches.extend(graph.switches);
                functions.push(Func { va, end, from_entry: false, from_call: false, from_metadata: false,
                    blocks: graph.blocks, incomplete: graph.incomplete, noreturn: false, thunk: None });
                va = end;
            }
        }
        functions.sort_by_key(|f| f.va);
        stopped
    }

    /// Function graphs for `seeds`, their switches, and the code addresses
    /// their instructions take with `lea [rip+X]`.
    #[allow(clippy::type_complexity)]
    fn build(img: &Image, seeds: &BTreeSet<u64>, metadata: &BTreeMap<u64, u64>, tails: &BTreeMap<u64, Vec<(u64, u64)>>,
        code_refs: &mut BTreeMap<u64, Vec<(u64, RefKind)>>, noret: &NoReturn) -> (Vec<Func>, Vec<crate::jumptable::JumpTable>, BTreeSet<u64>) {
        let mut functions = Vec::new();
        let mut switches = Vec::new();
        let mut taken = BTreeSet::new();
        for &seed in seeds {
            let limit = metadata.get(&seed).copied().filter(|end| *end > seed);
            let graph = collect_function_with(img, seed, seeds, limit, tails.get(&seed).map_or(&[][..], |v| v), noret);
            if graph.instructions.is_empty() { continue; }
            let end = graph.instructions.values().map(|i| i.next_ip()).max().unwrap_or(seed);
            for sw in &graph.switches {
                for &t in &sw.entries {
                    let refs = code_refs.entry(t).or_default();
                    if !refs.contains(&(sw.switch_va, RefKind::Jump)) { refs.push((sw.switch_va, RefKind::Jump)); }
                }
            }
            switches.extend(graph.switches);
            taken.extend(graph.instructions.values()
                .filter(|i| i.mnemonic() == iced_x86::Mnemonic::Lea && i.is_ip_rel_memory_operand())
                .map(|i| i.ip_rel_memory_address()));
            // 32-bit code: `push offset f`, `mov reg, offset f`
            if img.bitness() == 32 {
                taken.extend(graph.instructions.values()
                    .filter(|i| matches!(i.mnemonic(), iced_x86::Mnemonic::Push | iced_x86::Mnemonic::Mov) && i.op_count() > 0)
                    // `mov eax, L; ret`: a catch block returning where its
                    // function resumes, not a function
                    .filter(|i| !(i.mnemonic() == iced_x86::Mnemonic::Mov
                        && graph.instructions.get(&i.next_ip()).is_some_and(|n| n.mnemonic() == iced_x86::Mnemonic::Ret)))
                    .filter_map(|i| (0..i.op_count()).find(|&k| i.op_kind(k) == iced_x86::OpKind::Immediate32).map(|k| i.immediate(k)))
                    .filter(|&t| img.section_of(t).is_some_and(|s| s.executable)));
            }
            functions.push(Func { va: seed, end, from_entry: seed == img.entry,
                from_call: code_refs.get(&seed).is_some_and(|r| r.iter().any(|(_, k)| *k == RefKind::Call)),
                from_metadata: metadata.contains_key(&seed), blocks: graph.blocks, incomplete: graph.incomplete, noreturn: false, thunk: None });
        }
        (functions, switches, taken)
    }
    /// The function whose block holds `va`: none for a hole in a function (a
    /// part cut out of it), or for code no function reached.
    pub fn function_containing(&self, va: u64) -> Option<&Func> {
        // (a function has holes and holds blocks past another function: asked by its blocks, not by its start)
        let blocks = self.blocks.get_or_init(|| {
            self.functions.iter().enumerate().flat_map(|(i, f)| f.blocks.iter().map(move |b| (b.start, (b.end, i)))).collect()
        });
        let (_, &(end, i)) = blocks.range(..=va).next_back()?;
        (va < end).then(|| &self.functions[i])
    }
    pub fn callers(&self, va: u64) -> Vec<u64> {
        self.code_refs.get(&va).map(|r| r.iter().filter(|(_, k)| *k == RefKind::Call).map(|(s, _)| *s).collect()).unwrap_or_default()
    }
}

/// An instruction a stub may begin with and still be only a jump: `endbr64`,
/// a multi-byte `nop`.
fn is_padding(ins: &Instruction) -> bool {
    matches!(ins.code(), Code::Endbr64 | Code::Endbr32 | Code::Nopd | Code::Nopw | Code::Nopq)
}

/// Target of a function made of a single `jmp` (direct, or through an
/// import slot), which an `endbr64` or padding may precede.
fn thunk_target(img: &Image, f: &Func) -> Option<u64> {
    let [b] = f.blocks.as_slice() else { return None };
    // the last instruction is a jump: what comes before has to be padding
    let (&jump, before) = b.instructions.split_last()?;
    for &ip in before {
        if !is_padding(&img.decode_x86(img.va_bytes(ip, 15)?, ip)) { return None; }
    }
    let bytes = img.va_bytes(jump, (b.end - jump) as usize)?;
    let ins = img.decode_x86(bytes, jump);
    if ins.flow_control() != FlowControl::UnconditionalBranch && ins.flow_control() != FlowControl::IndirectBranch { return None; }
    if let Some(t) = jump_target(&ins) {
        Some(t)
    } else if ins.flow_control() == FlowControl::IndirectBranch && ins.is_ip_rel_memory_operand() {
        Some(ins.ip_rel_memory_address())
    } else {
        None
    }
}

/// Some path of `f` may return: a `ret`, an unresolved indirect jump, a jump
/// or fall-through out of the function to code not known to stop, or a block
/// that ends for another reason (invalid code, range bound).
fn returns(img: &Image, f: &Func, noret: &NoReturn) -> bool {
    for b in &f.blocks {
        let Some(&last_ip) = b.instructions.last() else { continue };
        let Some(bytes) = img.va_bytes(last_ip, (b.end - last_ip) as usize) else { return true };
        let last = img.decode_x86(bytes, last_ip);
        // `call` to, or thunk `jmp [rip+X]` through, something that stops
        let thunk = last.flow_control() == FlowControl::IndirectBranch && last.is_ip_rel_memory_operand()
            && noret.targets.contains(&last.ip_rel_memory_address());
        if noret.ends(&last) || thunk {
            continue;
        }
        if b.indirect {
            return true;
        }
        match last.flow_control() {
            FlowControl::Return => return true,
            FlowControl::Interrupt | FlowControl::Exception => {}
            _ => {
                if b.successors.is_empty() || b.successors.iter().any(|s| !f.contains(*s) && !noret.targets.contains(s)) {
                    return true;
                }
            }
        }
    }
    false
}

/// Addresses known not to return: functions, and import slots called through
/// `call [rip+X]`.
#[derive(Default, Clone)]
pub(crate) struct NoReturn {
    pub targets: BTreeSet<u64>,
}

impl NoReturn {
    /// `ins` is a call that never comes back.
    pub fn ends(&self, ins: &Instruction) -> bool {
        if let Some(t) = call_target(ins) {
            return self.targets.contains(&t);
        }
        ins.is_call_near_indirect() && ins.is_ip_rel_memory_operand() && self.targets.contains(&ins.ip_rel_memory_address())
    }

    /// Seeds from every name the file gives (imports by IAT slot, exports,
    /// symbols, and `extra`, e.g. FLIRT names).
    pub fn from_names(img: &Image, extra: &BTreeMap<u64, String>) -> Self {
        let mut targets = BTreeSet::new();
        let named = img.import_slots().into_iter()
            .chain(img.exports.iter().cloned())
            .chain(img.symbols.iter().cloned())
            .chain(extra.iter().map(|(a, n)| (*a, n.clone())));
        for (va, name) in named {
            if is_noreturn_name(&name) {
                targets.insert(va);
            }
        }
        NoReturn { targets }
    }
}

/// Library functions that never return, by (possibly mangled) name.
pub fn is_noreturn_name(name: &str) -> bool {
    let n = name.strip_suffix("@plt").unwrap_or(name);
    let n = n.strip_prefix("__imp_").unwrap_or(n);
    const EXACT: &[&str] = &[
        "ExitProcess", "ExitThread", "FreeLibraryAndExitThread", "RaiseFailFastException", "TerminateProcess_noreturn",
        "exit", "_exit", "_Exit", "abort", "quick_exit", "__fastfail", "_invalid_parameter_noinfo_noreturn",
        "__report_gsfailure", "__report_rangecheckfailure", "__report_securityfailure", "__scrt_fastfail",
        "terminate", "?terminate@@YAXXZ", "__std_terminate", "_CxxThrowException", "__CxxThrowException@8",
        "longjmp", "_longjmp", "__longjmp_chk", "siglongjmp", "__stack_chk_fail", "__assert_fail", "__assert_rtn",
        "err", "errx", "verr", "verrx", "pthread_exit", "_Unwind_Resume", "__cxa_throw", "__cxa_rethrow",
        "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length", "_ZSt9terminatev",
        "__libc_fatal", "__chk_fail", "__fortify_fail", "__report_securityfailureEx", "_invoke_watson",
        "_wassert", "_assert", "__fatal_error_in_libunwind",
    ];
    // 32-bit C names: one more leading underscore, stdcall `@N`
    let plain = n.strip_prefix('_').map(|x| x.split_once('@').map_or(x, |(a, _)| a));
    EXACT.contains(&n) || plain.is_some_and(|x| EXACT.contains(&x))
        || (n.starts_with("?_X") && n.contains("@std@@"))
        || n.starts_with("?_Throw_")
        || (n.starts_with("_ZSt") && n.contains("__throw_"))
}

pub(crate) struct FunctionGraph {
    pub instructions: BTreeMap<u64, Instruction>,
    pub blocks: Vec<BasicBlock>,
    pub incomplete: bool,
    /// Incomplete for a reason other than an unresolved indirect jump (which
    /// is often a tail call through a vtable): invalid or overlapping code, a
    /// target outside the function's range, the instruction budget.
    pub broken: bool,
    pub switches: Vec<crate::jumptable::JumpTable>,
}

/// Straight-line instructions that end just before `ip` (nearest last).
fn straight_line_before(instructions: &BTreeMap<u64, Instruction>, ip: u64, max: usize) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut cur = ip;
    while out.len() < max {
        match instructions.range(..cur).next_back() {
            // only instructions that fall through into the next one
            Some((&at, ins)) if ins.next_ip() == cur && !matches!(ins.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
                | FlowControl::Interrupt | FlowControl::Exception) => { out.push(*ins); cur = at; }
            _ => break,
        }
    }
    out.reverse();
    out
}

/// The register the nearest instruction before the jump wrote holds a function
/// pointer, not a case target: the slice did not write it (a parameter, or a
/// value of an earlier block), or wrote it with a copy, a `pop`, a constant,
/// or a load from one address. A switch computes its target (an indexed
/// load, an `lea`/`add` on a table, an index arithmetic).
fn register_holds_pointer(reg: iced_x86::Register, prior: &[Instruction]) -> bool {
    let reg = reg.full_register();
    let Some(written) = prior.iter().rev().find(|i| crate::jumptable::writes(i, reg)) else { return true };
    match written.mnemonic() {
        iced_x86::Mnemonic::Pop => true,
        iced_x86::Mnemonic::Lea => written.is_ip_rel_memory_operand(),
        iced_x86::Mnemonic::Mov | iced_x86::Mnemonic::Movzx | iced_x86::Mnemonic::Movsx | iced_x86::Mnemonic::Movsxd => match written.op1_kind() {
            iced_x86::OpKind::Register | iced_x86::OpKind::Immediate8 | iced_x86::OpKind::Immediate16
            | iced_x86::OpKind::Immediate32 | iced_x86::OpKind::Immediate32to64 | iced_x86::OpKind::Immediate64 => true,
            // (a table is read through an index)
            iced_x86::OpKind::Memory => written.memory_index() == iced_x86::Register::None,
            _ => false,
        },
        _ => false,
    }
}

/// An indirect jump no switch was found for goes through a function pointer:
/// an import, GOT or vtable slot, a callback — not a table. A switch's memory
/// operand is indexed, or its register was computed from a case index just
/// before the jump.
fn pointer_jump(ins: &Instruction, prior: &[Instruction]) -> bool {
    if ins.op0_kind() != iced_x86::OpKind::Memory { return register_holds_pointer(ins.op0_register(), prior); }
    // (no index: `jmp [tbl+i*4]` is a switch, `jmp [rip+X]` and `jmp [rax+18h]` are calls)
    if ins.memory_index() != iced_x86::Register::None { return false; }
    // `jmp [rax]` where rax was just computed from an index is a switch too
    let base = ins.memory_base();
    base == iced_x86::Register::None || matches!(base, iced_x86::Register::RIP | iced_x86::Register::EIP) || register_holds_pointer(base, prior)
}

/// Adds a range to disjoint ranges: those overlapping or touching it merge
/// into one.
fn cover(ranges: &mut BTreeMap<u64, u64>, start: u64, end: u64) {
    if end <= start { return; }
    let (mut lo, mut hi) = (start, end);
    // the range before may reach this one
    if let Some((&s, &e)) = ranges.range(..start).next_back().filter(|&(_, &e)| e >= start) {
        lo = s;
        hi = hi.max(e);
        ranges.remove(&s);
    }
    // the ranges that start inside this one, or where it ends
    while let Some((&s, &e)) = ranges.range(start..=hi).next() {
        hi = hi.max(e);
        ranges.remove(&s);
    }
    ranges.insert(lo, hi);
}

/// What lies at the recorded end of a function after a call: padding, or
/// another function's first byte — never code the call could return to.
fn returns_to_nothing(img: &Image, va: u64, external: bool) -> bool {
    if external { return true; }
    img.va_bytes(va, 15).is_none_or(|b| {
        let ins = img.decode_x86(b, va);
        b[0] == 0 || ins.code() == Code::INVALID || matches!(ins.mnemonic(), iced_x86::Mnemonic::Nop | iced_x86::Mnemonic::Int3)
    })
}

/// Traverse all reachable blocks. A return ends its block, never the work queue.
/// `tails` are extra ranges that belong to the function (chained `.pdata`).
pub(crate) fn collect_function(img: &Image, entry: u64, boundaries: &BTreeSet<u64>, end: Option<u64>, tails: &[(u64, u64)]) -> FunctionGraph {
    collect_function_with(img, entry, boundaries, end, tails, &NoReturn::default())
}

/// `collect_function` where calls to `noret` end their block.
pub(crate) fn collect_function_with(img: &Image, entry: u64, boundaries: &BTreeSet<u64>, end: Option<u64>, tails: &[(u64, u64)], noret: &NoReturn) -> FunctionGraph {
    let mut instructions: BTreeMap<u64, Instruction> = BTreeMap::new();
    let mut queue = vec![entry];
    let mut incomplete = false;
    let mut leaders = BTreeSet::from([entry]);
    let mut switches: Vec<crate::jumptable::JumpTable> = Vec::new();
    // indirect jumps seen; resolved once the rest of the function is known
    let mut pending: BTreeSet<u64> = BTreeSet::new();
    // the `hlt`, `ud2` and calls nothing comes back from: the function's
    // recorded range ends right after them
    let mut stops: BTreeSet<u64> = BTreeSet::new();
    let mut indirect_only = 0usize;
    let mut broken = false;
    let tail_of = |va: u64| tails.iter().find(|&&(s, e)| s <= va && va < e).copied();
    let inside = |va: u64| (end.is_none_or(|end| va >= entry && va < end) || tail_of(va).is_some())
        && (va == entry || !boundaries.contains(&va))
        && img.section_of(va).is_some_and(|s| s.executable);
    // Landing on another function entry is an external edge. Any other rejected
    // target was cut out of this function and is reported as incomplete.
    let external = |va: u64| va != entry && boundaries.contains(&va);
    loop {
    while let Some(start) = queue.pop() {
        if instructions.contains_key(&start) { continue; }
        if !inside(start) {
            if !external(start) { incomplete = true; broken = true; }
            continue;
        }
        let sec = img.section_of(start).unwrap();
        // (real mode: memory is flat, an instruction may run over the next segment's base)
        let sec_end = if img.bitness() == 16 { img.image_base + img.mapped.len() as u64 } else { sec.va_end };
        let stop = tail_of(start).map_or(end.unwrap_or(sec_end), |(_, e)| e).min(sec_end);
        let Some(bytes) = img.rva_slice((start - img.image_base) as usize, (stop - start) as usize) else { continue };
        let mut decoder = Decoder::with_ip(img.bitness(), bytes, start, DecoderOptions::NONE);
        while decoder.can_decode() {
            let ip = decoder.ip();
            if instructions.len() >= MAX_FUNCTION_INSTRUCTIONS { incomplete = true; broken = true; break; }
            if instructions.contains_key(&ip) { break; }
            if !inside(ip) {
                if !external(ip) { incomplete = true; broken = true; }
                break;
            }
            if instructions.range(..ip).next_back().is_some_and(|(_, prev)| prev.next_ip() > ip) {
                incomplete = true; broken = true; break;
            }
            let mut ins = decoder.decode();
            img.fix_branch(&mut ins);
            if ins.code() == Code::INVALID || instructions.range(ip..ins.next_ip()).next().is_some() { incomplete = true; broken = true; break; }
            instructions.insert(ip, ins);
            if noret.ends(&ins) { break; }
            // (a DOS or BIOS call comes back)
            if crate::realmode::int_returns(&ins) { continue; }
            // A `hlt` or `ud2` the recorded range ends at, and a call it ends
            // right after: a compiler lets nothing a call returns to lie
            // outside the function (padding or the next function's first byte).
            if end.is_some_and(|e| ins.next_ip() == e) && tail_of(ins.next_ip()).is_none()
                && (matches!(ins.code(), Code::Hlt | Code::Ud2)
                    || matches!(ins.flow_control(), FlowControl::Call | FlowControl::IndirectCall) && returns_to_nothing(img, ins.next_ip(), external(ins.next_ip()))) {
                stops.insert(ip);
                break;
            }
            match ins.flow_control() {
                FlowControl::ConditionalBranch => {
                    for t in [ins.near_branch_target(), ins.next_ip()] { leaders.insert(t); queue.push(t); }
                    break;
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(t) = jump_target(&ins) { leaders.insert(t); queue.push(t); }
                    else { incomplete = true; broken = true; }
                    break;
                }
                FlowControl::IndirectBranch => { pending.insert(ip); break; }
                FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => break,
                _ => {}
            }
        }
        // The buffer ends at the range bound: code that runs on past it (into
        // a chained fragment, typically) continues through the queue.
        if let Some((_, last)) = instructions.range(start..stop).next_back() {
            if last.next_ip() == stop && !noret.ends(last) && !stops.contains(&last.ip()) && matches!(last.flow_control(), FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall) {
                queue.push(stop);
            }
        }
    }
    // Resolve switches with every instruction found so far (the bound may sit
    // on a path decoded after the jump); new targets restart the walk.
    let mut grew = false;
    for ip in std::mem::take(&mut pending) {
        let ins = instructions[&ip];
        let mut prior = straight_line_before(&instructions, ip, 32);
        // 16-bit code reaches its table through a branch taken (`cmp ax, n;
        // jbe L; jmp default; L: shl ax, 1; …`): the slice goes on before it
        if img.bitness() == 16 {
            // (or a jump: Watcom `cmp [bp-38h], 3; ja L1; jmp L2; L1: jmp
            // default; L2: mov bx, [bp-38h]; …`, the compare before it)
            let start = prior.first().map_or(ip, |i| i.ip());
            if let Some(jcc) = instructions.values().find(|j| matches!(j.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch)
                && j.op0_kind() == iced_x86::OpKind::NearBranch32 && j.near_branch_target() == start).copied() {
                let mut before = straight_line_before(&instructions, jcc.ip(), 32);
                before.push(jcc);
                before.extend(prior);
                prior = before;
            }
        }
        match crate::jumptable::resolve(img, &ins, &prior, instructions.values()) {
            Some(sw) => {
                for &t in &sw.entries { leaders.insert(t); queue.push(t); }
                switches.push(sw);
                grew = true;
            }
            None => {
                // Not a switch: a jump through a function pointer is a tail call
                // out of the function, and leaves no path of it open.
                if pointer_jump(&ins, &prior) { continue; }
                incomplete = true; indirect_only += 1;
            }
        }
    }
    if !grew { break; }
    }
    let mut blocks = Vec::new();
    let mut current: Vec<u64> = Vec::new();
    for (&ip, ins) in &instructions {
        if !current.is_empty() && (leaders.contains(&ip) || instructions[ current.last().unwrap() ].next_ip() != ip) {
            blocks.push(make_block(&current, &instructions, &switches, noret, &stops)); current.clear();
        }
        current.push(ip);
        if stops.contains(&ip) || noret.ends(ins) || matches!(ins.flow_control(), FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch | FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception) && !crate::realmode::int_returns(ins) {
            blocks.push(make_block(&current, &instructions, &switches, noret, &stops)); current.clear();
        }
    }
    if !current.is_empty() { blocks.push(make_block(&current, &instructions, &switches, noret, &stops)); }
    // The decoder buffer stops at the metadata bound, so a straight-line
    // fallthrough off the end never reaches the queue.
    if let Some(bound) = end {
        if !external(bound) && tail_of(bound).is_none() && instructions.values().any(|ins| ins.next_ip() == bound && !stops.contains(&ins.ip()) && matches!(ins.flow_control(),
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall) && !noret.ends(ins)) {
            incomplete = true; broken = true;
        }
    }
    let _ = indirect_only;
    FunctionGraph { instructions, blocks, incomplete, broken, switches }
}
fn make_block(ips: &[u64], instructions: &BTreeMap<u64, Instruction>, switches: &[crate::jumptable::JumpTable], noret: &NoReturn, stops: &BTreeSet<u64>) -> BasicBlock {
    let last = &instructions[ips.last().unwrap()];
    if noret.ends(last) || stops.contains(&last.ip()) {
        return BasicBlock { start: ips[0], end: last.next_ip(), instructions: ips.to_vec(), successors: vec![], indirect: false };
    }
    let switch = switches.iter().find(|s| s.switch_va == last.ip());
    let successors = match last.flow_control() {
        FlowControl::IndirectBranch if switch.is_some() => {
            let mut t = switch.unwrap().entries.clone();
            t.sort_unstable();
            t.dedup();
            t
        }
        FlowControl::ConditionalBranch => vec![last.near_branch_target(), last.next_ip()],
        FlowControl::UnconditionalBranch if jump_target(last).is_some() => vec![last.near_branch_target()],
        FlowControl::Interrupt if crate::realmode::int_returns(last) => vec![last.next_ip()],
        FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception | FlowControl::IndirectBranch | FlowControl::UnconditionalBranch => vec![],
        _ => vec![last.next_ip()],
    };
    BasicBlock { start: ips[0], end: last.next_ip(), instructions: ips.to_vec(), successors,
        indirect: last.flow_control() == FlowControl::IndirectBranch && switch.is_none() }
}

/// ASCII + UTF-16LE string scan over the RVA-mapped image.
/// Strings in executable memory are kept only when code references them, or
/// when they sit outside every function body and are at least 6 characters:
/// instruction bytes often read as short printable runs (`D$pL;E`), while
/// ELF/Mach-O segments legitimately mix code and read-only strings.
pub fn refine_strings(img: &Image, raw: Vec<StrItem>, functions: &[Func], data_refs: &BTreeMap<u64, Vec<u64>>) -> Vec<StrItem> {
    let mut bodies: Vec<(u64, u64)> = functions.iter().flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end))).collect();
    bodies.sort_unstable();
    let in_code = |va: u64| {
        let i = bodies.partition_point(|&(s, _)| s <= va);
        bodies[..i].iter().rev().take(32).any(|&(s, e)| s <= va && va < e)
    };
    raw.into_iter()
        // a run of blanks (newlines, tabs, spaces) is padding, not text
        .filter(|s| s.text.chars().filter(|c| !c.is_whitespace()).count() * 2 >= s.len)
        .filter(|s| {
            !img.section_of(s.va).is_some_and(|sec| sec.executable)
                || data_refs.contains_key(&s.va)
                || (s.len >= 6 && !in_code(s.va))
        })
        .collect()
}

/// ASCII and UTF-16LE strings inside the image's sections (headers excluded).
pub fn scan_strings(img: &Image) -> Vec<StrItem> {
    let mut out = Vec::new();
    for sec in &img.sections {
        let (Some(lo), Some(hi)) = (sec.va_start.checked_sub(img.image_base), sec.va_end.checked_sub(img.image_base)) else { continue };
        let hi = (hi as usize).min(img.mapped.len());
        let lo = (lo as usize).min(hi);
        scan_range(img, lo, hi, &mut out);
    }
    out.sort_by_key(|s| s.va);
    out.dedup_by_key(|s| (s.va, s.utf16));
    out
}

fn scan_range(img: &Image, lo: usize, top: usize, out: &mut Vec<StrItem>) {
    let data = &img.mapped;

    let mut i = lo;
    while i < top {
        let mut j = i;
        while j < top
            && ((0x20..=0x7e).contains(&data[j])
                || data[j] == b'\n'
                || data[j] == b'\r'
                || data[j] == b'\t')
        {
            j += 1;
        }
        if j - i >= MIN_STR && (j == top || data[j] == 0) {
            out.push(StrItem {
                va: img.image_base + i as u64,
                len: j - i,
                text: String::from_utf8_lossy(&data[i..j]).to_string(),
                utf16: false,
            });
            i = j + 1;
        } else {
            i = j.max(i + 1);
        }
    }
    // UTF-16LE
    let mut i = lo;
    while i + 2 * MIN_STR <= top {
        let mut j = i;
        while j + 1 < top && data[j] != 0 && data[j + 1] == 0 && (0x20..=0x7e).contains(&data[j]) {
            j += 2;
        }
        if (j - i) / 2 >= MIN_STR && j + 1 < top && data[j] == 0 && data[j + 1] == 0 {
            let s: String = data[i..j]
                .chunks(2)
                .map(|c| c[0] as char)
                .collect();
            out.push(StrItem {
                va: img.image_base + i as u64,
                len: (j - i) / 2,
                text: s,
                utf16: true,
            });
            i = j + 2;
        } else {
            i += 2;
        }
    }
}
