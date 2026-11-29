//! Inspectable, width-aware x86 IR. Unsupported semantics remain Opaque.
//! This is a lifting/CFG foundation, not SSA or a high-level decompiler.
use crate::{analysis::{self, BasicBlock}, image::Image};
use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operand {
    Register { name: String, bits: usize },
    Immediate { value: String },
    Memory { bits: usize, base: Option<String>, index: Option<String>, scale: u32,
        displacement: String, absolute: Option<String> },
    Target { address: String },
    Unknown { encoding: String },
}

#[derive(Debug, Serialize)]
pub struct Operation {
    pub address: String,
    pub bytes: String,
    /// Classification only; flags, aliasing and memory ordering are not SSA.
    pub kind: String,
    pub mnemonic: String,
    pub operands: Vec<Operand>,
    pub writes_flags: bool,
}
#[derive(Debug, Serialize)]
pub struct Block {
    pub start: String,
    pub end: String,
    pub successors: Vec<String>,
    pub unresolved_indirect: bool,
    pub dominators: Vec<String>,
    pub operations: Vec<Operation>,
}
#[derive(Debug, Serialize)]
pub struct Loop {
    pub header: String,
    pub latch: String,
    pub blocks: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct Function {
    pub schema_version: u32,
    pub entry: String,
    pub architecture: String,
    pub calling_convention: String,
    pub argument_register_candidates: Vec<String>,
    pub incomplete: bool,
    pub blocks: Vec<Block>,
    pub natural_loops: Vec<Loop>,
    pub limitations: Vec<String>,
}

pub fn calling_convention(img: &Image) -> &'static str {
    match (img.arch(), img.is_pe) {
        ("x64", true) => "windows_x64",
        ("x64", false) if img.data.starts_with(b"\x7fELF") || img.data.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) => "sysv_amd64",
        _ => "unknown",
    }
}
pub fn argument_registers(img: &Image) -> Vec<String> {
    let names: &[&str] = match calling_convention(img) {
        "windows_x64" => &["rcx", "rdx", "r8", "r9"],
        "sysv_amd64" => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        _ => &[],
    };
    names.iter().map(|s| s.to_string()).collect()
}
fn name(r: Register) -> String { format!("{r:?}").to_lowercase() }
fn optional_reg(r: Register) -> Option<String> { (r != Register::None).then(|| name(r)) }
fn operand(ins: &Instruction, i: u32) -> Operand {
    match ins.op_kind(i) {
        OpKind::Register => Operand::Register { name: name(ins.op_register(i)), bits: ins.op_register(i).size() * 8 },
        OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16 | OpKind::Immediate32 |
        OpKind::Immediate64 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 |
        OpKind::Immediate32to64 => Operand::Immediate { value: format!("{:#x}", ins.immediate(i)) },
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => Operand::Target { address: format!("{:#x}", ins.near_branch_target()) },
        OpKind::Memory => Operand::Memory { bits: ins.memory_size().size() * 8,
            base: if ins.is_ip_rel_memory_operand() { None } else { optional_reg(ins.memory_base()) },
            index: optional_reg(ins.memory_index()), scale: ins.memory_index_scale(),
            displacement: format!("{:#x}", ins.memory_displacement64()),
            absolute: ins.is_ip_rel_memory_operand().then(|| format!("{:#x}", ins.ip_rel_memory_address())) },
        k => Operand::Unknown { encoding: format!("{k:?}") },
    }
}
fn operation(img: &Image, ins: &Instruction) -> Operation {
    let kind = match ins.mnemonic() {
        Mnemonic::Mov => "assign", Mnemonic::Movzx => "zero_extend", Mnemonic::Movsx | Mnemonic::Movsxd => "sign_extend",
        Mnemonic::Lea => "address", Mnemonic::Cmp | Mnemonic::Test => "compare",
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::Xor | Mnemonic::And | Mnemonic::Or | Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => "binary",
        Mnemonic::Call => "call", Mnemonic::Ret => "return", Mnemonic::Jmp => "jump",
        Mnemonic::Nop => "nop", _ if ins.is_jcc_short_or_near() => "branch", _ => "opaque",
    };
    Operation { address: format!("{:#x}", ins.ip()),
        bytes: img.va_bytes(ins.ip(), ins.len()).unwrap_or(&[]).iter().map(|b| format!("{b:02x}")).collect(),
        kind: kind.into(), mnemonic: format!("{:?}", ins.mnemonic()).to_lowercase(),
        operands: (0..ins.op_count()).map(|i| operand(ins, i)).collect(), writes_flags: ins.rflags_modified() != 0 }
}

fn dominators(blocks: &[BasicBlock], entry: u64) -> BTreeMap<u64, BTreeSet<u64>> {
    let all: BTreeSet<_> = blocks.iter().map(|b| b.start).collect();
    let mut dom: BTreeMap<_, _> = all.iter().map(|&s| (s, if s == entry { BTreeSet::from([s]) } else { all.clone() })).collect();
    loop {
        let mut changed = false;
        for block in blocks.iter().filter(|b| b.start != entry) {
            let preds: Vec<_> = blocks.iter().filter(|b| b.successors.contains(&block.start)).map(|b| b.start).collect();
            let mut next = preds.first().map(|p| dom[p].clone()).unwrap_or_default();
            for p in preds.iter().skip(1) { next = next.intersection(&dom[p]).copied().collect(); }
            next.insert(block.start);
            if next != dom[&block.start] { dom.insert(block.start, next); changed = true; }
        }
        if !changed { return dom; }
    }
}

pub fn lift(img: &Image, entry: u64) -> Result<Function, String> {
    let an = analysis::Analysis::try_run(img)?;
    if !img.section_of(entry).is_some_and(|s| s.executable) { return Err("entry is outside executable memory".into()); }
    let boundaries = an.functions.iter().map(|f| f.va).collect();
    let end = img.function_ranges().get(&entry).copied().filter(|end| *end > entry);
    let graph = analysis::collect_function(img, entry, &boundaries, end, img.function_tails().get(&entry).map_or(&[][..], |v| v));
    if graph.instructions.is_empty() { return Err("no valid instructions at entry".into()); }
    // Bound quadratic dominator storage independently of the instruction budget.
    let compute_dom = graph.blocks.len() <= 1024;
    let dom = if compute_dom { dominators(&graph.blocks, entry) } else { BTreeMap::new() };
    let mut natural_loops = Vec::new();
    for latch in &graph.blocks {
        for &header in &latch.successors {
            if !dom.get(&latch.start).is_some_and(|d| d.contains(&header)) { continue; }
            let mut body = BTreeSet::from([header, latch.start]);
            let mut todo = if latch.start == header { vec![] } else { vec![latch.start] };
            while let Some(n) = todo.pop() {
                for pred in graph.blocks.iter().filter(|b| b.successors.contains(&n)) {
                    if body.insert(pred.start) && pred.start != header { todo.push(pred.start); }
                }
            }
            natural_loops.push(Loop { header: format!("{header:#x}"), latch: format!("{:#x}", latch.start), blocks: body.iter().map(|v| format!("{v:#x}")).collect() });
        }
    }
    let mut limitations = vec!["No SSA, inferred types or indirect-target resolution yet; opaque operations retain source bytes.".into(),
        "ABI register lists are candidates, not recovered arguments; floating-point/aggregate arguments are not inferred.".into()];
    if !compute_dom { limitations.push("Dominator/loop analysis skipped above 1024 blocks.".into()); }
    let blocks = graph.blocks.iter().map(|b| Block {
        start: format!("{:#x}", b.start), end: format!("{:#x}", b.end), successors: b.successors.iter().map(|s| format!("{s:#x}")).collect(),
        unresolved_indirect: b.indirect, dominators: dom.get(&b.start).into_iter().flatten().map(|s| format!("{s:#x}")).collect(),
        operations: b.instructions.iter().map(|ip| operation(img, &graph.instructions[ip])).collect(),
    }).collect();
    Ok(Function { schema_version: 1, entry: format!("{entry:#x}"), architecture: img.arch().into(), calling_convention: calling_convention(img).into(),
        argument_register_candidates: argument_registers(img), incomplete: graph.incomplete, blocks, natural_loops, limitations })
}
