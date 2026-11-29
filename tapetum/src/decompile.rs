//! Pseudo-C decompiler (basic lift): build a CFG of basic blocks with
//! iced-x86, then emit C-like statements per block — assignments for data
//! flow opcodes, `if/goto` for conditional branches, `return` for ret, and
//! annotated calls: a listing-grade lift, not a structured decompiler (see `dec/`).

use crate::image::Image;
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt::Write as _;

#[allow(dead_code)]
pub struct Decompiled {
    pub entry: u64,
    pub text: String,
    pub n_blocks: usize,
    pub n_instructions: usize,
}

fn collect(img: &Image, entry: u64) -> (BTreeMap<u64, (Instruction, Vec<u8>)>, bool) {
    let analysis = crate::analysis::Analysis::run(img);
    let boundaries = analysis.functions.iter().map(|f| f.va).collect();
    let end = img.function_ranges().get(&entry).copied().filter(|e| *e > entry);
    let graph = crate::analysis::collect_function(img, entry, &boundaries, end, img.function_tails().get(&entry).map_or(&[][..], |v| v));
    let incomplete = graph.incomplete;
    let insns = graph.instructions.into_iter().filter_map(|(va, ins)| {
        img.va_bytes(va, ins.len()).map(|raw| (va, (ins, raw.to_vec())))
    }).collect();
    (insns, incomplete)
}

fn reg_name(r: iced_x86::Register) -> String {
    format!("{:?}", r).to_lowercase()
}

/// Format one operand as a C-ish expression.
fn operand(img: &Image, names: &dyn Fn(u64) -> String, ins: &Instruction, i: u32) -> String {
    match ins.op_kind(i) {
        OpKind::Register => reg_name(ins.op_register(i)),
        OpKind::Immediate8 | OpKind::Immediate8_2nd | OpKind::Immediate16
        | OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate8to16
        | OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
            let v = ins.immediate(i) as u64;
            let sym = names(v);
            if !sym.is_empty() && img.section_of(v).is_some() {
                format!("{sym} /* {v:#x} */")
            } else {
                format!("{v:#x}")
            }
        }
        OpKind::Memory => {
            let base = ins.memory_base();
            let index = ins.memory_index();
            let scale = ins.memory_index_scale();
            let disp = ins.memory_displacement64();
            let mut parts: Vec<String> = Vec::new();
            if base != iced_x86::Register::None && !ins.is_ip_rel_memory_operand() {
                parts.push(reg_name(base));
            }
            if index != iced_x86::Register::None {
                parts.push(format!("{}*{}", reg_name(index), scale));
            }
            if disp != 0 || parts.is_empty() {
                let sym = names(disp);
                if !sym.is_empty() {
                    parts.push(sym);
                } else {
                    parts.push(format!("{disp:#x}"));
                }
            }
            let addr = parts.join("+");
            // RIP-relative displacement is already absolute (see analysis.rs)
            let hint = if base == iced_x86::Register::RIP {
                let target = ins.memory_displacement64();
                let s = names(target);
                if !s.is_empty() {
                    format!(" /* {s} */")
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            format!("*({addr}){hint}")
        }
        OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16 => {
            let t = ins.near_branch_target();
            format!("L_{t:x}")
        }
        _ => format!("op{i}"),
    }
}

/// Map cmp/test+jcc pairs into a C condition string.
fn jcc_cond(ins: &Instruction) -> String {
    use iced_x86::ConditionCode as CC;
    match ins.condition_code() {
        CC::e => "==",
        CC::ne => "!=",
        CC::b => "<u",
        CC::ae => ">=u",
        CC::l => "<s",
        CC::ge => ">=s",
        CC::le => "<=s",
        CC::g => ">s",
        CC::a => ">u",
        CC::be => "<=u",
        CC::s => "<0",
        CC::ns => ">=0",
        CC::o | CC::no => "overflow",
        CC::p | CC::np => "parity",
        _ => "??",
    }
    .to_string()
}

fn last_cmp_hint(prev: Option<&Instruction>) -> String {
    match prev {
        Some(p) if p.mnemonic() == Mnemonic::Cmp => format!(
            "/* cmp {}, {} */",
            operand_dummy(p, 0),
            operand_dummy(p, 1)
        ),
        Some(p) if p.mnemonic() == Mnemonic::Test => format!(
            "/* test {}, {} */",
            operand_dummy(p, 0),
            operand_dummy(p, 1)
        ),
        _ => String::new(),
    }
}

fn operand_dummy(ins: &Instruction, i: u32) -> String {
    match ins.op_kind(i) {
        OpKind::Register => reg_name(ins.op_register(i)),
        _ => format!("op{i}"),
    }
}

fn binary_op(m: Mnemonic) -> Option<&'static str> {
    Some(match m {
        Mnemonic::Add => "+=",
        Mnemonic::Sub => "-=",
        Mnemonic::And => "&=",
        Mnemonic::Or => "|=",
        Mnemonic::Xor => "^=",
        Mnemonic::Shl => "<<=",
        Mnemonic::Shr => ">>=",
        Mnemonic::Sar => ">>>=",
        Mnemonic::Imul => "*=",
        Mnemonic::Inc => "+= 1;",
        Mnemonic::Dec => "-= 1;",
        _ => return None,
    })
}

pub fn decompile(img: &Image, entry: u64, names: &dyn Fn(u64) -> String) -> Result<Decompiled, String> {
    if !matches!(img.arch(), "x86" | "x64" | "16") { return Err(format!("decompile requires x86/x64, got {}", img.arch())); }
    if !img.section_of(entry).is_some_and(|s| s.executable) { return Err("entry is outside executable memory".into()); }
    let (insns, incomplete) = collect(img, entry);
    if insns.is_empty() { return Err("no valid instructions at entry".into()); }

    // leaders: entry, branch targets, instruction after a taken branch
    let mut leaders: BTreeSet<u64> = BTreeSet::new();
    leaders.insert(entry);
    for (va, (ins, _)) in &insns {
        match ins.flow_control() {
            FlowControl::ConditionalBranch => {
                leaders.insert(ins.near_branch_target());
                leaders.insert(va + ins.len() as u64);
            }
            FlowControl::UnconditionalBranch => { leaders.insert(ins.near_branch_target()); }
            FlowControl::Return => {}
            _ => {}
        }
    }

    let fname = {
        let n = names(entry);
        if n.is_empty() {
            format!("sub_{entry:x}")
        } else {
            n
        }
    };

    let mut out = String::new();
    let _ = writeln!(out, "// pseudo-C lift (basic) — {n} instructions, {b} blocks",
        n = insns.len(), b = leaders.iter().filter(|l| insns.contains_key(*l)).count());
    if incomplete {
        let _ = writeln!(out, "// incomplete: a branch target was cut from this function");
    }
    let _ = writeln!(out, "void {fname}() {{");

    let mut prev: Option<Instruction> = None;
    let mut count = 0usize;
    for (va, (ins, raw)) in &insns {
        count += 1;
        if leaders.contains(va) {
            prev = None;
            let _ = writeln!(out, "  L_{va:x}:");
        }
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let m = ins.mnemonic();
        let stmt: String = match m {
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => format!(
                "{} = {};",
                operand(img, names, ins, 0),
                operand(img, names, ins, 1)
            ),
            Mnemonic::Lea => format!(
                "{} = &{};",
                operand(img, names, ins, 0),
                operand(img, names, ins, 1).trim_start_matches('*')
            ),
            Mnemonic::Xor if ins.op_count() == 2
                && ins.op_kind(0) == OpKind::Register
                && ins.op_register(0) == ins.op_register(1) =>
            {
                format!("{} = 0;", reg_name(ins.op_register(0)))
            }
            Mnemonic::Call => {
                let target = ins.near_branch_target();
                let callee = if ins.is_call_near() {
                    let n = names(target);
                    if n.is_empty() {
                        format!("sub_{target:x}")
                    } else {
                        n
                    }
                } else {
                    operand(img, names, ins, 0)
                };
                let regs = crate::ir::argument_registers(img);
                if regs.is_empty() { format!("{callee}(/* arguments unknown */);") }
                else { format!("{callee}(/* {} register candidates: {} */);", crate::ir::calling_convention(img), regs.join(", ")) }

            }
            Mnemonic::Ret => "return;".to_string(),
            Mnemonic::Jmp => {
                let t = ins.near_branch_target();
                if ins.is_jmp_short_or_near() {
                    format!("goto L_{t:x};")
                } else {
                    "goto *reg;".to_string()
                }
            }
            Mnemonic::Nop | Mnemonic::Int3 => String::new(),
            _ => {
                if ins.is_jcc_short() || ins.is_jcc_near() {
                    let cond = jcc_cond(ins);
                    format!(
                        "if ({}) goto {};", // fall-through else next block
                        format_args!("cond {cond} {}", last_cmp_hint(prev.as_ref())),
                        operand(img, names, ins, 0)
                    )
                } else if let Some(op) = binary_op(m) {
                    if ins.op_count() == 1 {
                        format!("{} {}", operand(img, names, ins, 0), op)
                    } else {
                        format!(
                            "{} {} {};",
                            operand(img, names, ins, 0),
                            op.trim_end_matches(';'),
                            operand(img, names, ins, 1)
                        )
                    }
                } else if m == Mnemonic::Cmp || m == Mnemonic::Test {
                    format!(
                        "{} {}, {};",
                        format!("{:?}", m).to_lowercase(),
                        operand(img, names, ins, 0),
                        operand(img, names, ins, 1)
                    )
                } else if m == Mnemonic::Push {
                    format!("push({});", operand(img, names, ins, 0))
                } else if m == Mnemonic::Pop {
                    format!("{} = pop();", operand(img, names, ins, 0))
                } else {
                    format!(
                        "__asm({} {});",
                        format!("{:?}", m).to_lowercase(),
                        (0..ins.op_count())
                            .map(|i| operand(img, names, ins, i))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
        };
        if !stmt.is_empty() {
            let _ = writeln!(out, "      {stmt:<58} // {va:#x}  {hex}");
        }
        prev = Some(*ins);
    }
    let _ = writeln!(out, "}}");
    let n_blocks = leaders.iter().filter(|l| insns.contains_key(*l)).count();
    Ok(Decompiled { entry, text: out, n_blocks, n_instructions: count })
}

