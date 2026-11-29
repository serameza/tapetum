//! Intermediate language of the decompiler: expression trees over
//! variables, statements, block terminators. Before SSA a variable stands for
//! a storage location (`Loc`); SSA renaming gives every definition its own
//! variable (`VarInfo::version`).

pub type VarId = u32;
pub type BlockId = usize;

/// Version of a variable that has not been renamed into SSA yet.
pub const UNRENAMED: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Loc {
    /// General-purpose register by x86 number (0 = rax … 15 = r15), 64 bits.
    Gpr(u8),
    /// Vector register, holding a scalar value unless used by vector code.
    Xmm(u8),
    /// The status flags, as the operation that produced them.
    Flags,
    /// Stack slot promoted to a variable: offset from rsp at function entry.
    Slot(i64),
    /// Lifter temporary.
    Tmp(u32),
    /// x87 register by its depth in the register stack (0: the bottom; st(i)
    /// is depth - 1 - i), a double; `FPU_CC`: the status word's condition
    /// codes, `FPU_CW`: the control word.
    Fpu(u8),
    /// x86-16 segment register by number (0 es, 1 cs, 2 ss, 3 ds).
    Seg(u8),
}

#[derive(Clone, Debug)]
pub struct VarInfo {
    pub loc: Loc,
    pub version: u32,
    /// Bytes.
    pub w: u8,
    pub float: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BinOp {
    Add, Sub, Mul, UDiv, SDiv, URem, SRem, And, Or, Xor, Shl, Shr, Sar, Rol, Ror,
    /// High half of a widening multiplication.
    UMulH, SMulH,
    /// Signed division the compiler knew to be exact (a pointer difference
    /// divided by the element size, compiled without the rounding fix): the
    /// same as `SDiv` when the dividend is a multiple, meaningless otherwise.
    SDivExact,
    FAdd, FSub, FMul, FDiv, FMin, FMax,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum UnOp {
    Neg, Not, LNot, FNeg, FAbs, FSqrt, BSwap, Popcnt, Ctz, Clz,
    /// Integer to float of the result width (operand width is the expr's `w` source).
    SIToF, UIToF,
    /// Float to integer, truncating.
    FToSI,
    /// Float to float of another width.
    FConv,
    /// Reinterpret the bits as float / integer.
    BitsToF, FToBits,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Cc {
    Eq, Ne, Ult, Ule, Ugt, Uge, Slt, Sle, Sgt, Sge,
    FEq, FNe, FLt, FLe, FGt, FGe, FUno,
}

impl Cc {
    pub fn negate(self) -> Cc {
        use Cc::*;
        match self {
            Eq => Ne, Ne => Eq, Ult => Uge, Uge => Ult, Ule => Ugt, Ugt => Ule,
            Slt => Sge, Sge => Slt, Sle => Sgt, Sgt => Sle,
            // NaN makes the float negations inexact; callers keep `!` for them
            FEq => FNe, FNe => FEq, FLt => FGe, FGe => FLt, FLe => FGt, FGt => FLe, FUno => FUno,
        }
    }
    pub fn is_float(self) -> bool { matches!(self, Cc::FEq | Cc::FNe | Cc::FLt | Cc::FLe | Cc::FGt | Cc::FGe | Cc::FUno) }
    pub fn swap(self) -> Cc {
        use Cc::*;
        match self {
            Ult => Ugt, Ugt => Ult, Ule => Uge, Uge => Ule, Slt => Sgt, Sgt => Slt, Sle => Sge, Sge => Sle,
            FLt => FGt, FGt => FLt, FLe => FGe, FGe => FLe, c => c,
        }
    }
    pub fn signed(self) -> Option<bool> {
        use Cc::*;
        match self {
            Ult | Ule | Ugt | Uge => Some(false),
            Slt | Sle | Sgt | Sge => Some(true),
            _ => None,
        }
    }
}

/// The x86 condition codes, read from a flags value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum X86Cc { O, No, B, Ae, E, Ne, Be, A, S, Ns, P, Np, L, Ge, Le, G }

/// Which operation produced the flags.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FlagOp {
    /// `cmp`/`sub a, b`.
    Sub,
    /// `test`, `and`, `or`, `xor`: flags of the result, CF = OF = 0.
    Logic,
    Add,
    /// `inc`/`dec`: CF is left unchanged.
    Inc, Dec,
    Neg,
    /// Shifts left (`shl`, `shld`): ZF, SF, PF of the result `r`, CF the
    /// last bit shifted out of `a` (bit `w*8 - b`; count `b` of 1 byte).
    Shift,
    /// Shifts right (`shr`, `sar`, `shrd`): CF is bit `b - 1` of `a`.
    ShiftR,
    /// `bt a, n`: CF = bit n of a.
    Bt,
    /// `sahf`: CF, PF, ZF, SF from the bits 0, 2, 6, 7 of `a` (ah).
    Sahf,
    /// `ucomis*`/`comis*`.
    FCmp,
    /// `mul a, b`: CF = OF = the high half of the product is not zero.
    UMul,
    /// `rol`/`ror`: ZF, SF and PF are those of the previous flags (the first
    /// operand), CF and OF opaque.
    Rot,
    /// Anything else (`mul`, `bsf`, …): conditions on it stay opaque.
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Const(u64, u8),
    Var(VarId),
    Load(Box<Expr>, u8),
    Bin(BinOp, Box<Expr>, Box<Expr>, u8),
    Un(UnOp, Box<Expr>, u8),
    /// Comparison of two operands of width `w`; the result is a boolean.
    Cmp(Cc, Box<Expr>, Box<Expr>, u8),
    LAnd(Box<Expr>, Box<Expr>),
    LOr(Box<Expr>, Box<Expr>),
    /// Extension: signed?, value, from, to.
    Ext(bool, Box<Expr>, u8, u8),
    /// Low bytes.
    Trunc(Box<Expr>, u8),
    /// Flags produced by `op` on `a`, `b` with result `r` (width `w`).
    Flags(FlagOp, Box<Expr>, Box<Expr>, Box<Expr>, u8),
    /// A condition code read from a flags value.
    Cond(X86Cc, Box<Expr>),
    /// Address of a stack location (offset from rsp at entry).
    StackAddr(i64),
    /// cond ? a : b
    Select(Box<Expr>, Box<Expr>, Box<Expr>, u8),
    /// Named operation without a C operator (`__readgsqword`, vector ops…).
    Intrin(String, Vec<Expr>, u8),
    /// Value destroyed by a call (a volatile register).
    Undef(u8),
}

pub fn bx(e: Expr) -> Box<Expr> { Box::new(e) }

thread_local! {
    /// Width of a pointer and of a general register in bytes: 8 for x86-64,
    /// 4 for x86-32. Set by `Program::new` for the image it decompiles; the
    /// whole decompilation of an image runs on one thread.
    static PTR: std::cell::Cell<u8> = const { std::cell::Cell::new(8) };
    /// x86-16: the default data segment (DGROUP) of the image decompiled.
    static DGROUP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// `Loc::Fpu` of the x87 condition codes (C0 C2 C3 at bits 8, 10, 14).
pub const FPU_CC: u8 = 16;
/// `Loc::Fpu` of the x87 control word.
pub const FPU_CW: u8 = 17;

pub fn ptr_width() -> u8 { PTR.with(|p| p.get()) }
pub fn set_ptr_width(w: u8) { PTR.with(|p| p.set(w)) }
/// x86-16: the segment ds and ss hold at a function's entry.
pub fn dgroup16() -> Option<u64> { DGROUP.with(|g| g.get()) }
pub fn set_dgroup16(g: Option<u64>) { DGROUP.with(|x| x.set(g)) }

pub fn mask(w: u8) -> u64 { if w >= 8 { u64::MAX } else { (1u64 << (w as u32 * 8)) - 1 } }

pub fn sext(v: u64, w: u8) -> i64 {
    if w >= 8 { v as i64 } else { let s = 64 - w as u32 * 8; ((v << s) as i64) >> s }
}

impl Expr {
    pub fn c(v: u64, w: u8) -> Expr { Expr::Const(v & mask(w), w) }
    pub fn bin(op: BinOp, a: Expr, b: Expr, w: u8) -> Expr { Expr::Bin(op, bx(a), bx(b), w) }
    pub fn cmp(cc: Cc, a: Expr, b: Expr, w: u8) -> Expr { Expr::Cmp(cc, bx(a), bx(b), w) }
    pub fn not(e: Expr) -> Expr { Expr::Un(UnOp::LNot, bx(e), 1) }

    pub fn as_const(&self) -> Option<u64> { if let Expr::Const(v, _) = self { Some(*v) } else { None } }

    /// Visit every sub-expression (pre-order).
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Expr)) {
        f(self);
        match self {
            Expr::Const(..) | Expr::Var(_) | Expr::StackAddr(_) | Expr::Undef(_) => {}
            Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) | Expr::Cond(_, a) => a.walk(f),
            Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) | Expr::LAnd(a, b) | Expr::LOr(a, b) => { a.walk(f); b.walk(f) }
            Expr::Flags(_, a, b, r, _) => { a.walk(f); b.walk(f); r.walk(f) }
            Expr::Select(c, a, b, _) => { c.walk(f); a.walk(f); b.walk(f) }
            Expr::Intrin(_, args, _) => for a in args { a.walk(f) },
        }
    }

    /// Mutable children.
    pub fn children_mut(&mut self) -> Vec<&mut Expr> {
        match self {
            Expr::Const(..) | Expr::Var(_) | Expr::StackAddr(_) | Expr::Undef(_) => vec![],
            Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) | Expr::Cond(_, a) => vec![a],
            Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) | Expr::LAnd(a, b) | Expr::LOr(a, b) => vec![a, b],
            Expr::Flags(_, a, b, r, _) => vec![a, b, r],
            Expr::Select(c, a, b, _) => vec![c, a, b],
            Expr::Intrin(_, args, _) => args.iter_mut().collect(),
        }
    }

    pub fn vars(&self, out: &mut Vec<VarId>) {
        self.walk(&mut |e| if let Expr::Var(v) = e { out.push(*v) });
    }

    pub fn has_load(&self) -> bool {
        let mut found = false;
        self.walk(&mut |e| if matches!(e, Expr::Load(..)) { found = true });
        found
    }

    pub fn size(&self) -> usize {
        let mut n = 0;
        self.walk(&mut |_| n += 1);
        n
    }

    /// Replace variables bottom-up: `f` returns the replacement or None.
    pub fn subst(&mut self, f: &mut dyn FnMut(VarId) -> Option<Expr>) -> bool {
        if let Expr::Var(v) = self {
            if let Some(e) = f(*v) { *self = e; return true; }
            return false;
        }
        let mut changed = false;
        for c in self.children_mut() { changed |= c.subst(f); }
        changed
    }

    /// Replace every occurrence of the sub-expression `from` by `to`.
    pub fn subst_expr(&mut self, from: &Expr, to: &Expr) {
        if self == from { *self = to.clone(); return; }
        for c in self.children_mut() { c.subst_expr(from, to); }
    }

    /// Result width in bytes (booleans are 1).
    pub fn width(&self, vars: &[VarInfo]) -> u8 {
        match self {
            Expr::Const(_, w) | Expr::Load(_, w) | Expr::Bin(.., w) | Expr::Un(_, _, w) | Expr::Select(.., w)
            | Expr::Intrin(_, _, w) | Expr::Undef(w) => *w,
            Expr::Var(v) => vars[*v as usize].w,
            Expr::Cmp(..) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..) => 1,
            Expr::Ext(_, _, _, to) | Expr::Trunc(_, to) => *to,
            Expr::Flags(..) => 8,
            Expr::StackAddr(_) => ptr_width(),
        }
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Expr::Cmp(..) | Expr::LAnd(..) | Expr::LOr(..) | Expr::Cond(..) | Expr::Un(UnOp::LNot, ..))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArgLoc { Gpr(u8), Xmm(u8), Stack(u32) }

#[derive(Clone, Debug)]
pub enum Stmt {
    Assign(VarId, Expr),
    Store(Expr, Expr, u8),
    Call(Call),
    Phi(VarId, Vec<VarId>),
    /// Instruction without modelled semantics.
    Asm { text: String, uses: Vec<Expr>, defs: Vec<VarId>, mem: bool },
}

#[derive(Clone, Debug)]
pub struct Call {
    pub va: u64,
    pub target: Expr,
    /// Static callee, when known (direct call or import slot).
    pub callee: Option<u64>,
    pub args: Vec<Expr>,
    /// Where each argument comes from (before the ABI pass: every candidate).
    pub arg_locs: Vec<ArgLoc>,
    /// Integer result (rax) and float result (xmm0) before the ABI pass.
    pub ret: Option<VarId>,
    pub fret: Option<VarId>,
    /// rdx after the call: the second word of a pair result.
    pub ret2: Option<VarId>,
    /// The ABI pass settled the argument list.
    pub resolved: bool,
    /// Argument registers written in the call's block since the previous
    /// call: bit i = i-th integer register, bit 8 + i = xmm i (u32::MAX when
    /// unknown, e.g. a tail jump).
    pub written: u32,
    /// Type of each argument once resolved (prototype, printf format).
    pub arg_types: Vec<crate::dec::abi::PType>,
}

#[derive(Clone, Debug)]
pub enum Term {
    Jump(BlockId),
    Branch(Expr, BlockId, BlockId),
    /// Index expression; case values per target block; default target.
    Switch(Expr, Vec<(Vec<u64>, BlockId)>, Option<BlockId>),
    /// Candidate return values (rax, xmm0) until the ABI pass picks one.
    Return(Vec<Expr>),
    /// Never continues (no-return call, trap).
    Stop,
    /// Indirect jump that is not a resolved switch.
    IndirectJump(Expr),
}

#[derive(Clone, Debug)]
pub struct Block {
    pub addr: u64,
    pub stmts: Vec<Stmt>,
    pub term: Term,
    pub preds: Vec<BlockId>,
}

impl Term {
    pub fn succs(&self) -> Vec<BlockId> {
        match self {
            Term::Jump(t) => vec![*t],
            Term::Branch(_, t, f) => vec![*t, *f],
            Term::Switch(_, cases, d) => {
                let mut v: Vec<BlockId> = cases.iter().map(|c| c.1).collect();
                if let Some(d) = d { v.push(*d) }
                let mut seen = Vec::new();
                v.retain(|b| if seen.contains(b) { false } else { seen.push(*b); true });
                v
            }
            _ => vec![],
        }
    }
    pub fn exprs_mut(&mut self) -> Vec<&mut Expr> {
        match self {
            Term::Branch(c, ..) => vec![c],
            Term::Switch(e, ..) => vec![e],
            Term::Return(v) => v.iter_mut().collect(),
            Term::IndirectJump(e) => vec![e],
            _ => vec![],
        }
    }
    pub fn exprs(&self) -> Vec<&Expr> {
        match self {
            Term::Branch(c, ..) => vec![c],
            Term::Switch(e, ..) => vec![e],
            Term::Return(v) => v.iter().collect(),
            Term::IndirectJump(e) => vec![e],
            _ => vec![],
        }
    }
    pub fn retarget(&mut self, from: BlockId, to: BlockId) {
        let fix = |b: &mut BlockId| if *b == from { *b = to };
        match self {
            Term::Jump(t) => fix(t),
            Term::Branch(_, t, f) => { fix(t); fix(f) }
            Term::Switch(_, cases, d) => { for c in cases.iter_mut() { fix(&mut c.1) } if let Some(d) = d { fix(d) } }
            _ => {}
        }
    }
}

impl Stmt {
    pub fn def(&self) -> Vec<VarId> {
        match self {
            Stmt::Assign(v, _) | Stmt::Phi(v, _) => vec![*v],
            Stmt::Call(c) => c.ret.into_iter().chain(c.fret).chain(c.ret2).collect(),
            Stmt::Asm { defs, .. } => defs.clone(),
            Stmt::Store(..) => vec![],
        }
    }
    /// Expressions read by the statement (phi arguments excluded).
    pub fn exprs(&self) -> Vec<&Expr> {
        match self {
            Stmt::Assign(_, e) => vec![e],
            Stmt::Store(a, v, _) => vec![a, v],
            Stmt::Call(c) => std::iter::once(&c.target).chain(c.args.iter()).collect(),
            Stmt::Phi(..) => vec![],
            Stmt::Asm { uses, .. } => uses.iter().collect(),
        }
    }
    pub fn exprs_mut(&mut self) -> Vec<&mut Expr> {
        match self {
            Stmt::Assign(_, e) => vec![e],
            Stmt::Store(a, v, _) => vec![a, v],
            Stmt::Call(c) => std::iter::once(&mut c.target).chain(c.args.iter_mut()).collect(),
            Stmt::Phi(..) => vec![],
            Stmt::Asm { uses, .. } => uses.iter_mut().collect(),
        }
    }
    /// Writes memory or has another effect beyond its definitions.
    pub fn side_effect(&self) -> bool {
        matches!(self, Stmt::Store(..) | Stmt::Call(_) | Stmt::Asm { .. })
    }
    pub fn writes_memory(&self) -> bool {
        match self {
            Stmt::Store(..) | Stmt::Call(_) => true,
            Stmt::Asm { mem, .. } => *mem,
            _ => false,
        }
    }
}

/// A function in the IL.
#[derive(Clone, Debug)]
pub struct Func {
    pub entry_va: u64,
    pub blocks: Vec<Block>,
    pub vars: Vec<VarInfo>,
    /// Unrenamed variable per location.
    pub loc_vars: std::collections::HashMap<Loc, VarId>,
    pub next_tmp: u32,
    /// Stack offsets were not known everywhere: no stack promotion.
    pub stack_unknown: bool,
    /// Highest stack offset of the local area (below the saved registers).
    pub locals_top: i64,
    pub warnings: Vec<String>,
    pub n_instructions: usize,
    pub n_opaque: usize,
    /// Constants that come from rip-relative addressing: addresses for sure.
    pub addr_consts: std::collections::HashSet<u64>,
    /// x86-16: immediates that are the offset of a string in DGROUP (`mov
    /// ax, offset s`, `push offset s`): addresses unless `num_consts` has
    /// them too.
    pub str_consts: std::collections::HashSet<u64>,
    /// x86-16: immediates used as numbers (`cmp`, `add`, `imul` ... operand).
    pub num_consts: std::collections::HashSet<u64>,
}

impl Func {
    pub fn new_var(&mut self, loc: Loc, version: u32, w: u8, float: bool) -> VarId {
        self.vars.push(VarInfo { loc, version, w, float });
        (self.vars.len() - 1) as VarId
    }
    /// The unrenamed variable standing for `loc`.
    pub fn loc_var(&mut self, loc: Loc, w: u8) -> VarId {
        if let Some(&v) = self.loc_vars.get(&loc) { return v; }
        let v = self.new_var(loc, UNRENAMED, w, matches!(loc, Loc::Xmm(_)) || matches!(loc, Loc::Fpu(k) if k < FPU_CC));
        self.loc_vars.insert(loc, v);
        v
    }
    pub fn tmp(&mut self, w: u8) -> VarId {
        let t = self.next_tmp;
        self.next_tmp += 1;
        self.loc_var(Loc::Tmp(t), w)
    }
    pub fn recompute_preds(&mut self) {
        for b in &mut self.blocks { b.preds.clear(); }
        for i in 0..self.blocks.len() {
            for s in self.blocks[i].term.succs() { self.blocks[s].preds.push(i); }
        }
    }
}

impl Func {
    /// Structural invariants of the IL; `ssa` adds single definitions.
    /// Returns the violations found (empty when sound).
    pub fn validate(&self, ssa: bool) -> Vec<String> {
        let mut errs = Vec::new();
        let n = self.blocks.len();
        let mut defs: std::collections::HashMap<VarId, usize> = std::collections::HashMap::new();
        for (bi, b) in self.blocks.iter().enumerate() {
            for s in b.term.succs() { if s >= n { errs.push(format!("B{bi}: successor {s} out of range")); } }
            for s in &b.stmts {
                if let Stmt::Phi(d, args) = s {
                    if args.len() != b.preds.len() { errs.push(format!("B{bi}: phi {d} has {} args for {} preds", args.len(), b.preds.len())); }
                }
                for d in s.def() { *defs.entry(d).or_default() += 1; }
            }
        }
        // predecessor lists match the terminators
        let mut expect: Vec<Vec<BlockId>> = vec![Vec::new(); n];
        for (bi, b) in self.blocks.iter().enumerate() { for s in b.term.succs() { if s < n { expect[s].push(bi); } } }
        for (bi, b) in self.blocks.iter().enumerate() {
            let mut a = b.preds.clone(); a.sort_unstable();
            let mut e = expect[bi].clone(); e.sort_unstable();
            if a != e { errs.push(format!("B{bi}: preds {:?} but edges from {:?}", b.preds, expect[bi])); }
        }
        if ssa {
            for (v, k) in &defs { if *k > 1 && self.vars[*v as usize].version != UNRENAMED { errs.push(format!("var {v} defined {k} times")); } }
        }
        let mut uses = Vec::new();
        for b in &self.blocks {
            for s in &b.stmts {
                for e in s.exprs() { e.vars(&mut uses); }
                if let Stmt::Phi(_, a) = s { uses.extend(a.iter().copied()); }
            }
            for e in b.term.exprs() { e.vars(&mut uses); }
        }
        for v in uses {
            let i = &self.vars[v as usize];
            if i.version != 0 && i.version != UNRENAMED && !defs.contains_key(&v) { errs.push(format!("var {v} ({:?} v{}) used, never defined", i.loc, i.version)); }
        }
        errs.sort(); errs.dedup();
        errs
    }
}
