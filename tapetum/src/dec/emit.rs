//! C emission: light type recovery, names, expressions with C precedence,
//! call results folded into their single use, structured statements.

use super::abi::{PType, Proto};
use super::il::*;
use super::lift::GPR_NAMES;
use super::structure::Ast;
use super::Program;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

/// Bytes of a pointer in the image being decompiled.
fn pw() -> u8 { ptr_width() }

#[derive(Default, Clone, Debug)]
pub struct Stats {
    pub lines: usize,
    pub gotos: usize,
    pub asm: usize,
    pub vars: usize,
    pub instructions: usize,
    pub loops: usize,
    pub ifs: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum CType { Int(u8, bool), Float(u8), Ptr(Box<CType>), Void, Vec(u8), Struct(String) }

/// A constant of a 1- or 2-byte comparison, as the int its side widens to.
fn narrow_lit(v: u64, signed: bool, w: u8) -> String {
    let v = v & mask(w);
    if signed { return format!("{}", sext(v, w)); }
    if v < 10 { format!("{v}") } else { format!("{v:#x}") }
}

pub fn int_type(w: u8, signed: bool) -> &'static str {
    match (w, signed) {
        (1, true) => "int8_t", (1, false) => "uint8_t",
        (2, true) => "int16_t", (2, false) => "uint16_t",
        (4, true) => if pw() == 2 { "int32_t" } else { "int" }, (4, false) => "uint32_t",
        (8, true) => "int64_t", (8, false) => "uint64_t",
        (16, true) => "__int128", (16, false) => "unsigned __int128",
        (32, _) => "__m256", (64, _) => "__m512",
        _ => "uint8_t",
    }
}

/// GCC vector type of `w` bytes (an xmm/ymm/zmm value).
pub fn vec_type(w: u8) -> &'static str {
    match w { 32 => "__m256", 64 => "__m512", _ => "__m128" }
}

impl CType {
    pub fn from_p(p: PType) -> CType {
        match p {
            PType::Void => CType::Void,
            PType::Int(w, s) => CType::Int(w, s),
            PType::Ptr(true) => CType::Ptr(Box::new(CType::Int(1, true))),
            PType::Ptr(false) => CType::Ptr(Box::new(CType::Void)),
            PType::Strs => CType::Ptr(Box::new(CType::Ptr(Box::new(CType::Int(1, true))))),
            PType::Float(w) => CType::Float(w),
        }
    }
    fn base(&self) -> String {
        match self {
            CType::Int(1, true) => "char".into(),
            CType::Int(w, s) => int_type(*w, *s).into(),
            CType::Float(4) => "float".into(),
            CType::Float(_) => "double".into(),
            CType::Ptr(t) => t.base(),
            CType::Void => "void".into(),
            CType::Vec(w) => vec_type(*w).into(),
            CType::Struct(n) => format!("struct {n}"),
        }
    }
    fn stars(&self) -> usize { if let CType::Ptr(t) = self { 1 + t.stars() } else { 0 } }
    pub fn name(&self) -> String {
        let n = self.stars();
        if n == 0 { self.base() } else { format!("{} {}", self.base(), "*".repeat(n)) }
    }
    pub fn decl(&self, var: &str) -> String {
        let n = self.stars();
        if n == 0 { format!("{} {var}", self.base()) } else { format!("{} {}{var}", self.base(), "*".repeat(n)) }
    }
    pub fn is_ptr(&self) -> bool { matches!(self, CType::Ptr(_)) }
    pub fn elem(&self) -> Option<&CType> { if let CType::Ptr(t) = self { Some(t) } else { None } }
    pub fn size(&self) -> Option<u8> {
        match self { CType::Int(w, _) | CType::Float(w) | CType::Vec(w) => Some(*w), CType::Ptr(_) => Some(pw()), CType::Void | CType::Struct(_) => None }
    }
}

/// A register's name at the pointer width (`eax` in 32-bit code).
pub fn gpr_name(r: u8) -> String {
    let n = GPR_NAMES[r as usize];
    if pw() == 4 && r < 8 { format!("e{}", &n[1..]) } else if pw() == 2 && r < 8 { n[1..].to_string() } else { n.to_string() }
}

pub fn loc_name(l: Loc) -> String {
    match l {
        Loc::Gpr(r) => gpr_name(r),
        Loc::Xmm(x) => format!("xmm{x}"),
        Loc::Flags => "flags".into(),
        Loc::Slot(o) => stack_name(o),
        Loc::Tmp(t) => format!("t{t}"),
        Loc::Fpu(super::il::FPU_CC) => "fpu_cc".into(),
        Loc::Fpu(super::il::FPU_CW) => "fpu_cw".into(),
        Loc::Fpu(k) => format!("st{k}"),
        Loc::Seg(n) => ["es", "cs", "ss", "ds", "fs", "gs"].get(n as usize).unwrap_or(&"seg").to_string(),
    }
}

thread_local! {
    /// Stack parameters left in memory (their address escapes), by offset:
    /// they print as the parameter, not as a local (see `function`).
    static PARAM_SLOTS: std::cell::RefCell<HashMap<i64, String>> = std::cell::RefCell::new(HashMap::new());
}

pub fn stack_name(o: i64) -> String {
    if let Some(n) = PARAM_SLOTS.with(|m| m.borrow().get(&o).cloned()) { return n; }
    if o < 0 { format!("var_{:x}", -o) } else { format!("arg_{o:x}") }
}

fn escape(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        match b {
            b'\n' => s.push_str("\\n"), b'\t' => s.push_str("\\t"), b'\r' => s.push_str("\\r"),
            b'"' => s.push_str("\\\""), b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(b as char),
            _ => { let _ = write!(s, "\\x{b:02x}"); }
        }
    }
    s
}

const P_PRIMARY: u8 = 0;
const P_UNARY: u8 = 2;

fn bin_prec(op: BinOp) -> (u8, &'static str) {
    match op {
        BinOp::Mul | BinOp::FMul => (3, "*"),
        BinOp::UDiv | BinOp::SDiv | BinOp::SDivExact | BinOp::FDiv => (3, "/"),
        BinOp::URem | BinOp::SRem => (3, "%"),
        BinOp::Add | BinOp::FAdd => (4, "+"),
        BinOp::Sub | BinOp::FSub => (4, "-"),
        BinOp::Shl => (5, "<<"),
        BinOp::Shr | BinOp::Sar => (5, ">>"),
        BinOp::And => (8, "&"),
        BinOp::Xor => (9, "^"),
        BinOp::Or => (10, "|"),
        _ => (0, ""),
    }
}

fn cc_str(cc: Cc) -> (u8, &'static str) {
    match cc {
        Cc::Eq | Cc::FEq => (7, "=="), Cc::Ne | Cc::FNe => (7, "!="),
        Cc::Ult | Cc::Slt | Cc::FLt => (6, "<"), Cc::Ule | Cc::Sle | Cc::FLe => (6, "<="),
        Cc::Ugt | Cc::Sgt | Cc::FGt => (6, ">"), Cc::Uge | Cc::Sge | Cc::FGe => (6, ">="),
        Cc::FUno => (0, "isunordered"),
    }
}

pub struct Printer<'a> {
    pub prog: &'a Program,
    pub f: &'a Func,
    pub var_name: &'a dyn Fn(VarId) -> String,
    pub var_type: &'a dyn Fn(VarId) -> Option<CType>,
    /// Call results and single-use values printed where they are read.
    /// (text, precedence, reads memory or calls)
    pub inline: RefCell<HashMap<VarId, (String, u8, bool)>>,
    /// Variables printed by name (they need a declaration).
    pub named: RefCell<HashSet<VarId>>,
    /// Declared width of stack objects kept in memory.
    pub stack_w: RefCell<HashMap<i64, u8>>,
    /// Stack accesses inside a wider object (overlapping accesses merged):
    /// offset -> the object's offset.
    pub stack_in: RefCell<HashMap<i64, i64>>,
    /// Stack objects with a type other than an integer of their width.
    pub stack_t: RefCell<HashMap<i64, CType>>,
    /// Recovered structures: name -> fields.
    pub structs: RefCell<HashMap<String, Vec<(u64, u8, Option<CType>)>>>,
}

impl<'a> Printer<'a> {
    pub fn new(prog: &'a Program, f: &'a Func, var_name: &'a dyn Fn(VarId) -> String, var_type: &'a dyn Fn(VarId) -> Option<CType>) -> Self {
        Printer { prog, f, var_name, var_type, inline: RefCell::new(HashMap::new()), named: RefCell::new(HashSet::new()), stack_w: RefCell::new(HashMap::new()), stack_in: RefCell::new(HashMap::new()), stack_t: RefCell::new(HashMap::new()), structs: RefCell::new(HashMap::new()) }
    }

    fn wrap(&self, e: &Expr, max: u8) -> String {
        let (s, p) = self.expr(e);
        if p > max { format!("({s})") } else { s }
    }

    /// The operand of a zero extension that C performs implicitly with the
    /// same value (unsigned or boolean source).
    fn implicit<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        let Expr::Ext(false, x, f, _) = e else { return None };
        if x.is_bool() { return Some(x); }
        match self.natural(x) { Some(CType::Int(w, false)) if w == *f => Some(x), _ => None }
    }
    /// `expr` where an implicit conversion keeps the value. Assignments
    /// also sign-extend a signed source of the extension's width.
    pub fn expr_i(&self, e: &Expr) -> (String, u8) {
        if let Expr::Ext(true, x, f, _) = e {
            if self.exact(x) == Some(CType::Int(*f, true)) { return self.expr(x); }
        }

        self.expr(self.implicit(e).unwrap_or(e))
    }

    /// `e` prints as an expression of pointer type `t`.
    fn ptr_exact(&self, e: &Expr, t: &CType) -> bool {
        match e {
            Expr::Var(_) | Expr::Load(..) => self.exact(e).as_ref() == Some(t),
            Expr::Bin(BinOp::Add | BinOp::Sub, a, b, _) => {
                self.exact(a).as_ref() == Some(t) && !self.is_ptr(b)
                    && t.elem().and_then(|el| el.size()).filter(|&z| z > 1).is_some_and(|z| self.scaled(b, z as u64).is_some())
            }
            _ => false,
        }
    }

    /// An element count right of `+`/`-`: integers only, parenthesized
    /// below multiplication.
    fn count(&self, i: &Expr) -> String {
        if self.is_ptr(i) { format!("(int64_t){}", self.wrap(i, P_UNARY)) } else { self.wrap_i(i, 3) }
    }

    /// `(uint8_t *)p + t1 + t2`: a sum of three or more terms, one of them a
    /// pointer to wider elements (or a structure), the rest integers that
    /// are not whole elements. (byte base, terms)
    fn byte_sum(&self, e: &Expr, min_terms: usize, void: bool) -> Option<(String, String)> {
        fn flatten<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
            if let Expr::Bin(BinOp::Add, x, y, _) = e { flatten(x, out); flatten(y, out); } else { out.push(e); }
        }
        let mut terms = Vec::new();
        flatten(e, &mut terms);
        if terms.len() < min_terms { return None; }
        let k = terms.iter().position(|t| matches!(self.exact(t), Some(CType::Ptr(el)) if !matches!(*el, CType::Int(1, _)) && (void || *el != CType::Void)))?;
        if terms.iter().enumerate().any(|(i, t)| i != k && self.is_ptr(t)) { return None; }
        let mut rest: Vec<&Expr> = terms.iter().enumerate().filter(|(i, _)| *i != k).map(|(_, t)| *t).collect();
        rest.sort_by_key(|t| t.as_const().is_some());
        let mut out = String::new();
        for t in rest {
            let (neg, n) = self.scaled(t, 1)?;
            if out.is_empty() { out = if neg { format!("-{n}") } else { n }; } else { out = format!("{out} {} {n}", if neg { "-" } else { "+" }); }
        }
        Some((format!("(uint8_t *){}", self.wrap(terms[k], P_UNARY)), out))
    }

    /// A byte offset as a count of `size`-byte elements: `(sign, text)`.
    fn scaled(&self, b: &Expr, size: u64) -> Option<(bool, String)> {
        match b {
            Expr::Const(c, w) => {
                let v = sext(*c, *w);
                // a count, never an address
                let n = v.unsigned_abs() / size;
                (v.unsigned_abs() % size == 0).then(|| (v < 0, if n < 10 { n.to_string() } else { format!("{n:#x}") }))
            }
            // bytes: any integer
            _ if size == 1 => Some((false, self.count(b))),
            Expr::Bin(BinOp::Mul, i, k, _) => {
                let k = k.as_const()?;
                if k % size != 0 { return None; }
                Some((false, if k == size { self.count(i) } else { format!("{} * {}", self.count(i), k / size) }))
            }
            Expr::Bin(BinOp::Shl, i, n, _) => {
                let k = 1u64 << n.as_const().filter(|&n| n < 8)?;
                if k % size != 0 { return None; }
                Some((false, if k == size { self.count(i) } else { format!("{} * {}", self.count(i), k / size) }))
            }
            _ => None,
        }
    }

    /// `expr_i` for a value assigned (or passed, returned): C also
    /// truncates a wider integer variable implicitly.
    pub fn expr_a(&self, e: &Expr) -> (String, u8) {
        if let Expr::Trunc(x, n) = e {
            if matches!(**x, Expr::Var(_)) && matches!(self.exact(x), Some(CType::Int(m, _)) if m > *n) { return self.expr(x); }
        }
        self.expr_i(e)
    }

    /// The C type of `e` as printed, for forms whose printing fixes it.
    /// Integer arithmetic of width `w` holding an operand printed with a
    /// `w`-byte type: C computes it at that width.
    fn wide_int(&self, e: &Expr, w: u8) -> bool {
        match self.exact(e) {
            Some(CType::Int(ow, _)) => ow == w,
            Some(_) => false,
            None => match e {
                Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor, a, b, bw) if *bw == w => self.wide_int(a, w) || self.wide_int(b, w),
                _ => false,
            },
        }
    }

    fn exact(&self, e: &Expr) -> Option<CType> {
        match e {
            Expr::Var(v) if !self.inline.borrow().contains_key(v) => (self.var_type)(*v),
            Expr::Load(_, w) if *w <= 8 => self.natural(e),
            Expr::Ext(s, _, _, to) => Some(CType::Int(*to, *s)),
            _ => None,
        }
    }
    fn wrap_i(&self, e: &Expr, max: u8) -> String { self.wrap(self.implicit(e).unwrap_or(e), max) }

    pub fn constant(&self, v: u64, w: u8) -> String {
        let img = &self.prog.img;
        // an address: large enough not to be a count, or seen as rip-relative
        if w == pw() && self.prog.addr_like(self.f, v) && self.prog.data_section(v).is_some() {
            let sec = self.prog.data_section(v).unwrap();
            // (x86-16: a near pointer, an offset in DGROUP)
            let a = self.prog.data_va(v);
            if self.prog.function(v).is_some() || sec.executable {
                // a function (pointer)
                if self.prog.function(v).is_some() { let n = self.prog.ident(v); self.extern_fn(&n, "int64_t"); return n; }
                return format!("(void *){v:#x}");
            }
            if let Some(s) = super::abi::w_string(img, a, 1024) { return format!("L\"{}\"", escape(&s)); }
            if let Some(s) = super::abi::c_string(img, a, 1024) {
                let printable = s.iter().filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t' || b == b'\r').count();
                if !s.is_empty() && printable == s.len() { return format!("\"{}\"", escape(&s)); }
            }
            // address of data
            let n = self.global_name(v);
            self.prog.globals.borrow_mut().entry(n.clone()).or_insert(1);
            return format!("&{n}");
        }
        let sv = sext(v, w);
        if v < 10 { format!("{v}") }
        else if sv < 0 && sv > -0x1000 { format!("{sv}") }
        else if v == 100 || v == 1000 || v == 10000 { format!("{v}") }
        else { format!("{v:#x}") }
    }

    fn global_name(&self, g: u64) -> String {
        match self.prog.names.get(&g).or_else(|| self.prog.imports.get(&g)) {
            Some(n) => super::c_ident(&super::display_name(n)),
            None => match self.prog.rtti_class(g) {
                Some(c) => {
                    let id: String = c.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }).collect();
                    let id = id.split('_').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("_");
                    format!("vftable_{id}")
                }
                None => format!("g_{g:x}"),
            },
        }
    }

    /// `e` written where a `t` is expected, when C has no implicit
    /// conversion between them (vector <-> scalar, float <-> pointer).
    pub fn conv(&self, e: &Expr, t: &CType) -> Option<String> {
        let n = self.natural(e)?;
        match (t, &n) {
            (CType::Vec(_), CType::Vec(_)) => None,
            (CType::Vec(w), _) => Some(format!("({}){{{}}}", vec_type(*w), self.expr_i(e).0)),
            (CType::Float(w), CType::Vec(_)) => Some(format!("{}({})", self.pf(format!("__low_f{}", w * 8), if *w == 4 { "float" } else { "double" }), self.expr(e).0)),
            (CType::Int(..) | CType::Ptr(_), CType::Vec(_)) => Some(format!("{}({})", self.pf("__low_i64".into(), "int64_t"), self.expr(e).0)),
            (CType::Ptr(_), CType::Float(w)) => Some(format!("(void *){}({})", self.pf(format!("__f{}_to_bits", w * 8), int_type(*w, false)), self.expr(e).0)),
            (CType::Float(_), CType::Ptr(_)) => Some(format!("(double)(intptr_t){}", self.wrap(e, P_UNARY))),
            (CType::Float(w), CType::Int(..)) if matches!(e, Expr::Load(_, lw) if lw == w) => self.fmem(e),
            _ => None,
        }
    }

    /// A pseudo-function of the output, declared with its result type.
    fn pf(&self, n: String, ret: &str) -> String { self.extern_fn(&n, ret); n }

    /// Record a called function for the declarations (first return type wins).
    pub fn extern_fn(&self, name: &str, ret: &str) {
        self.prog.externs.borrow_mut().entry(name.to_string()).or_insert_with(|| ret.to_string());
    }

    /// A double/float constant read from read-only data.
    pub fn float_lit(&self, e: &Expr) -> Option<String> {
        let Expr::Load(a, w) = e else { return None };
        let Expr::Const(g, _) = **a else { return None };
        let sec = self.prog.data_section(g)?;
        let n = sec.name.to_ascii_lowercase();
        if !(n.contains("rdata") || n.contains("rodata") || n.contains("const")) { return None; }
        let b = self.prog.img.va_bytes(g, *w as usize)?;
        let v = match w { 8 => f64::from_le_bytes(b.try_into().ok()?), 4 => f32::from_le_bytes(b.try_into().ok()?) as f64, _ => return None };
        if !v.is_finite() { return None; }
        let s = if v.fract() == 0.0 && v.abs() < 1e16 { format!("{v:.1}") } else { format!("{v}") };
        Some(if *w == 4 { format!("{s}f") } else { s })
    }

    /// A floating-point operand: literal from .rdata, or the low lane of a vector.
    fn fwrap(&self, e: &Expr, max: u8) -> String {
        if let Some(l) = self.float_lit(e) { return l; }
        if let Some(m) = self.fmem(e) { return m; }
        if matches!(self.natural(e), Some(CType::Vec(_))) { return format!("{}({})", self.pf("__low_f64".into(), "double"), self.expr(e).0); }
        self.wrap(e, max)
    }

    /// A float or double read from memory an integer type would describe:
    /// the same bytes as `float`/`double`, never a value conversion.
    fn fmem(&self, e: &Expr) -> Option<String> {
        let Expr::Load(a, w @ (4 | 8)) = e else { return None };
        if matches!(self.natural(e), Some(CType::Float(_))) { return None; }
        let t = if *w == 4 { "float" } else { "double" };
        let it = int_type(*w, false);
        let (m, _) = self.mem(a, *w, false);
        Some(match m.strip_prefix(&format!("*({it} *)")) {
            Some(rest) => format!("*({t} *){rest}"),
            None => format!("*({t} *)&{m}"),
        })
    }

    /// An integer operand: the low quadword of a vector.
    fn iwrap(&self, e: &Expr, max: u8) -> String {
        if matches!(self.natural(e), Some(CType::Vec(_))) { return format!("{}({})", self.pf("__low_i64".into(), "int64_t"), self.expr(e).0); }
        self.wrap_i(e, max)
    }

    /// The C type an expression naturally has when printed.
    /// `p->f_c` for an access of `w` bytes at `p + c`, `p` a structure pointer.
    fn field(&self, a: &Expr, w: u8) -> Option<(String, u8)> {
        let (p, off) = match a {
            Expr::Var(_) | Expr::Load(..) => (a, 0),
            Expr::Bin(BinOp::Add, b, c, _) => (&**b, c.as_const()?),
            _ => return None,
        };
        // a variable, or a stack object holding the pointer
        let t = match p {
            Expr::Var(v) => (self.var_type)(*v),
            Expr::Load(x, lw) if *lw == pw() && matches!(**x, Expr::StackAddr(_)) => self.natural(p),
            _ => None,
        };
        let Some(CType::Ptr(el)) = t else { return None };
        let CType::Struct(name) = &*el else { return None };
        let fields = self.structs.borrow();
        fields.get(name)?.iter().any(|&(o, fw, _)| o == off && fw == w).then(|| (format!("{}->f_{off:x}", self.wrap(p, P_PRIMARY)), P_PRIMARY))
    }

    /// The printed form of `e` is a pointer in C.
    fn is_ptr(&self, e: &Expr) -> bool {
        match e {
            Expr::StackAddr(_) => true,
            Expr::Const(v, cw) if *cw == pw() => self.prog.addr_like(self.f, *v) && self.prog.data_section(*v).is_some(),
            _ => matches!(self.natural(e), Some(CType::Ptr(_))),
        }
    }

    /// An array index: integers only.
    fn index(&self, e: &Expr) -> String {
        if self.is_ptr(e) { format!("(int64_t){}", self.wrap(e, P_UNARY)) } else { self.expr_i(e).0 }
    }

    pub fn natural(&self, e: &Expr) -> Option<CType> {
        match e {
            Expr::Var(v) => (self.var_type)(*v),
            Expr::Load(_, w) if *w > 8 => Some(CType::Vec(*w)),
            Expr::Intrin(_, _, w) if *w > 8 => Some(CType::Vec(*w)),
            Expr::Intrin(n, a, _) if a.is_empty() && (n == "__fs_base" || n == "__gs_base") => Some(CType::Ptr(Box::new(CType::Int(1, false)))),
            Expr::Load(a, w) => {
                if matches!(**a, Expr::Const(g, _) if *w == pw() && self.prog.got_data.contains(&g)) { return Some(CType::Ptr(Box::new(CType::Void))); }
                if let Expr::StackAddr(o) = **a {
                    if self.stack_w.borrow().get(&o) == Some(w) { if let Some(t) = self.stack_t.borrow().get(&o) { return Some(t.clone()); } }
                    // a vector element is a long long
                    if self.stack_vec_elem(o, *w) { return Some(CType::Int(8, true)); }
                    if self.stack_in.borrow().contains_key(&o) { return Some(CType::Int(*w, false)); }
                }
                Some(self.deref_type(a, *w).unwrap_or(CType::Int(*w, false)))
            }
            Expr::Ext(s, _, _, to) => Some(CType::Int(*to, *s)),
            Expr::Trunc(_, to) => Some(CType::Int(*to, false)),
            Expr::Bin(op, a, b, w) => {
                if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax) { return Some(CType::Float(*w)); }
                // int + pointer is a pointer, pointer - pointer an integer
                let (ta, tb) = (self.natural(a), self.natural(b));
                match (op, &ta, &tb) {
                    (BinOp::Add, Some(t @ CType::Ptr(_)), _) | (BinOp::Add, _, Some(t @ CType::Ptr(_))) => Some(t.clone()),
                    (BinOp::Sub, Some(CType::Ptr(_)), Some(CType::Ptr(_))) => Some(CType::Int(pw(), true)),
                    (BinOp::Sub, Some(t @ CType::Ptr(_)), _) => Some(t.clone()),
                    _ => self.c_arith(*op, a, b, *w, ta, tb),
                }
            }
            Expr::Un(UnOp::SIToF | UnOp::UIToF | UnOp::FConv | UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::BitsToF, _, w) => Some(CType::Float(*w)),
            Expr::Un(UnOp::Neg | UnOp::Not, _, w) if *w < 4 => Some(CType::Int(4, true)),
            Expr::Un(UnOp::FToSI, _, w) => Some(CType::Int((*w).max(4), true)),
            Expr::Un(UnOp::FToBits, _, w) => Some(CType::Int(*w, false)),
            Expr::Un(_, a, _) => self.natural(a),
            Expr::Cmp(..) | Expr::LAnd(..) | Expr::LOr(..) => Some(CType::Int(4, true)),
            // addresses print as pointers: string literals, &global, &local
            Expr::Const(v, cw) if *cw == pw() && self.prog.addr_like(self.f, *v) && self.prog.data_section(*v).is_some() =>
                Some(CType::Ptr(Box::new(if super::abi::w_string(&self.prog.img, self.prog.data_va(*v), 1024).is_some() { CType::Int(2, false) } else { CType::Int(1, true) }))),
            Expr::StackAddr(_) => Some(CType::Ptr(Box::new(CType::Int(1, false)))),
            // `c ? int : pointer` is a pointer in C
            Expr::Select(_, a, b, _) => {
                let (ta, tb) = (self.natural(a), self.natural(b));
                if matches!(ta, Some(CType::Ptr(_))) { ta } else if matches!(tb, Some(CType::Ptr(_))) { tb } else { ta.or(tb) }
            }
            _ => None,
        }
    }

    /// An 8-byte access inside a vector-declared stack object, printed as
    /// its element `v[i]` (a `long long`).
    fn stack_vec_elem(&self, o: i64, w: u8) -> bool {
        let Some(&b) = self.stack_in.borrow().get(&o) else { return false };
        let size = self.stack_w.borrow().get(&b).copied().unwrap_or(0);
        let declared_vec = match self.stack_t.borrow().get(&b) { Some(t) => matches!(t, CType::Vec(_)), None => matches!(size, 16 | 32 | 64) };
        w == 8 && (o - b) % 8 == 0 && declared_vec
    }

    /// The zero extension `x` may be left to C next to `other` in `&`, `|`,
    /// `^`: `other` is as wide as the operation (C converts `x`), a constant
    /// within `x`'s narrow width, or a zero extension too.
    fn zext_drop_ok(&self, x: &Expr, other: &Expr) -> bool {
        let Expr::Ext(false, _, f, to) = x else { return true };
        if let Some(c) = other.as_const() { return *f >= 8 || c < 1u64 << (8 * *f as u32); }
        if matches!(other, Expr::Ext(false, _, of, _) if of <= f) { return true; }
        match self.exact(other).or_else(|| self.natural(other)) {
            Some(CType::Int(ow, _)) => ow >= *to,
            Some(CType::Ptr(_)) => *to == pw(),
            _ => false,
        }
    }

    /// A 1- or 2-byte value whose C value lies in the byte's range (no int
    /// promotion beyond it).
    fn in_range(&self, e: &Expr, w: u8) -> bool {
        matches!(self.natural(e), Some(CType::Int(nw, _)) if nw <= w) || e.is_bool()
    }

    /// A 1- or 2-byte operand of an equality: as it prints when its C value
    /// lies in the byte's range, else truncated by a cast; with the
    /// signedness of that value.
    fn narrow_operand(&self, e: &Expr, w: u8, prec: u8) -> (String, bool) {
        match self.natural(e) {
            Some(CType::Int(nw, sg)) if nw <= w => (self.iwrap(e, prec), sg),
            _ if e.is_bool() => (self.iwrap(e, prec), false),
            _ => (format!("({}){}", int_type(w, false), self.wrap(e, P_UNARY)), false),
        }
    }

    /// C type of an integer operation as printed (its operands as they
    /// print): under 4 bytes everything is computed in int, the shifts,
    /// divisions and remainders take the signedness their operands are cast
    /// to, the others follow C's usual arithmetic conversions.
    fn c_arith(&self, op: BinOp, a: &Expr, b: &Expr, w: u8, ta: Option<CType>, tb: Option<CType>) -> Option<CType> {
        use BinOp as B;
        let forced = match op { B::Sar | B::SDiv | B::SDivExact | B::SRem => Some(true), B::Shr | B::UDiv | B::URem => Some(false), _ => None };
        if w < 4 {
            return match op {
                // the narrow operand is cast to the operation's sign first
                _ if forced.is_some() => Some(CType::Int(w, forced.unwrap())),
                // bitwise: in range when both sides are narrow of one sign
                B::And | B::Or | B::Xor => {
                    let fits = |e: &Expr, t: &Option<CType>, sg: bool| match e.as_const() {
                        Some(c) => { let printed_neg = { let v = sext(c, w); v < 0 && v > -0x1000 && c >= 10 }; if sg { printed_neg || c & mask(w) < 1 << (8 * w as u32 - 1) } else { !printed_neg } }
                        None => matches!(t, Some(CType::Int(nw, ns)) if *nw <= w && *ns == sg),
                    };
                    [false, true].into_iter().find(|&sg| fits(a, &ta, sg) && fits(b, &tb, sg)).map(|sg| CType::Int(w, sg)).or(Some(CType::Int(4, true)))
                }
                _ => Some(CType::Int(4, true)),
            };
        }
        if let Some(sg) = forced { return Some(CType::Int(w, sg)); }
        // the C type of each side: a literal by how it prints, a narrower
        // integer promoted to int
        let side = |e: &Expr, t: &Option<CType>| -> Option<(u8, bool)> {
            if let Some(c) = e.as_const() {
                let v = c & mask(w);
                let sv = sext(v, w);
                if v < 10 || (sv < 0 && sv > -0x1000) || matches!(v, 100 | 1000 | 10000) { return Some((4, true)); }
                return Some(if v <= 0x7fff_ffff { (4, true) } else if v <= 0xffff_ffff { (4, false) } else if v <= 0x7fff_ffff_ffff_ffff { (8, true) } else { (8, false) });
            }
            match t { Some(CType::Int(nw, ns)) => Some(if *nw < 4 { (4, true) } else { (*nw, *ns) }), _ => None }
        };
        if op == B::Shl { return side(a, &ta).map(|(_, s)| CType::Int(w, s)); }
        let (sa, sb) = (side(a, &ta), side(b, &tb));
        let s = match (sa, sb) {
            (Some((wa, xa)), Some((wb, xb))) => {
                if xa == xb { xa }
                else {
                    let ((uw, _), (sw, _)) = if !xa { ((wa, xa), (wb, xb)) } else { ((wb, xb), (wa, xa)) };
                    // unsigned of at least the signed one's rank wins
                    uw < sw
                }
            }
            (Some((_, x)), None) | (None, Some((_, x))) => x,
            (None, None) => return None,
        };
        Some(CType::Int(w, s))
    }

    /// Element type when `a` is a typed pointer (or pointer + index).
    /// `p[i * k + c]`: an address that is one pointer of `w`-byte elements
    /// plus whole elements. (pointer term, element type, index text)
    fn elem_index(&self, a: &Expr, w: u8) -> Option<(Expr, CType, String)> {
        fn flatten<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
            if let Expr::Bin(BinOp::Add, x, y, _) = e { flatten(x, out); flatten(y, out); } else { out.push(e); }
        }
        let mut terms = Vec::new();
        flatten(a, &mut terms);
        if terms.len() < 3 { return None; }
        let is_base = |t: &Expr| matches!(self.exact(t), Some(CType::Ptr(el)) if el.size() == Some(w) && !matches!(*el, CType::Struct(_)));
        let k = terms.iter().position(|t| is_base(t))?;
        if terms.iter().enumerate().any(|(i, t)| i != k && self.is_ptr(t)) { return None; }
        let el = self.exact(terms[k])?.elem()?.clone();
        let mut idx = String::new();
        // constants last: p[i * 2 + 1]
        let mut rest: Vec<&Expr> = terms.iter().enumerate().filter(|(i, _)| *i != k).map(|(_, t)| *t).collect();
        rest.sort_by_key(|t| t.as_const().is_some());
        for t in rest {
            let (neg, n) = self.scaled(t, w as u64)?;
            if idx.is_empty() { idx = if neg { format!("-{n}") } else { n }; }
            else { idx = format!("{idx} {} {n}", if neg { "-" } else { "+" }); }
        }
        Some((terms[k].clone(), el, idx))
    }

    fn deref_type(&self, a: &Expr, w: u8) -> Option<CType> {
        if let Some((_, el, _)) = self.elem_index(a, w) { return Some(el); }
        let named = |e: &Expr| matches!(e, Expr::Var(_)) || matches!(e, Expr::Load(x, lw) if *lw == pw() && matches!(**x, Expr::StackAddr(_)));
        let base = match a {
            _ if named(a) => a,
            Expr::Bin(BinOp::Add, b, _, _) if named(b) => b,
            _ => return None,
        };
        let t = self.natural(base)?;
        let el = t.elem()?.clone();
        if let CType::Struct(name) = &el {
            let off = if let Expr::Bin(_, _, c, _) = a { c.as_const()? } else { 0 };
            return self.structs.borrow().get(name)?.iter().find(|x| x.0 == off && x.1 == w).and_then(|x| x.2.clone());
        }
        (el.size() == Some(w)).then_some(el)
    }

    fn mem(&self, a: &Expr, w: u8, signed: bool) -> (String, u8) {
        // 16+ bytes in memory are vector moves
        let t = if w > 8 { vec_type(w) } else { int_type(w, signed) };
        match a {
            Expr::StackAddr(o) => {
                // inside a wider object: an element of it when aligned
                if let Some(&b) = self.stack_in.borrow().get(o) {
                    let (n, k) = (stack_name(b), o - b);
                    if self.stack_vec_elem(*o, w) { return (format!("{n}[{}]", k / 8), P_PRIMARY); }
                    if w <= 8 && k % w as i64 == 0 { return (format!("(({t} *)&{n})[{}]", k / w as i64), P_PRIMARY); }
                    return (format!("*({t} *)((uint8_t *)&{n} + {k:#x})"), P_UNARY);
                }
                // a stack object read at another width than declared
                let n = stack_name(*o);
                return match self.stack_w.borrow().get(o) {
                    Some(&d) if d != w => (format!("*({t} *)&{n}"), P_UNARY),
                    _ => (n, P_PRIMARY),
                };
            }
            // a data symbol read through its GOT entry: the symbol itself
            Expr::Load(x, lw) if *lw == pw() && matches!(**x, Expr::Const(slot, _) if self.prog.got_data.contains(&slot)) => {
                let Expr::Const(slot, _) = **x else { unreachable!() };
                let n = self.global_name(slot);
                let declared = *self.prog.globals.borrow_mut().entry(n.clone()).or_insert(w);
                return if declared == w { (n, P_PRIMARY) } else { (format!("*({t} *)&{n}"), P_UNARY) };
            }
            // the GOT entry itself holds the data symbol's address
            Expr::Const(g, _) if w == pw() && self.prog.got_data.contains(g) => {
                let n = self.global_name(*g);
                self.prog.globals.borrow_mut().entry(n.clone()).or_insert(pw());
                // (void *: byte steps, whatever the symbol's declared width)
                return (format!("(void *)&{n}"), P_UNARY);
            }
            Expr::Const(g, _) if self.prog.data_section(*g).is_some() && self.prog.addr_like(self.f, *g) => {
                let n = self.global_name(*g);
                let declared = *self.prog.globals.borrow_mut().entry(n.clone()).or_insert(w);
                return if declared == w { (n, P_PRIMARY) } else { (format!("*({t} *)&{n}"), P_UNARY) };
            }
            // a field of a recovered structure
            Expr::Var(_) | Expr::Load(..) | Expr::Bin(BinOp::Add, ..) if self.field(a, w).is_some() => return self.field(a, w).unwrap(),
            // thread block: gs:[x] / fs:[x]
            Expr::Bin(BinOp::Add, b, k, _) if matches!(&**b, Expr::Intrin(n, a, _) if a.is_empty() && (n == "__gs_base" || n == "__fs_base")) => {
                if let (Expr::Intrin(n, _, _), Some(k)) = (&**b, k.as_const()) {
                    let seg = if n == "__gs_base" { "gs" } else { "fs" };
                    let sz = match w { 1 => "byte", 2 => "word", 4 => "dword", _ => "qword" };
                    let f = format!("__read{seg}{sz}");
                    self.extern_fn(&f, int_type(w, false));
                    return (format!("{f}({k:#x})"), P_PRIMARY);
                }
            }
            _ => {}
        }
        if let Some((b, _, idx)) = self.elem_index(a, w) { return (format!("{}[{idx}]", self.wrap(&b, P_PRIMARY)), P_PRIMARY); }
        // a table of w-byte globals: (&g)[i] (x86-16: `i - 0x6430` is
        // `i + 0x9bd0`, the offset wraps in DGROUP)
        let wrapped;
        let a = match a {
            Expr::Bin(BinOp::Sub, x, k, aw) if pw() == 2 && k.as_const().is_some() => {
                wrapped = Expr::bin(BinOp::Add, (**x).clone(), Expr::c(k.as_const().unwrap().wrapping_neg() & 0xffff, 2), *aw);
                &wrapped
            }
            _ => a,
        };
        if let Expr::Bin(BinOp::Add, x, y, _) = a {
            for (g, i) in [(x, y), (y, x)] {
                let Expr::Const(g, cw) = **g else { continue };
                if cw != pw() { continue; }
                if !(self.prog.data_section(g).is_some() && self.prog.addr_like(self.f, g)) || self.is_ptr(i) { continue; }
                let n = self.global_name(g);
                let declared = *self.prog.globals.borrow_mut().entry(n.clone()).or_insert(w);
                if declared != w || w > 8 { continue; }
                if let Some((neg, k)) = self.scaled(i, w as u64) {
                    if !neg { return (format!("(&{n})[{k}]"), P_PRIMARY); }
                }
            }
        }
        // a byte read through a pointer to something else: ((uint8_t *)p)[i]
        if w == 1 { if let Some((base, idx)) = self.byte_sum(a, 2, true) { return (format!("({base})[{idx}]"), P_PRIMARY); } }
        let to_struct = match a { Expr::Bin(BinOp::Add, b, _, _) => matches!(self.natural(b), Some(CType::Ptr(el)) if matches!(*el, CType::Struct(_))), _ => false };
        if self.deref_type(a, w).is_some() && !to_struct {
            match a {
                Expr::Var(_) | Expr::Load(..) => return (format!("*{}", self.wrap(a, P_UNARY)), P_UNARY),
                Expr::Bin(BinOp::Add, b, i, _) => {
                    if let Expr::Bin(BinOp::Mul, x, k, _) = &**i {
                        if k.as_const() == Some(w as u64) { return (format!("{}[{}]", self.wrap(b, P_PRIMARY), self.index(x)), P_PRIMARY); }
                    }
                    if let Some(c) = i.as_const() {
                        if c % w as u64 == 0 { return (format!("{}[{}]", self.wrap(b, P_PRIMARY), c / w as u64), P_PRIMARY); }
                    }
                    if w == 1 { return (format!("{}[{}]", self.wrap(b, P_PRIMARY), self.index(i)), P_PRIMARY); }
                }
                _ => {}
            }
        }
        if let Expr::Bin(BinOp::Add, base, idx, _) = a {
            if let Expr::Bin(BinOp::Mul, i, k, _) = &**idx {
                if k.as_const() == Some(w as u64) {
                    return (format!("(({t} *){})[{}]", self.wrap(base, P_UNARY), self.index(i)), P_PRIMARY);
                }
            }
            return (format!("*({t} *)({})", self.expr(a).0), P_UNARY);
        }
        (format!("*({t} *){}", self.wrap(a, P_UNARY)), P_UNARY)
    }

    /// Operand of a comparison or arithmetic that must be read with `sign`.
    fn signed_operand(&self, e: &Expr, w: u8, sign: bool, prec: u8) -> String {
        match e {
            Expr::Const(v, cw) => if sign { let s = sext(*v, *cw); if s < 0 && s > -0x100000 { return format!("{s}"); } self.constant(*v, *cw) } else if *cw < 4 { narrow_lit(*v, false, *cw) } else { self.constant(*v, *cw) },
            Expr::Load(a, lw) if *lw == w && self.deref_type(a, w).is_none() => {
                let (s, p) = self.mem(a, w, sign);
                // a named object (field, local, global) has its declared
                // type: cast when its signedness differs
                let named = !s.starts_with("*(") && !s.starts_with("((");
                let fits = match self.natural(e) { Some(CType::Int(nw, ns)) => nw == w && ns == sign, Some(CType::Ptr(_)) => !sign, _ => false };
                if named && !fits { return format!("({}){}", int_type(w, sign), if p > P_UNARY { format!("({s})") } else { s }); }
                if p > prec { format!("({s})") } else { s }
            }
            _ if !sign && self.implicit(e).is_some() => self.wrap_i(e, prec),
            // a truncated integer read signed: one conversion, not two
            Expr::Trunc(x, tw) if *tw == w && !self.is_ptr(x) && !matches!(self.natural(x), Some(CType::Float(_) | CType::Vec(_))) && sign => format!("({}){}", int_type(w, sign), self.wrap(x, P_UNARY)),
            _ => match self.natural(e) {
                Some(CType::Int(nw, ns)) if nw == w && ns == sign => self.wrap(e, prec),
                Some(CType::Ptr(_)) if !sign && w == pw() => self.wrap(e, prec),
                _ => format!("({}){}", int_type(w, sign), self.wrap(e, P_UNARY)),
            },
        }
    }

    /// (text, precedence)
    pub fn expr(&self, e: &Expr) -> (String, u8) {
        // REA_DEC_EXPRMAX=n: stop on a statement whose printing takes more
        // than n expression visits (finds exponential printing)
        thread_local! { static CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
        thread_local! { static ROOTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) }; }
        static EXPRMAX: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
        if let Some(max) = *EXPRMAX.get_or_init(|| std::env::var("REA_DEC_EXPRMAX").ok().and_then(|v| v.parse::<u64>().ok())) {
            let n = CALLS.with(|c| { c.set(c.get() + 1); c.get() });
            if e.size() > 40 { ROOTS.with(|r| { let mut r = r.borrow_mut(); r.push(format!("{e:?}")); if r.len() > 3 { r.remove(0); } }); }
            if n == max { eprintln!("expression printing exceeded {max} visits; last large expressions:"); ROOTS.with(|r| for x in r.borrow().iter() { eprintln!("{x}
") }); std::process::exit(3); }
        }
        match e {
            Expr::Const(v, w) if *w > 8 => (format!("({}){}", int_type(16, false), self.constant(*v, 8)), P_UNARY),
            Expr::Const(v, w) => (self.constant(*v, *w), P_PRIMARY),
            Expr::Var(v) => {
                if let Some(s) = self.inline.borrow().get(v) { return (s.0.clone(), s.1); }
                self.named.borrow_mut().insert(*v);
                ((self.var_name)(*v), P_PRIMARY)
            }
            Expr::Load(a, w) => self.mem(a, *w, false),
            Expr::StackAddr(o) => match self.stack_in.borrow().get(o) {
                Some(&b) => (format!("(uint8_t *)&{} + {:#x}", stack_name(b), o - b), bin_prec(BinOp::Add).0),
                None => (format!("&{}", stack_name(*o)), P_UNARY),
            },
            Expr::Bin(op, a, b, w) => {
                // i + p with p a typed pointer: C would scale i; printed
                // pointer first, stepped in bytes below
                if *op == BinOp::Add && !self.is_ptr(a) && matches!(self.natural(b), Some(CType::Ptr(_))) {
                    return self.expr(&Expr::Bin(BinOp::Add, b.clone(), a.clone(), *w));
                }
                // `&g` has the type g is declared with (known only once the
                // whole file is printed): a byte offset from it steps a byte
                // pointer
                if matches!(op, BinOp::Add | BinOp::Sub) && matches!(**a, Expr::Const(_, cw) if cw == pw()) && b.as_const().is_none() {
                    let g = self.expr(a).0;
                    if g.starts_with('&') {
                        let (p, s) = bin_prec(*op);
                        // minus a pointer: a byte distance, both sides bytes
                        let rb = if *op == BinOp::Sub && self.is_ptr(b) { format!("(uint8_t *){}", self.wrap(b, P_UNARY)) } else { self.wrap(b, p - 1) };
                        return (format!("(uint8_t *){g} {s} {rb}"), p);
                    }
                }
                // minsd / maxsd return the second operand when unordered or
                // equal (NaN, -0 and +0), unlike C's fmin / fmax: a choice
                // for plain operands, else a function named after them
                if matches!(op, BinOp::FMin | BinOp::FMax) {
                    let simple = |e: &Expr| matches!(e, Expr::Var(_) | Expr::Const(..)) || matches!(e, Expr::Load(x, _) if matches!(**x, Expr::Var(_) | Expr::Const(..) | Expr::StackAddr(_)));
                    let rel = if *op == BinOp::FMin { "<" } else { ">" };
                    if simple(a) && simple(b) {
                        let (la, rb) = (self.fwrap(a, 9), self.fwrap(b, 9));
                        return (format!("{la} {rel} {rb} ? {la} : {rb}"), 13);
                    }
                    let n = format!("__{}{}", if *op == BinOp::FMin { "min" } else { "max" }, if *w == 4 { "ss" } else { "sd" });
                    let n = self.pf(n, if *w == 4 { "float" } else { "double" });
                    return (format!("{n}({}, {})", self.expr(a).0, self.expr(b).0), P_PRIMARY);
                }
                let (p, s) = bin_prec(*op);
                if p == 0 {
                    let n = match op { BinOp::Rol => "__rol", BinOp::Ror => "__ror", BinOp::UMulH => "__umulh", BinOp::SMulH => "__mulh",
                        BinOp::FMin => "fmin", BinOp::FMax => "fmax", _ => "__op" };
                    let n = if matches!(op, BinOp::FMin | BinOp::FMax) { self.pf(n.to_string(), "double") } else { self.pf(format!("{n}{}", w * 8), int_type(*w, false)) };
                    return (format!("{n}({}, {})", self.expr(a).0, self.expr(b).0), P_PRIMARY);
                }
                if matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) {
                    return (format!("{} {s} {}", self.fwrap(a, p), self.fwrap(b, p - 1)), p);
                }
                let sign = match op { BinOp::Sar | BinOp::SDiv | BinOp::SDivExact | BinOp::SRem => Some(true), BinOp::Shr | BinOp::UDiv | BinOp::URem => Some(false), _ => None };
                // C allows pointer + int, int + pointer and pointer - int only:
                // any other pointer operand is read as an integer
                let (pa, pb) = (self.is_ptr(a), self.is_ptr(b));
                // byte pointers of one type subtract to their distance
                let plain = |e: &Expr| matches!(e, Expr::Var(v) if !self.inline.borrow().contains_key(v));
                let same = *op == BinOp::Sub && plain(a) && plain(b) && match (self.natural(a), self.natural(b)) {
                    (Some(CType::Ptr(x)), Some(CType::Ptr(y))) => x == y && matches!(*x, CType::Int(1, _) | CType::Void),
                    _ => false,
                };
                let (ca, cb) = match op {
                    _ if same => (false, false),
                    BinOp::Add => (false, pa && pb),
                    BinOp::Sub => (pb && pa, pb),
                    _ => (pa, pb),
                };
                let int_cast = |e: &Expr| format!("({}){}", int_type(*w, sign.unwrap_or(false)), self.wrap(e, P_UNARY));
                // a double read as bits by integer code
                let fl = |e: &Expr| matches!(self.natural(e), Some(CType::Float(_)));
                if fl(a) || fl(b) {
                    let bits = |e: &Expr| if fl(e) { format!("{}({})", self.pf(format!("__f{}_to_bits", w * 8), int_type(*w, false)), self.expr(e).0) } else { self.wrap(e, p - 1) };
                    return (format!("{} {s} {}", bits(a), bits(b)), p);
                }
                // a structure pointer plus a field's offset: that field's address
                if *op == BinOp::Add && !ca && !cb {
                    if let (Some(off), Some(CType::Ptr(el))) = (b.as_const(), self.natural(a)) {
                        if let CType::Struct(name) = &*el {
                            let named = matches!(&**a, Expr::Var(v) if !self.inline.borrow().contains_key(v)) || matches!(&**a, Expr::Load(x, lw) if *lw == pw() && matches!(**x, Expr::StackAddr(_)));
                            if named && off > 0 && self.structs.borrow().get(name).is_some_and(|fs| fs.iter().any(|x| x.0 == off)) {
                                return (format!("&{}->f_{off:x}", self.wrap(a, P_PRIMARY)), P_UNARY);
                            }
                        }
                    }
                }
                // a typed pointer plus several byte terms: one byte cast
                if *op == BinOp::Add && !ca && !cb && !same {
                    if let Some((base, terms)) = self.byte_sum(e, 3, false) {
                        return (format!("{base} + {terms}"), p);
                    }
                }
                // a typed pointer moved by whole elements: C's own scaling
                if matches!(op, BinOp::Add | BinOp::Sub) && !ca && !cb && !same && !pb {
                    if let Some(CType::Ptr(el)) = self.exact(a) {
                        if let Some(sz) = el.size().filter(|&z| z > 1) {
                            if let Some((neg, n)) = self.scaled(b, sz as u64) {
                                let sym = if (*op == BinOp::Sub) != neg { "-" } else { "+" };
                                return (format!("{} {sym} {n}", self.wrap(a, p)), p);
                            }
                        }
                    }
                }
                // an extension C performs anyway: the other operand already
                // has the operation's width (never both sides)
                if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul) && !ca && !cb && !same {
                    // a pointer on the left steps in bytes (cast below); on
                    // the right only a byte pointer does, and only in a sum
                    let wide = |o: &Expr, left: bool| match self.exact(o) {
                        Some(CType::Int(ow, _)) => ow == *w,
                        Some(CType::Ptr(el)) => *w == pw() && *op != BinOp::Mul && (left || *op == BinOp::Add && matches!(*el, CType::Int(1, _) | CType::Void)),
                        Some(_) => false,
                        None => self.wide_int(o, *w),
                    };
                    let drop = |x: &Expr| match x {
                        Expr::Ext(s, y, f, to) if to == w && *f >= 4 => self.exact(y) == Some(CType::Int(*f, *s)) || (!*s && self.implicit(x).is_some() && matches!(**y, Expr::Var(_) | Expr::Load(..))),
                        _ => false,
                    };
                    let inner = |x: &'_ Expr| -> Expr { if let Expr::Ext(_, y, _, _) = x { (**y).clone() } else { x.clone() } };
                    if drop(a) && wide(b, false) && !self.is_ptr(a) {
                        return (format!("{} {s} {}", self.wrap(&inner(a), p), self.wrap(b, p - 1)), p);
                    }
                    if drop(b) && wide(a, true) && !self.is_ptr(b) {
                        let la = match self.natural(a) {
                            Some(CType::Ptr(el)) if el.size() != Some(1) && *el != CType::Void => format!("(uint8_t *){}", self.wrap(a, P_UNARY)),
                            _ => self.wrap(a, p),
                        };
                        return (format!("{la} {s} {}", self.wrap(&inner(b), p - 1)), p);
                    }
                }
                // the left operand, printed once (printing it twice per level
                // is exponential in the depth of `a | b | c | …` chains)
                let bitwise = matches!(op, BinOp::And | BinOp::Or | BinOp::Xor);
                // a zero-extended operand shifted right: C shifts the narrow
                // value, the same only for a constant count below its width
                let narrow_shift = matches!(op, BinOp::Shr | BinOp::Sar) && matches!(&**a, Expr::Ext(false, _, f, t) if f < t && !b.as_const().is_some_and(|k| k < 8 * *f as u64));
                let la = match (op, &**a, b.as_const()) {
                    _ if narrow_shift => self.wrap(a, p),
                    // a shift has its left operand's type: a small constant
                    // is an int, too narrow for a 64-bit shift
                    (BinOp::Shl | BinOp::Shr | BinOp::Sar, Expr::Const(c, _), _) if *w == 8 && *c <= 0x7fff_ffff && !ca =>
                        if *c < 10 { format!("{c}ULL") } else { format!("{c:#x}ULL") },
                    // (uint8_t)x & 3: the mask already keeps the low byte
                    (BinOp::And, Expr::Trunc(x, n), Some(k)) if !ca && k <= mask(*n) && matches!(**x, Expr::Var(_) | Expr::Load(..)) && !self.is_ptr(x) => self.wrap(x, p),
                    _ if ca => int_cast(a),
                    _ if bitwise => if self.zext_drop_ok(a, b) { self.wrap_i(a, p) } else { self.wrap(a, p) },
                    _ => match sign {
                        Some(sg) => self.signed_operand(a, *w, sg, p),
                        None => {
                            // byte arithmetic on a typed pointer
                            match self.natural(a) {
                                // (GNU C steps a void * in bytes)
                                Some(CType::Ptr(el)) if matches!(op, BinOp::Add | BinOp::Sub) && el.size() != Some(1) && *el != CType::Void && !same =>
                                    format!("(uint8_t *){}", self.wrap(a, P_UNARY)),
                                _ => self.wrap(a, p),
                            }
                        }
                    },
                };
                // sizes and counts read better in decimal
                let decimal = matches!(op, BinOp::Mul | BinOp::UDiv | BinOp::SDiv | BinOp::SDivExact | BinOp::URem | BinOp::SRem)
                    && b.as_const().is_some_and(|c| c < 0x100000 && c > 9);
                let rb = if decimal { b.as_const().unwrap().to_string() }
                else if cb { int_cast(b) }
                else if matches!(op, BinOp::SDiv | BinOp::SDivExact | BinOp::SRem | BinOp::UDiv | BinOp::URem) {
                    self.signed_operand(b, *w, sign.unwrap(), p - 1)
                } else if bitwise { if self.zext_drop_ok(b, a) { self.wrap_i(b, p - 1) } else { self.wrap(b, p - 1) } }
                else if matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar) && b.as_const().is_none() { self.wrap_i(b, p - 1) }
                else { self.wrap(b, p - 1) };
                (format!("{la} {s} {rb}"), p)
            }
            Expr::Un(op, a, w) => match op {
                UnOp::Neg | UnOp::Not if self.is_ptr(a) => (format!("{}({}){}", if *op == UnOp::Neg { "-" } else { "~" }, int_type(*w, false), self.wrap(a, P_UNARY)), P_UNARY),
                UnOp::Neg | UnOp::FNeg => (format!("-{}", self.wrap(a, P_UNARY)), P_UNARY),
                UnOp::Not => (format!("~{}", self.wrap(a, P_UNARY)), P_UNARY),
                UnOp::LNot => (format!("!{}", self.wrap(a, P_UNARY)), P_UNARY),
                // the integer read signed (an unsigned one would convert to
                // its own, different value)
                UnOp::SIToF => {
                    let aw = a.width(&self.f.vars);
                    // a zero-extended value is not negative: either sign
                    let x = if matches!(&**a, Expr::Ext(false, _, f, t) if f < t) { self.wrap(a, P_UNARY) } else { self.signed_operand(a, aw, true, P_UNARY) };
                    (format!("({}){}", if *w == 4 { "float" } else { "double" }, x), P_UNARY)
                }
                UnOp::FConv => (format!("({}){}", if *w == 4 { "float" } else { "double" }, self.wrap(a, P_UNARY)), P_UNARY),
                UnOp::UIToF => (format!("({})(uint64_t){}", if *w == 4 { "float" } else { "double" }, self.wrap(a, P_UNARY)), P_UNARY),
                UnOp::FToSI => (format!("({}){}", int_type(*w, true), self.wrap(a, P_UNARY)), P_UNARY),
                // memory read as a float: through a float pointer
                UnOp::BitsToF if matches!(&**a, Expr::Load(_, lw) if lw == w) => {
                    let Expr::Load(addr, _) = &**a else { unreachable!() };
                    let ft = if *w == 4 { "float" } else { "double" };
                    let p = match &**addr { Expr::StackAddr(o) if !self.stack_in.borrow().contains_key(o) => format!("&{}", stack_name(*o)), x => format!("({})", self.expr(x).0) };
                    (format!("*({ft} *){p}"), P_UNARY)
                }
                UnOp::BitsToF => (format!("{}({})", self.pf(format!("__bits_to_f{}", w * 8), if *w == 4 { "float" } else { "double" }), self.expr(a).0), P_PRIMARY),
                UnOp::FToBits => (format!("{}({})", self.pf(format!("__f{}_to_bits", w * 8), int_type(*w, false)), self.expr(a).0), P_PRIMARY),
                UnOp::FSqrt => (format!("{}({})", self.pf(if *w == 4 { "sqrtf".into() } else { "sqrt".into() }, if *w == 4 { "float" } else { "double" }), self.expr(a).0), P_PRIMARY),
                UnOp::FAbs => (format!("{}({})", self.pf(if *w == 4 { "fabsf".into() } else { "fabs".into() }, if *w == 4 { "float" } else { "double" }), self.expr(a).0), P_PRIMARY),
                UnOp::BSwap => (format!("{}({})", self.pf(format!("__bswap{}", w * 8), int_type(*w, false)), self.expr(a).0), P_PRIMARY),
                UnOp::Popcnt => (format!("{}({})", self.pf("__popcnt".into(), "int"), self.expr(a).0), P_PRIMARY),
                UnOp::Ctz => (format!("{}({})", self.pf(format!("__ctz{}", w * 8), "int"), self.expr(a).0), P_PRIMARY),
                UnOp::Clz => (format!("{}({})", self.pf(format!("__clz{}", w * 8), "int"), self.expr(a).0), P_PRIMARY),
            },
            Expr::Cmp(cc, a, b, w) => {
                let (p, s) = cc_str(*cc);
                if *cc == Cc::FUno { return (format!("{}({}, {})", self.pf("__isunordered".into(), "int"), self.expr(a).0, self.expr(b).0), P_PRIMARY); }
                match cc.signed() {
                    Some(sg) => {
                        // a narrower integer widens implicitly with its value
                        // when the other side has the comparison's exact type
                        // (or is a constant that fits): no cast needed
                        let exact = |e: &Expr| match e {
                            Expr::Const(c, cw) => { let v = sext(*c, *cw); if sg { true } else { v >= 0 } }
                            _ => matches!(self.natural(e), Some(CType::Int(nw, ns)) if nw == *w && ns == sg),
                        };
                        let narrow = |e: &Expr| matches!(self.natural(e), Some(CType::Int(nw, _)) if nw < *w) && !matches!(e, Expr::Load(..));
                        let la = if narrow(a) && exact(b) { self.wrap(a, p) } else { self.signed_operand(a, *w, sg, p) };
                        let rb = if narrow(b) && exact(a) { self.wrap(b, p - 1) } else { self.signed_operand(b, *w, sg, p - 1) };
                        (format!("{la} {s} {rb}"), p)
                    }
                    None if cc.is_float() => (format!("{} {s} {}", self.fwrap(a, p), self.fwrap(b, p - 1)), p),
                    // a byte compared with a printable character: 'c'
                    None if *w == 1 && b.as_const().is_some_and(|c| (0x20..0x7f).contains(&c)) => {
                        let c = b.as_const().unwrap() as u8 as char;
                        let lit = match c { '\'' => "'\\''".to_string(), '\\' => "'\\\\'".to_string(), c => format!("'{c}'") };
                        (format!("{} {s} {lit}", self.narrow_operand(a, *w, p).0), p)
                    }
                    // under 4 bytes both sides widen to int: each side in
                    // the byte's range (a sum truncated by a cast), of one
                    // signedness, a constant taking the other side's
                    None if *w < 4 => {
                        let (mut la, sa) = if a.as_const().is_some() { (String::new(), None) } else { let (t, sg) = self.narrow_operand(a, *w, p); (t, Some(sg)) };
                        let (mut rb, sb) = if b.as_const().is_some() { (String::new(), None) } else { let (t, sg) = self.narrow_operand(b, *w, p - 1); (t, Some(sg)) };
                        // a signed and an unsigned byte: both unsigned
                        let mixed = sa.is_some() && sb.is_some() && sa != sb;
                        if mixed {
                            if sa == Some(true) { la = self.signed_operand(a, *w, false, p); } else { rb = self.signed_operand(b, *w, false, p - 1); }
                        }
                        let sg = if mixed { false } else { sa.or(sb).unwrap_or(false) };
                        if let Some(k) = a.as_const() { la = narrow_lit(k, sg, *w); }
                        if let Some(k) = b.as_const() { rb = narrow_lit(k, sg, *w); }
                        (format!("{la} {s} {rb}"), p)
                    }
                    None => (format!("{} {s} {}", self.iwrap(a, p), self.iwrap(b, p - 1)), p),
                }
            }
            Expr::LAnd(a, b) => (format!("{} && {}", self.cond_wrap(a, 11), self.cond_wrap(b, 10)), 11),
            Expr::LOr(a, b) => (format!("{} || {}", self.cond_wrap(a, 12), self.cond_wrap(b, 11)), 12),
            Expr::Ext(s, a, from, to) => {
                let inner = match &**a {
                    Expr::Trunc(x, _) => format!("({}){}", int_type(*from, *s), self.wrap(x, P_UNARY)),
                    x => match self.natural(x) {
                        Some(CType::Int(nw, ns)) if nw == *from && ns == *s => self.wrap(x, P_UNARY),
                        _ => format!("({}){}", int_type(*from, *s), self.wrap(x, P_UNARY)),
                    },
                };
                (format!("({}){inner}", int_type(*to, *s)), P_UNARY)
            }
            Expr::Trunc(a, to) => (format!("({}){}", int_type(*to, false), self.wrap(a, P_UNARY)), P_UNARY),
            Expr::Flags(op, a, b, _, _) => (format!("{}({}, {})", self.pf(format!("__flags_{op:?}"), "int64_t"), self.expr(a).0, self.expr(b).0), P_PRIMARY),
            Expr::Cond(cc, f) => (format!("{}({})", self.pf(format!("__cc_{cc:?}"), "int"), self.expr(f).0), P_PRIMARY),
            Expr::Select(c, a, b, _) => (format!("{} ? {} : {}", self.cond_wrap(c, 12), self.wrap(a, 12), self.wrap(b, 13)), 13),
            Expr::Intrin(n, args, _) => {
                if (n == "__gs_base" || n == "__fs_base") && args.is_empty() {
                    self.extern_fn(n, "uint8_t *");
                    return (format!("{n}()"), P_PRIMARY);
                }
                let w = e.width(&self.f.vars);
                // one declaration per result type: a form of another width
                // (256-bit, or a 64-bit store of `movhps`) is named apart
                let ty = if w > 8 { vec_type(w) } else { int_type(w.max(1), false) };
                let taken = self.prog.externs.borrow().get(n).is_some_and(|t| t != ty);
                let n = if w > 16 || taken { format!("{n}_{}", w as u32 * 8) } else { n.clone() };
                self.extern_fn(&n, ty);
                // (x86-16: an interrupt's results name it by its address, not
                // shown; then the register's value before it, which the DOS
                // service may keep)
                if n.starts_with("__int_") {
                    return (format!("{n}({})", args.iter().skip(1).map(|a| self.expr(a).0).collect::<Vec<_>>().join(", ")), P_PRIMARY);
                }
                (format!("{n}({})", args.iter().map(|a| self.expr(a).0).collect::<Vec<_>>().join(", ")), P_PRIMARY)
            }
            Expr::Undef(_) => ("__undef".into(), P_PRIMARY),
        }
    }

    /// A condition: `x != 0` reads `x`, `x == 0` reads `!x`.
    pub fn cond(&self, e: &Expr) -> (String, u8) {
        match e {
            // a plain value needs no parentheses next to && / ||
            // a byte computed in int (a sum) is truncated first
            Expr::Cmp(Cc::Ne, a, b, w) if b.as_const() == Some(0) && !a.is_bool() && *w < 4 && !self.in_range(a, *w) => (format!("{} != 0", self.narrow_operand(a, *w, 9).0), 9),
            Expr::Cmp(Cc::Eq, a, b, w) if b.as_const() == Some(0) && !a.is_bool() && *w < 4 && !self.in_range(a, *w) => (format!("{} == 0", self.narrow_operand(a, *w, 9).0), 9),
            Expr::Cmp(Cc::Ne, a, b, _) if b.as_const() == Some(0) && !a.is_bool() => {
                let s = self.iwrap(a, 13);
                let p = if matches!(**a, Expr::Var(_) | Expr::Load(..)) && !s.contains(' ') { P_PRIMARY } else { 13 };
                (s, p)
            }
            Expr::Cmp(Cc::Eq, a, b, _) if b.as_const() == Some(0) && !a.is_bool() => (format!("!{}", self.iwrap(a, P_UNARY)), P_UNARY),
            Expr::LAnd(a, b) => (format!("{} && {}", self.cond_wrap(a, 11), self.cond_wrap(b, 10)), 11),
            Expr::LOr(a, b) => (format!("{} || {}", self.cond_wrap(a, 12), self.cond_wrap(b, 11)), 12),
            _ => self.expr(e),
        }
    }
    fn cond_wrap(&self, e: &Expr, max: u8) -> String {
        let (s, p) = self.cond(e);
        if p > max { format!("({s})") } else { s }
    }

    pub fn call(&self, c: &Call) -> String {
        let ret = match (c.ret, c.fret) {
            (None, None) => "void".to_string(),
            (Some(r), _) => (self.var_type)(r).map(|t| t.name()).unwrap_or_else(|| "int64_t".into()),
            (None, Some(_)) => "double".into(),
        };
        let target = match (&c.target, c.callee) {
            (Expr::Intrin(n, _, _), _) => {
                let r = if c.ret.is_some() { ret.as_str() } else if n.starts_with("mem") { "void *" } else { "void" };
                self.extern_fn(n, r);
                n.clone()
            }
            (_, Some(t)) if self.prog.name(t).is_some() || self.prog.function(t).is_some() => {
                let n = if self.prog.function(t).is_some() { self.prog.ident(t) } else { self.prog.import_ident(t) };
                self.extern_fn(&n, &ret);
                n
            }
            // x86-16 port I/O (see the lifter): `__outp(port, v)`, `__inp(port)`
            (Expr::Const(tag, 4), None) if pw() == 2 && (0x10000..0x50000).contains(tag) => {
                let out = matches!(tag >> 16, 1 | 3);
                let n = if out { "__outp" } else { "__inp" };
                self.extern_fn(n, if out { "void" } else { &ret });
                let mut args: Vec<String> = c.args.iter().map(|a| self.expr_a(a).0).collect();
                if matches!(tag >> 16, 1 | 2) { args.insert(0, format!("{:#x}", tag & 0xffff)); }
                return format!("{n}({})", args.join(", "));
            }
            // x86-16: a software interrupt (`int 21h`, see the lifter)
            (Expr::Const(n, 2), None) if pw() == 2 && *n < 0x100 => {
                let n = format!("__int{n:02x}h");
                self.extern_fn(&n, &ret);
                n
            }
            // through a pointer: cast to a function type
            (t, _) => format!("(({ret} (*)()){})", self.wrap(t, P_UNARY)),
        };
        // xmm arguments are floats, the others integers or pointers
        let callee_name = c.callee.and_then(|t| self.prog.name(t));
        let args: Vec<String> = c.args.iter().enumerate().map(|(i, a)| {
            // a constant with a meaning for this function: O_CREAT | …, SEEK_SET
            let k = match a { Expr::Const(v, _) => Some(*v), Expr::Trunc(x, _) | Expr::Ext(false, x, _, _) => x.as_const(), _ => None };
            if let (Some(v), Some(n)) = (k, callee_name.as_deref()) {
                if let Some(kind) = super::consts::kind(n, i, self.prog.img.is_pe) {
                    if let Some((text, used)) = super::consts::render(&kind, v, self.prog.img.is_pe) {
                        for (name, val) in used { self.prog.consts.borrow_mut().insert(name.to_string(), val); }
                        return text;
                    }
                }
            }
            let want = match c.arg_locs.get(i) { Some(ArgLoc::Xmm(_)) => CType::Float(8), _ => CType::Int(8, true) };
            self.conv(a, &want).unwrap_or_else(|| self.expr_a(a).0)
        }).collect();
        // x86-16: a far pointer passed as (offset, ds) to a string of DGROUP
        let mut texts = Vec::new();
        if pw() == 2 {
            for k in 0..c.args.len().saturating_sub(1) {
                let (Some(off), seg) = (c.args[k].as_const(), &c.args[k + 1]) else { continue };
                let dg = super::il::dgroup16();
                let is_dg = match seg {
                    Expr::Var(v) => self.f.vars[*v as usize].loc == Loc::Seg(3) && (self.var_name)(*v) == "_DS",
                    Expr::Const(g, _) => dg == Some(*g),
                    _ => false,
                };
                if !is_dg { continue; }
                let Some(g) = dg else { continue };
                if let Some(t) = super::abi::c_string(&self.prog.img, g * 16 + (off & 0xffff), 160) {
                    let printable = t.iter().all(|&b| (0x20..0x7f).contains(&b) || matches!(b, 9 | 10 | 13) || b >= 0x80);
                    if t.len() >= 2 && printable { texts.push(format!("\"{}\"", escape(&t).replace("*/", "* /"))); }
                }
            }
        }
        let call = format!("{target}({})", args.join(", "));
        if texts.is_empty() { call } else { format!("{call} /* {} */", texts.join(", ")) }
    }

    pub fn stmt(&self, s: &Stmt) -> String {
        for d in s.def() { self.named.borrow_mut().insert(d); }
        match s {
            Stmt::Assign(v, e) => {
                let name = (self.var_name)(*v);
                if let Some(t) = (self.var_type)(*v) {
                    if let Some(c) = self.conv(e, &t) { return format!("{name} = {c};"); }
                }
                // `p += k` steps bytes only through byte and void pointers
                let ptr = matches!((self.var_type)(*v), Some(CType::Ptr(_)));
                let bytes = matches!((self.var_type)(*v), Some(CType::Ptr(el)) if matches!(*el, CType::Int(1, _) | CType::Void));
                // p = p + k with whole elements: p += n, ++p
                if let (Some(CType::Ptr(el)), Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _)) = ((self.var_type)(*v), e) {
                    if **a == Expr::Var(*v) && !self.inline.borrow().contains_key(v) && !self.is_ptr(b) {
                        if let Some(sz) = el.size().filter(|&z| z > 1) {
                            if let Some((neg, n)) = self.scaled(b, sz as u64) {
                                let up = (*op == BinOp::Add) != neg;
                                if n == "1" { return format!("{}{name};", if up { "++" } else { "--" }); }
                                return format!("{name} {}= {n};", if up { "+" } else { "-" });
                            }
                        }
                    }
                }
                if let Expr::Bin(op, a, b, _) = e {
                    if **a == Expr::Var(*v) && !self.inline.borrow().contains_key(v) && (!ptr || bytes && matches!(op, BinOp::Add | BinOp::Sub)) && !self.is_ptr(b) {
                        let (p, sym) = bin_prec(*op);
                        if p > 0 && !matches!(op, BinOp::Sar | BinOp::Shr | BinOp::SDiv | BinOp::SDivExact | BinOp::UDiv | BinOp::SRem | BinOp::URem) {
                            if b.as_const() == Some(1) && matches!(op, BinOp::Add | BinOp::Sub) {
                                return format!("{}{name};", if *op == BinOp::Add { "++" } else { "--" });
                            }
                            return format!("{name} {sym}= {};", self.expr(b).0);
                        }
                    }
                }
                format!("{name} = {};", self.expr_a(e).0)
            }
            // the low 16 bytes of a ymm value
            Stmt::Store(a, v, w) if *w > 8 && matches!(self.natural(v), Some(CType::Vec(vw)) if vw > *w) => {
                let f = self.pf(format!("__low_m{}", *w as u32 * 8), vec_type(*w));
                format!("{} = {f}({});", self.mem(a, *w, false).0, self.expr(v).0)
            }
            Stmt::Store(a, v, w) if *w > 8 && !matches!(self.natural(v), Some(CType::Vec(_))) && !matches!(v, Expr::Intrin(..) | Expr::Load(..)) =>
                format!("{} = ({}){{{}}};", self.mem(a, *w, false).0, vec_type(*w), self.expr_i(v).0),
            // a store into the thread block: __writegsqword(off, v)
            Stmt::Store(Expr::Bin(BinOp::Add, b, k, _), v, w) if matches!(&**b, Expr::Intrin(n, a, _) if a.is_empty() && (n == "__gs_base" || n == "__fs_base")) && k.as_const().is_some() && *w <= 8 => {
                let Expr::Intrin(n, _, _) = &**b else { unreachable!() };
                let seg = if n == "__gs_base" { "gs" } else { "fs" };
                let sz = match w { 1 => "byte", 2 => "word", 4 => "dword", _ => "qword" };
                let f = format!("__write{seg}{sz}");
                self.extern_fn(&f, "void");
                format!("{f}({:#x}, {});", k.as_const().unwrap(), self.expr_a(v).0)
            }
            Stmt::Store(a, v, w) => {
                // a float stored: the bytes of a float, not a converted value
                if matches!(self.natural(v), Some(CType::Float(fw)) if fw == *w) {
                    if let Some(lhs) = self.fmem(&Expr::Load(bx(a.clone()), *w)) { return format!("{lhs} = {};", self.expr(v).0); }
                }
                // *p = *p op x -> *p op= x, when the address has no side effect
                if let Expr::Bin(op, l, b, bw) = v {
                    let simple = |x: &Expr| match x {
                        Expr::Var(u) => !self.inline.borrow().contains_key(u),
                        Expr::StackAddr(_) | Expr::Const(..) => true,
                        Expr::Bin(BinOp::Add, p, c, _) => (matches!(**p, Expr::Var(u) if !self.inline.borrow().contains_key(&u))
                            || matches!(&**p, Expr::Load(x, lw) if *lw == pw() && matches!(**x, Expr::StackAddr(_)))) && c.as_const().is_some(),
                        Expr::Load(x, lw) if *lw == pw() => matches!(**x, Expr::StackAddr(_)),
                        _ => false,
                    };
                    let int = match self.natural(l) { Some(CType::Int(..)) => true, Some(CType::Ptr(el)) => matches!(*el, CType::Int(1, _) | CType::Void) && matches!(op, BinOp::Add | BinOp::Sub), _ => false };
                    if matches!(&**l, Expr::Load(la, lw) if **la == *a && lw == w) && bw == w && *w <= 8 && simple(a) && int && !self.is_ptr(b) {
                        let (p, sym) = bin_prec(*op);
                        if p > 0 && !matches!(op, BinOp::Sar | BinOp::Shr | BinOp::SDiv | BinOp::SDivExact | BinOp::UDiv | BinOp::SRem | BinOp::URem) {
                            let lhs = self.mem(a, *w, false).0;
                            if b.as_const() == Some(1) && matches!(op, BinOp::Add | BinOp::Sub) {
                                return format!("{}{lhs};", if *op == BinOp::Add { "++" } else { "--" });
                            }
                            return format!("{lhs} {sym}= {};", self.expr(b).0);
                        }
                    }
                }
                let val = if *w <= 8 { self.conv(v, &CType::Int(*w, false)).unwrap_or_else(|| self.expr_a(v).0) } else { self.expr_i(v).0 };
                format!("{} = {val};", self.mem(a, *w, false).0)
            }
            Stmt::Call(c) => {
                let r = c.ret.or(c.fret);
                match r { Some(r) => format!("{} = {};", (self.var_name)(r), self.call(c)), None => format!("{};", self.call(c)) }
            }
            Stmt::Phi(v, args) => format!("{} = phi({});", (self.var_name)(*v), args.iter().map(|a| (self.var_name)(*a)).collect::<Vec<_>>().join(", ")),
            // a system call: its number and arguments as read
            Stmt::Asm { text, defs, uses, .. } if text == "syscall" => {
                let reads = uses.iter().map(|u| self.expr(u).0).collect::<Vec<_>>().join(", ");
                let writes = defs.iter().map(|d| (self.var_name)(*d)).collect::<Vec<_>>().join(", ");
                format!("__asm__(\"syscall\"); /* reads {reads}; writes {writes} */")
            }
            Stmt::Asm { text, defs, .. } => {
                if defs.is_empty() { format!("__asm__(\"{text}\");") }
                else { format!("__asm__(\"{text}\"); /* writes {} */", defs.iter().map(|d| (self.var_name)(*d)).collect::<Vec<_>>().join(", ")) }
            }
        }
    }
}

pub fn ssa_name(f: &Func, v: VarId) -> String {
    let i = &f.vars[v as usize];
    if i.version == UNRENAMED { loc_name(i.loc) } else { format!("{}_{}", loc_name(i.loc), i.version) }
}

pub fn dump(prog: &Program, f: &Func) -> String {
    let name = |v: VarId| ssa_name(f, v);
    let ty = |_: VarId| None;
    let p = Printer::new(prog, f, &name, &ty);
    let mut out = String::new();
    for (i, b) in f.blocks.iter().enumerate() {
        let _ = writeln!(out, "B{i} @{:#x}  preds {:?}", b.addr, b.preds);
        for s in &b.stmts { let _ = writeln!(out, "    {}", p.stmt(s)); }
        let t = match &b.term {
            Term::Jump(t) => format!("goto B{t};"),
            Term::Branch(c, t, e) => format!("if ({}) goto B{t}; else goto B{e};", p.expr(c).0),
            Term::Switch(e, cases, _) => format!("switch ({}) {:?}", p.expr(e).0, cases.iter().map(|c| (c.0.clone(), c.1)).collect::<Vec<_>>()),
            Term::Return(v) => format!("return {};", v.iter().map(|e| p.expr(e).0).collect::<Vec<_>>().join(" | ")),
            Term::Stop => "stop;".into(),
            Term::IndirectJump(e) => format!("goto *{};", p.expr(e).0),
        };
        let _ = writeln!(out, "    {t}");
    }
    out
}

// ---------------------------------------------------------------------------
// typing and naming

fn for_each_expr(f: &Func, ast: &[Ast], mut g: impl FnMut(&Expr)) {
    for b in &f.blocks {
        for s in &b.stmts { for e in s.exprs() { g(e) } }
    }
    fn walk_ast(list: &[Ast], g: &mut dyn FnMut(&Expr)) {
        for a in list {
            match a {
                Ast::If(c, x, y) => { g(c); walk_ast(x, g); walk_ast(y, g); }
                Ast::While(c, b) => { if let Some(c) = c { g(c) } walk_ast(b, g); }
                Ast::For(_, c, _, b) | Ast::ForNext(_, c, _, b) => { g(c); walk_ast(b, g); }
                Ast::DoWhile(b, c) => { walk_ast(b, g); g(c); }
                Ast::Switch(e, cases) => { g(e); for c in cases { walk_ast(&c.1, g) } }
                Ast::Return(Some(e)) | Ast::IndirectGoto(e) => g(e),
                _ => {}
            }
        }
    }
    walk_ast(ast, &mut g);
}

/// Signedness votes (signed +1, unsigned -1) of the values `key` names:
/// operands of signed/unsigned comparisons, shifts, divisions and
/// extensions, also through arithmetic that keeps the width
/// ((x & m) * k >> s reads x unsigned).
fn sign_votes<K: std::hash::Hash + Eq + Copy>(f: &Func, ast: &[Ast], key: &dyn Fn(&Expr) -> Option<K>) -> HashMap<K, i32> {
    let mut votes: HashMap<K, i32> = HashMap::new();
    fn leaves<'e>(e: &'e Expr, w: u8, out: &mut Vec<&'e Expr>) {
        match e {
            Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor, a, b, bw) if *bw == w => {
                leaves(a, w, out);
                if b.as_const().is_none() { leaves(b, w, out); }
            }
            Expr::Un(UnOp::Not | UnOp::Neg, a, uw) if *uw == w => leaves(a, w, out),
            _ => out.push(e),
        }
    }
    for_each_expr(f, ast, |e| e.walk(&mut |x| {
        let (sg, ops): (Option<bool>, Vec<&Expr>) = match x {
            Expr::Cmp(cc, a, b, _) => (cc.signed(), vec![a, b]),
            Expr::Bin(BinOp::Sar | BinOp::SDiv | BinOp::SDivExact | BinOp::SRem, a, _, _) => (Some(true), vec![a]),
            Expr::Bin(BinOp::Shr, a, _, _) => (Some(false), vec![a]),
            Expr::Bin(BinOp::UDiv | BinOp::URem, a, b, _) => (Some(false), vec![a, b]),
            Expr::Ext(s, a, _, _) => (Some(*s), vec![a]),
            _ => (None, vec![]),
        };
        if let Some(sg) = sg {
            let mut ls = Vec::new();
            for o in ops { leaves(o, o.width(&f.vars), &mut ls); }
            for l in ls { if let Some(k) = key(l) { *votes.entry(k).or_default() += if sg { 1 } else { -1 }; } }
        }
    }));
    votes
}

/// Accesses through addresses `at` maps to a key: (float accesses,
/// integer accesses). A load is a float access when a float operation or a
/// float variable takes it; a store when it stores a float (zero stores
/// count for neither).
fn float_votes<K: std::hash::Hash + Eq + Copy>(f: &Func, ast: &[Ast], is_float: &dyn Fn(VarId) -> bool, at: &dyn Fn(&Expr) -> Option<K>) -> HashMap<K, (u32, u32)> {
    let mut fl: HashMap<K, (u32, u32)> = HashMap::new();
    let float_read = |a: &Expr, fl: &mut HashMap<K, (u32, u32)>| if let Some(o) = at(a) { let e = fl.entry(o).or_default(); e.0 += 1; e.1 = e.1.wrapping_sub(1); };
    for_each_expr(f, ast, |e| e.walk(&mut |x| {
        let ops: Vec<&Expr> = match x {
            Expr::Load(a, _) => { if let Some(o) = at(a) { let e = fl.entry(o).or_default(); e.1 = e.1.wrapping_add(1); } return; }
            Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax, a, b, _) => vec![a, b],
            Expr::Cmp(cc, a, b, _) if cc.is_float() => vec![a, b],
            Expr::Flags(FlagOp::FCmp, a, b, _, _) => vec![a, b],
            Expr::Un(UnOp::FSqrt | UnOp::FAbs | UnOp::FNeg | UnOp::FConv | UnOp::FToSI, a, _) => vec![a],
            _ => return,
        };
        // the walk counts the load itself as an integer read: moved over
        for o in ops { if let Expr::Load(a, _) = o { float_read(a, &mut fl); } }
    }));
    for b in &f.blocks {
        for st in &b.stmts {
            match st {
                Stmt::Assign(v, Expr::Load(a, _)) if is_float(*v) => float_read(a, &mut fl),
                Stmt::Store(a, v, _) => if let Some(o) = at(a) {
                    let e = fl.entry(o).or_default();
                    if matches!(v, Expr::Var(u) if is_float(*u)) { e.0 += 1 } else if v.as_const() != Some(0) { e.1 = e.1.wrapping_add(1) }
                },
                _ => {}
            }
        }
    }
    fl
}

/// Pointer-typed variables: used as the base of a memory access.
fn address_bases(e: &Expr, out: &mut HashMap<VarId, u8>, global: &dyn Fn(u64) -> bool) {
    e.walk(&mut |x| {
        let (a, w) = match x { Expr::Load(a, w) => (&**a, *w), _ => return };
        // `v + 0x5c2878`: an index into a global table, not a pointer
        let base = match a {
            Expr::Var(_) => a,
            Expr::Bin(BinOp::Add | BinOp::Sub, _, k, _) if k.as_const().is_some_and(|k| k >= 0x10000 && k < 1 << 48) => return,
            Expr::Bin(op @ (BinOp::Add | BinOp::Sub), _, k, _) if k.as_const().is_some_and(|k| global(if *op == BinOp::Sub { k.wrapping_neg() & 0xffff } else { k })) => return,
            Expr::Bin(BinOp::Add | BinOp::Sub, b, _, _) => &**b,
            _ => return,
        };
        if let Expr::Var(v) = base { let e = out.entry(*v).or_insert(w); if *e != w { *e = 0; } }
    });
}

struct Typing {
    types: HashMap<VarId, CType>,
}

/// A structure recovered from constant-offset accesses through a pointer.
pub struct StructDef {
    pub name: String,
    /// (offset, width, pointer type), sorted, not overlapping.
    pub fields: Vec<(u64, u8, Option<CType>)>,
}

/// Field accesses through pointer variables: `*(T *)(p + c)` -> `p->f_c`.
/// Copies of a pointer share its structure. A structure needs two fields.
fn recover_structs(f: &Func, ast: &[Ast], types: &mut HashMap<VarId, CType>, prefix: &str, names: &HashMap<VarId, String>) -> Vec<StructDef> {
    // byte and void pointers, and inferred element types a mixed access
    // pattern overrides (`void **p` read at p + 0xb8fc as 4 bytes)
    let candidate = |t: Option<&CType>| matches!(t, Some(CType::Ptr(el)) if matches!(**el, CType::Int(1, false) | CType::Void | CType::Ptr(_) | CType::Int(2 | 4 | 8, _)));
    let elem_size = |t: Option<&CType>| match t { Some(CType::Ptr(el)) if !matches!(**el, CType::Int(1, false) | CType::Void) => el.size(), _ => None };
    // pointer copies form one root
    let mut parent: HashMap<VarId, VarId> = HashMap::new();
    fn find(p: &mut HashMap<VarId, VarId>, x: VarId) -> VarId {
        let mut r = x;
        while let Some(&n) = p.get(&r) { if n == r { break; } r = n; }
        r
    }
    // a pointer stepped through memory (p = p + k) is a cursor: copied from
    // a structure pointer, it is still not that structure
    let stepped: HashSet<VarId> = f.blocks.iter().flat_map(|b| b.stmts.iter()).filter_map(|st| match st {
        Stmt::Assign(v, Expr::Bin(BinOp::Add | BinOp::Sub, x, _, _)) if **x == Expr::Var(*v) => Some(*v),
        _ => None,
    }).collect();
    for b in &f.blocks {
        for st in &b.stmts {
            if let Stmt::Assign(v, Expr::Var(u)) = st {
                if candidate(types.get(v)) && candidate(types.get(u)) && !stepped.contains(v) && !stepped.contains(u) {
                    let (a, c) = (find(&mut parent, *v), find(&mut parent, *u));
                    if a != c { parent.insert(a, c); }
                }
            }
        }
    }
    let mut acc: HashMap<VarId, Vec<(u64, u8)>> = HashMap::new();
    let note = |a: &Expr, w: u8, acc: &mut HashMap<VarId, Vec<(u64, u8)>>| {
        let (v, off) = match a {
            Expr::Var(v) => (*v, 0),
            Expr::Bin(BinOp::Add, b, c, _) => match (&**b, c.as_const()) { (Expr::Var(v), Some(c)) if c < 0x10000 => (*v, c), _ => return },
            _ => return,
        };
        if candidate(types.get(&v)) && w <= 16 { acc.entry(v).or_default().push((off, w)); }
    };
    for_each_expr(f, ast, |e| e.walk(&mut |x| if let Expr::Load(a, w) = x { note(a, *w, &mut acc) }));
    for b in &f.blocks { for st in &b.stmts { if let Stmt::Store(a, _, w) = st { note(a, *w, &mut acc) } } }
    let mut roots: HashMap<VarId, Vec<(u64, u8)>> = HashMap::new();
    let mut members: HashMap<VarId, Vec<VarId>> = HashMap::new();
    for (v, list) in acc {
        let r = find(&mut parent, v);
        roots.entry(r).or_default().extend(list);
        members.entry(r).or_default().push(v);
    }
    // copies without accesses of their own still get the type
    let keys: Vec<VarId> = parent.keys().copied().collect();
    for v in keys { let r = find(&mut parent, v); if roots.contains_key(&r) { let m = members.entry(r).or_default(); if !m.contains(&v) { m.push(v); } } }
    // a pointer advanced by arithmetic walks an array: no structure
    let mut cursor: HashSet<VarId> = HashSet::new();
    for b in &f.blocks {
        for st in &b.stmts {
            if let Stmt::Assign(v, Expr::Bin(BinOp::Add | BinOp::Sub, x, _, _)) = st {
                if let Expr::Var(u) = **x {
                    // p = p + k (through copies): a walk, not a field address
                    let (rv, ru) = (find(&mut parent, *v), find(&mut parent, u));
                    if candidate(types.get(v)) && (rv == ru || *v == u) { cursor.insert(rv); }
                }
            }
        }
    }
    let mut out: Vec<(Vec<VarId>, StructDef)> = Vec::new();
    let mut rs: Vec<VarId> = roots.keys().copied().filter(|r| !cursor.contains(r)).collect();
    rs.sort_unstable();
    for r in rs {
        let list = &roots[&r];
        let mut by_off: std::collections::BTreeMap<u64, HashMap<u8, usize>> = std::collections::BTreeMap::new();
        for &(o, w) in list { *by_off.entry(o).or_default().entry(w).or_default() += 1; }
        let mut fields: Vec<(u64, u8)> = Vec::new();
        let mut end = 0u64;
        for (o, ws) in by_off {
            let w = ws.iter().max_by_key(|(w, n)| (**n, **w)).map(|(w, _)| *w).unwrap();
            if o < end { continue; }
            fields.push((o, w));
            end = o + w as u64;
        }
        if fields.len() < 2 { continue; }
        let mut ms = members[&r].clone();
        ms.sort_unstable();
        // an array of its element type stays one
        if let Some(es) = ms.iter().find_map(|m| elem_size(types.get(m))) {
            if list.iter().all(|&(o, w)| w == es && o % es as u64 == 0) { continue; }
        }
        let label = names.get(&ms[0]).cloned().unwrap_or_else(|| format!("p{r}"));
        let name = format!("s_{prefix}_{label}");
        for &m in &ms { types.insert(m, CType::Ptr(Box::new(CType::Struct(name.clone())))); }
        out.push((ms, StructDef { name, fields: fields.into_iter().map(|(o, w)| (o, w, None)).collect() }));
    }
    // pointer fields: the type of the pointers loaded from or stored to them
    for (ms, d) in &mut out {
        let mut seen: HashMap<u64, Option<CType>> = HashMap::new();
        let mut poison: HashSet<u64> = HashSet::new();
        let mut vote = |a: &Expr, v: VarId| {
            let (m, off) = match a {
                Expr::Var(m) => (*m, 0),
                Expr::Bin(BinOp::Add, b, c, _) => match (&**b, c.as_const()) { (Expr::Var(m), Some(c)) => (*m, c), _ => return },
                _ => return,
            };
            if !ms.contains(&m) { return; }
            // a float or vector through the field: it stays an integer
            if matches!(types.get(&v), Some(CType::Float(_) | CType::Vec(_))) { poison.insert(off); }
            let t = types.get(&v).filter(|t| t.is_ptr()).cloned();
            // a pointer read wins over integer reads; two pointer types meet in void *
            match (seen.get(&off).cloned(), t) {
                (None, t) => { seen.insert(off, t); }
                (Some(None), Some(t)) => { seen.insert(off, Some(t)); }
                (Some(Some(old)), Some(t)) if old != t => { seen.insert(off, Some(CType::Ptr(Box::new(CType::Void)))); }
                _ => {}
            }
        };
        for b in &f.blocks {
            for st in &b.stmts {
                match st {
                    Stmt::Assign(v, Expr::Load(a, lw)) if *lw == pw() => vote(a, *v),
                    Stmt::Store(a, Expr::Var(v), sw) if *sw == pw() => vote(a, *v),
                    _ => {}
                }
            }
        }
        for fd in &mut d.fields {
            if fd.1 == pw() && !poison.contains(&fd.0) { fd.2 = seen.get(&fd.0).cloned().flatten(); }
        }
        // float fields: every access reads or writes a float (zero stores
        // aside); one integer access keeps the integer type
        let at = |a: &Expr| -> Option<u64> {
            match a {
                Expr::Var(m) if ms.contains(m) => Some(0),
                Expr::Bin(BinOp::Add, b, c, _) => match (&**b, c.as_const()) { (Expr::Var(m), Some(c)) if ms.contains(m) => Some(c), _ => None },
                _ => None,
            }
        };
        let fl = float_votes(f, ast, &|v| matches!(types.get(&v), Some(CType::Float(_))), &at);
        let sv = sign_votes(f, ast, &|e| if let Expr::Load(a, _) = e { at(a) } else { None });
        for fd in &mut d.fields {
            if matches!(fd.1, 4 | 8) && fd.2.is_none() {
                if let Some(&(nf, ni)) = fl.get(&fd.0) { if nf > 0 && ni == 0 { fd.2 = Some(CType::Float(fd.1)); } }
            }
            // read signed more than unsigned: a signed field
            if fd.2.is_none() && matches!(fd.1, 1 | 2 | 4 | 8) && sv.get(&fd.0).copied().unwrap_or(0) > 0 { fd.2 = Some(CType::Int(fd.1, true)); }
        }
    }
    out.into_iter().map(|(_, d)| d).collect()
}

/// Types of stack objects kept in memory (unoptimized code keeps every local
/// there): a pointer when its value is stored from a pointer or used as an
/// address, a float when every access is a float one.
fn slot_types(f: &Func, ast: &[Ast], types: &HashMap<VarId, CType>, slots: &BTreeMap<i64, u8>) -> (HashMap<i64, CType>, Vec<StructDef>) {
    let slot = |e: &Expr| -> Option<i64> { if let Expr::Load(x, lw) = e { if let (Expr::StackAddr(o), true) = (&**x, *lw == pw()) { return Some(*o); } } None };
    // values stored from typed pointers
    let mut from: HashMap<i64, Option<CType>> = HashMap::new();
    for b in &f.blocks {
        for st in &b.stmts {
            if let Stmt::Store(Expr::StackAddr(o), v, sw) = st {
                if *sw != pw() { continue; }
                let t = match v { Expr::Var(u) => types.get(u).filter(|t| t.is_ptr()).cloned(), _ => None };
                match from.get(o) {
                    None => { from.insert(*o, t); }
                    Some(old) if *old != t => { from.insert(*o, None); }
                    _ => {}
                }
            }
        }
    }
    // the object's value used as an address: access widths and offsets
    let mut width: HashMap<i64, u8> = HashMap::new();
    let mut whole: HashMap<i64, bool> = HashMap::new();
    // constant-offset accesses, for a structure
    let mut fields: HashMap<i64, Vec<(u64, u8)>> = HashMap::new();
    let mut other: HashSet<i64> = HashSet::new();
    let mut access = |a: &Expr, w: u8, width: &mut HashMap<i64, u8>, whole: &mut HashMap<i64, bool>| {
        let (base, off) = match a { Expr::Bin(BinOp::Add, b, k, _) => (&**b, Some(&**k)), _ => (a, None) };
        let Some(o) = slot(base) else { return };
        match off.map(|k| k.as_const()) {
            None => fields.entry(o).or_default().push((0, w)),
            Some(Some(c)) if c < 0x10000 && w <= 16 => fields.entry(o).or_default().push((c, w)),
            _ => { other.insert(o); }
        }
        let e = width.entry(o).or_insert(w);
        if *e != w { *e = 0; }
        let ok = match off { None => true, Some(Expr::Const(c, cw)) => sext(*c, *cw).unsigned_abs() % w as u64 == 0, Some(Expr::Bin(BinOp::Mul, _, k, _)) => k.as_const().is_some_and(|k| k % w as u64 == 0), _ => false };
        *whole.entry(o).or_insert(true) &= ok;
    };
    for_each_expr(f, ast, |e| e.walk(&mut |x| if let Expr::Load(a, w) = x { access(a, *w, &mut width, &mut whole) }));
    for b in &f.blocks { for st in &b.stmts { if let Stmt::Store(a, _, w) = st { access(a, *w, &mut width, &mut whole) } } }
    let floaty = |v: VarId| matches!(types.get(&v), Some(CType::Float(_)));
    let at = |a: &Expr| -> Option<i64> { if let Expr::StackAddr(o) = a { Some(*o) } else { None } };
    let fl = float_votes(f, ast, &floaty, &at);
    let sv = sign_votes(f, ast, &|e| if let Expr::Load(x, _) = e { at(x) } else { None });
    let mut out = HashMap::new();
    let mut defs = Vec::new();
    for (&o, &w) in slots {
        if w == pw() {
            if let Some(Some(t)) = from.get(&o) { out.insert(o, t.clone()); continue; }
            if let Some(&aw) = width.get(&o) {
                let uniform = matches!(aw, 2 | 4 | 8) && whole.get(&o).copied().unwrap_or(false);
                // mixed widths at constant offsets only: a structure
                if !uniform && !other.contains(&o) {
                    let mut by_off: BTreeMap<u64, HashMap<u8, usize>> = BTreeMap::new();
                    for &(c, fw) in &fields[&o] { *by_off.entry(c).or_default().entry(fw).or_default() += 1; }
                    let mut fs: Vec<(u64, u8, Option<CType>)> = Vec::new();
                    let mut end = 0u64;
                    for (c, ws) in by_off {
                        let fw = ws.iter().max_by_key(|(fw, n)| (**n, **fw)).map(|(fw, _)| *fw).unwrap();
                        if c < end { continue; }
                        fs.push((c, fw, None));
                        end = c + fw as u64;
                    }
                    if fs.len() >= 2 {
                        let name = format!("s_{:x}_{}", f.entry_va, stack_name(o));
                        out.insert(o, CType::Ptr(Box::new(CType::Struct(name.clone()))));
                        defs.push(StructDef { name, fields: fs });
                        continue;
                    }
                }
                let el = if uniform { CType::Int(aw, false) } else { CType::Int(1, false) };
                out.insert(o, CType::Ptr(Box::new(el)));
                continue;
            }
        }
        if matches!(w, 4 | 8) {
            if let Some(&(nf, ni)) = fl.get(&o) { if nf > 0 && ni == 0 { out.insert(o, CType::Float(w)); continue; } }
        }
        // read signed more than unsigned: a signed integer
        if matches!(w, 1 | 2 | 4 | 8) && sv.get(&o).copied().unwrap_or(0) > 0 { out.insert(o, CType::Int(w, true)); }
    }
    (out, defs)
}

pub fn struct_lines(s: &StructDef) -> Vec<String> {
    let mut out = vec![format!("struct __attribute__((packed)) {} {{", s.name)];
    let mut at = 0u64;
    for (o, w, t) in &s.fields {
        let (o, w) = (*o, *w);
        if o > at { out.push(format!("    uint8_t gap_{at:x}[{}];", o - at)); }
        let ty = if let Some(t) = t { t.clone() } else if w > 8 { CType::Vec(w) } else { CType::Int(w, false) };
        out.push(format!("    {};", ty.decl(&format!("f_{o:x}"))));
        at = o + w as u64;
    }
    out.push("};".into());
    out
}

fn infer_types(prog: &Program, f: &Func, proto: &Proto, params: &HashMap<VarId, usize>, ast: &[Ast]) -> Typing {
    let mut types: HashMap<VarId, CType> = HashMap::new();
    for (&v, &i) in params {
        if let Some(p) = proto.params.get(i) {
            if proto.known || p.is_float() { types.insert(v, CType::from_p(*p)); }
        }
    }
    let mut bases: HashMap<VarId, u8> = HashMap::new();
    // (x86-16: `v + 0x9bd0`, an offset of DGROUP the code indexes, too)
    let global = |k: u64| prog.abi.is16() && prog.addr_like(f, k) && prog.data_section(k).is_some();
    for_each_expr(f, ast, |e| address_bases(e, &mut bases, &global));
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Store(a, _, w) = s {
                let base = match a { Expr::Var(_) => Some(a), Expr::Bin(op @ (BinOp::Add | BinOp::Sub), _, k, _) if k.as_const().is_some_and(|k| global(if *op == BinOp::Sub { k.wrapping_neg() & 0xffff } else { k })) => None, Expr::Bin(BinOp::Add | BinOp::Sub, b, _, _) => Some(&**b), _ => None };
                if let Some(Expr::Var(v)) = base { let e = bases.entry(*v).or_insert(*w); if *e != *w { *e = 0; } }
            }
        }
    }
    // known callee parameter and result types
    let hint = |types: &mut HashMap<VarId, CType>, v: VarId, t: CType| {
        if matches!(t, CType::Void) { return; }
        let cur = types.get(&v);
        if cur.is_none() || matches!(cur, Some(CType::Ptr(x)) if **x == CType::Void) && t.is_ptr() { types.insert(v, t); }
    };
    for _ in 0..3 {
        for b in &f.blocks {
            for s in &b.stmts {
                match s {
                    Stmt::Call(c) => {
                        // argument types the call settled (prototype, printf format)
                        for (i, a) in c.args.iter().enumerate() {
                            let a = match a { Expr::Trunc(x, _) => &**x, x => x };
                            if let (Expr::Var(v), Some(t)) = (a, c.arg_types.get(i)) {
                                if matches!(t, PType::Ptr(true) | PType::Strs) && f.vars[*v as usize].w == pw() { hint(&mut types, *v, CType::from_p(*t)); }
                            }
                        }
                        let proto = c.callee.and_then(|t| prog.name(t)).and_then(|n| prog.table.get(&n).cloned());
                        if let Some(p) = proto {
                            for (i, a) in c.args.iter().enumerate() {
                                let a = match a { Expr::Trunc(x, _) => &**x, x => x };
                                if let (Expr::Var(v), Some(t)) = (a, p.params.get(i)) {
                                    if matches!(t, PType::Ptr(_) | PType::Strs) && f.vars[*v as usize].w == pw() { hint(&mut types, *v, CType::from_p(*t)); }
                                }
                            }
                            if let (Some(r), true) = (c.ret, matches!(p.ret, PType::Ptr(_) | PType::Strs | PType::Int(..))) {
                                if f.vars[r as usize].w == p.ret.width() { hint(&mut types, r, CType::from_p(p.ret)); }
                            }
                        }
                    }
                    Stmt::Assign(v, e) => {
                        let t = match e {
                            // an address: large enough not to be a count, or seen
                            // as rip-relative (a PIE maps its headers at 0)
                            Expr::Const(c, cw) if *cw == pw() && prog.addr_like(f, *c) && prog.data_section(*c).is_some_and(|s| !s.executable) => {
                                if super::abi::w_string(&prog.img, *c, 1024).is_some() { Some(CType::Ptr(Box::new(CType::Int(2, false)))) }
                                else { super::abi::c_string(&prog.img, prog.data_va(*c), 1024).filter(|s| !s.is_empty()).map(|_| CType::Ptr(Box::new(CType::Int(1, true)))) }
                            }
                            Expr::Var(u) => types.get(u).cloned(),
                            Expr::Load(a, lw) if *lw == pw() => {
                                // element of a typed pointer
                                let base = match &**a { Expr::Var(_) => Some(&**a), Expr::Bin(BinOp::Add, b, _, _) => Some(&**b), _ => None };
                                match base { Some(Expr::Var(p)) => match types.get(p) { Some(CType::Ptr(el)) if el.is_ptr() => Some((**el).clone()), _ => None }, _ => None }
                            }
                            Expr::Select(_, x, y, sw) if *sw == pw() => {
                                let tx = match &**x { Expr::Var(u) => types.get(u).cloned(), Expr::Const(c, cw) if *cw == pw() && prog.addr_like(f, *c) && prog.data_section(*c).is_some() => Some(CType::Ptr(Box::new(CType::Int(1, true)))), _ => None };
                                let ty = match &**y { Expr::Var(u) => types.get(u).cloned(), Expr::Const(c, cw) if *cw == pw() && prog.addr_like(f, *c) && prog.data_section(*c).is_some() => Some(CType::Ptr(Box::new(CType::Int(1, true)))), _ => None };
                                tx.or(ty)
                            }
                            _ => None,
                        };
                        if let Some(t) = t { if f.vars[*v as usize].w == pw() || !t.is_ptr() { hint(&mut types, *v, t); } }
                        // v = *p with v a pointer: p points to pointers
                        if let Some(a) = match e { Expr::Load(a, lw) if *lw == pw() => Some(a), _ => None } {
                            if let (Expr::Var(p), Some(t @ CType::Ptr(_))) = (&**a, types.get(v).cloned()) {
                                let weak = matches!(types.get(p), None | Some(CType::Ptr(_)) if !matches!(types.get(p), Some(CType::Ptr(x)) if x.is_ptr()));
                                if weak && f.vars[*p as usize].w == pw() { types.insert(*p, CType::Ptr(Box::new(t))); }
                            }
                        }
                        // a copy shares its source's pointer type
                        if let Expr::Var(u) = e { if let Some(t) = types.get(v).cloned() { if !types.contains_key(u) && t.is_ptr() { types.insert(*u, t); } } }
                    }
                    _ => {}
                }
            }
        }
    }
    // element types: one access width, every offset added to the base a
    // whole number of elements (else bytes); float elements when every
    // access is a float one
    let mut steps: HashMap<VarId, bool> = HashMap::new();
    let granule = |e: &Expr| -> Option<u64> {
        match e {
            Expr::Const(c, w) => Some(sext(*c, *w).unsigned_abs()),
            Expr::Bin(BinOp::Mul, _, k, _) => k.as_const(),
            Expr::Bin(BinOp::Shl, _, k, _) => k.as_const().filter(|&n| n < 8).map(|n| 1 << n),
            _ => None,
        }
    };
    for_each_expr(f, ast, |e| e.walk(&mut |x| {
        if let Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) = x {
            let pairs: &[(&Expr, &Expr)] = if *op == BinOp::Add { &[(a, b), (b, a)] } else { &[(a, b)] };
            for (p, k) in pairs {
                if let Expr::Var(v) = p {
                    if let Some(&w) = bases.get(v) {
                        let ok = w > 1 && granule(k).is_some_and(|g| g % w as u64 == 0);
                        let e = steps.entry(*v).or_insert(true);
                        *e &= ok;
                    }
                }
            }
        }
    }));
    let floaty = |v: VarId| { let i = &f.vars[v as usize]; i.float || matches!(i.loc, Loc::Xmm(_)) && i.w <= 8 };
    let base_of = |a: &Expr| -> Option<VarId> {
        match a { Expr::Var(v) => Some(*v), Expr::Bin(BinOp::Add | BinOp::Sub, b, _, _) => if let Expr::Var(v) = **b { Some(v) } else { None }, _ => None }
    };
    let fl = float_votes(f, ast, &floaty, &base_of);
    for (v, w) in bases {
        if f.vars[v as usize].w == pw() && !types.contains_key(&v) && !f.vars[v as usize].float {
            let el = if matches!(w, 2 | 4 | 8) && steps.get(&v).copied().unwrap_or(true) {
                match fl.get(&v) {
                    Some(&(nf, ni)) if nf > 0 && ni == 0 && w >= 4 => CType::Float(w),
                    _ => CType::Int(w, false),
                }
            } else { CType::Int(1, false) };
            types.insert(v, CType::Ptr(Box::new(el)));
        }
    }
    // xmm values used as scalar floats are doubles/floats, not vectors
    let mut fuse: HashMap<VarId, u8> = HashMap::new();
    for_each_expr(f, ast, |e| e.walk(&mut |x| {
        let (ops, w): (Vec<&Expr>, u8) = match x {
            Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax, a, b, w) => (vec![a, b], *w),
            Expr::Cmp(cc, a, b, w) if cc.is_float() => (vec![a, b], *w),
            Expr::Un(UnOp::FToSI | UnOp::FSqrt | UnOp::FAbs | UnOp::FNeg | UnOp::FToBits, a, w) => (vec![a], *w),
            Expr::Flags(FlagOp::FCmp, a, b, _, w) => (vec![a, b], *w),
            _ => return,
        };
        for o in ops { if let Expr::Var(v) = o { fuse.entry(*v).or_insert(w); } }
    }));
    if proto.ret.is_float() {
        fn rets(list: &[Ast], out: &mut Vec<VarId>) {
            for a in list {
                match a {
                    Ast::Return(Some(Expr::Var(v))) => out.push(*v),
                    Ast::If(_, x, y) => { rets(x, out); rets(y, out); }
                    Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => rets(b, out),
                    Ast::Switch(_, c) => for k in c { rets(&k.1, out) },
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        rets(ast, &mut out);
        for v in out { fuse.entry(v).or_insert(proto.ret.width()); }
    }
    // float arguments passed in xmm registers
    for b in &f.blocks {
        for st in &b.stmts {
            if let Stmt::Call(c) = st {
                for (a, l) in c.args.iter().zip(&c.arg_locs) {
                    if let (Expr::Var(v), ArgLoc::Xmm(_)) = (a, l) { fuse.entry(*v).or_insert(8); }
                }
            }
        }
    }
    for (v, w) in &fuse {
        let i = &f.vars[*v as usize];
        if matches!(i.loc, Loc::Xmm(_)) && !types.contains_key(v) { types.insert(*v, CType::Float(if *w == 4 { 4 } else { 8 })); }
    }
    // 128-bit values computed by integer arithmetic (division dividends)
    let int128: HashSet<VarId> = f.blocks.iter().flat_map(|b| b.stmts.iter()).filter_map(|s| match s {
        Stmt::Assign(v, Expr::Bin(op, _, _, 16)) if !matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv) => Some(*v),
        Stmt::Assign(v, Expr::Ext(_, _, _, 16)) => Some(*v),
        _ => None,
    }).collect();
    // a variable only ever set from float expressions holds a float
    let mut fdefs: HashMap<VarId, (usize, usize)> = HashMap::new();
    for b in &f.blocks {
        for st in &b.stmts {
            if let Stmt::Assign(v, e) = st {
                let fl = matches!(e, Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax, ..)
                    | Expr::Un(UnOp::SIToF | UnOp::UIToF | UnOp::FConv | UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::BitsToF, ..));
                let c = fdefs.entry(*v).or_default();
                if fl { c.0 += 1 } else { c.1 += 1 }
            }
        }
    }
    for (v, (nf, no)) in &fdefs {
        let w = f.vars[*v as usize].w;
        if *nf > 0 && *no == 0 && matches!(w, 4 | 8) && !types.contains_key(v) { types.insert(*v, CType::Float(w)); }
    }
    // integer signedness by vote of comparisons and shifts
    let votes = sign_votes(f, ast, &|e| if let Expr::Var(v) = e { Some(*v) } else { None });
    for (i, info) in f.vars.iter().enumerate() {
        let v = i as VarId;
        if types.contains_key(&v) { continue; }
        let t = if info.w > 8 && matches!(info.loc, Loc::Xmm(_)) { CType::Vec(info.w) }
            else if info.float && matches!(info.w, 4 | 8) { CType::Float(info.w) }
            else if info.w > 8 && int128.contains(&v) { CType::Int(16, false) }
            else if info.w > 8 { CType::Vec(info.w) }
            else { CType::Int(info.w.max(1), votes.get(&v).copied().unwrap_or(0) >= 0) };
        types.insert(v, t);
    }
    Typing { types }
}

/// Short strings compilers store as integers (`mov qword [x], 'register'`):
/// the text, for a comment.
fn ascii_comment(s: &Stmt) -> Option<String> {
    let (v, w) = match s {
        Stmt::Store(_, Expr::Const(v, _), w) => (*v, *w),
        Stmt::Assign(_, Expr::Const(v, w)) => (*v, *w),
        _ => return None,
    };
    if w < 4 || w > 8 { return None; }
    let bytes: Vec<u8> = (0..w).map(|i| (v >> (8 * i as u32)) as u8).collect();
    let text: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
    if text.len() < 4 || bytes[text.len()..].iter().any(|&b| b != 0) { return None; }
    text.iter().all(|&b| b.is_ascii_graphic() || b == b' ').then(|| format!("\"{}\"", String::from_utf8_lossy(&text)))
}

/// (reads `r`, reads memory or a folded call, `r` would be evaluated after
/// or unsequenced with such a read)
fn seq_check(e: &Expr, r: VarId, inl: &HashMap<VarId, (String, u8, bool)>) -> (bool, bool, bool) {
    match e {
        Expr::Var(v) if *v == r => (true, false, false),
        // a folded call or memory read is a side effect; a folded pure value is not
        Expr::Var(v) => (false, inl.get(v).is_some_and(|x| x.2), false),
        Expr::Load(a, _) => { let (f, _, c) = seq_check(a, r, inl); (f, true, c) }
        // left operand fully evaluated first
        Expr::LAnd(a, b) | Expr::LOr(a, b) => {
            let (fa, la, ca) = seq_check(a, r, inl);
            let (fb, lb, cb) = seq_check(b, r, inl);
            (fa || fb, la || lb, ca || cb || (fb && la))
        }
        Expr::Select(c, a, b, _) => {
            let (fc, lc, cc) = seq_check(c, r, inl);
            let (fa, la, ca) = seq_check(a, r, inl);
            let (fb, lb, cb) = seq_check(b, r, inl);
            (fc || fa || fb, lc || la || lb, cc || ca || cb || ((fa || fb) && lc))
        }
        _ => {
            let mut kids: Vec<(bool, bool, bool)> = Vec::new();
            let mut tmp = e.clone();
            for k in tmp.children_mut() { kids.push(seq_check(k, r, inl)); }
            let found = kids.iter().any(|k| k.0);
            let load = kids.iter().any(|k| k.1);
            let conflict = kids.iter().any(|k| k.2)
                || kids.iter().enumerate().any(|(i, k)| k.0 && kids.iter().enumerate().any(|(j, q)| j != i && q.1));
            (found, load, conflict)
        }
    }
}

struct Emitter<'a> {
    p: Printer<'a>,
    /// The function's return type.
    ret: CType,
    f: &'a Func,
    out: String,
    stats: Stats,
    /// Uses after a definition in the same block, per (variable, block).
    local: HashMap<(VarId, BlockId), usize>,
    /// Uses not preceded by a definition in their block.
    nonlocal: HashMap<VarId, usize>,
    /// Statements printed in a `for` header instead of in place.
    skip: HashSet<(BlockId, usize)>,
    /// The `for` steps among them: printed before the body runs, so a value
    /// they read cannot be folded into them.
    steps: HashSet<(BlockId, usize)>,
}

fn count_uses(f: &Func) -> (HashMap<(VarId, BlockId), usize>, HashMap<VarId, usize>) {
    let mut local: HashMap<(VarId, BlockId), usize> = HashMap::new();
    let mut nonlocal: HashMap<VarId, usize> = HashMap::new();
    let mut tmp = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut defined: HashSet<VarId> = HashSet::new();
        let mut note = |v: VarId, defined: &HashSet<VarId>| {
            if defined.contains(&v) { *local.entry((v, bi)).or_default() += 1; } else { *nonlocal.entry(v).or_default() += 1; }
        };
        for s in &b.stmts {
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            for &v in &tmp { note(v, &defined); }
            for d in s.def() { defined.insert(d); }
        }
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        for &v in &tmp { note(v, &defined); }
    }
    (local, nonlocal)
}

impl<'a> Emitter<'a> {
    fn line(&mut self, depth: usize, s: &str) {
        static LINES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *LINES.get_or_init(|| std::env::var_os("REA_DEC_LINES").is_some()) { eprintln!("{s}"); }
        for _ in 0..depth { self.out.push_str("    "); }
        self.out.push_str(s);
        self.out.push('\n');
        self.stats.lines += 1;
    }

    /// `L_<address>`; a block copied from another (tail duplication) shares
    /// its address, so the copies add their index.
    fn label(&self, b: BlockId) -> String {
        let a = self.f.blocks[b].addr;
        if self.f.blocks.iter().enumerate().any(|(i, x)| i != b && x.addr == a) { format!("L_{a:x}_{b}") } else { format!("L_{a:x}") }
    }

    /// Print a call result (or a pure single-use value) inside the statement
    /// that reads it, when the move crosses only pure assignments it does not
    /// depend on and no memory read becomes unsequenced with it.
    fn try_inline(&self, b: BlockId, k: usize, follow: &[&Expr]) -> bool {
        let stmts = &self.f.blocks[b].stmts;
        let s = &stmts[k];
        let (v, is_call) = match s {
            Stmt::Call(c) => {
                // the rdx result is read right after the call
                if c.ret2.is_some_and(|r2| self.local.get(&(r2, b)).copied().unwrap_or(0) + self.nonlocal.get(&r2).copied().unwrap_or(0) > 0) { return false; }
                match c.ret.or(c.fret) { Some(r) => (r, true), None => return false }
            }
            Stmt::Assign(v, e) if !e.has_load() && !matches!(e, Expr::Undef(_)) => (*v, false),
            _ => return false,
        };
        if self.local.get(&(v, b)).copied().unwrap_or(0) != 1 || self.nonlocal.get(&v).copied().unwrap_or(0) != 0 { return false; }
        let mut reads = Vec::new();
        for e in s.exprs() { e.vars(&mut reads); }
        let mut j = k + 1;
        loop {
            if j < stmts.len() && self.steps.contains(&(b, j)) && stmts[j].exprs().iter().any(|e| { let mut vs = Vec::new(); e.vars(&mut vs); vs.contains(&v) }) { return false; }
            let exprs: Vec<&Expr> = if j < stmts.len() { stmts[j].exprs() } else { follow.to_vec() };
            let inl = self.p.inline.borrow();
            let parts: Vec<(bool, bool, bool)> = exprs.iter().map(|e| seq_check(e, v, &inl)).collect();
            drop(inl);
            if parts.iter().any(|p| p.0) {
                if is_call {
                    let conflict = parts.iter().any(|p| p.2)
                        || parts.iter().enumerate().any(|(i, p)| p.0 && parts.iter().enumerate().any(|(x, q)| x != i && q.1));
                    if conflict { return false; }
                }
                break;
            }
            if j >= stmts.len() { return false; }
            match &stmts[j] {
                Stmt::Assign(d, e2) if !e2.has_load() && !reads.contains(d) && *d != v => {
                    let mut vs = Vec::new();
                    e2.vars(&mut vs);
                    if vs.iter().any(|x| self.p.inline.borrow().get(x).is_some_and(|i| i.2)) { return false; }
                }
                _ => return false,
            }
            j += 1;
        }
        let text = match s {
            // the call's declared result is an integer: cast to the variable's type
            Stmt::Call(c) => match (self.p.var_type)(v) {
                Some(t @ (CType::Ptr(_) | CType::Float(_))) => (format!("(({}){})", t.name(), self.p.call(c)), P_PRIMARY),
                _ => (self.p.call(c), P_PRIMARY),
            },
            // a pointer to elements wider than a byte keeps its type where
            // the expression's printed type may differ (byte arithmetic)
            Stmt::Assign(_, e) => match (self.p.var_type)(v) {
                Some(t @ CType::Ptr(_)) if !t.elem().is_some_and(|el| matches!(el, CType::Int(1, _) | CType::Void)) && !self.p.ptr_exact(e, &t) =>
                    (format!("(({}){})", t.name(), self.p.wrap(e, P_UNARY)), P_PRIMARY),
                // a byte pointer computed as an integer keeps its pointer type
                Some(t @ CType::Ptr(_)) if !self.p.is_ptr(e) =>
                    (format!("(({}){})", t.name(), self.p.wrap(e, P_UNARY)), P_PRIMARY),
                _ => self.p.expr(e),
            },
            _ => unreachable!(),
        };
        let effect = match s { Stmt::Assign(_, e) => e.has_load(), _ => true };
        self.p.inline.borrow_mut().insert(v, (text.0, text.1, effect));
        true
    }

    fn stmts(&mut self, b: BlockId, depth: usize, follow: &[&Expr]) {
        let n = self.f.blocks[b].stmts.len();
        for k in 0..n {
            if self.skip.contains(&(b, k)) { continue; }
            if self.try_inline(b, k, follow) { continue; }
            let s = &self.f.blocks[b].stmts[k];
            // printed as a statement: this variable is no longer folded anywhere
            // (a duplicated block may have folded it in another copy)
            for d in s.def() { self.p.inline.borrow_mut().remove(&d); }
            // an undefined value is an uninitialized variable: nothing to write
            if matches!(s, Stmt::Assign(_, Expr::Undef(_))) { continue; }
            let unused = |r: VarId| self.local.get(&(r, b)).copied().unwrap_or(0) == 0 && self.nonlocal.get(&r).copied().unwrap_or(0) == 0;
            let line = match s {
                // an unused call result is not assigned
                Stmt::Call(c) if c.ret.or(c.fret).is_none_or(unused) => format!("{};", self.p.call(c)),
                Stmt::Asm { .. } => { self.stats.asm += 1; self.p.stmt(s) }
                _ => self.p.stmt(s),
            };
            let line = match ascii_comment(s) { Some(t) => format!("{line} // {t}"), None => line };
            let r2 = match s { Stmt::Call(c) => c.ret2.filter(|r| !unused(*r)), _ => None };
            self.line(depth, &line);
            {
                if let Some(r2) = r2 {
                    self.p.named.borrow_mut().insert(r2);
                    let n = (self.p.var_name)(r2);
                    self.line(depth, &format!("{n} = __rdx; // second result (rdx)"));
                }
            }
        }
    }

    fn block(&mut self, list: &[Ast], depth: usize) {
        let mut i = 0;
        while i < list.len() {
            let a = &list[i];
            match a {
                Ast::Stmts(b) => {
                    // the statement that reads this block's last call
                    let follow: Vec<&Expr> = match list.get(i + 1) {
                        Some(Ast::If(c, ..)) => vec![c],
                        Some(Ast::Switch(e, _)) => vec![e],
                        Some(Ast::Return(Some(e))) => vec![e],
                        _ => vec![],
                    };
                    self.stmts(*b, depth, &follow);
                }
                Ast::Label(b) => { let l = self.label(*b); self.line(depth.saturating_sub(1), &format!("{l}:;")); }
                Ast::Goto(b) => { self.stats.gotos += 1; let l = self.label(*b); self.line(depth, &format!("goto {l};")); }
                Ast::Break => self.line(depth, "break;"),
                Ast::Continue => self.line(depth, "continue;"),
                Ast::Return(None) => self.line(depth, "return;"),
                Ast::Return(Some(e)) => {
                    let s = self.p.conv(e, &self.ret).unwrap_or_else(|| self.p.expr_a(e).0);
                    self.line(depth, &format!("return {s};"));
                }
                Ast::IndirectGoto(e) => {
                    // a jump into another function's code (a landing pad resuming it)
                    if let Expr::Const(t, _) = e {
                        let whose = self.p.prog.owner(*t).map(|o| format!(" // into {} at {t:#x}", self.p.prog.ident(o))).unwrap_or_default();
                        self.line(depth, &format!("goto *(void *){t:#x};{whose}"));
                    } else {
                        let s = self.p.expr(e).0;
                        self.line(depth, &format!("goto *{s};"));
                    }
                }
                Ast::NoReturn => {}
                Ast::Exit(b) | Ast::Back(b) => { self.stats.gotos += 1; let l = self.label(*b); self.line(depth, &format!("goto {l};")); }
                Ast::If(..) => self.if_chain(a, depth, false),
                Ast::While(c, body) => {
                    self.stats.loops += 1;
                    let head = match c { Some(c) => format!("while ({})", self.p.cond(c).0), None => "while (1)".into() };
                    self.line(depth, &format!("{head} {{"));
                    self.block(body, depth + 1);
                    self.line(depth, "}");
                }
                Ast::For(init, c, step, body) => {
                    self.stats.loops += 1;
                    let piece = |em: &Self, at: &(BlockId, usize)| em.p.stmt(&em.f.blocks[at.0].stmts[at.1]).trim_end_matches(';').to_string();
                    let (i, cs, st) = (piece(self, init), self.p.cond(c).0, piece(self, step));
                    self.line(depth, &format!("for ({i}; {cs}; {st}) {{"));
                    self.block(body, depth + 1);
                    self.line(depth, "}");
                }
                Ast::ForNext(init, c, (y, x), body) => {
                    self.stats.loops += 1;
                    let st = &self.f.blocks[init.0].stmts[init.1];
                    let i = self.p.stmt(st).trim_end_matches(';').to_string();
                    let cs = self.p.cond(c).0;
                    let mut next = st.clone();
                    for e in next.exprs_mut() { e.subst(&mut |v| (v == *y).then(|| Expr::Var(*x))); }
                    let n = self.p.stmt(&next).trim_end_matches(';').to_string();
                    self.line(depth, &format!("for ({i}; {cs}; {n}) {{"));
                    self.block(body, depth + 1);
                    self.line(depth, "}");
                }
                Ast::DoWhile(body, c) => {
                    self.stats.loops += 1;
                    self.line(depth, "do {");
                    self.block(body, depth + 1);
                    let cs = self.p.cond(c).0;
                    self.line(depth, &format!("}} while ({cs});"));
                }
                Ast::Switch(e, cases) => {
                    let s = if self.p.is_ptr(e) { format!("(int64_t){}", self.p.wrap(e, P_UNARY)) } else { self.p.expr_i(e).0 };
                    self.line(depth, &format!("switch ({s}) {{"));
                    // default last
                    let mut order: Vec<&(Vec<u64>, Vec<Ast>)> = cases.iter().filter(|c| !c.0.is_empty()).collect();
                    order.extend(cases.iter().filter(|c| c.0.is_empty()));
                    let hex = cases.iter().flat_map(|c| c.0.iter()).any(|v| *v > 9);
                    for (vals, body) in order {
                        if vals.is_empty() { self.line(depth, "default:"); }
                        for chunk in vals.chunks(6) {
                            let l = chunk.iter().map(|v| if hex { format!("case {v:#x}:") } else { format!("case {v}:") }).collect::<Vec<_>>().join(" ");
                            self.line(depth, &l);
                        }
                        self.block(body, depth + 1);
                        if !super::structure::ends_in_jump(body) { self.line(depth + 1, "break;"); }
                    }
                    self.line(depth, "}");
                }
            }
            i += 1;
        }
    }

    fn if_chain(&mut self, a: &Ast, depth: usize, is_else: bool) {
        let Ast::If(c, x, y) = a else { return };
        self.stats.ifs += 1;
        let cs = self.p.cond(c).0;
        if is_else { self.out.truncate(self.out.trim_end_matches('\n').len()); self.out.push_str(&format!(" else if ({cs}) {{\n")); }
        else { self.line(depth, &format!("if ({cs}) {{")); }
        self.block(x, depth + 1);
        if y.is_empty() { self.line(depth, "}"); return; }
        if let [inner @ Ast::If(..)] = y.as_slice() {
            self.line(depth, "}");
            self.if_chain(inner, depth, true);
            return;
        }
        // a block whose statements all fold into the next test: `else if`
        if let [Ast::Stmts(b), inner @ Ast::If(ic, ..)] = y.as_slice() {
            let saved = std::mem::take(&mut self.out);
            self.stmts(*b, depth + 1, &[ic]);
            let printed = std::mem::replace(&mut self.out, saved);
            if printed.trim().is_empty() {
                self.line(depth, "}");
                self.if_chain(inner, depth, true);
            } else {
                self.line(depth, "} else {");
                self.out.push_str(&printed);
                self.block(&y[1..], depth + 1);
                self.line(depth, "}");
            }
            return;
        }
        self.line(depth, "} else {");
        self.block(y, depth + 1);
        self.line(depth, "}");
    }
}

/// Parameters: entry values of the argument locations -> parameter index.
/// Any other entry value is an uninitialized variable in the C.
pub fn param_vars(abi: super::lift::Abi, f: &Func, proto: &Proto) -> HashMap<VarId, usize> {
    let mut params: HashMap<VarId, usize> = HashMap::new();
    for (i, info) in f.vars.iter().enumerate() {
        if info.version != 0 { continue; }
        let pos = match info.loc {
            // (x86: only the prototype's leading register parameters)
            Loc::Gpr(r) => abi.int_args().iter().position(|&x| x == r).filter(|&p| !abi.stack_args() || p < proto.regs as usize),
            Loc::Xmm(x) if x < abi.float_args() => Some(if abi.shared_slots() { x as usize } else {
                // System V: floats follow the integer parameters
                let ni = proto.params.iter().filter(|p| !p.is_float()).count();
                ni + proto.params.iter().filter(|p| p.is_float()).take(x as usize).count()
            }),
            Loc::Slot(o) if o >= abi.in_stack_base() && (o - abi.in_stack_base()) % abi.ptr() as i64 == 0 =>
                Some(match abi { super::lift::Abi::Win64 => 4, super::lift::Abi::SysV => 6, super::lift::Abi::X86 | super::lift::Abi::X16 { .. } => proto.regs as usize } + ((o - abi.in_stack_base()) / abi.ptr() as i64) as usize),
            _ => None,
        };
        // Win64 numbers rcx and xmm0 alike: keep the location matching the type
        let fits = |p: usize| proto.params.get(p).is_some_and(|t| t.is_float() == matches!(info.loc, Loc::Xmm(_)) || !matches!(info.loc, Loc::Gpr(_) | Loc::Xmm(_)));
        if let Some(p) = pos { if p < proto.params.len() && fits(p) { params.insert(i as VarId, p); } }
    }
    params
}

pub fn function(prog: &Program, f: &Func, proto: &Proto, name: &str, ast: &[Ast]) -> (String, Stats, String) {
    let params = param_vars(prog.abi_of(f.entry_va), f, proto);
    // uses
    let mut uses: HashMap<VarId, usize> = HashMap::new();
    let mut seen: HashSet<VarId> = HashSet::new();
    let mut tmp = Vec::new();
    for_each_expr(f, ast, |e| { tmp.clear(); e.vars(&mut tmp); for v in &tmp { *uses.entry(*v).or_default() += 1; seen.insert(*v); } });
    for b in &f.blocks { for s in &b.stmts { for d in s.def() { seen.insert(d); } } }
    let mut typing = infer_types(prog, f, proto, &params, ast);
    // names: parameters, stack slots, then v1… in order of appearance
    let mut names: HashMap<VarId, String> = HashMap::new();
    let pnames: Vec<String> = (0..proto.params.len()).map(|i| proto.names.get(i).cloned().filter(|n| !n.is_empty()).unwrap_or_else(|| format!("a{}", i + 1))).collect();
    for (&v, &i) in &params { names.insert(v, pnames[i].clone()); }
    // meaningful names: loop counters, results of well-known calls
    let mut used: HashSet<String> = names.values().cloned().collect();
    let give = |names: &mut HashMap<VarId, String>, used: &mut HashSet<String>, v: VarId, base: &str| {
        if names.contains_key(&v) { return; }
        let mut nm = base.to_string();
        let mut k = 2;
        while used.contains(&nm) { nm = format!("{base}{k}"); k += 1; }
        used.insert(nm.clone());
        names.insert(v, nm);
    };
    fn counters(list: &[Ast], f: &Func, depth: usize, out: &mut Vec<(VarId, usize)>) {
        for a in list {
            match a {
                Ast::For(init, _, _, body) => {
                    if let Stmt::Assign(v, _) = &f.blocks[init.0].stmts[init.1] { out.push((*v, depth)); }
                    counters(body, f, depth + 1, out);
                }
                Ast::If(_, x, y) => { counters(x, f, depth, out); counters(y, f, depth, out); }
                Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::ForNext(_, _, _, b) => counters(b, f, depth, out),
                Ast::Switch(_, c) => for k in c { counters(&k.1, f, depth, out) },
                _ => {}
            }
        }
    }
    let mut loops = Vec::new();
    counters(ast, f, 0, &mut loops);
    for (v, d) in loops {
        if !f.vars[v as usize].float && f.vars[v as usize].w <= 8 && !matches!(f.vars[v as usize].loc, Loc::Slot(_)) {
            give(&mut names, &mut used, v, ["i", "j", "k", "l", "m"][d.min(4)]);
        }
    }
    for b in &f.blocks {
        for st in &b.stmts {
            let Stmt::Call(c) = st else { continue };
            let (Some(r), Some(callee)) = (c.ret, c.callee.and_then(|t| prog.name(t))) else { continue };
            if matches!(f.vars[r as usize].loc, Loc::Slot(_)) { continue; }
            let base = match callee.trim_start_matches('_') {
                "open" | "open64" | "creat" | "socket" | "accept" | "dup" | "fileno" => "fd",
                "fopen" | "fdopen" | "popen" | "tmpfile" => "fp",
                "strlen" | "wcslen" => "len",
                "malloc" | "calloc" | "realloc" | "aligned_alloc" | "HeapAlloc" | "VirtualAlloc" => "buf",
                "read" | "write" | "fread" | "fwrite" | "recv" | "send" | "pread" | "pwrite" => "n",
                "strdup" | "getenv" | "strchr" | "strrchr" | "strstr" => "s",
                "strcmp" | "strncmp" | "memcmp" | "stricmp" | "strcasecmp" => "cmp",
                "CreateFileA" | "CreateFileW" | "OpenProcess" | "CreateEventW" | "CreateThread" | "GetStdHandle" => "h",
                "GetLastError" | "errno" => "err",
                "GetProcAddress" => "proc",
                "LoadLibraryA" | "LoadLibraryW" | "LoadLibraryExW" | "GetModuleHandleA" | "GetModuleHandleW" => "module",
                _ => continue,
            };
            give(&mut names, &mut used, r, base);
        }
    }
    let mut order: Vec<VarId> = seen.iter().copied().filter(|v| !names.contains_key(v)).collect();
    order.sort_unstable();
    let mut slot_count: HashMap<i64, usize> = HashMap::new();
    let mut n = 0;
    for v in order {
        let info = &f.vars[v as usize];
        let nm = match info.loc {
            Loc::Slot(o) => {
                let k = slot_count.entry(o).or_default();
                *k += 1;
                if *k == 1 { stack_name(o) } else { format!("{}_{}", stack_name(o), k) }
            }
            Loc::Gpr(r) if info.version == 0 => format!("in_{}", gpr_name(r)),
            Loc::Xmm(x) if info.version == 0 => format!("in_xmm{x}"),
            // x86-16: the segment registers at entry (Borland's pseudo-variables)
            Loc::Seg(k) if info.version == 0 => format!("_{}", ["ES", "CS", "SS", "DS", "FS", "GS"].get(k as usize).unwrap_or(&"SEG")),
            _ => { n += 1; format!("v{n}") }
        };
        names.insert(v, nm);
    }
    // stack memory that stays in memory (address taken)
    // declared with the widest direct access (an address only: 8 bytes)
    let mut mem_slots: BTreeMap<i64, u8> = BTreeMap::new();
    for_each_expr(f, ast, |e| e.walk(&mut |x| if let Expr::Load(a, w) = x {
        if let Expr::StackAddr(o) = **a { let e = mem_slots.entry(o).or_insert(*w); *e = (*e).max(*w); }
    }));
    for b in &f.blocks { for s in &b.stmts { if let Stmt::Store(Expr::StackAddr(o), _, w) = s { let e = mem_slots.entry(*o).or_insert(*w); *e = (*e).max(*w); } } }
    for_each_expr(f, ast, |e| e.walk(&mut |x| if let Expr::StackAddr(o) = x { mem_slots.entry(*o).or_insert(pw()); }));

    // memory-resident stack parameters are the parameters themselves
    let abi = prog.abi_of(f.entry_va);
    let base = match abi { super::lift::Abi::Win64 => 4, super::lift::Abi::SysV => 6, super::lift::Abi::X86 | super::lift::Abi::X16 { .. } => proto.regs as usize };
    let slots: HashMap<i64, String> = mem_slots.iter().filter(|(_, &w)| w <= abi.ptr()).map(|(&o, _)| o)
        .filter(|&o| o >= abi.in_stack_base() && (o - abi.in_stack_base()) % abi.ptr() as i64 == 0)
        .filter_map(|o| { let k = base + ((o - abi.in_stack_base()) / abi.ptr() as i64) as usize; pnames.get(k).map(|n| (o, n.clone())) })
        .collect();
    PARAM_SLOTS.with(|m| *m.borrow_mut() = slots);
    let structs = recover_structs(f, ast, &mut typing.types, &format!("{:x}", f.entry_va), &names);
    let name_of = |v: VarId| names.get(&v).cloned().unwrap_or_else(|| format!("u{v}"));
    let type_of = |v: VarId| typing.types.get(&v).cloned();
    // overlapping accesses are one object (a 16-byte copy, then its high
    // half read): declared once, from its lowest offset, as wide as their union
    let mut inner: HashMap<i64, i64> = HashMap::new();
    {
        let mut merged: BTreeMap<i64, u8> = BTreeMap::new();
        let mut cur: Option<(i64, i64)> = None;
        for (&o, &w) in &mem_slots {
            match cur {
                Some((b, end)) if o < end && o + w as i64 - b <= 255 => { inner.insert(o, b); cur = Some((b, end.max(o + w as i64))); }
                _ => { if let Some((b, end)) = cur { merged.insert(b, (end - b) as u8); } cur = Some((o, o + w as i64)); }
            }
        }
        if let Some((b, end)) = cur { merged.insert(b, (end - b) as u8); }
        if !inner.is_empty() { mem_slots = merged; }
    }
    let p = Printer::new(prog, f, &name_of, &type_of);
    *p.stack_w.borrow_mut() = mem_slots.iter().map(|(o, w)| (*o, *w)).collect();
    *p.stack_in.borrow_mut() = inner;
    let (slot_t, slot_structs) = slot_types(f, ast, &typing.types, &mem_slots);
    *p.stack_t.borrow_mut() = slot_t;
    let mut structs = structs;
    structs.extend(slot_structs);
    *p.structs.borrow_mut() = structs.iter().map(|d| (d.name.clone(), d.fields.clone())).collect();
    prog.structs.borrow_mut().extend(structs.iter().map(|d| d.name.clone()));
    let (local, nonlocal) = count_uses(f);
    let _ = uses;
    fn for_parts(list: &[Ast], out: &mut HashSet<(BlockId, usize)>) {
        for a in list {
            match a {
                Ast::For(i, _, s, b) => { out.insert(*i); out.insert(*s); for_parts(b, out); }
                Ast::ForNext(i, _, _, b) => { out.insert(*i); for_parts(b, out); }
                Ast::If(_, x, y) => { for_parts(x, out); for_parts(y, out); }
                Ast::While(_, b) | Ast::DoWhile(b, _) => for_parts(b, out),
                Ast::Switch(_, c) => for k in c { for_parts(&k.1, out) },
                _ => {}
            }
        }
    }
    let mut skip = HashSet::new();
    for_parts(ast, &mut skip);
    fn for_steps(list: &[Ast], out: &mut HashSet<(BlockId, usize)>) {
        for a in list {
            match a {
                Ast::For(_, _, s, b) | Ast::ForNext(s, _, _, b) => { out.insert(*s); for_steps(b, out); }
                Ast::If(_, x, y) => { for_steps(x, out); for_steps(y, out); }
                Ast::While(_, b) | Ast::DoWhile(b, _) => for_steps(b, out),
                Ast::Switch(_, c) => for k in c { for_steps(&k.1, out) },
                _ => {}
            }
        }
    }
    let mut steps = HashSet::new();
    for_steps(ast, &mut steps);
    let mut em = Emitter { p, ret: CType::from_p(proto.ret), f, out: String::new(), stats: Stats::default(), local, nonlocal, skip, steps };
    // body first (it decides which call results are folded)
    // the closing brace returns from a void function
    let ast: &[Ast] = match ast.last() { Some(Ast::Return(None)) => &ast[..ast.len() - 1], _ => ast };
    em.block(ast, 1);
    let body = std::mem::take(&mut em.out);
    let body_lines = em.stats.lines;
    let named: HashSet<VarId> = em.p.named.borrow().clone();

    let ret = if proto.known { CType::from_p(proto.ret).name() } else {
        match proto.ret { PType::Void => "void".into(), t => CType::from_p(t).name() }
    };
    let mut ps: Vec<String> = Vec::new();
    for (i, pt) in proto.params.iter().enumerate() {
        // several entry variables can name one stack parameter (accesses
        // of different widths): the one the body uses, a pointer first
        let v = params.iter().filter(|(_, &k)| k == i).map(|(v, _)| *v)
            .max_by_key(|v| (named.contains(v), typing.types.get(v).is_some_and(|t| t.is_ptr()), std::cmp::Reverse(*v)));
        // a parameter left in memory: the type its slot's accesses give
        let slot = PARAM_SLOTS.with(|m| m.borrow().iter().find(|(_, n)| **n == pnames[i]).map(|(o, _)| *o));
        let slot_t = slot.and_then(|o| em.p.stack_t.borrow().get(&o).cloned()
            .or_else(|| mem_slots.get(&o).filter(|w| matches!(w, 1 | 2 | 4 | 8)).map(|&w| CType::Int(w, false))));
        // (a pointer type wins: the variable's or the slot's)
        let var_t = v.and_then(|v| typing.types.get(&v).cloned());
        let t = match (var_t, slot_t) {
            (Some(a), Some(b)) => if a.is_ptr() { a } else { b },
            (a, b) => a.or(b).unwrap_or_else(|| CType::from_p(*pt)),
        };
        ps.push(t.decl(&pnames[i]));
    }
    if proto.varargs { ps.push("...".into()); }
    let mut text = String::new();
    let _ = writeln!(text, "// {:#x}", f.entry_va);
    for w in &f.warnings { let _ = writeln!(text, "// warning: {w}"); }
    // entry values of callee-saved registers belong to an enclosing frame
    let foreign: Vec<String> = named.iter().filter(|v| { let i = &f.vars[**v as usize]; i.version == 0 && prog.abi.callee_saved(i.loc) && !params.contains_key(v) })
        .map(|v| name_of(*v)).collect();
    if let Some(p) = prog.landing_pad_of.get(&f.entry_va) {
        let _ = writeln!(text, "// exception landing pad of {} (cleanup code: registers and stack are that function's)", prog.ident(*p));
    } else if !foreign.is_empty() {
        let mut foreign = foreign; foreign.sort();
        let _ = writeln!(text, "// note: reads {} set by an enclosing frame (exception landing pad or out-of-line part?)", foreign.join(", "));
    }
    let sig = format!("{ret}{}{name}({})", if ret.ends_with('*') { "" } else { " " }, if ps.is_empty() { "void".into() } else { ps.join(", ") });
    for d in &structs { for l in struct_lines(d) { let _ = writeln!(text, "{l}"); } }
    let _ = writeln!(text, "{sig}");
    text.push_str("{\n");
    let mut decls: Vec<(String, String)> = Vec::new();
    for v in seen.iter() {
        if params.contains_key(v) || !named.contains(v) { continue; }
        let t = typing.types.get(v).cloned().unwrap_or(CType::Int(pw(), true));
        let nm = name_of(*v);
        // (x86-16: `_DS`… are the machine's, declared once for the file)
        if matches!(f.vars[*v as usize].loc, Loc::Seg(_)) && f.vars[*v as usize].version == 0 {
            prog.globals.borrow_mut().entry(nm).or_insert(2);
            continue;
        }
        decls.push((nm.clone(), format!("{};", t.decl(&nm))));
    }
    for (&o, &w) in &mem_slots {
        if PARAM_SLOTS.with(|m| m.borrow().contains_key(&o)) { continue; }
        let nm = stack_name(o);
        let d = if let Some(t) = em.p.stack_t.borrow().get(&o) { t.decl(&nm) } else if matches!(w, 1 | 2 | 4 | 8) { CType::Int(w, false).decl(&nm) } else if matches!(w, 16 | 32 | 64) { CType::Vec(w).decl(&nm) } else { format!("uint8_t {nm}[{w}]") };
        decls.push((nm, format!("{d}; // [{}{}{:#x}] at entry", gpr_name(4), if o < 0 { "-" } else { "+" }, o.unsigned_abs())));
    }
    decls.sort_by(|a, b| natural_key(&a.0).cmp(&natural_key(&b.0)));
    decls.dedup_by(|a, b| a.0 == b.0);
    for (_, d) in &decls { let _ = writeln!(text, "    {d}"); }
    if !decls.is_empty() { text.push('\n'); }
    text.push_str(&body);
    text.push_str("}\n");
    let mut stats = em.stats;
    stats.lines = body_lines + decls.len() + 3;
    stats.vars = decls.len();
    stats.instructions = f.n_instructions;
    stats.asm = f.n_opaque;
    PARAM_SLOTS.with(|m| m.borrow_mut().clear());
    (text, stats, sig)
}

fn natural_key(s: &str) -> (String, u64, String) {
    let alpha: String = s.chars().take_while(|c| !c.is_ascii_digit()).collect();
    let num: String = s.chars().skip(alpha.len()).take_while(|c| c.is_ascii_digit()).collect();
    (alpha, num.parse().unwrap_or(0), s.to_string())
}
