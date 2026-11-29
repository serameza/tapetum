//! Interpreter of the decompiler's result: the final IL graph (`run_graph`)
//! and the structured AST printed as C (`run_ast`). Values follow C: a
//! variable read before it is set (other than a parameter) and a stack byte
//! never written are undefined, and so is anything computed from them.

use super::*;
use crate::dec::il::*;
use crate::dec::structure::Ast;

type Res<T> = Result<T, Exit>;

fn unknown<T>(s: String) -> Res<T> { Err(Exit::Unknown(s)) }

// packed flags: a value bit and a "modelled" bit (value bit << 8) each
const CF: u128 = 1;
const PF: u128 = 2;
const ZF: u128 = 4;
const SF: u128 = 8;
const OF: u128 = 16;
const ALL: u128 = CF | PF | ZF | SF | OF;

struct Interp<'a, 'f> {
    f: &'f Func,
    params: &'f HashMap<VarId, usize>,
    inp: &'f Inputs,
    img: &'a Image,
    vars: Vec<Option<Val>>,
    mem: Mem<'a>,
    calls: Vec<CodeCall>,
    steps: usize,
    max: usize,
    /// Statements printed in a `for` header instead of in place.
    skip: HashSet<(BlockId, usize)>,
}

enum Flow {
    Next,
    Break,
    Continue,
    Goto(BlockId),
    Return(Option<Val>),
    Stop,
}

fn fwidth(w: u8) -> Res<()> { if w == 4 || w == 8 { Ok(()) } else { unknown(format!("float of {w} bytes")) } }
fn to_f(v: u128, w: u8) -> f64 { if w == 8 { f64::from_bits(v as u64) } else { f32::from_bits(v as u32) as f64 } }
fn from_f(f: f64, w: u8) -> u128 { if w == 8 { f.to_bits() as u128 } else { (f as f32).to_bits() as u128 } }

impl<'a, 'f> Interp<'a, 'f> {
    fn new(img: &'a Image, f: &'f Func, params: &'f HashMap<VarId, usize>, inp: &'f Inputs, max: usize) -> Self {
        let mut mem = Mem::new(img, inp.seed, Mem::stack_fresh(inp.params_at));
        inp.put_stack(&mut mem);
        Interp { f, params, inp, img, vars: vec![None; f.vars.len()], mem, calls: Vec::new(), steps: 0, max, skip: HashSet::new() }
    }

    fn tick(&mut self) -> Res<()> {
        self.steps += 1;
        if self.steps > self.max { return Err(Exit::Budget); }
        Ok(())
    }

    fn width(&self, e: &Expr) -> u8 { e.width(&self.f.vars) }

    fn var(&self, v: VarId) -> Val {
        if let Some(x) = self.vars[v as usize] { return x; }
        let info = &self.f.vars[v as usize];
        // the stack pointer at entry is what `StackAddr` counts from
        if info.loc == Loc::Gpr(4) { return Val::new(sp0() as u128); }
        // x86-16: ds and ss hold DGROUP, cs the function's segment; es is
        // undefined (no calling convention sets it)
        if let Loc::Seg(n) = info.loc {
            return match n { 2 | 3 => Val::new((dg_base() >> 4) as u128), 1 => Val::new((self.img.cs_base(self.f.entry_va) >> 4) as u128), _ => Val::undefined() };
        }
        if !self.params.contains_key(&v) { return Val::undefined(); }
        let raw = match info.loc {
            Loc::Gpr(r) => self.inp.gpr[r as usize] as u128,
            Loc::Xmm(x) => self.inp.xmm[x as usize],
            Loc::Slot(o) => {
                let a = stack_top().wrapping_add(o as u64);
                let byte = |a: u64| self.inp.stack_byte(a).unwrap_or_else(|| Mem::initial(self.img, self.inp.seed, a));
                (0..info.w.min(16) as u64).fold(0u128, |acc, i| acc | (byte(a + i) as u128) << (8 * i))
            }
            _ => return Val::undefined(),
        };
        Val::new(raw & mask128(info.w))
    }

    fn set(&mut self, v: VarId, x: Val) {
        let w = self.f.vars[v as usize].w;
        self.vars[v as usize] = Some(Val { v: x.v & mask128(w), u: x.u & bytes(w) });
    }

    fn eval(&mut self, e: &Expr) -> Res<Val> {
        Ok(match e {
            Expr::Const(v, _) => Val::new(*v as u128),
            Expr::Var(v) => self.var(*v),
            Expr::StackAddr(o) => Val::new(stack_addr(*o) as u128),
            Expr::Undef(_) => Val::undefined(),
            Expr::Load(a, w) => {
                if *w > 16 { return unknown(format!("load of {w} bytes")); }
                let aw = self.width(a);
                let a = self.eval(a)?;
                if a.bad() { return Err(Exit::Undefined("load from an undefined address".into())); }
                self.mem.read(linear(a.lo(), aw), *w)
            }
            Expr::Bin(op, a, b, w) => {
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                let any = (x.u | y.u) & bytes(*w) != 0;
                let v = self.bin(*op, x.v, y.v, *w, any)?;
                Val { v, u: bin_undef(*op, x, y, *w) }
            }
            Expr::Un(op, a, w) => {
                let wa = self.width(a);
                let x = self.eval(a)?;
                let bad = x.u & bytes(wa) != 0;
                // `~x` keeps the undefined bytes where they are
                let u = if *op == UnOp::Not { x.u & bytes(*w) } else if bad { bytes(*w) } else { 0 };
                Val { v: self.un(*op, x.v, wa, *w)?, u }
            }
            Expr::Cmp(cc, a, b, w) => {
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                Val::of(cmp(*cc, x.v, y.v, *w)? as u128, 1, (x.u | y.u) & bytes(*w) != 0)
            }
            Expr::LAnd(a, b) => {
                let x = self.eval(a)?;
                if !x.bad() && x.v == 0 { return Ok(Val::new(0)); }
                let y = self.eval(b)?;
                Val::of((x.v != 0 && y.v != 0) as u128, 1, x.bad() || y.bad())
            }
            Expr::LOr(a, b) => {
                let x = self.eval(a)?;
                if !x.bad() && x.v != 0 { return Ok(Val::new(1)); }
                let y = self.eval(b)?;
                Val::of((x.v != 0 || y.v != 0) as u128, 1, x.bad() || y.bad())
            }
            Expr::Ext(signed, a, from, to) => {
                let x = self.eval(a)?;
                let v = x.v & mask128(*from);
                let neg = *signed && *from < 16 && (v >> (*from as u32 * 8 - 1)) & 1 == 1;
                let v = if neg { v | !mask128(*from) } else { v };
                // the added bytes are zeros, or copies of an undefined sign
                let sign_bad = *signed && *from > 0 && x.u & (1 << (*from - 1)) != 0;
                let u = (x.u & bytes(*from)) | if sign_bad { bytes(*to) & !bytes(*from) } else { 0 };
                Val { v: v & mask128(*to), u: u & bytes(*to) }
            }
            Expr::Trunc(a, to) => { let x = self.eval(a)?; Val { v: x.v & mask128(*to), u: x.u & bytes(*to) } }
            Expr::Select(c, a, b, w) => {
                let c = self.eval(c)?;
                let (x, y) = (self.eval(a)?, self.eval(b)?);
                if c.bad() { return Ok(Val::undefined()); }
                let r = if c.v != 0 { x } else { y };
                Val { v: r.v & mask128(*w), u: r.u & bytes(*w) }
            }
            Expr::Flags(op, a, b, r, w) => {
                let (x, y, z) = (self.eval(a)?, self.eval(b)?, self.eval(r)?);
                let wb = bytes((*w).max(1));
                Val { v: flags(*op, x.v, y.v, z.v, *w), u: if (x.u | y.u | z.u) & wb != 0 || (*op == FlagOp::Rot && x.bad()) { u16::MAX } else { 0 } }
            }
            Expr::Cond(cc, fl) => {
                let fl = self.eval(fl)?;
                match cond(*cc, fl.v) { Some(b) => Val::of(b as u128, 1, fl.bad()), None => Val::undefined() }
            }
            Expr::Intrin(n, args, w) => match n.as_str() {
                // scalar move between vector registers: low lane from the
                // second operand, the rest from the first
                "__movsd" | "__movss" if args.len() == 2 => {
                    let lw = if n == "__movsd" { 8 } else { 4 };
                    let (old, low) = (self.eval(&args[0])?, self.eval(&args[1])?);
                    Val { v: ((old.v & !mask128(lw)) | (low.v & mask128(lw))) & mask128(*w), u: ((old.u & !bytes(lw)) | (low.u & bytes(lw))) & bytes(*w) }
                }
                "__gs_base" => Val::new(gs_base() as u128),
                // x86-16 `pushf`: the flags as the processor stores them
                "__flags_word" if args.len() == 1 => {
                    let f = self.eval(&args[0])?;
                    let known = (f.v >> 8) & ALL;
                    let bit = |m: u128, at: u32| ((f.v & m != 0) as u128) << at;
                    let v = bit(CF, 0) | bit(PF, 2) | bit(ZF, 6) | bit(SF, 7) | bit(OF, 11) | 0x202;
                    let low = f.bad() || known & (CF | PF | ZF | SF) != (CF | PF | ZF | SF);
                    let high = f.bad() || known & OF == 0;
                    Val { v, u: (low as u16) | (high as u16) << 1 }
                }
                // x86-16: what an interrupt (the last call at that `int`)
                // gave back in bx, cx, dx, es, the flags: the value before it
                // (second argument) when the DOS service asked for keeps the
                // register (`realmode::int21_keeps`, as the machine does)
                "__int_bx" | "__int_cx" | "__int_dx" | "__int_es" | "__int_flags" => {
                    let (r, bit) = match n.as_str() { "__int_bx" => (3, 1), "__int_cx" => (1, 2), "__int_dx" => (2, 4), "__int_es" => (0, 8), _ => (40, 0) };
                    let at = args.first().and_then(|a| a.as_const());
                    let k = at.and_then(|at| self.calls.iter().rposition(|c| c.va == at)).unwrap_or(self.calls.len().saturating_sub(1));
                    let keeps = self.calls.get(k).filter(|c| c.target.u == 0 && c.target.v == 0x21)
                        .and_then(|c| c.args.first()).filter(|a| a.2.u & 2 == 0)
                        .map_or(0, |a| crate::realmode::int21_keeps((a.2.v >> 8) as u8));
                    if keeps & bit != 0 && args.len() > 1 { return self.eval(&args[1]); }
                    if n == "__int_es" { Val::undefined() } else { Val::new((stub_clobber(self.inp.seed, k, r) & crate::dec::il::mask(*w)) as u128) }
                }
                // x86-16 far pointer: segment in the high word
                "MK_FP" if args.len() == 2 => {
                    let (sg, off) = (self.eval(&args[0])?, self.eval(&args[1])?);
                    Val { v: (sg.v & 0xffff) << 16 | (off.v & 0xffff), u: (off.u & 3) | (sg.u & 3) << 2 }
                }
                "__fs_base" => Val::new(fs_base() as u128),
                // x87 rounding by the control word's RC (bits 10-11)
                "__fist" | "__frndint" if args.len() == 2 => {
                    let x = self.eval(&args[0])?;
                    let c = self.eval(&args[1])?;
                    if c.bad() { return Ok(Val::undefined()); }
                    let f = f64::from_bits(x.v as u64);
                    let r = machine::x87_round(f, (c.v as u64 >> 10) & 3);
                    let v = if n == "__fist" { machine::x87_int(r, *w) as u128 } else { r.to_bits() as u128 };
                    Val::of(v, *w, x.bad())
                }
                "__round_to_int" if args.len() == 1 => {
                    let wa = self.width(&args[0]);
                    let x = self.eval(&args[0])?;
                    fwidth(wa)?;
                    Val::of(machine::f_to_int(to_f(x.v, wa), *w, true) as u128, *w, x.u & bytes(wa) != 0)
                }
                _ => {
                    // a vector instruction the lifter kept as `__<mnemonic>(…)`
                    let mut vals = Vec::new();
                    let mut bad = false;
                    for a in args { let x = self.eval(a)?; bad |= x.bad(); vals.push(x.v); }
                    let base = n.trim_start_matches("__");
                    match super::vector::op(base, &vals, *w).or_else(|| base.strip_prefix('v').and_then(|b| super::vector::op(b, &vals, *w))) {
                        Some(v) => Val::of(v, *w, bad),
                        None => return unknown(format!("intrinsic {n}")),
                    }
                }
            },
        })
    }

    fn bin(&self, op: BinOp, a: u128, b: u128, w: u8, undef: bool) -> Res<u128> {
        use BinOp::*;
        // 16 bytes: the double-width dividend of `div`/`idiv`, or bitwise vector operations
        let wide_ok = w == 16 && !matches!(op, UMulH | SMulH | FAdd | FSub | FMul | FDiv | FMin | FMax);
        if w > 8 && !wide_ok { return unknown(format!("{op:?} on {w} bytes")); }
        let m = mask128(w);
        let (a, b) = (a & m, b & m);
        let bits = w as u32 * 8;
        let s = |x: u128| if w >= 16 { x as i128 } else { sext(x as u64, w) as i128 };
        Ok(match op {
            Add => a.wrapping_add(b) & m,
            Sub => a.wrapping_sub(b) & m,
            Mul => a.wrapping_mul(b) & m,
            SDivExact => {
                if b == 0 || s(a).wrapping_rem(s(b)) != 0 {
                    // the compiler's precondition (a multiple) does not hold for this input
                    return unknown("exact division of a value that is not a multiple".into());
                }
                (s(a).wrapping_div(s(b))) as u128 & m
            }
            UDiv | URem | SDiv | SRem => {
                if b == 0 {
                    if undef { return Ok(0); }
                    return Err(Exit::Fault("division by zero".into()));
                }
                match op {
                    UDiv => a / b,
                    URem => a % b,
                    SDiv => (s(a).wrapping_div(s(b))) as u128 & m,
                    _ => (s(a).wrapping_rem(s(b))) as u128 & m,
                }
            }
            And => a & b,
            Or => a | b,
            Xor => a ^ b,
            Shl => if b >= bits as u128 { 0 } else { (a << b) & m },
            Shr => if b >= bits as u128 { 0 } else { a >> b },
            Sar => (s(a) >> (b.min(127) as u32)) as u128 & m,
            Rol | Ror => {
                let n = (b % bits as u128) as u32;
                if n == 0 { a } else if op == Rol { ((a << n) | (a >> (bits - n))) & m } else { ((a >> n) | (a << (bits - n))) & m }
            }
            UMulH => ((a * b) >> bits) & m,
            SMulH => ((s(a) * s(b)) >> bits) as u128 & m,
            FAdd | FSub | FMul | FDiv | FMin | FMax => {
                fwidth(w)?;
                // x86 minsd/maxsd: the second operand unless the first is strictly smaller/greater
                if w == 4 {
                    let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                    (match op { FAdd => x + y, FSub => x - y, FMul => x * y, FDiv => x / y, FMin => if x < y { x } else { y }, _ => if x > y { x } else { y } }).to_bits() as u128
                } else {
                    let (x, y) = (f64::from_bits(a as u64), f64::from_bits(b as u64));
                    (match op { FAdd => x + y, FSub => x - y, FMul => x * y, FDiv => x / y, FMin => if x < y { x } else { y }, _ => if x > y { x } else { y } }).to_bits() as u128
                }
            }
        })
    }

    fn un(&self, op: UnOp, a: u128, wa: u8, w: u8) -> Res<u128> {
        use UnOp::*;
        let m = mask128(w);
        Ok(match op {
            Neg => a.wrapping_neg() & m,
            Not => !a & m,
            LNot => (a & mask128(wa) == 0) as u128,
            FNeg => { fwidth(w)?; (a ^ (1u128 << (w as u32 * 8 - 1))) & m }
            FAbs => { fwidth(w)?; a & m & !(1u128 << (w as u32 * 8 - 1)) }
            FSqrt => { fwidth(w)?; if w == 8 { f64::from_bits(a as u64).sqrt().to_bits() as u128 } else { f32::from_bits(a as u32).sqrt().to_bits() as u128 } }
            BSwap => match w { 8 => (a as u64).swap_bytes() as u128, 4 => (a as u32).swap_bytes() as u128, 2 => (a as u16).swap_bytes() as u128, _ => a & m },
            Popcnt => (a & m).count_ones() as u128,
            Ctz => { let x = a & m; if x == 0 { w as u128 * 8 } else { x.trailing_zeros() as u128 } }
            Clz => { let x = a & m; if x == 0 { w as u128 * 8 } else { (x.leading_zeros() - (128 - w as u32 * 8)) as u128 } }
            SIToF => { fwidth(w)?; let i = sext(a as u64 & crate::dec::il::mask(wa), wa.min(8)); if w == 8 { (i as f64).to_bits() as u128 } else { (i as f32).to_bits() as u128 } }
            UIToF => { fwidth(w)?; let i = a as u64 & crate::dec::il::mask(wa); if w == 8 { (i as f64).to_bits() as u128 } else { (i as f32).to_bits() as u128 } }
            FToSI => { fwidth(wa)?; machine::f_to_int(to_f(a, wa), w, false) as u128 }
            FConv => { fwidth(wa)?; fwidth(w)?; from_f(to_f(a, wa), w) }
            BitsToF | FToBits => a & m,
        })
    }

    fn exec(&mut self, s: &Stmt) -> Res<()> {
        self.tick()?;
        match s {
            // an undefined value is an uninitialized variable: nothing is written
            Stmt::Assign(_, Expr::Undef(_)) => {}
            Stmt::Assign(v, e) => { let x = self.eval(e)?; self.set(*v, x); }
            Stmt::Store(a, v, w) => {
                if *w > 16 { return unknown(format!("store of {w} bytes")); }
                let aw = self.width(a);
                let a = self.eval(a)?;
                let v = self.eval(v)?;
                if a.bad() { return Err(Exit::Undefined("store to an undefined address".into())); }
                self.mem.write(linear(a.lo(), aw), *w, v);
            }
            Stmt::Call(c) => self.call(c)?,
            Stmt::Phi(..) => return unknown("phi after out-of-SSA".into()),
            Stmt::Asm { text, .. } => return unknown(format!("__asm {text}")),
        }
        Ok(())
    }

    fn call(&mut self, c: &Call) -> Res<()> {
        if let Expr::Intrin(n, _, _) = &c.target { return self.intrinsic(n, c); }
        if self.calls.len() >= MAX_CALLS { return unknown("too many calls".into()); }
        let target = self.eval(&c.target)?;
        let mut args = Vec::new();
        let mut why = Vec::new();
        for (i, e) in c.args.iter().enumerate() {
            let w = self.width(e);
            let v = self.eval(e)?;
            let float = c.arg_types.get(i).is_some_and(|t| t.is_float());
            why.push(if v.bad() { self.culprit(e) } else { String::new() });
            args.push((c.arg_locs.get(i).copied().unwrap_or(ArgLoc::Gpr(i as u8)), w, v, float));
        }
        let ptrs: Vec<u64> = args.iter().filter(|a| !matches!(a.0, ArgLoc::Xmm(_)) && !a.2.bad()).map(|a| linear(a.2.lo(), a.1)).collect();
        self.calls.push(CodeCall { va: c.va, callee: c.callee, target, args, why, mem: self.mem.take_delta() });
        let k = self.calls.len() - 1;
        let seed = self.inp.seed;
        // out-parameters, as the machine's stub fills them
        for p in ptrs { self.mem.fill_out_param(p, seed, k); }
        if let Some(r) = c.ret { self.set(r, Val::new(stub_rax(seed, k) as u128)); }
        if let Some(r) = c.ret2 { self.set(r, Val::new(stub_rdx(seed, k) as u128)); }
        if let Some(r) = c.fret { self.set(r, Val::new(stub_xmm0(seed, k))); }
        Ok(())
    }

    /// Calls the lifter makes for string instructions and `lock` operations.
    fn intrinsic(&mut self, name: &str, c: &Call) -> Res<()> {
        let mut a = Vec::new();
        for e in &c.args { a.push((self.eval(e)?, self.width(e))); }
        let any_undef = a.iter().any(|x| x.0.bad());
        let need = |n: usize| if a.len() < n { unknown(format!("{name} with {} argument(s)", a.len())) } else { Ok(()) };
        let sfx_w = |base: &str| -> Option<u8> {
            match name.strip_prefix(base)? { "" => Some(4), "64" => Some(8), "16" => Some(2), "8" => Some(1), _ => None }
        };
        match name {
            "memset" | "memcpy" | "__movsw" | "__stos_n" | "__stos_bytes" => {
                need(3)?;
                if any_undef { return Err(Exit::Undefined(format!("{name} with an undefined argument"))); }
                let (dst, dw, src, n) = (a[0].0.lo(), a[0].1, a[1].0, a[2].0.lo());
                if n > MAX_BLOCK_OP { return unknown(format!("{name} of {n} elements")); }
                match name {
                    "memset" => for i in 0..n { self.mem.write(linear_at(dst, dw, i), 1, Val::new(src.v & 0xff)) },
                    "memcpy" => for i in 0..n { let b = self.mem.read(linear_at(src.lo(), a[1].1, i), 1); self.mem.write(linear_at(dst, dw, i), 1, b) },
                    // x86-16 `rep movsw`: a byte count, copied a word at a time
                    "__movsw" => for i in (0..n / 2).map(|k| k * 2) { let b = self.mem.read(linear_at(src.lo(), a[1].1, i), 2); self.mem.write(linear_at(dst, dw, i), 2, b) },
                    // x86-16 `rep stos` of words: a byte count
                    "__stos_bytes" => {
                        let sz = a[1].1.clamp(1, 8) as u64;
                        for i in 0..n / sz { self.mem.write(linear_at(dst, dw, i * sz), sz as u8, Val::new(src.v & mask128(sz as u8))) }
                    }
                    _ => {
                        let sz = a[1].1.clamp(1, 8);
                        for i in 0..n { self.mem.write(linear_at(dst, dw, i * sz as u64), sz, Val::new(src.v & mask128(sz))) }
                    }
                }
            }
            // `repe`/`repne` `scas`/`cmps`: the elements compared
            n if n.starts_with("__rep") && (n.contains("_scas") || n.contains("_cmps")) => {
                need(3)?;
                let sz: u64 = if n.ends_with('b') { 1 } else { 2 };
                let ne = n.starts_with("__repne");
                let scas = n.contains("_scas");
                let cnt = a[2].0;
                if cnt.bad() { return Err(Exit::Undefined(format!("{name} with an undefined count"))); }
                let (p0, w0, p1, w1) = (a[0].0, a[0].1, a[1].0, a[1].1);
                let mut k = 0u64;
                let mut bad = false;
                while k < cnt.lo() & crate::dec::il::mask(a[2].1) {
                    if k > MAX_BLOCK_OP { return unknown(format!("{name} too long")); }
                    // (scas: the accumulator against es:di; cmps: ds:si against es:di)
                    let (x, y) = if scas {
                        (p1, self.mem.read(linear_at(p0.lo(), w0, k * sz), sz as u8))
                    } else {
                        (self.mem.read(linear_at(p0.lo(), w0, k * sz), sz as u8), self.mem.read(linear_at(p1.lo(), w1, k * sz), sz as u8))
                    };
                    if p0.bad() || (!scas && p1.bad()) { return Err(Exit::Undefined(format!("{name} on an undefined address"))); }
                    k += 1;
                    if x.bad() || y.bad() { bad = true; break; }
                    let eq = (x.v ^ y.v) & mask128(sz as u8) == 0;
                    if eq == ne { break; }
                }
                if let Some(r) = c.ret { self.set(r, Val::of(k as u128, 8, bad)); }
            }
            "_mm_getcsr" => { if let Some(r) = c.ret { self.set(r, Val::new(MXCSR as u128)); } }
            "_mm_setcsr" => {}
            _ => {
                let ops = [("_InterlockedExchangeAdd", 0), ("_InterlockedCompareExchange", 1), ("_InterlockedIncrement", 2), ("_InterlockedDecrement", 3),
                    ("_InterlockedOr", 4), ("_InterlockedAnd", 5), ("_InterlockedXor", 6)];
                let Some((w, kind)) = ops.iter().find_map(|(b, k)| sfx_w(b).map(|w| (w, *k))) else { return unknown(format!("intrinsic call {name}")) };
                need(if kind == 1 { 3 } else if kind == 2 || kind == 3 { 1 } else { 2 })?;
                let p = a[0].0;
                if p.bad() { return Err(Exit::Undefined(format!("{name} on an undefined address"))); }
                let old = self.mem.read(p.lo(), w);
                let m = mask128(w);
                let (new, ret) = match kind {
                    0 => (Val { v: old.v.wrapping_add(a[1].0.v) & m, u: if old.bad() || a[1].0.bad() { bytes(w) } else { 0 } }, old),
                    1 => {
                        let eq = old.v & m == a[2].0.v & m;
                        (if eq { a[1].0 } else { old }, old)
                    }
                    2 | 3 => {
                        let n = Val { v: if kind == 2 { old.v.wrapping_add(1) } else { old.v.wrapping_sub(1) } & m, u: if old.bad() { bytes(w) } else { 0 } };
                        (n, n)
                    }
                    k => {
                        let b = a[1].0;
                        let v = match k { 4 => old.v | b.v, 5 => old.v & b.v, _ => old.v ^ b.v } & m;
                        (Val { v, u: if old.bad() || b.bad() { bytes(w) } else { 0 } }, old)
                    }
                };
                self.mem.write(p.lo(), w, new);
                if let Some(r) = c.ret { self.set(r, ret); }
            }
        }
        Ok(())
    }

    fn block_stmts(&mut self, b: BlockId) -> Res<()> {
        let f = self.f;
        for (k, s) in f.blocks[b].stmts.iter().enumerate() {
            if self.skip.contains(&(b, k)) { continue; }
            self.exec(s)?;
        }
        Ok(())
    }

    fn test(&mut self, c: &Expr) -> Res<bool> {
        let v = self.eval(c)?;
        if v.bad() { return Err(Exit::Undefined(format!("a condition depends on an undefined value{}", self.culprit(c)))); }
        Ok(v.v != 0)
    }

    /// The first undefined variable `e` reads, for the message.
    fn culprit(&self, e: &Expr) -> String {
        let mut vs = Vec::new();
        e.vars(&mut vs);
        for v in vs {
            if self.var(v).bad() {
                let i = &self.f.vars[v as usize];
                let at = self.f.blocks.iter().find(|b| b.stmts.iter().any(|s| s.def().contains(&v))).map(|b| format!(", set at {:#x}", b.addr)).unwrap_or_default();
                return format!(" ({:?} v{}{at})", i.loc, i.version);
            }
        }
        if e.has_load() { " (a stack byte never written)".into() } else { String::new() }
    }

    fn finish(mut self, exit: Exit, ret: Option<Val>) -> CodeRun {
        let mem = self.mem.take_delta();
        CodeRun { calls: self.calls, exit, ret, mem }
    }

    // ---- the IL graph

    fn graph(&mut self) -> Res<Option<Val>> {
        let f = self.f;
        let mut b = 0usize;
        // REA_VERIFY_TRACE: the blocks the IL runs through
        let trace = std::env::var_os("REA_VERIFY_TRACE").is_some();
        loop {
            self.tick()?;
            if trace { eprintln!("IL block {:#x}", f.blocks[b].addr); }
            self.block_stmts(b)?;
            match &f.blocks[b].term {
                Term::Jump(t) => b = *t,
                Term::Branch(c, t, e) => b = if self.test(c)? { *t } else { *e },
                Term::Switch(e, cases, d) => {
                    let v = self.eval(e)?;
                    if v.bad() { return Err(Exit::Undefined("switch on an undefined value".into())); }
                    let w = self.width(e);
                    let x = (v.v & mask128(w.min(8))) as u64;
                    b = match cases.iter().find(|c| c.0.contains(&x)).map(|c| c.1).or(*d) {
                        Some(t) => t,
                        None => return unknown(format!("switch value {x:#x} outside the table")),
                    };
                }
                Term::Return(v) => return match v.first() { Some(e) => Ok(Some(self.eval(e)?)), None => Ok(None) },
                Term::Stop => return Err(Exit::Stop),
                Term::IndirectJump(_) => return unknown("indirect jump".into()),
            }
        }
    }

    // ---- the AST (C)

    fn list(&mut self, list: &[Ast], mut pending: Option<BlockId>) -> Res<Flow> {
        let mut i = 0usize;
        loop {
            if let Some(b) = pending.take() {
                if let Some(j) = list.iter().position(|a| *a == Ast::Label(b)) {
                    i = j + 1;
                } else if let Some(j) = list.iter().position(|a| has_label(a, b)) {
                    match self.enter(&list[j], b)? {
                        Flow::Next => i = j + 1,
                        Flow::Goto(t) => { pending = Some(t); continue; }
                        f => return Ok(f),
                    }
                } else {
                    return Ok(Flow::Goto(b));
                }
                continue;
            }
            let Some(a) = list.get(i) else { return Ok(Flow::Next) };
            i += 1;
            match self.node(a)? {
                Flow::Next => {}
                Flow::Goto(t) => pending = Some(t),
                f => return Ok(f),
            }
        }
    }

    /// Run `a`, which contains label `b`, from that label.
    fn enter(&mut self, a: &Ast, b: BlockId) -> Res<Flow> {
        match a {
            Ast::If(_, x, y) => if has_label_list(x, b) { self.list(x, Some(b)) } else { self.list(y, Some(b)) },
            Ast::While(..) | Ast::DoWhile(..) | Ast::For(..) | Ast::ForNext(..) => self.looped(a, Some(b)),
            Ast::Switch(_, cases) => {
                let body = &cases.iter().find(|c| has_label_list(&c.1, b)).unwrap().1;
                match self.list(body, Some(b))? { Flow::Break => Ok(Flow::Next), f => Ok(f) }
            }
            _ => unknown("label inside an unexpected node".into()),
        }
    }

    fn node(&mut self, a: &Ast) -> Res<Flow> {
        self.tick()?;
        Ok(match a {
            Ast::Stmts(b) => { self.block_stmts(*b)?; Flow::Next }
            Ast::Label(_) => Flow::Next,
            Ast::Goto(b) | Ast::Exit(b) | Ast::Back(b) => Flow::Goto(*b),
            Ast::Break => Flow::Break,
            Ast::Continue => Flow::Continue,
            Ast::Return(e) => Flow::Return(match e { Some(e) => Some(self.eval(e)?), None => None }),
            Ast::IndirectGoto(_) => return unknown("goto through a pointer".into()),
            Ast::NoReturn => Flow::Stop,
            Ast::If(c, x, y) => if self.test(c)? { self.list(x, None)? } else { self.list(y, None)? },
            Ast::While(..) | Ast::DoWhile(..) | Ast::For(..) | Ast::ForNext(..) => self.looped(a, None)?,
            Ast::Switch(e, cases) => {
                let v = self.eval(e)?;
                if v.bad() { return Err(Exit::Undefined("switch on an undefined value".into())); }
                let x = (v.v & mask128(self.width(e).min(8))) as u64;
                let body = cases.iter().find(|c| c.0.contains(&x)).or_else(|| cases.iter().find(|c| c.0.is_empty()));
                match body {
                    Some(c) => match self.list(&c.1, None)? { Flow::Break => Flow::Next, f => f },
                    None => Flow::Next,
                }
            }
        })
    }

    fn stmt_at(&mut self, at: (BlockId, usize)) -> Res<()> {
        let f = self.f;
        let s = f.blocks.get(at.0).and_then(|b| b.stmts.get(at.1));
        match s { Some(s) => self.exec(s), None => unknown("for header out of range".into()) }
    }

    /// A loop, entered at its start or (`resume`) at a label in its body.
    fn looped(&mut self, a: &Ast, mut resume: Option<BlockId>) -> Res<Flow> {
        let f = self.f;
        // for: the init statement, unless entered in the middle
        match a {
            Ast::For(init, ..) | Ast::ForNext(init, ..) if resume.is_none() => self.stmt_at(*init)?,
            _ => {}
        }
        loop {
            self.tick()?;
            if resume.is_none() {
                let c = match a { Ast::While(c, _) => c.as_ref(), Ast::For(_, c, _, _) | Ast::ForNext(_, c, _, _) => Some(c), _ => None };
                if let Some(c) = c { if !self.test(c)? { return Ok(Flow::Next); } }
            }
            let body = match a { Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => b, _ => unreachable!() };
            match self.list(body, resume.take())? {
                Flow::Break => return Ok(Flow::Next),
                Flow::Next | Flow::Continue => {}
                other => return Ok(other),
            }
            match a {
                Ast::DoWhile(_, c) => if !self.test(c)? { return Ok(Flow::Next); },
                Ast::For(_, _, step, _) => self.stmt_at(*step)?,
                Ast::ForNext(init, _, (y, x), _) => {
                    // the step: the init statement reading x where it read y
                    let Some(s) = f.blocks.get(init.0).and_then(|b| b.stmts.get(init.1)) else { return unknown("for header out of range".into()) };
                    let mut next = s.clone();
                    for e in next.exprs_mut() { e.subst(&mut |v| (v == *y).then(|| Expr::Var(*x))); }
                    self.exec(&next)?;
                }
                _ => {}
            }
        }
    }
}

/// Undefined bytes of `x op y` at `w` bytes. Bitwise operations keep the
/// bytes a defined operand decides (`x & 0` is 0, `x | 0xff` is 0xff);
/// addition and subtraction carry upwards, so a byte is defined when it
/// and every byte below it are; anything else is undefined as a whole.
fn bin_undef(op: BinOp, x: Val, y: Val, w: u8) -> u16 {
    let wb = bytes(w);
    let (xu, yu) = (x.u & wb, y.u & wb);
    if xu | yu == 0 { return 0; }
    let byte = |v: u128, i: u8| (v >> (8 * i as u32)) as u8;
    match op {
        BinOp::And | BinOp::Or => {
            let decides = |v: Val, u: u16, i: u8| u & (1 << i) == 0 && byte(v.v, i) == if op == BinOp::And { 0 } else { 0xff };
            (0..w.min(16)).fold(0u16, |acc, i| {
                let bad = (xu | yu) & (1 << i) != 0 && !decides(x, xu, i) && !decides(y, yu, i);
                acc | (bad as u16) << i
            })
        }
        BinOp::Xor => xu | yu,
        // a defined count: each result byte reads the source bytes its bits
        // come from (`sar` also the sign's)
        BinOp::Shl | BinOp::Shr | BinOp::Sar if yu == 0 && (y.v as u64) < w as u64 * 8 => {
            let k = y.v as i64;
            let bad = |b: i64| b >= 0 && b < w as i64 && xu & (1 << b) != 0;
            (0..w.min(16) as i64).fold(0u16, |acc, i| {
                let (lo, hi) = if op == BinOp::Shl { (8 * i - k, 8 * i + 7 - k) } else { (8 * i + k, 8 * i + 7 + k) };
                let hi = if op == BinOp::Sar { hi.min(8 * w as i64 - 1) } else { hi };
                let any = (lo.max(0) / 8..=hi.max(-1).div_euclid(8)).any(bad) || (op == BinOp::Sar && hi >= 8 * w as i64 - 1 && bad(w as i64 - 1));
                acc | (any as u16) << i
            })
        }
        BinOp::Add | BinOp::Sub => {
            let lowest = (xu | yu).trailing_zeros() as u8;
            wb & !bytes(lowest)
        }
        _ => wb,
    }
}

fn has_label_list(list: &[Ast], b: BlockId) -> bool { list.iter().any(|a| has_label(a, b)) }

fn has_label(a: &Ast, b: BlockId) -> bool {
    match a {
        Ast::Label(x) => *x == b,
        Ast::If(_, x, y) => has_label_list(x, b) || has_label_list(y, b),
        Ast::While(_, l) | Ast::DoWhile(l, _) | Ast::For(_, _, _, l) | Ast::ForNext(_, _, _, l) => has_label_list(l, b),
        Ast::Switch(_, cases) => cases.iter().any(|c| has_label_list(&c.1, b)),
        _ => false,
    }
}

/// Statements printed in `for` headers (as the emitter skips them in place).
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

fn cmp(cc: Cc, a: u128, b: u128, w: u8) -> Res<bool> {
    use Cc::*;
    if cc.is_float() {
        fwidth(w)?;
        let (x, y) = (to_f(a, w), to_f(b, w));
        return Ok(match cc { FEq => x == y, FNe => x != y, FLt => x < y, FLe => x <= y, FGt => x > y, FGe => x >= y, _ => x.is_nan() || y.is_nan() });
    }
    let m = mask128(w);
    let (a, b) = (a & m, b & m);
    let s = |x: u128| if w >= 16 { x as i128 } else { sext(x as u64, w) as i128 };
    Ok(match cc {
        Eq => a == b, Ne => a != b, Ult => a < b, Ule => a <= b, Ugt => a > b, Uge => a >= b,
        Slt => s(a) < s(b), Sle => s(a) <= s(b), Sgt => s(a) > s(b), Sge => s(a) >= s(b),
        _ => unreachable!(),
    })
}

/// Flags of `op` as value bits and "modelled" bits (value << 8).
fn flags(op: FlagOp, a: u128, b: u128, r: u128, w: u8) -> u128 {
    // ZF, SF, PF of the previous flags (the first operand)
    if op == FlagOp::Rot { return (a & (ZF | SF | PF)) | (((a >> 8) & (ZF | SF | PF)) << 8); }
    let w = w.clamp(1, 8);
    let m = mask(w);
    let (a, b, r) = (a as u64 & m, b as u64 & m, r as u64 & m);
    let sign = |x: u64| (x >> (w as u32 * 8 - 1)) & 1 == 1;
    let szp = |r: u64| -> u128 { (if r == 0 { ZF } else { 0 }) | (if sign(r) { SF } else { 0 }) | (if (r as u8).count_ones() % 2 == 0 { PF } else { 0 }) };
    let pack = |val: u128, known: u128| (val & known) | (known << 8);
    let min = 1u64 << (w as u32 * 8 - 1);
    match op {
        FlagOp::Sub => pack(szp(r) | (if a < b { CF } else { 0 }) | (if sign((a ^ b) & (a ^ r)) { OF } else { 0 }), ALL),
        FlagOp::Logic => pack(szp(r), ALL),
        FlagOp::Add => pack(szp(r) | (if r < a { CF } else { 0 }) | (if sign((a ^ r) & (b ^ r)) { OF } else { 0 }), ALL),
        FlagOp::Inc => pack(szp(r) | (if r == min { OF } else { 0 }), ALL & !CF),
        FlagOp::Dec => pack(szp(r) | (if a == min { OF } else { 0 }), ALL & !CF),
        FlagOp::Neg => pack(szp(r) | (if a != 0 { CF } else { 0 }) | (if a == min { OF } else { 0 }), ALL),
        // (a zero count leaves the flags: not modelled; CF is undefined past the width)
        FlagOp::Shift | FlagOp::ShiftR => {
            let n = b & 0xff;
            let bits = w as u64 * 8;
            if n == 0 { 0 }
            else if n > bits { pack(szp(r), ZF | SF | PF) }
            else {
                let at = if op == FlagOp::ShiftR { n - 1 } else { bits - n };
                pack(szp(r) | if (a >> at) & 1 == 1 { CF } else { 0 }, ZF | SF | PF | CF)
            }
        }
        FlagOp::Bt => pack(if (a >> (b & (w as u64 * 8 - 1))) & 1 == 1 { CF } else { 0 }, CF),
        FlagOp::FCmp => {
            let (x, y) = (to_f(a as u128, w), to_f(b as u128, w));
            let v = if x.is_nan() || y.is_nan() { ZF | PF | CF } else if x < y { CF } else if x == y { ZF } else { 0 };
            pack(v, ALL)
        }
        FlagOp::UMul => {
            let p = a as u128 * b as u128;
            let hi = p >> (w as u32 * 8) != 0;
            pack(if hi { CF | OF } else { 0 }, CF | OF)
        }
        FlagOp::Sahf => { let a = a as u128; pack((a & 1) * CF | ((a >> 2) & 1) * PF | ((a >> 6) & 1) * ZF | ((a >> 7) & 1) * SF, CF | PF | ZF | SF) }
        FlagOp::Rot | FlagOp::Other => 0,
    }
}

fn cond(cc: X86Cc, f: u128) -> Option<bool> {
    let known = f >> 8;
    let get = |b: u128| if known & b != 0 { Some(f & b != 0) } else { None };
    use X86Cc::*;
    Some(match cc {
        O => get(OF)?, No => !get(OF)?, B => get(CF)?, Ae => !get(CF)?, E => get(ZF)?, Ne => !get(ZF)?,
        Be => get(CF)? || get(ZF)?, A => !get(CF)? && !get(ZF)?, S => get(SF)?, Ns => !get(SF)?,
        P => get(PF)?, Np => !get(PF)?, L => get(SF)? != get(OF)?, Ge => get(SF)? == get(OF)?,
        Le => get(ZF)? || get(SF)? != get(OF)?, G => !get(ZF)? && get(SF)? == get(OF)?,
    })
}

fn result(r: Res<Option<Val>>, it: Interp) -> CodeRun {
    match r {
        Ok(v) => it.finish(Exit::Ret, v),
        Err(e) => it.finish(e, None),
    }
}

/// Run the final IL graph once.
pub fn run_graph(img: &Image, f: &Func, params: &HashMap<VarId, usize>, inp: &Inputs, max: usize) -> CodeRun {
    let mut it = Interp::new(img, f, params, inp, max);
    let r = it.graph();
    result(r, it)
}

/// Run the structured AST (the printed C) once.
pub fn run_ast(img: &Image, f: &Func, ast: &[Ast], params: &HashMap<VarId, usize>, inp: &Inputs, max: usize) -> CodeRun {
    let mut it = Interp::new(img, f, params, inp, max);
    for_parts(ast, &mut it.skip);
    let r = match it.list(ast, None) {
        Ok(Flow::Return(v)) => Ok(v),
        Ok(Flow::Next) => Ok(None),
        Ok(Flow::Stop) => Err(Exit::Stop),
        Ok(Flow::Goto(b)) => Err(Exit::Unknown(format!("goto to a missing label {b}"))),
        Ok(Flow::Break | Flow::Continue) => Err(Exit::Unknown("break or continue outside a loop".into())),
        Err(e) => Err(e),
    };
    result(r, it)
}
