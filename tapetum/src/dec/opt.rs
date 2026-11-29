//! Expression simplification, propagation (copies, single-use expressions,
//! loads with no intervening memory write) and dead-code elimination.

use super::il::*;
use std::collections::{HashMap, HashSet};

fn fold_bin(op: BinOp, a: u64, b: u64, w: u8) -> Option<u64> {
    if w > 8 { return None; }
    let m = mask(w);
    let bits = w as u32 * 8;
    let (a, b) = (a & m, b & m);
    let sa = sext(a, w);
    let sb = sext(b, w);
    Some(m & match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::And => a & b,
        BinOp::Or => a | b,
        BinOp::Xor => a ^ b,
        BinOp::Shl => if b >= bits as u64 { 0 } else { a << b },
        BinOp::Shr => if b >= bits as u64 { 0 } else { a >> b },
        BinOp::Sar => if b >= bits as u64 { (sa >> (bits - 1)) as u64 } else { (sa >> b) as u64 },
        BinOp::UDiv if b != 0 => a / b,
        BinOp::URem if b != 0 => a % b,
        BinOp::SDiv | BinOp::SDivExact if b != 0 && !(sb == -1 && sa == i64::MIN) => (sa / sb) as u64,
        BinOp::SRem if b != 0 && !(sb == -1 && sa == i64::MIN) => (sa % sb) as u64,
        _ => return None,
    })
}

fn is_comm(op: BinOp) -> bool { matches!(op, BinOp::Add | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::FAdd | BinOp::FMul) }

/// Condition `cc` on flags produced by `op`.
fn flags_cond(cc: X86Cc, op: FlagOp, a: &Expr, b: &Expr, r: &Expr, w: u8) -> Option<Expr> {
    use X86Cc as X;
    let z = || Expr::c(0, w);
    let ab = |c: Cc| Some(Expr::cmp(c, a.clone(), b.clone(), w));
    let r0 = |c: Cc| Some(Expr::cmp(c, r.clone(), z(), w));
    let t = || Some(Expr::c(1, 1));
    let f = || Some(Expr::c(0, 1));
    match op {
        FlagOp::Sub => match cc {
            X::E => ab(Cc::Eq), X::Ne => ab(Cc::Ne), X::B => ab(Cc::Ult), X::Ae => ab(Cc::Uge), X::A => ab(Cc::Ugt), X::Be => ab(Cc::Ule),
            X::L => ab(Cc::Slt), X::Ge => ab(Cc::Sge), X::G => ab(Cc::Sgt), X::Le => ab(Cc::Sle),
            X::S => r0(Cc::Slt), X::Ns => r0(Cc::Sge),
            // signed overflow: the operands differ in sign, the result in sign from a
            X::O | X::No => {
                let x = Expr::bin(BinOp::And, Expr::bin(BinOp::Xor, a.clone(), b.clone(), w), Expr::bin(BinOp::Xor, a.clone(), r.clone(), w), w);
                Some(Expr::cmp(if cc == X::O { Cc::Slt } else { Cc::Sge }, x, z(), w))
            }
            _ => None,
        },
        FlagOp::Logic => match cc {
            X::E | X::Be => r0(Cc::Eq), X::Ne | X::A => r0(Cc::Ne), X::S | X::L => r0(Cc::Slt), X::Ns | X::Ge => r0(Cc::Sge),
            X::G => r0(Cc::Sgt), X::Le => r0(Cc::Sle), X::B | X::O => f(), X::Ae | X::No => t(),
            _ => None,
        },
        FlagOp::Add | FlagOp::Inc | FlagOp::Dec | FlagOp::Shift | FlagOp::ShiftR => match cc {
            X::E => r0(Cc::Eq), X::Ne => r0(Cc::Ne), X::S => r0(Cc::Slt), X::Ns => r0(Cc::Sge),
            // signed conditions read SF^OF: exact in C terms (no wrap-around)
            X::L if !matches!(op, FlagOp::Shift | FlagOp::ShiftR) => r0(Cc::Slt), X::Ge if !matches!(op, FlagOp::Shift | FlagOp::ShiftR) => r0(Cc::Sge),
            X::G if !matches!(op, FlagOp::Shift | FlagOp::ShiftR) => r0(Cc::Sgt), X::Le if !matches!(op, FlagOp::Shift | FlagOp::ShiftR) => r0(Cc::Sle),
            // the last bit shifted out (a constant count within the width)
            X::B | X::Ae if matches!(op, FlagOp::Shift | FlagOp::ShiftR) && b.as_const().is_some_and(|c| c >= 1 && c <= w as u64 * 8) => {
                let c = b.as_const().unwrap();
                let at = if op == FlagOp::ShiftR { c - 1 } else { w as u64 * 8 - c };
                let bit = Expr::bin(BinOp::And, Expr::bin(BinOp::Shr, a.clone(), Expr::c(at, 1), w), Expr::c(1, w), w);
                Some(Expr::cmp(if cc == X::B { Cc::Ne } else { Cc::Eq }, bit, z(), w))
            }
            X::B if op == FlagOp::Add => Some(Expr::cmp(Cc::Ult, r.clone(), a.clone(), w)),
            X::Ae if op == FlagOp::Add => Some(Expr::cmp(Cc::Uge, r.clone(), a.clone(), w)),
            // CF | ZF
            X::Be if op == FlagOp::Add => Some(Expr::LOr(bx(Expr::cmp(Cc::Ult, r.clone(), a.clone(), w)), bx(Expr::cmp(Cc::Eq, r.clone(), z(), w)))),
            X::A if op == FlagOp::Add => Some(Expr::LAnd(bx(Expr::cmp(Cc::Uge, r.clone(), a.clone(), w)), bx(Expr::cmp(Cc::Ne, r.clone(), z(), w)))),
            // signed overflow: both operands differ in sign from the result
            X::O | X::No if op == FlagOp::Add => {
                let x = Expr::bin(BinOp::And, Expr::bin(BinOp::Xor, a.clone(), r.clone(), w), Expr::bin(BinOp::Xor, b.clone(), r.clone(), w), w);
                Some(Expr::cmp(if cc == X::O { Cc::Slt } else { Cc::Sge }, x, z(), w))
            }
            _ => None,
        },
        // `sahf`: CF, PF, ZF, SF are bits 0, 2, 6, 7 of a
        FlagOp::Sahf => {
            let bits = |m: u64, set: bool| Some(Expr::cmp(if set { Cc::Ne } else { Cc::Eq }, Expr::bin(BinOp::And, a.clone(), Expr::c(m, 1), 1), Expr::c(0, 1), 1));
            match cc {
                X::B => bits(1, true), X::Ae => bits(1, false), X::E => bits(0x40, true), X::Ne => bits(0x40, false),
                X::Be => bits(0x41, true), X::A => bits(0x41, false), X::P => bits(4, true), X::Np => bits(4, false),
                X::S => bits(0x80, true), X::Ns => bits(0x80, false),
                _ => None,
            }
        }
        FlagOp::Neg => match cc {
            X::E => Some(Expr::cmp(Cc::Eq, a.clone(), z(), w)), X::Ne | X::B => Some(Expr::cmp(Cc::Ne, a.clone(), z(), w)),
            X::Ae => Some(Expr::cmp(Cc::Eq, a.clone(), z(), w)), X::S => r0(Cc::Slt), X::Ns => r0(Cc::Sge),
            _ => None,
        },
        FlagOp::Bt => {
            let bit = Expr::bin(BinOp::And, Expr::bin(BinOp::Shr, a.clone(), b.clone(), w), Expr::c(1, w), w);
            match cc { X::B => Some(Expr::cmp(Cc::Ne, bit, z(), w)), X::Ae => Some(Expr::cmp(Cc::Eq, bit, z(), w)), _ => None }
        }
        // unordered (a NaN) sets ZF, PF and CF: the tests that read CF or ZF
        // hold for it, C's `<`, `<=` and `==` do not
        FlagOp::FCmp => {
            let f = |c: Cc| Expr::cmp(c, a.clone(), b.clone(), w);
            match cc {
                X::A => ab(Cc::FGt), X::Ae => ab(Cc::FGe), X::P => ab(Cc::FUno),
                X::B => Some(Expr::not(f(Cc::FGe))), X::Be => Some(Expr::not(f(Cc::FGt))), X::Np => Some(Expr::not(f(Cc::FUno))),
                X::E => Some(Expr::LOr(bx(f(Cc::FEq)), bx(f(Cc::FUno)))),
                X::Ne => Some(Expr::LAnd(bx(f(Cc::FNe)), bx(Expr::not(f(Cc::FUno))))),
                _ => None,
            }
        }
        FlagOp::UMul => {
            // by a constant k: the product wraps exactly when x > MAX / k
            let over = match (a.as_const(), b.as_const()) {
                (Some(k), _) if k > 1 => Expr::cmp(Cc::Ugt, b.clone(), Expr::c(mask(w) / k, w), w),
                (_, Some(k)) if k > 1 => Expr::cmp(Cc::Ugt, a.clone(), Expr::c(mask(w) / k, w), w),
                (Some(_), _) | (_, Some(_)) => Expr::c(0, 1),
                _ => Expr::cmp(Cc::Ne, Expr::bin(BinOp::UMulH, a.clone(), b.clone(), w), z(), w),
            };
            match cc {
                X::B | X::O => Some(over),
                X::Ae | X::No => Some(Expr::not(over)),
                _ => None,
            }
        }
        FlagOp::Rot => match cc {
            X::E | X::Ne | X::S | X::Ns | X::P | X::Np => Some(Expr::Cond(cc, bx(a.clone()))),
            _ => None,
        },
        FlagOp::Other => None,
    }
}

/// `isunordered(a, b) || x`: `x` when it holds for unordered operands
/// (`a != b`, `!(a < b)`…), and `u || (y && !u)` is `u || y`.
fn unordered_or(u: &Expr, x: &Expr) -> Option<Expr> {
    let Expr::Cmp(Cc::FUno, ua, ub, _) = u else { return None };
    let same = |p: &Expr, q: &Expr| p == &**ua && q == &**ub;
    match x {
        Expr::Cmp(Cc::FNe, p, q, _) if same(p, q) => Some(x.clone()),
        Expr::Un(UnOp::LNot, c, _) if matches!(&**c, Expr::Cmp(cc, p, q, _) if cc.is_float() && same(p, q)) => Some(x.clone()),
        Expr::LAnd(y, z) if **z == Expr::not(u.clone()) => Some(Expr::LOr(bx(u.clone()), y.clone())).map(|e| unordered_or(u, y).unwrap_or(e)),
        Expr::LAnd(z, y) if **z == Expr::not(u.clone()) => Some(Expr::LOr(bx(u.clone()), y.clone())).map(|e| unordered_or(u, y).unwrap_or(e)),
        _ => None,
    }
}

/// `!isunordered(a, b) && x`: `x` when it fails for unordered operands
/// (`a == b`, `a < b`…), and `!u && (y || u)` is `!u && y`.
fn ordered_and(nu: &Expr, x: &Expr) -> Option<Expr> {
    let Expr::Un(UnOp::LNot, u, _) = nu else { return None };
    let Expr::Cmp(Cc::FUno, ua, ub, _) = &**u else { return None };
    let same = |p: &Expr, q: &Expr| p == &**ua && q == &**ub;
    match x {
        Expr::Cmp(cc, p, q, _) if matches!(cc, Cc::FEq | Cc::FLt | Cc::FLe | Cc::FGt | Cc::FGe) && same(p, q) => Some(x.clone()),
        Expr::LOr(y, z) if **z == **u => Some(Expr::LAnd(bx(nu.clone()), y.clone())).map(|e| ordered_and(nu, y).unwrap_or(e)),
        Expr::LOr(z, y) if **z == **u => Some(Expr::LAnd(bx(nu.clone()), y.clone())).map(|e| ordered_and(nu, y).unwrap_or(e)),
        _ => None,
    }
}

pub fn simplify(e: Expr, vars: &[VarInfo]) -> Expr {
    let e = match e {
        Expr::Load(a, w) => Expr::Load(bx(simplify(*a, vars)), w),
        Expr::Bin(op, a, b, w) => Expr::Bin(op, bx(simplify(*a, vars)), bx(simplify(*b, vars)), w),
        Expr::Un(op, a, w) => Expr::Un(op, bx(simplify(*a, vars)), w),
        Expr::Cmp(cc, a, b, w) => Expr::Cmp(cc, bx(simplify(*a, vars)), bx(simplify(*b, vars)), w),
        Expr::LAnd(a, b) => Expr::LAnd(bx(simplify(*a, vars)), bx(simplify(*b, vars))),
        Expr::LOr(a, b) => Expr::LOr(bx(simplify(*a, vars)), bx(simplify(*b, vars))),
        Expr::Ext(s, a, f, t) => Expr::Ext(s, bx(simplify(*a, vars)), f, t),
        Expr::Trunc(a, t) => Expr::Trunc(bx(simplify(*a, vars)), t),
        Expr::Flags(op, a, b, r, w) => Expr::Flags(op, bx(simplify(*a, vars)), bx(simplify(*b, vars)), bx(simplify(*r, vars)), w),
        Expr::Cond(cc, a) => Expr::Cond(cc, bx(simplify(*a, vars))),
        Expr::Select(c, a, b, w) => Expr::Select(bx(simplify(*c, vars)), bx(simplify(*a, vars)), bx(simplify(*b, vars)), w),
        Expr::Intrin(n, args, w) => Expr::Intrin(n, args.into_iter().map(|a| simplify(a, vars)).collect(), w),
        e => e,
    };
    rules(e, vars)
}

fn rules(e: Expr, vars: &[VarInfo]) -> Expr {
    use BinOp as B;
    match e {
        Expr::Bin(op, a, b, w) => {
            let (mut a, mut b) = (*a, *b);
            if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
                if let Some(v) = fold_bin(op, x, y, w) { return Expr::Const(v, w); }
            }
            if is_comm(op) && a.as_const().is_some() && b.as_const().is_none() { std::mem::swap(&mut a, &mut b); }
            let bc = b.as_const();
            match (op, bc) {
                (B::Add | B::Sub | B::Or | B::Xor | B::Shl | B::Shr | B::Sar | B::Rol | B::Ror, Some(0)) => return a,
                (B::Mul | B::And, Some(0)) => return Expr::c(0, w),
                (B::Mul | B::UDiv | B::SDiv | B::SDivExact, Some(1)) => return a,
                (B::And, Some(c)) if c == mask(w) && w <= 8 => return a,
                (B::Or, Some(c)) if c == mask(w) && w <= 8 => return Expr::Const(c, w),
                (B::Xor, Some(c)) if c == mask(w) && w <= 8 => return rules(Expr::Un(UnOp::Not, bx(a), w), vars),
                // -(c) & k (sbb/neg mask): c ? k : 0
                (B::And, Some(k)) if matches!(&a, Expr::Un(UnOp::Neg, x, _) if matches!(&**x, Expr::Ext(false, c, 1, _) if c.is_bool())) => {
                    if let Expr::Un(UnOp::Neg, x, _) = a { if let Expr::Ext(false, c, 1, _) = *x {
                        return Expr::Select(c, bx(Expr::c(k, w)), bx(Expr::c(0, w)), w);
                    } }
                    unreachable!()
                }
                // c ? k1 : k2 plus a constant: c ? k1 + k : k2 + k
                (B::Add | B::Sub | B::Or | B::Xor, Some(k)) if matches!(&a, Expr::Select(_, p, q, _) if p.as_const().is_some() && q.as_const().is_some()) => {
                    if let Expr::Select(c, p, q, _) = a {
                        let (p, q) = (p.as_const().unwrap(), q.as_const().unwrap());
                        if let (Some(x), Some(y)) = (fold_bin(op, p, k, w), fold_bin(op, q, k, w)) {
                            return Expr::Select(c, bx(Expr::c(x, w)), bx(Expr::c(y, w)), w);
                        }
                        return Expr::Bin(op, bx(Expr::Select(c, bx(Expr::c(p, w)), bx(Expr::c(q, w)), w)), bx(Expr::c(k, w)), w);
                    }
                    unreachable!()
                }
                // ((x & k1) | y) & k with k1 & k == 0: the bytes of a partial
                // register write read back (`mov al, [bx]; sub ah, ah`)
                (B::And, Some(k)) if matches!(&a, Expr::Bin(B::Or, p, _, _) if matches!(&**p, Expr::Bin(B::And, _, k1, _) if k1.as_const().is_some_and(|k1| k1 & k == 0))) => {
                    if let Expr::Bin(B::Or, _, y, _) = a { return rules(Expr::bin(B::And, *y, Expr::c(k, w), w), vars); }
                    unreachable!()
                }
                // x >> 31 (logical, 32 bits): the sign bit, x < 0
                (B::Shr, Some(k)) if w <= 8 && k == 8 * w as u64 - 1 => {
                    return Expr::Ext(false, bx(Expr::Cmp(Cc::Slt, bx(a), bx(Expr::c(0, w)), w)), 1, w);
                }
                // a boolean flipped by xor 1: the opposite test
                (B::Xor, Some(1)) => match a {
                    Expr::Ext(false, c, 1, _) if c.is_bool() => return Expr::Ext(false, bx(simplify(Expr::not(*c), vars)), 1, w),
                    c if c.is_bool() && w == 1 => return simplify(Expr::not(c), vars),
                    _ => {}
                },
                _ => {}
            }
            if a == b {
                match op {
                    B::Sub | B::Xor => return Expr::c(0, w),
                    B::And | B::Or => return a,
                    _ => {}
                }
            }
            if op == B::Sub && a.as_const() == Some(0) { return Expr::Un(UnOp::Neg, bx(b), w); }
            // the kept bytes of a partial write over an unknown register
            // (`mov r8b, 1` after a call): any value will do, take zero
            if op == B::And && matches!(a, Expr::Undef(_)) && bc.is_some() { return Expr::c(0, w); }
            // 0 << n, 0 >> n, 0 * x, 0 & x: zero at any width (128-bit dividends)
            if a.as_const() == Some(0) && matches!(op, B::Shl | B::Shr | B::Sar | B::Mul | B::And) { return Expr::c(0, w); }
            // stack addresses and constant offsets
            if matches!(op, B::Add | B::Sub) {
                if let (Expr::StackAddr(o), Some(c)) = (&a, bc) {
                    let c = sext(c, w);
                    return Expr::StackAddr(if op == B::Add { o.wrapping_add(c) } else { o.wrapping_sub(c) });
                }
                if let Some(c) = bc.filter(|_| w <= 8) {
                    let mut off = if op == B::Add { sext(c, w) } else { sext(c, w).wrapping_neg() };
                    // (x ± c1) ± c2
                    let mut base = a;
                    if let Expr::Bin(iop @ (B::Add | B::Sub), ia, ib, iw) = &base {
                        if *iw == w { if let Some(c1) = ib.as_const() {
                            off = off.wrapping_add(if *iop == B::Add { sext(c1, w) } else { sext(c1, w).wrapping_neg() });
                            base = (**ia).clone();
                        } }
                    }
                    if let Expr::StackAddr(o) = base { return Expr::StackAddr(o.wrapping_add(off)); }
                    if off == 0 { return base; }
                    return if off < 0 && off != i64::MIN { Expr::bin(B::Sub, base, Expr::c(off.wrapping_neg() as u64, w), w) }
                        else { Expr::bin(B::Add, base, Expr::c(off as u64, w), w) };
                }
            }
            // division by a constant through a magic multiplier
            if let Some(e) = magic_division(op, &a, &b, w) { return e; }
            // signed division by 2^k: (x + bias) >> k, bias = 2^k - 1 for x < 0
            if op == B::Sar { if let Some(e) = pow2_division(&a, &b, w) { return e; } }
            // arithmetic on one boolean and constants only: c ? v1 : v0
            {
                let e = Expr::Bin(op, bx(a.clone()), bx(b.clone()), w);
                if e.size() >= 6 { if let Some(sel) = bool_choice(&e, w, vars) { return sel; } }
            }
            // x + (-y) / dividend hi:lo patterns
            if op == B::Add { if let Expr::Un(UnOp::Neg, y, _) = &b { return Expr::bin(B::Sub, a, (**y).clone(), w); } }
            if op == B::Or {
                // (sar(lo, n-1) : lo) is the sign extension of lo
                if let (Expr::Bin(B::Shl, hi, sh, _), Expr::Ext(false, lo, lw, _)) = (&a, &b) {
                    if sh.as_const() == Some(*lw as u64 * 8) {
                        if let Expr::Ext(false, h, hw, _) = &**hi {
                            if hw == lw {
                                if let Expr::Bin(B::Sar, x, n, _) = &**h {
                                    if **x == **lo && n.as_const() == Some(*lw as u64 * 8 - 1) { return Expr::Ext(true, lo.clone(), *lw, w); }
                                }
                            }
                        }
                    }
                }
            }
            Expr::Bin(op, bx(a), bx(b), w)
        }
        Expr::Un(op, a, w) => {
            let a = *a;
            if let Some(c) = a.as_const() {
                match op {
                    UnOp::Neg if w <= 8 => return Expr::c(c.wrapping_neg(), w),
                    UnOp::Not if w <= 8 => return Expr::c(!c, w),
                    UnOp::LNot => return Expr::c((c == 0) as u64, 1),
                    _ => {}
                }
            }
            match (op, &a) {
                // C's `!=` is `!(==)` for floats too (NaN included)
                (UnOp::LNot, Expr::Cmp(cc, x, y, cw)) if !cc.is_float() || matches!(cc, Cc::FEq | Cc::FNe) => return Expr::Cmp(cc.negate(), x.clone(), y.clone(), *cw),
                (UnOp::LNot, Expr::Un(UnOp::LNot, x, _)) => return (**x).clone(),
                (UnOp::LNot, Expr::LAnd(x, y)) => return simplify(Expr::LOr(bx(Expr::not((**x).clone())), bx(Expr::not((**y).clone()))), vars),
                (UnOp::LNot, Expr::LOr(x, y)) => return simplify(Expr::LAnd(bx(Expr::not((**x).clone())), bx(Expr::not((**y).clone()))), vars),
                (UnOp::Neg, Expr::Un(UnOp::Neg, x, _)) | (UnOp::Not, Expr::Un(UnOp::Not, x, _)) => return (**x).clone(),
                // ~(c - x) = x - c - 1 (`not cx` after `repne scasb` from -1)
                (UnOp::Not, Expr::Bin(BinOp::Sub, c, x, bw)) if *bw == w && w <= 8 && c.as_const().is_some() => {
                    let k = c.as_const().unwrap().wrapping_neg().wrapping_sub(1);
                    return rules(Expr::bin(BinOp::Add, (**x).clone(), Expr::c(k, w), w), vars);
                }
                _ => {}
            }
            Expr::Un(op, bx(a), w)
        }
        Expr::Ext(s, a, from, to) => {
            let a = *a;
            if from >= to { return if from == to { a } else { rules(Expr::Trunc(bx(a), to), vars) }; }
            if let Some(c) = a.as_const() {
                return Expr::c(if s { sext(c, from) as u64 } else { c & mask(from) }, to);
            }
            if let Expr::Ext(s2, x, f2, _) = &a {
                if *s2 == s || (!*s2 && s && f2 < &from) { return Expr::Ext(*s2, x.clone(), *f2, to); }
            }
            Expr::Ext(s, bx(a), from, to)
        }
        Expr::Trunc(a, to) => trunc(*a, to, vars),
        Expr::Cmp(cc, a, b, w) => cmp_rules(cc, *a, *b, w, vars),
        Expr::Cond(cc, f) => {
            if let Expr::Flags(op, a, b, r, w) = &*f {
                if let Some(e) = flags_cond(cc, *op, a, b, r, *w) { return rules(e, vars); }
            }
            Expr::Cond(cc, f)
        }
        Expr::Select(c, a, b, w) => {
            if a == b { return *a; }
            if let Some(k) = c.as_const() { return if k != 0 { *a } else { *b }; }
            // a choice between a boolean and 0: `c && x` (gcc's `setnp; cmovne`)
            if c.is_bool() {
                let boolean = |e: &Expr| match e { Expr::Ext(false, x, 1, _) if x.is_bool() => Some((**x).clone()), x if w == 1 && x.is_bool() => Some(x.clone()), _ => None };
                let both = if b.as_const() == Some(0) { boolean(&a).map(|x| Expr::LAnd(c.clone(), bx(x))) }
                    else if a.as_const() == Some(0) { boolean(&b).map(|x| Expr::LAnd(bx(Expr::not((*c).clone())), bx(x))) } else { None };
                if let Some(e) = both {
                    let e = simplify(e, vars);
                    return if w == 1 { e } else { Expr::Ext(false, bx(e), 1, w) };
                }
            }
            Expr::Select(c, a, b, w)
        }
        Expr::LOr(a, b) => match unordered_or(&a, &b).or_else(|| unordered_or(&b, &a)) { Some(e) => e, None => Expr::LOr(a, b) },
        Expr::LAnd(a, b) => match ordered_and(&a, &b).or_else(|| ordered_and(&b, &a)) { Some(e) => e, None => Expr::LAnd(a, b) },
        e => e,
    }
}

/// The divisor `d` such that `(x * m) >> (n + s)` (high half of an n-bit
/// product, then `s` more bits) equals `x / d`; checked on edge values.
fn magic_divisor(m: u64, s: u32, n: u32, signed: bool) -> Option<u64> {
    if m == 0 || s > 63 || n == 0 || n > 64 { return None; }
    let two = 1u128 << (n + s);
    let d0 = (two / m as u128) as u64;
    for d in [d0, d0.wrapping_add(1)] {
        if d < 2 || (n < 64 && d >= 1u64 << n) { continue; }
        let ok = |x: i128| -> bool {
            if signed {
                // high-half signed multiply, arithmetic shift, + 1 when negative
                let p = x * (sext_m(m, n) as i128);
                let q = (p >> (n + s)) + if x < 0 { 1 } else { 0 };
                q == x / d as i128
            } else {
                let p = (x as u128) * m as u128;
                (p >> (n + s)) as i128 == x / d as i128
            }
        };
        let max: i128 = if signed { (1i128 << (n - 1)) - 1 } else { (1i128 << n) - 1 };
        let min: i128 = if signed { -(1i128 << (n - 1)) } else { 0 };
        // max and the last multiple of d below it, less one, bound the error
        // of a too short magic (it grows with x within a residue class)
        let last = (max / d as i128) * d as i128 - 1;
        let mut tests: Vec<i128> = vec![0, 1, max, max - 1, last, d as i128, d as i128 - 1, d as i128 + 1];
        if signed { tests.extend([min, min + 1, -1, -last, -(d as i128), -(d as i128) - 1, -(d as i128) + 1]); }
        let mut k: i128 = 3;
        while k < max / (d as i128).max(1) {
            for r in [-1i128, 0, 1] { let x = k * d as i128 + r; if x <= max && x >= min { tests.push(x); if signed { tests.push(-x); } } }
            k = k * 7 + 5;
        }
        if tests.into_iter().filter(|x| *x >= min && *x <= max).all(ok) { return Some(d); }
    }
    None
}

/// Signed divisor implemented by `((x * mul) >> (n + s)) + (x < 0)` for an
/// n-bit x, `mul` the effective (positive) multiplier; checked on edge values.
fn signed_divisor(mul: i128, s: u32, n: u32) -> Option<u64> {
    // x * mul stays within 128 bits
    if mul <= 0 || mul >= 1i128 << n || s > 63 || n == 0 || n > 64 { return None; }
    let two = 1i128 << (n + s);
    let d0 = two / mul;
    let max: i128 = (1i128 << (n - 1)) - 1;
    let min: i128 = -(1i128 << (n - 1));
    for d in [d0, d0 + 1] {
        if d < 2 || d > max { continue; }
        let ok = |x: i128| ((x * mul) >> (n + s)) + if x < 0 { 1 } else { 0 } == x / d;
        let last = (max / d) * d - 1;
        let mut tests: Vec<i128> = vec![0, 1, -1, max, max - 1, min, min + 1, last, -last, d, d - 1, d + 1, -d, -d - 1, -d + 1];
        let mut k: i128 = 3;
        while k < max / d {
            for r in [-1i128, 0, 1] { let x = k * d + r; if x <= max { tests.push(x); tests.push(-x); } }
            k = k * 7 + 5;
        }
        if tests.into_iter().filter(|x| *x >= min && *x <= max).all(ok) { return Some(d as u64); }
    }
    None
}

fn sext_m(m: u64, n: u32) -> i64 { if n >= 64 { m as i64 } else { let s = 64 - n; ((m << s) as i64) >> s } }

/// `umulh(x, M) >> s`, `(uint64)x32 * M >> (32 + s)`, signed forms with the
/// sign correction: the division they implement.
/// `e` built from one boolean test and constants: `c ? e[c := 1] : e[c := 0]`.
fn bool_choice(e: &Expr, w: u8, vars: &[VarInfo]) -> Option<Expr> {
    fn find<'e>(e: &'e Expr, c: &mut Option<&'e Expr>) -> bool {
        if e.is_bool() && !matches!(e, Expr::Const(..)) {
            return match c { Some(x) => *x == e, None => { *c = Some(e); true } };
        }
        match e {
            Expr::Const(..) => true,
            Expr::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Shl, a, b, _) => find(a, c) && find(b, c),
            Expr::Un(UnOp::Neg | UnOp::Not, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) => find(a, c),
            _ => false,
        }
    }
    let mut c = None;
    if !find(e, &mut c) { return None; }
    let c = c?.clone();
    let at = |v: u64| -> Option<u64> {
        let mut x = e.clone();
        x.subst_expr(&c, &Expr::Const(v, 1));
        simplify(x, vars).as_const()
    };
    let (v0, v1) = (at(0)?, at(1)?);
    Some(Expr::Select(bx(c), bx(Expr::c(v1, w)), bx(Expr::c(v0, w)), w))
}

/// `(x + ((x >> (n-1)) & (2^k - 1))) >> k`, its `(uint)(x >> (n-1)) >> (n-k)`
/// form and, for k = 1, `(x + (x < 0)) >> 1`: the signed quotient x / 2^k.
fn pow2_division(a: &Expr, b: &Expr, w: u8) -> Option<Expr> {
    let k = b.as_const()?;
    let bits = 8 * w as u64;
    if k == 0 || k >= bits { return None; }
    // gcc: (x < 0 ? x + 2^k - 1 : x) >> k
    if let Expr::Select(c, p, q, _) = a {
        let (neg, pos, y) = match &**c {
            Expr::Cmp(Cc::Slt, y, z, _) if z.as_const() == Some(0) => (p, q, y),
            Expr::Cmp(Cc::Sge, y, z, _) if z.as_const() == Some(0) => (q, p, y),
            _ => return None,
        };
        let biased = matches!(&**neg, Expr::Bin(BinOp::Add, v, m, _) if **v == **y && m.as_const() == Some((1u64 << k) - 1));
        return (**pos == **y && biased).then(|| Expr::Bin(BinOp::SDiv, y.clone(), bx(Expr::c(1u64 << k, w)), w));
    }
    let Expr::Bin(BinOp::Add, l, r, _) = a else { return None };
    // the bias on either side of the sum
    for (x, bias) in [(l, r), (r, l)] {
        let sign_of = |e: &Expr| matches!(e, Expr::Bin(BinOp::Sar, y, s, _) if **y == **x && s.as_const() == Some(bits - 1));
        fn bare(e: &Expr) -> &Expr { match e { Expr::Ext(false, y, _, _) | Expr::Trunc(y, _) => bare(y), e => e } }
        let ok = match &**bias {
            Expr::Bin(BinOp::And, s, m, _) => sign_of(s) && m.as_const() == Some((1u64 << k) - 1),
            Expr::Bin(BinOp::Shr, s, n, _) => sign_of(s) && n.as_const() == Some(bits - k),
            e => k == 1 && matches!(bare(e), Expr::Cmp(Cc::Slt, y, z, _) if **y == **x && z.as_const() == Some(0)),
        };
        if ok { return Some(Expr::Bin(BinOp::SDiv, x.clone(), bx(Expr::c(1u64 << k, w)), w)); }
    }
    None
}

/// `smulh(x, M)` at width `w` (the constant either side): (x, M).
fn signed_mulh(e: &Expr, w: u8) -> Option<(Expr, u64)> {
    let Expr::Bin(BinOp::SMulH, x, m, ew) = e else { return None };
    if *ew != w { return None; }
    match (x.as_const(), m.as_const()) {
        (_, Some(c)) => Some(((**x).clone(), c)),
        (Some(c), None) => Some(((**m).clone(), c)),
        _ => None,
    }
}

/// Signed division by a constant: q = smulh(x, M) >> s, plus one when
/// negative: MSVC adds `q < 0` (q's sign bit), gcc subtracts `x >> (n-1)`
/// (0 or -1); q and x have the same sign for a positive magic. `val` gives
/// the value of a variable (its SSA definition) or the expression itself.
pub(crate) fn signed_magic(op: BinOp, a: &Expr, b: &Expr, w: u8, val: &dyn Fn(&Expr) -> Expr) -> Option<Expr> {
    if !matches!(op, BinOp::Add | BinOp::Sub) || !(w == 8 || w == 4) { return None; }
    // the 64-bit quotient corrected at 32 bits: (int)q + (q < 0)
    if w == 4 && op == BinOp::Add {
        for (t, c) in [(a, b), (b, a)] {
            let (Expr::Trunc(q8, 4), Expr::Ext(false, cmp, 1, 4)) = (val(t), val(c)) else { continue };
            let Expr::Cmp(Cc::Slt, _, _, 8) = val(&cmp) else { continue };
            if let Some(d) = signed_magic(BinOp::Add, &q8, &Expr::Ext(false, cmp, 1, 8), 8, val) { return Some(Expr::Trunc(bx(d), 4)); }
        }
    }
    let n = 8 * w as u32;
    let shift_of = |e: &Expr| e.as_const().map(|c| c as u32);
    // the high half, `mulh(x, M)` or `mulh(x, M) + x` (a magic of n + 1
    // bits): (x, effective multiplier)
    let high = |e: &Expr| -> Option<(Expr, i128)> {
        match val(e) {
            h @ Expr::Bin(BinOp::SMulH, ..) => { let (x, m) = signed_mulh(&h, w)?; Some((x, sext_m(m, n) as i128)) }
            Expr::Bin(BinOp::Add, p, r, aw) if aw == w => {
                for (h, y) in [(&p, &r), (&r, &p)] {
                    if let Some((x, m)) = signed_mulh(&val(h), w) {
                        if **y == x || val(y) == x { return Some((x, sext_m(m, n) as i128 + (1i128 << n))); }
                    }
                }
                None
            }
            _ => None,
        }
    };
    // the quotient before the correction: (x, multiplier, shift)
    let quotient = |q: &Expr| -> Option<(Expr, i128, u32)> {
        match val(q) {
            Expr::Bin(BinOp::Sar, h, s, qw) if qw == w => { let (x, m) = high(&h)?; Some((x, m, shift_of(&s)?)) }
            e @ (Expr::Bin(BinOp::SMulH, ..) | Expr::Bin(BinOp::Add, ..)) => { let (x, m) = high(&e)?; Some((x, m, 0)) }
            // gcc, 32 bits: (int)((int64_t)x * M >> (32 + s)), M < 2^31
            Expr::Trunc(p, 4) if w == 4 => match val(&p) {
                Expr::Bin(BinOp::Sar, prod, k, 8) => {
                    let Expr::Bin(BinOp::Mul, xe, mm, 8) = val(&prod) else { return None };
                    let (Expr::Ext(true, x, 4, 8), Some(m)) = (val(&xe), mm.as_const()) else { return None };
                    let k = shift_of(&k)?;
                    (m < 1 << 31 && k >= 32).then(|| (*x, m as i128, k - 32))
                }
                _ => None,
            },
            _ => None,
        }
    };
    let same = |y: &Expr, q: &Expr, x: &Expr| *y == *q || *y == *x || val(y) == val(q);
    let is_sign = |c: &Expr, q: &Expr, x: &Expr| -> bool {
        match val(c) {
            Expr::Ext(false, t, 1, cw) if cw == w => matches!(val(&t), Expr::Cmp(Cc::Slt, y, z, _) if z.as_const() == Some(0) && same(&y, q, x)),
            _ => false,
        }
    };
    let is_mask = |c: &Expr, q: &Expr, x: &Expr| -> bool {
        matches!(val(c), Expr::Bin(BinOp::Sar, y, k, cw) if cw == w && k.as_const() == Some(n as u64 - 1) && same(&y, q, x))
    };
    // the `sar` alone was read as an exact division before its sign
    // correction showed up: corrected, it is a plain (truncating) division
    for (q, c) in [(a, b), (b, a)] {
        if op == BinOp::Sub && !std::ptr::eq(q, a) { continue; }
        if let Expr::Bin(BinOp::SDivExact, x, d, qw) = val(q) {
            let ok = if op == BinOp::Add { is_sign(c, q, &x) } else { is_mask(c, q, &x) };
            if qw == w && ok { return Some(Expr::bin(BinOp::SDiv, *x, *d, w)); }
        }
    }
    let (q, corr) = match op {
        BinOp::Add => if quotient(a).is_some() { (a, b) } else { (b, a) },
        _ => (a, b),
    };
    let (x, m, s) = quotient(q)?;
    // a negative multiplier gives q the opposite sign of x
    if m <= 0 { return None; }
    let ok = match op { BinOp::Add => is_sign(corr, q, &x), _ => is_mask(corr, q, &x) };
    if !ok { return None; }
    let d = signed_divisor(m, s, n)?;
    Some(Expr::bin(BinOp::SDiv, x, Expr::c(d, w), w))
}

fn magic_division(op: BinOp, a: &Expr, b: &Expr, w: u8) -> Option<Expr> {
    let shift_of = |e: &Expr| e.as_const().map(|c| c as u32);
    let is_mulh = |e: &Expr, signed: bool| -> Option<(Expr, u64)> {
        let (x, m) = match e {
            Expr::Bin(BinOp::UMulH, x, m, 8) if !signed => (x, m),
            Expr::Bin(BinOp::SMulH, x, m, 8) if signed => (x, m),
            _ => return None,
        };
        // the constant may be either operand
        match (x.as_const(), m.as_const()) {
            (_, Some(c)) => Some(((**x).clone(), c)),
            (Some(c), None) => Some(((**m).clone(), c)),
            _ => None,
        }
    };
    match op {
        // unsigned 64-bit
        BinOp::Shr if w == 8 => {
            let s = shift_of(b)?;
            if let Some((x, m)) = is_mulh(a, false) {
                let d = magic_divisor(m, s, 64, false)?;
                return Some(Expr::bin(BinOp::UDiv, x, Expr::c(d, 8), 8));
            }
            // 32-bit dividend widened: (uint64)x * M >> (32 + s)
            if let Expr::Bin(BinOp::Mul, x, mm, 8) = a {
                if let (Expr::Ext(false, x32, 4, 8), Some(m)) = (&**x, mm.as_const()) {
                    // the product wraps at 64 bits: exact only for a 32-bit magic
                    if s >= 32 && m >> 32 == 0 {
                        let d = magic_divisor(m, s - 32, 32, false)?;
                        return Some(Expr::Ext(false, bx(Expr::bin(BinOp::UDiv, (**x32).clone(), Expr::c(d, 4), 4)), 4, 8));
                    }
                }
            }
            None
        }
        BinOp::Add | BinOp::Sub if w == 8 || w == 4 => signed_magic(op, a, b, w, &|e| e.clone()),
        // signed without correction on a difference: exact (pointer subtraction)
        BinOp::Sar if w == 8 => {
            let (x, m) = is_mulh(a, true)?;
            if !matches!(x, Expr::Bin(BinOp::Sub, ..)) { return None; }
            let d = magic_divisor(m, shift_of(b)?, 64, true)?;
            Some(Expr::bin(BinOp::SDivExact, x, Expr::c(d, 8), 8))
        }
        _ => None,
    }
}

fn trunc(a: Expr, to: u8, vars: &[VarInfo]) -> Expr {
    use BinOp as B;
    let aw = a.width(vars);
    if aw <= to && !matches!(a, Expr::Var(_)) || aw == to { return a; }
    match a {
        Expr::Const(c, _) => Expr::c(c, to),
        Expr::Trunc(x, _) => trunc(*x, to, vars),
        Expr::Ext(s, x, from, _) => {
            if to == from { *x } else if to < from { trunc(*x, to, vars) } else { Expr::Ext(s, x, from, to) }
        }
        Expr::Bin(op @ (B::Add | B::Sub | B::Mul | B::And | B::Or | B::Xor), x, y, _) => {
            let e = Expr::bin(op, trunc(*x, to, vars), trunc(*y, to, vars), to);
            rules(e, vars)
        }
        Expr::Bin(B::Shl, x, y, _) if y.as_const().is_some() => rules(Expr::bin(B::Shl, trunc(*x, to, vars), *y, to), vars),
        Expr::Bin(op @ (B::UDiv | B::URem | B::SDiv | B::SDivExact | B::SRem), x, y, w) => {
            let signed = matches!(op, B::SDiv | B::SDivExact | B::SRem);
            let narrow = |e: &Expr| -> Option<Expr> {
                match e {
                    Expr::Ext(s, v, f, _) if *s == signed && *f == to => Some((**v).clone()),
                    Expr::Const(c, cw) if (!signed && *c <= mask(to)) || (signed && sext(*c, *cw) == sext(*c & mask(to), to)) => Some(Expr::c(*c, to)),
                    _ => None,
                }
            };
            match (narrow(&x), narrow(&y)) {
                (Some(nx), Some(ny)) => rules(Expr::bin(op, nx, ny, to), vars),
                _ => Expr::Trunc(bx(Expr::Bin(op, x, y, w)), to),
            }
        }
        Expr::Un(op @ (UnOp::Not | UnOp::Neg), x, _) => Expr::Un(op, bx(trunc(*x, to, vars)), to),
        Expr::Select(c, x, y, _) => Expr::Select(c, bx(trunc(*x, to, vars)), bx(trunc(*y, to, vars)), to),
        a => Expr::Trunc(bx(a), to),
    }
}

fn cmp_rules(cc: Cc, a: Expr, b: Expr, w: u8, vars: &[VarInfo]) -> Expr {
    // the high half of x * k (k > 1 a constant) is not zero: x > MAX / k
    if matches!(cc, Cc::Eq | Cc::Ne) && b.as_const() == Some(0) {
        if let Expr::Bin(BinOp::UMulH, x, y, hw) = &a {
            let (x, k) = match (x.as_const(), y.as_const()) { (_, Some(k)) => (x, k), (Some(k), _) => (y, k), _ => (x, 0) };
            if k > 1 && *hw <= 8 {
                let lim = Expr::c(mask(*hw) / k, *hw);
                return Expr::cmp(if cc == Cc::Ne { Cc::Ugt } else { Cc::Ule }, (**x).clone(), lim, *hw);
            }
        }
    }
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        if !cc.is_float() {
            let (sx, sy) = (sext(x, w), sext(y, w));
            let r = match cc {
                Cc::Eq => x == y, Cc::Ne => x != y, Cc::Ult => x < y, Cc::Ule => x <= y, Cc::Ugt => x > y, Cc::Uge => x >= y,
                Cc::Slt => sx < sy, Cc::Sle => sx <= sy, Cc::Sgt => sx > sy, Cc::Sge => sx >= sy, _ => unreachable!(),
            };
            return Expr::c(r as u64, 1);
        }
    }
    if a.as_const().is_some() && b.as_const().is_none() { return cmp_rules(cc.swap(), b, a, w, vars); }
    if a == b && !cc.is_float() {
        return Expr::c(matches!(cc, Cc::Eq | Cc::Ule | Cc::Uge | Cc::Sle | Cc::Sge) as u64, 1);
    }
    // boolean compared with 0
    if b.as_const() == Some(0) && matches!(cc, Cc::Eq | Cc::Ne) {
        let inner = match &a { Expr::Ext(false, x, 1, _) if x.is_bool() => Some((**x).clone()), x if x.is_bool() => Some(x.clone()), _ => None };
        if let Some(x) = inner { return if cc == Cc::Ne { x } else { rules(Expr::not(x), vars) }; }
        // (x - y) == 0, (x ^ y) == 0
        if let Expr::Bin(BinOp::Sub | BinOp::Xor, x, y, _) = &a { return cmp_rules(cc, (**x).clone(), (**y).clone(), w, vars); }
    }
    // unsigned x < 1 / x >= 1 / x > 0 / x <= 0
    match (cc, b.as_const()) {
        (Cc::Ult, Some(1)) | (Cc::Ule, Some(0)) => return Expr::cmp(Cc::Eq, a, Expr::c(0, w), w),
        (Cc::Uge, Some(1)) | (Cc::Ugt, Some(0)) => return Expr::cmp(Cc::Ne, a, Expr::c(0, w), w),
        _ => {}
    }
    // narrow extended operands
    if let Expr::Ext(s, x, from, _) = &a {
        let ok_sign = cc.signed().is_none_or(|sg| sg == *s);
        if ok_sign {
            if let Some(c) = b.as_const() {
                let fits = if *s { sext(c, w) == sext(c & mask(*from), *from) } else { c <= mask(*from) };
                if fits { return cmp_rules(cc, (**x).clone(), Expr::c(c, *from), *from, vars); }
            }
            if let Expr::Ext(s2, y, f2, _) = &b {
                if s2 == s && f2 == from { return cmp_rules(cc, (**x).clone(), (**y).clone(), *from, vars); }
            }
        }
    }
    Expr::Cmp(cc, bx(a), bx(b), w)
}

pub fn simplify_all(f: &mut Func) {
    let vars = std::mem::take(&mut f.vars);
    let mut dropped: Vec<(BlockId, BlockId)> = Vec::new();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for s in &mut b.stmts {
            for e in s.exprs_mut() { *e = simplify(std::mem::replace(e, Expr::Undef(0)), &vars); }
        }
        for e in b.term.exprs_mut() { *e = simplify(std::mem::replace(e, Expr::Undef(0)), &vars); }
        if let Term::Branch(c, t, e) = &b.term {
            if let Some(k) = c.as_const() {
                let (keep, lose) = if k != 0 { (*t, *e) } else { (*e, *t) };
                b.term = Term::Jump(keep);
                if keep != lose { dropped.push((lose, bi)); }
            }
        }
    }
    f.vars = vars;
    // the edge that is never taken leaves its target's predecessors (and
    // phis); blocks no longer reachable go, with the phi inputs they fed
    if !dropped.is_empty() {
        for (target, from) in dropped { super::ssa::drop_pred(f, target, from); }
        super::ssa::compact(f);
    }
}

#[derive(Clone, Copy)]
struct Site { block: BlockId, idx: usize }

struct Uses {
    def: HashMap<VarId, Site>,
    /// Non-phi uses: (block, stmt index or usize::MAX for the terminator).
    uses: HashMap<VarId, Vec<Site>>,
    phi_uses: HashMap<VarId, usize>,
}

fn collect_uses(f: &Func) -> Uses {
    let mut u = Uses { def: HashMap::new(), uses: HashMap::new(), phi_uses: HashMap::new() };
    let mut tmp = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            for d in s.def() { u.def.insert(d, Site { block: bi, idx: i }); }
            if let Stmt::Phi(_, args) = s { for a in args { *u.phi_uses.entry(*a).or_default() += 1; } }
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            for &v in &tmp { u.uses.entry(v).or_default().push(Site { block: bi, idx: i }); }
        }
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        for &v in &tmp { u.uses.entry(v).or_default().push(Site { block: bi, idx: usize::MAX }); }
    }
    u
}

fn cheap(e: &Expr) -> bool {
    match e {
        Expr::Const(..) | Expr::Var(_) | Expr::StackAddr(_) | Expr::Undef(_) => true,
        Expr::Intrin(_, a, _) => a.is_empty(),
        Expr::Trunc(x, _) | Expr::Ext(_, x, _, _) => matches!(**x, Expr::Var(_)),
        Expr::Flags(..) => !e.has_load(),
        _ => false,
    }
}

/// Propagate definitions into their uses. Returns true when something moved.
pub fn propagate(f: &mut Func) -> bool {
    let u = collect_uses(f);
    let mut map: HashMap<VarId, Expr> = HashMap::new();
    let mut loads: Vec<VarId> = Vec::new();
    for b in f.blocks.iter() {
        for s in b.stmts.iter() {
            let Stmt::Assign(v, e) = s else { continue };
            if f.vars[*v as usize].version == UNRENAMED { continue; }
            let uses = u.uses.get(v).map_or(0, |x| x.len());
            let phis = u.phi_uses.get(v).copied().unwrap_or(0);
            let ok = if matches!(e, Expr::Var(_)) { true }
                else if uses == 0 { false }
                else if cheap(e) { true }
                else { uses == 1 && phis == 0 };
            if ok {
                map.insert(*v, e.clone());
                if e.has_load() { loads.push(*v); }
            }
        }
    }
    // A load moves only inside its block and past no memory write: follow
    // the chain of single-use definitions it flows through to where the
    // expression finally lands.
    for v in loads {
        let def = u.def[&v];
        let mut cur = v;
        let ok = loop {
            let sites = u.uses.get(&cur).map_or(&[][..], |s| &s[..]);
            if sites.len() != 1 || u.phi_uses.get(&cur).copied().unwrap_or(0) != 0 { break false; }
            let site = sites[0];
            if site.block != def.block || site.idx <= def.idx { break false; }
            let b = &f.blocks[site.block];
            let next = (site.idx < b.stmts.len()).then(|| &b.stmts[site.idx]);
            match next {
                Some(Stmt::Assign(w, _)) if map.contains_key(w) && *w != cur => cur = *w,
                _ => break b.stmts[def.idx + 1..site.idx.min(b.stmts.len())].iter().all(|s| !s.writes_memory()),
            }
        };
        if !ok { map.remove(&v); }
    }
    if map.is_empty() { return false; }
    // resolve chains
    // `stack`: definitions being resolved (a copy cycle stops there)
    fn resolve(v: VarId, map: &HashMap<VarId, Expr>, memo: &mut HashMap<VarId, Expr>, stack: &mut Vec<VarId>) -> Option<Expr> {
        if let Some(e) = memo.get(&v) { return Some(e.clone()); }
        if stack.contains(&v) || stack.len() > 64 { return None; }
        let mut e = map.get(&v)?.clone();
        stack.push(v);
        e.subst(&mut |w| resolve(w, map, memo, stack));
        stack.pop();
        memo.insert(v, e.clone());
        Some(e)
    }
    let mut memo: HashMap<VarId, Expr> = HashMap::new();
    // a copy may absorb a single-use expression: it then no longer is cheap
    // enough to repeat at each of its uses
    for _ in 0..8 {
        memo.clear();
        let keys: Vec<VarId> = map.keys().copied().collect();
        for k in keys { resolve(k, &map, &mut memo, &mut Vec::new()); }
        let costly: Vec<VarId> = map.keys().copied().filter(|v| {
            let many = u.uses.get(v).map_or(0, |x| x.len()) > 1 || u.phi_uses.get(v).copied().unwrap_or(0) > 0;
            many && !cheap(&memo[v]) && !matches!(memo[v], Expr::Var(_))
        }).collect();
        if costly.is_empty() { break; }
        for v in costly { map.remove(&v); }
    }
    if map.is_empty() { return false; }
    memo.retain(|k, _| map.contains_key(k));
    let vars = std::mem::take(&mut f.vars);
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            match s {
                Stmt::Phi(_, args) => for a in args.iter_mut() {
                    if let Some(Expr::Var(w)) = memo.get(a) { *a = *w; }
                },
                _ => for e in s.exprs_mut() {
                    if e.subst(&mut |v| memo.get(&v).cloned()) { *e = simplify(std::mem::replace(e, Expr::Undef(0)), &vars); }
                },
            }
        }
        for e in b.term.exprs_mut() {
            if e.subst(&mut |v| memo.get(&v).cloned()) { *e = simplify(std::mem::replace(e, Expr::Undef(0)), &vars); }
        }
    }
    f.vars = vars;
    true
}

/// Remove definitions nobody reads. Returns true when something was removed.
pub fn dce(f: &mut Func) -> bool {
    let mut live: HashSet<VarId> = HashSet::new();
    let mut work: Vec<VarId> = Vec::new();
    let mut defs: HashMap<VarId, (BlockId, usize)> = HashMap::new();
    let mut tmp = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for (i, s) in b.stmts.iter().enumerate() {
            for d in s.def() { defs.insert(d, (bi, i)); }
            if s.side_effect() {
                tmp.clear();
                for e in s.exprs() { e.vars(&mut tmp); }
                work.extend(tmp.iter().copied());
            }
        }
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        work.extend(tmp.iter().copied());
    }
    while let Some(v) = work.pop() {
        if !live.insert(v) { continue; }
        if let Some(&(bi, i)) = defs.get(&v) {
            let s = &f.blocks[bi].stmts[i];
            match s {
                Stmt::Phi(_, args) => work.extend(args.iter().copied()),
                Stmt::Assign(_, e) => { tmp.clear(); e.vars(&mut tmp); work.extend(tmp.iter().copied()); }
                _ => {}
            }
        }
    }
    let mut removed = false;
    for b in &mut f.blocks {
        let before = b.stmts.len();
        b.stmts.retain(|s| match s {
            Stmt::Assign(v, _) | Stmt::Phi(v, _) => live.contains(v),
            _ => true,
        });
        removed |= b.stmts.len() != before;
    }
    removed
}

/// phi(x, x, …) and phi(x, self) are copies.
pub fn simplify_phis(f: &mut Func) -> bool {
    let mut changed = false;
    // values destroyed by calls stay destroyed through a merge
    let undef: HashSet<VarId> = f.blocks.iter().flat_map(|b| b.stmts.iter())
        .filter_map(|s| match s { Stmt::Assign(v, Expr::Undef(_)) => Some(*v), _ => None }).collect();
    let consts: HashMap<VarId, (u64, u8)> = f.blocks.iter().flat_map(|b| b.stmts.iter())
        .filter_map(|s| match s { Stmt::Assign(v, Expr::Const(c, w)) => Some((*v, (*c, *w))), _ => None }).collect();
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            // a value defined from itself (a cycle of copies) has no origin
            if let Stmt::Assign(d, Expr::Var(x)) = s { if d == x { let d = *d; *s = Stmt::Assign(d, Expr::Undef(8)); changed = true; continue; } }
            if let Stmt::Phi(d, args) = s {
                let mut uniq: Vec<VarId> = args.iter().copied().filter(|a| a != d).collect();
                uniq.sort_unstable();
                uniq.dedup();
                // an undefined input may take any value: the other one
                let defined: Vec<VarId> = uniq.iter().copied().filter(|a| !undef.contains(a)).collect();
                if uniq.len() == 1 { *s = Stmt::Assign(*d, Expr::Var(uniq[0])); changed = true; }
                else if defined.is_empty() { *s = Stmt::Assign(*d, Expr::Undef(8)); changed = true; }
                else if defined.len() == 1 { *s = Stmt::Assign(*d, Expr::Var(defined[0])); changed = true; }
                // the same constant set on every path
                else if let Some(&(c, w)) = consts.get(&defined[0]) {
                    if defined.iter().all(|a| consts.get(a) == Some(&(c, w))) { *s = Stmt::Assign(*d, Expr::Const(c, w)); changed = true; }
                }
            }
        }
    }
    // two phis of one block merging the same values are one value (a phi's
    // own variable among its inputs compares as itself)
    for b in &mut f.blocks {
        let mut seen: HashMap<(Vec<VarId>, u8), VarId> = HashMap::new();
        for s in &mut b.stmts {
            let Stmt::Phi(d, args) = s else { continue };
            let key: Vec<VarId> = args.iter().map(|a| if a == d { VarId::MAX } else { *a }).collect();
            let w = f.vars[*d as usize].w;
            match seen.get(&(key.clone(), w)) {
                Some(&first) => { *s = Stmt::Assign(*d, Expr::Var(first)); changed = true; }
                None => { seen.insert((key, w), *d); }
            }
        }
    }
    changed
}

/// Phi networks (loops of phis) fed from outside by one value only carry
/// that value (Braun et al., "Simple and Efficient Construction of SSA
/// Form", 2013, redundant phi SCCs).
pub fn phi_networks(f: &mut Func) -> bool {
    let mut phis: HashMap<VarId, Vec<VarId>> = HashMap::new();
    let mut consts: HashMap<VarId, (u64, u8)> = HashMap::new();
    let mut undef: HashSet<VarId> = HashSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Phi(d, a) => { phis.insert(*d, a.clone()); }
                Stmt::Assign(v, Expr::Const(c, w)) => { consts.insert(*v, (*c, *w)); }
                Stmt::Assign(v, Expr::Undef(_)) => { undef.insert(*v); }
                _ => {}
            }
        }
    }
    #[derive(PartialEq, Clone, Copy)]
    enum Leaf { V(VarId), C(u64, u8) }
    let mut repl: HashMap<VarId, Expr> = HashMap::new();
    for &d in phis.keys() {
        let mut seen: HashSet<VarId> = HashSet::new();
        let mut stack = vec![d];
        let mut leaf: Option<Leaf> = None;
        let mut ok = true;
        while let Some(v) = stack.pop() {
            if !seen.insert(v) { continue; }
            for &a in &phis[&v] {
                if phis.contains_key(&a) { stack.push(a); continue; }
                if undef.contains(&a) { continue; }
                let l = match consts.get(&a) { Some(&(c, w)) => Leaf::C(c, w), None => Leaf::V(a) };
                match leaf { None => leaf = Some(l), Some(x) if x == l => {}, _ => { ok = false; break } }
            }
            if !ok { break; }
        }
        if !ok || seen.len() < 2 { continue; }
        if let Some(l) = leaf { repl.insert(d, match l { Leaf::V(v) => Expr::Var(v), Leaf::C(c, w) => Expr::Const(c, w) }); }
    }
    if repl.is_empty() { return false; }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let Stmt::Phi(d, _) = s { if let Some(e) = repl.get(d) { *s = Stmt::Assign(*d, e.clone()); } }
        }
    }
    true
}

/// A phi of flags set by the same kind of operation (`cmp a, b` on every
/// path) becomes those flags over phis of the operands, so that the test
/// reading it folds into a comparison: `flags = φ(cmp(x, y1), cmp(x, y2))`
/// is `cmp(φ(x, x), φ(y1, y2))`. Operands that are not variables (constants,
/// `a - b`) are computed again at the end of their predecessor, so they must
/// not read memory.
pub fn split_flag_phis(f: &mut Func) -> bool {
    use std::collections::{HashMap, HashSet};
    // the block defining each flag variable: it never moves (statements
    // inserted around it only shift its index, found again on each use)
    let mut defs: HashMap<VarId, usize> = HashMap::new();
    for (bi, b) in f.blocks.iter().enumerate() { for s in &b.stmts { for d in s.def() { if f.vars[d as usize].loc == Loc::Flags { defs.insert(d, bi); } } } }
    let is_flag_phi = |f: &Func, v: VarId, defs: &HashMap<VarId, usize>| -> bool {
        f.vars[v as usize].loc == Loc::Flags && def_pos(f, defs, v).is_some_and(|(b, s)| matches!(f.blocks[b].stmts[s], Stmt::Phi(..)))
    };
    // operands computed again at the end of each predecessor: no memory read
    let simple = |e: &Expr| !e.has_load() && !matches!(e, Expr::Undef(_)) && !matches!(e, Expr::Intrin(..) | Expr::Flags(..));
    let mut done: HashSet<VarId> = HashSet::new();
    let mut changed = false;
    // reads of flag variables, computed on first need: a web's rewrite only
    // changes the reads of its own phis
    let mut uses: Option<FlagUses> = None;
    // a fixed order (the map's is random): phis no other flag phi reads
    // first, so that each web is whole, then by number
    let mut phis: Vec<VarId> = defs.keys().copied().filter(|v| is_flag_phi(f, *v, &defs)).collect();
    let mut inner: HashSet<VarId> = HashSet::new();
    for &p in &phis {
        let (b, s) = def_pos(f, &defs, p).unwrap();
        if let Stmt::Phi(_, args) = &f.blocks[b].stmts[s] { inner.extend(args.iter().copied().filter(|a| *a != p)); }
    }
    phis.sort_by_key(|p| (inner.contains(p), *p));
    for start in phis {
        if done.contains(&start) { continue; }
        // the web of flag phis reaching each other
        let mut web: Vec<VarId> = Vec::new();
        let mut seen: HashSet<VarId> = HashSet::new();
        let mut work = vec![start];
        let mut leaves: Vec<VarId> = Vec::new();
        while let Some(v) = work.pop() {
            if !seen.insert(v) { continue; }
            web.push(v);
            let (b, s) = def_pos(f, &defs, v).unwrap();
            let Stmt::Phi(_, args) = &f.blocks[b].stmts[s] else { unreachable!() };
            for a in args { if is_flag_phi(f, *a, &defs) { work.push(*a) } else { leaves.push(*a) } }
        }
        done.extend(web.iter().copied());
        // when the operands cannot meet: the conditions themselves
        macro_rules! fallback { () => {{
            if uses.is_none() { uses = Some(FlagUses::of(f)); }
            if split_flag_conds(f, &web, &leaves, &defs, uses.as_ref().unwrap()) { changed = true; }
            continue;
        }} }
        // every value entering it: flags of one operation over simple operands
        let mut kind: Option<FlagOp> = None;
        let mut widths: Vec<u8> = Vec::new();
        let mut ok = !leaves.is_empty();
        for a in &leaves {
            // a memory read may be computed again at the end of the block
            // that set the flags when nothing writes memory after it there
            // and the flags only leave that block
            let Some((db, ds)) = def_pos(f, &defs, *a) else { ok = false; break };
            let quiet = f.blocks[db].stmts[ds + 1..].iter().all(|s| !matches!(s, Stmt::Store(..) | Stmt::Call(..) | Stmt::Asm { .. }));
            let from_db = web.iter().all(|p| {
                let (pb, ps) = def_pos(f, &defs, *p).unwrap();
                let Stmt::Phi(_, args) = &f.blocks[pb].stmts[ps] else { return false };
                args.iter().enumerate().all(|(j, x)| x != a || f.blocks[pb].preds.get(j) == Some(&db))
            });
            let fits = |e: &Expr| simple(e) || (quiet && from_db && !matches!(e, Expr::Undef(_) | Expr::Intrin(..) | Expr::Flags(..)));
            match &f.blocks[db].stmts[ds] {
                // `test`/`and` flags: the result is the first operand
                Stmt::Assign(_, Expr::Flags(op, x, y, r, w)) if fits(x) && fits(y) && (fits(r) || *op == FlagOp::Logic) && kind.is_none_or(|k| k == *op) => { kind = Some(*op); widths.push(*w); }
                _ => { ok = false; break; }
            }
        }
        let Some(op) = kind else { fallback!() };
        if !ok { fallback!() }
        // comparisons of several widths meet at the widest: zero-extended
        // when every test reading them is unsigned or an equality, sign-
        // extended when every one is signed or an equality
        let w = *widths.iter().max().unwrap();
        let mut ext: Option<bool> = None;
        if widths.iter().any(|&x| x != w) {
            if !matches!(op, FlagOp::Sub | FlagOp::Logic) { fallback!() }
            if uses.is_none() { uses = Some(FlagUses::of(f)); }
            let u = uses.as_ref().unwrap();
            let ccs: HashSet<X86Cc> = web.iter().filter_map(|p| u.in_cond.get(p)).flat_map(|c| c.1.iter().copied()).collect();
            let eq = |c: &X86Cc| matches!(c, X86Cc::E | X86Cc::Ne);
            // `test`: only zero survives the widening
            if op == FlagOp::Logic && !ccs.iter().all(eq) { fallback!() }
            if ccs.iter().all(|c| eq(c) || matches!(c, X86Cc::B | X86Cc::Ae | X86Cc::Be | X86Cc::A)) { ext = Some(false); }
            else if ccs.iter().all(|c| eq(c) || matches!(c, X86Cc::L | X86Cc::Ge | X86Cc::Le | X86Cc::G)) { ext = Some(true); }
            else { fallback!() }
        }
        // everything read before the blocks change: each leaf's operands and
        // each web phi's inputs and block
        let mut ops: HashMap<VarId, [Expr; 3]> = HashMap::new();
        for a in &leaves {
            let (b, s) = def_pos(f, &defs, *a).unwrap();
            let Stmt::Assign(_, Expr::Flags(_, x, y, r, lw)) = &f.blocks[b].stmts[s] else { unreachable!() };
            let widen = |e: &Expr| match ext { Some(sg) if *lw < w => Expr::Ext(sg, bx(e.clone()), *lw, w), _ => e.clone() };
            let r = if op == FlagOp::Logic { x } else { r };
            ops.insert(*a, [widen(x), widen(y), widen(r)]);
        }
        let width = { let o = &ops[&leaves[0]]; [o[0].width(&f.vars), o[1].width(&f.vars), o[2].width(&f.vars)] };
        let shape: Vec<(VarId, usize, Vec<VarId>)> = web.iter().map(|&p| {
            let (b, s) = def_pos(f, &defs, p).unwrap();
            let Stmt::Phi(_, args) = &f.blocks[b].stmts[s] else { unreachable!() };
            (p, b, args.clone())
        }).collect();
        // new phi variables per web phi and operand
        let mut nv: HashMap<(VarId, usize), VarId> = HashMap::new();
        for &p in &web {
            for k in 0..3 { let t = f.next_tmp; f.next_tmp += 1; let v = f.new_var(Loc::Tmp(t), 1, width[k], false); nv.insert((p, k), v); }
        }
        for (p, b, args) in &shape {
            let preds = f.blocks[*b].preds.clone();
            for k in 0..3 {
                let mut ins = Vec::new();
                for (j, a) in args.iter().enumerate() {
                    if let Some(v) = nv.get(&(*a, k)) { ins.push(*v); continue; }
                    match &ops[a][k] {
                        Expr::Var(v) => ins.push(*v),
                        c => {
                            let t = f.next_tmp; f.next_tmp += 1;
                            let v = f.new_var(Loc::Tmp(t), 1, width[k], false);
                            f.blocks[preds[j]].stmts.push(Stmt::Assign(v, c.clone()));
                            ins.push(v);
                        }
                    }
                }
                f.blocks[*b].stmts.insert(0, Stmt::Phi(nv[&(*p, k)], ins));
            }
        }
        // each web phi becomes the operation's flags over its operand phis
        for &p in &web {
            let b = defs[&p];
            let si = f.blocks[b].stmts.iter().position(|s| matches!(s, Stmt::Phi(d, _) if *d == p)).unwrap();
            f.blocks[b].stmts.remove(si);
            let nphi = f.blocks[b].stmts.iter().take_while(|s| matches!(s, Stmt::Phi(..))).count();
            let e = Expr::Flags(op, bx(Expr::Var(nv[&(p, 0)])), bx(Expr::Var(nv[&(p, 1)])), bx(Expr::Var(nv[&(p, 2)])), w);
            f.blocks[b].stmts.insert(nphi, Stmt::Assign(p, e));
        }
        changed = true;
    }
    changed
}

/// Block and index of the statement defining `v` (`defs`: its block).
fn def_pos(f: &Func, defs: &std::collections::HashMap<VarId, usize>, v: VarId) -> Option<(usize, usize)> {
    let b = *defs.get(&v)?;
    let s = f.blocks[b].stmts.iter().position(|st| match st { Stmt::Phi(d, _) | Stmt::Assign(d, _) => *d == v, st => st.def().contains(&v) })?;
    Some((b, s))
}

/// Reads of flag variables: by phis (their results), by any expression, by
/// a condition `Cond(cc, v)` (with the codes).
struct FlagUses {
    phis: std::collections::HashMap<VarId, Vec<VarId>>,
    all: std::collections::HashMap<VarId, usize>,
    in_cond: std::collections::HashMap<VarId, (usize, Vec<X86Cc>)>,
    /// Blocks whose statements or terminator read the variable.
    blocks: std::collections::HashMap<VarId, Vec<usize>>,
}

impl FlagUses {
    fn of(f: &Func) -> FlagUses {
        let flag = |v: &VarId| f.vars[*v as usize].loc == Loc::Flags;
        let mut u = FlagUses { phis: Default::default(), all: Default::default(), in_cond: Default::default(), blocks: Default::default() };
        for (bi, b) in f.blocks.iter().enumerate() {
            for st in &b.stmts {
                if let Stmt::Phi(d, args) = st { for a in args.iter().filter(|a| flag(a)) { u.phis.entry(*a).or_default().push(*d); } }
            }
            let exprs: Vec<&Expr> = b.stmts.iter().flat_map(|s| s.exprs()).chain(b.term.exprs()).collect();
            for e in exprs {
                let mut vs = Vec::new();
                e.vars(&mut vs);
                for v in vs.iter().filter(|v| flag(v)) {
                    *u.all.entry(*v).or_default() += 1;
                    let bl = u.blocks.entry(*v).or_default();
                    if bl.last() != Some(&bi) { bl.push(bi) }
                }
                e.walk(&mut |x| if let Expr::Cond(cc, v) = x {
                    if let Expr::Var(p) = &**v {
                        if flag(p) {
                            let c = u.in_cond.entry(*p).or_default();
                            c.0 += 1;
                            if !c.1.contains(cc) { c.1.push(*cc) }
                        }
                    }
                });
            }
        }
        u
    }
}

/// A web of flag phis read only by conditions (at most two codes): each
/// condition is computed right after the flags it reads are set (a pure
/// function of that value) and the phis carry the booleans instead.
fn split_flag_conds(f: &mut Func, web: &[VarId], leaves: &[VarId], defs: &std::collections::HashMap<VarId, usize>, uses: &FlagUses) -> bool {
    if leaves.is_empty() || leaves.iter().any(|a| !def_pos(f, defs, *a).is_some_and(|(b, s)| matches!(f.blocks[b].stmts[s], Stmt::Assign(_, Expr::Flags(..))))) { return false; }
    // every read of the web outside its own phis is `Cond(cc, p)`
    let mut ccs: Vec<X86Cc> = Vec::new();
    let (mut all, mut in_cond) = (0usize, 0usize);
    for p in web {
        if uses.phis.get(p).is_some_and(|ds| ds.iter().any(|d| !web.contains(d))) { return false; }
        all += uses.all.get(p).copied().unwrap_or(0);
        if let Some((n, cs)) = uses.in_cond.get(p) {
            in_cond += n;
            for c in cs { if !ccs.contains(c) { ccs.push(*c) } }
        }
    }
    if all != in_cond || ccs.is_empty() || ccs.len() > 2 { return false; }
    for cc in ccs {
        let mut nb: std::collections::HashMap<VarId, VarId> = std::collections::HashMap::new();
        for &a in leaves.iter().chain(web.iter()) {
            if nb.contains_key(&a) { continue; }
            let t = f.next_tmp; f.next_tmp += 1;
            nb.insert(a, f.new_var(Loc::Tmp(t), 1, 1, false));
        }
        let mut placed = Vec::new();
        for &a in leaves {
            if placed.contains(&a) { continue; }
            placed.push(a);
            let (b, s) = def_pos(f, defs, a).unwrap();
            f.blocks[b].stmts.insert(s + 1, Stmt::Assign(nb[&a], Expr::Cond(cc, bx(Expr::Var(a)))));
        }
        for &p in web {
            let b = defs[&p];
            let args = f.blocks[b].stmts.iter().find_map(|st| match st { Stmt::Phi(d, a) if *d == p => Some(a.clone()), _ => None }).unwrap();
            let ins: Vec<VarId> = args.iter().map(|a| nb[a]).collect();
            f.blocks[b].stmts.insert(0, Stmt::Phi(nb[&p], ins));
        }
        let mut blocks: Vec<usize> = web.iter().filter_map(|p| uses.blocks.get(p)).flatten().copied().collect();
        blocks.sort_unstable();
        blocks.dedup();
        for &bi in &blocks {
            let blk = &mut f.blocks[bi];
            let mut es: Vec<&mut Expr> = blk.stmts.iter_mut().flat_map(|s| s.exprs_mut()).collect();
            es.extend(blk.term.exprs_mut());
            for e in es {
                for &p in web { e.subst_expr(&Expr::Cond(cc, bx(Expr::Var(p))), &Expr::Var(nb[&p])); }
            }
        }
    }
    true
}

pub fn optimize(f: &mut Func) {
    simplify_all(f);
    for _ in 0..40 {
        let mut changed = simplify_phis(f);
        changed |= split_flag_phis(f);
        changed |= phi_networks(f);
        changed |= propagate(f);
        simplify_all(f);
        changed |= dce(f);
        if !changed { break; }
    }
}

/// Narrow variables whose uses only read their low bytes (`eax` of a 64-bit
/// register). Phi-connected variables share one width. Demand flows
/// backwards: the low bytes of a sum, product or bitwise result need only
/// the low bytes of its operands, and a partial register write
/// (`mov al, x`: `(rax & ~0xff) | x`) needs nothing of the old value when
/// only its low byte is read.
pub fn narrow(f: &mut Func) -> bool {
    let n = f.vars.len();
    /// `ctx`: the low bytes of `e` that matter.
    fn visit(e: &Expr, ctx: u8, demand: &mut [u8], vars: &[VarInfo]) {
        use BinOp as B;
        // `x & k` where k clears the low `c` bytes
        let cleared = |k: &Expr, w: u8| match k.as_const().map(|k| !k & mask(w)) { Some(0xff) => 1, Some(0xffff) => 2, Some(0xffff_ffff) => 4, _ => 0 };
        match e {
            Expr::Var(v) => demand[*v as usize] = demand[*v as usize].max(ctx.min(vars[*v as usize].w)),
            Expr::Trunc(x, k) => visit(x, ctx.min(*k), demand, vars),
            Expr::Bin(B::And, x, k, w) if ctx <= cleared(k, *w) => { let _ = x; }
            Expr::Bin(B::Or, a, b, w) if matches!(&**a, Expr::Bin(B::And, _, k, _) if ctx <= cleared(k, *w)) => visit(b, ctx, demand, vars),
            Expr::Bin(B::Add | B::Sub | B::Mul | B::And | B::Or | B::Xor, a, b, _) => { visit(a, ctx, demand, vars); visit(b, ctx, demand, vars); }
            Expr::Bin(B::Shl, a, b, w) => { visit(a, ctx, demand, vars); visit(b, *w, demand, vars); }
            Expr::Un(UnOp::Not | UnOp::Neg, a, _) => visit(a, ctx, demand, vars),
            Expr::Select(c, a, b, _) => { visit(c, c.width(vars), demand, vars); visit(a, ctx, demand, vars); visit(b, ctx, demand, vars); }
            _ => {
                let mut kids: Vec<&Expr> = Vec::new();
                match e {
                    Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Cond(_, a) => kids.push(a),
                    Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) | Expr::LAnd(a, b) | Expr::LOr(a, b) => { kids.push(a); kids.push(b) }
                    Expr::Flags(_, a, b, r, _) => { kids.push(a); kids.push(b); kids.push(r) }
                    Expr::Intrin(_, args, _) => kids.extend(args.iter()),
                    _ => {}
                }
                for k in kids { visit(k, k.width(vars), demand, vars); }
            }
        }
    }
    // phi webs
    let mut parent: Vec<u32> = (0..n as u32).collect();
    fn find(p: &mut Vec<u32>, x: u32) -> u32 { let mut r = x; while p[r as usize] != r { r = p[r as usize]; } let mut y = x; while p[y as usize] != r { let nx = p[y as usize]; p[y as usize] = r; y = nx; } r }
    let mut fixed: Vec<bool> = vec![false; n];
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Phi(d, args) => for a in args { let (x, y) = (find(&mut parent, *d), find(&mut parent, *a)); parent[x as usize] = y; },
                Stmt::Asm { defs, .. } => for d in defs { fixed[*d as usize] = true; },
                _ => {}
            }
        }
    }
    let roots: Vec<u32> = (0..n as u32).map(|v| find(&mut parent, v)).collect();
    let mut blocked_web: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    for v in 0..n {
        let i = &f.vars[v];
        *blocked_web.entry(roots[v]).or_insert(false) |= fixed[v] || i.float || matches!(i.loc, Loc::Flags | Loc::Xmm(_)) || i.version == UNRENAMED;
    }
    // to a fixpoint: a definition's operands are read as far as it is
    // (monotone: it stops; an early stop would under-estimate, so none)
    let mut demand: Vec<u8> = vec![0; n];
    loop {
        let mut d2: Vec<u8> = vec![0; n];
        for b in f.blocks.iter().rev() {
            for s in b.stmts.iter().rev() {
                match s {
                    Stmt::Assign(d, e) => {
                        let ctx = if blocked_web[&roots[*d as usize]] { f.vars[*d as usize].w } else { demand[*d as usize] };
                        if ctx > 0 { visit(e, ctx, &mut d2, &f.vars); }
                    }
                    Stmt::Store(a, v, w) => { visit(a, a.width(&f.vars), &mut d2, &f.vars); visit(v, (*w).min(v.width(&f.vars)), &mut d2, &f.vars); }
                    Stmt::Phi(..) => {}
                    _ => for e in s.exprs() { visit(e, e.width(&f.vars), &mut d2, &f.vars); },
                }
            }
            for e in b.term.exprs() { visit(e, e.width(&f.vars), &mut d2, &f.vars); }
        }
        // one width per web
        let mut web: std::collections::HashMap<u32, u8> = std::collections::HashMap::new();
        for v in 0..n { let e = web.entry(roots[v]).or_insert(0); *e = (*e).max(d2[v]); }
        for v in 0..n { d2[v] = web[&roots[v]]; }
        if d2 == demand { break; }
        demand = d2;
    }
    let web: std::collections::HashMap<u32, (u8, bool)> = (0..n).map(|v| (roots[v], (demand[v], blocked_web[&roots[v]]))).collect();
    let mut new_w: Vec<Option<u8>> = vec![None; n];
    for v in 0..n {
        let (d, blocked) = web[&roots[v]];
        if !blocked && d > 0 && d < f.vars[v].w && matches!(d, 1 | 2 | 4) { new_w[v] = Some(d); }
    }
    if new_w.iter().all(|x| x.is_none()) { return false; }
    let old_w: Vec<u8> = f.vars.iter().map(|i| i.w).collect();
    for (v, w) in new_w.iter().enumerate() { if let Some(w) = w { f.vars[v].w = *w; } }
    // uses read the narrowed value; where they read more, the bytes above
    // were never demanded: zero-extend
    fn rewrite(e: &mut Expr, new_w: &[Option<u8>], old_w: &[u8]) {
        match e {
            Expr::Trunc(x, k) => if let Expr::Var(v) = **x {
                if let Some(w) = new_w[v as usize] {
                    if *k == w { *e = Expr::Var(v); } else if *k > w { *e = Expr::Ext(false, bx(Expr::Var(v)), w, *k); }
                    return;
                }
            },
            Expr::Var(v) => {
                if let Some(w) = new_w[*v as usize] { *e = Expr::Ext(false, bx(Expr::Var(*v)), w, old_w[*v as usize]); }
                return;
            }
            _ => {}
        }
        for c in e.children_mut() { rewrite(c, new_w, old_w); }
    }
    let vars = std::mem::take(&mut f.vars);
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            for e in s.exprs_mut() { rewrite(e, &new_w, &old_w); }
            if let Stmt::Assign(v, e) = s {
                if let Some(w) = new_w[*v as usize] { *e = simplify(Expr::Trunc(bx(std::mem::replace(e, Expr::Undef(0))), w), &vars); }
            }
        }
        for e in b.term.exprs_mut() { rewrite(e, &new_w, &old_w); }
    }
    f.vars = vars;
    true
}

/// Move each pure computation down to just before its first use in its
/// block (or to the block's end): `t = i + 8; …uses of i…; if (t < n)` then
/// lets `t` share `i`'s variable out of SSA (`i += 8` before the test).
pub fn sink_pure(f: &mut Func) {
    fn pure(e: &Expr) -> bool {
        match e {
            Expr::Var(_) | Expr::Const(..) | Expr::StackAddr(_) => true,
            Expr::Bin(op, a, b, _) => !matches!(op, BinOp::UDiv | BinOp::SDiv | BinOp::SDivExact | BinOp::URem | BinOp::SRem) && pure(a) && pure(b),
            Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) => pure(a),
            _ => false,
        }
    }
    // phi webs: the variables out-of-SSA wants in one place
    let n = f.vars.len();
    let mut parent: Vec<u32> = (0..n as u32).collect();
    fn find(p: &mut [u32], x: u32) -> u32 { let mut r = x; while p[r as usize] != r { r = p[r as usize]; } r }
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Phi(d, args) = s {
                for a in args { let (x, y) = (find(&mut parent, *d), find(&mut parent, *a)); parent[x as usize] = y; }
            }
        }
    }
    let web: Vec<u32> = (0..n as u32).map(|v| find(&mut parent, v)).collect();
    // a loop test of the old value against a constant reads the new one
    // instead (`x == 1` after `t = x - 1` is `t == 0`): the old value then
    // dies at the update and shares the new one's variable
    for b in &mut f.blocks {
        let Term::Branch(c, _, _) = &mut b.term else { continue };
        for st in &b.stmts {
            let Stmt::Assign(t, Expr::Bin(op @ (BinOp::Add | BinOp::Sub), x, k, w)) = st else { continue };
            let (Expr::Var(x), Some(k)) = (&**x, k.as_const()) else { continue };
            if web[*t as usize] != web[*x as usize] || matches!(f.vars[*t as usize].loc, Loc::Flags) { continue; }
            let (t, x, w, op) = (*t, *x, *w, *op);
            let new = c.clone();
            let mut new = new;
            fn rewrite(e: &mut Expr, x: VarId, t: VarId, op: BinOp, k: u64, w: u8) {
                if let Expr::Cmp(Cc::Eq | Cc::Ne, a, b, cw) = e {
                    if **a == Expr::Var(x) && *cw == w {
                        if let Some(v) = b.as_const() {
                            let nv = if op == BinOp::Add { v.wrapping_add(k) } else { v.wrapping_sub(k) } & mask(w);
                            **a = Expr::Var(t);
                            **b = Expr::Const(nv, w);
                            return;
                        }
                    }
                }
                for ch in e.children_mut() { rewrite(ch, x, t, op, k, w); }
            }
            rewrite(&mut new, x, t, op, k, w);
            *c = new;
        }
    }
    for b in &mut f.blocks {
        let mut k = b.stmts.len();
        while k > 0 {
            k -= 1;
            let Stmt::Assign(t, e) = &b.stmts[k] else { continue };
            if !pure(e) || matches!(e, Expr::Var(_) | Expr::Const(..)) { continue; }
            let t = *t;
            // never past a new value of an operand's phi web: that would
            // keep the old one alive across it (and cost a copy instead)
            let mut ops = Vec::new();
            e.vars(&mut ops);
            let webs: Vec<u32> = ops.iter().map(|v| web[*v as usize]).collect();
            let blocks_move = |s: &Stmt| s.def().iter().any(|d| webs.contains(&web[*d as usize]));
            let uses = |s: &Stmt| s.exprs().iter().any(|x| { let mut vs = Vec::new(); x.vars(&mut vs); vs.contains(&t) });
            let j = (k + 1..b.stmts.len()).find(|&j| uses(&b.stmts[j]) || blocks_move(&b.stmts[j])).unwrap_or(b.stmts.len());
            if j > k + 1 {
                let s = b.stmts.remove(k);
                b.stmts.insert(j - 1, s);
            }
        }
    }
}

/// `x = __movsd(old, s)` (a scalar move between vector registers keeps the
/// upper lanes of `old`) becomes `x = s` when every read of `x` looks at
/// the low lane only (`w` bytes): scalar arithmetic, a narrow store, a
/// float argument or result. SSA form. `ret_float`: the function's float
/// result width, if it returns one.
pub fn scalar_merges(f: &mut Func, ret_float: Option<u8>) -> bool {
    let lane = |n: &str| match n { "__movsd" => Some(8u8), "__movss" => Some(4u8), _ => None };
    let mut merges: HashMap<VarId, u8> = HashMap::new();
    let mut phis: HashMap<VarId, Vec<VarId>> = HashMap::new();
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Assign(v, Expr::Intrin(n, a, 16)) if a.len() == 2 => if let Some(w) = lane(n) { merges.insert(*v, w); },
                Stmt::Phi(d, a) => { phis.insert(*d, a.clone()); }
                _ => {}
            }
        }
    }
    if merges.is_empty() { return false; }
    // for each variable, the widths it is read at (None: a full-width or unknown read)
    let mut reads: HashMap<VarId, Vec<Option<u8>>> = HashMap::new();
    fn visit(e: &Expr, out: &mut HashMap<VarId, Vec<Option<u8>>>) {
        let direct = |x: &Expr| if let Expr::Var(v) = x { Some(*v) } else { None };
        let (kids, w): (Vec<&Expr>, Option<u8>) = match e {
            Expr::Bin(_, a, b, w) | Expr::Cmp(_, a, b, w) => (vec![a, b], Some(*w)),
            Expr::Flags(FlagOp::FCmp, a, b, _, w) => (vec![a, b], Some(*w)),
            Expr::Trunc(a, w) => (vec![a], Some(*w)),
            Expr::Un(UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs, a, w) => (vec![a], Some(*w)),
            // a conversion reads a float or double
            Expr::Un(UnOp::FConv | UnOp::FToSI, a, _) => (vec![a], Some(8)),
            _ => (vec![], None),
        };
        for k in &kids { if let Some(v) = direct(k) { out.entry(v).or_default().push(w); } }
        // every other direct operand is a full read
        let mut all: Vec<&Expr> = Vec::new();
        match e {
            Expr::Un(UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::FConv | UnOp::FToSI, ..) => {}
            Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Cond(_, a) => all.push(a),
            Expr::LAnd(a, b) | Expr::LOr(a, b) => { all.push(a); all.push(b); }
            Expr::Flags(op, a, b, r, _) => { if *op != FlagOp::FCmp { all.push(a); all.push(b); } all.push(r); }
            Expr::Select(c, a, b, _) => { all.push(c); all.push(a); all.push(b); }
            Expr::Intrin(_, args, _) => all.extend(args.iter()),
            _ => {}
        }
        for k in all { if let Some(v) = direct(k) { out.entry(v).or_default().push(None); } }
        if let Expr::Var(_) = e { return; }
        for c in kids { visit(c, out); }
        match e {
            Expr::Un(UnOp::FSqrt | UnOp::FNeg | UnOp::FAbs | UnOp::FConv | UnOp::FToSI, ..) => {}
            Expr::Load(a, _) | Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Cond(_, a) => visit(a, out),
            Expr::LAnd(a, b) | Expr::LOr(a, b) => { visit(a, out); visit(b, out); }
            Expr::Flags(op, a, b, r, _) => { if *op != FlagOp::FCmp { visit(a, out); visit(b, out); } visit(r, out); }
            Expr::Select(c, a, b, _) => { visit(c, out); visit(a, out); visit(b, out); }
            Expr::Intrin(_, args, _) => for a in args { visit(a, out) },
            _ => {}
        }
    }
    let top = |e: &Expr, w: Option<u8>, out: &mut HashMap<VarId, Vec<Option<u8>>>| {
        if let Expr::Var(v) = e { out.entry(*v).or_default().push(w); } else { visit(e, out); }
    };
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Phi(..) => {}
                Stmt::Store(a, v, w) => { top(a, None, &mut reads); top(v, Some(*w), &mut reads); }
                Stmt::Call(c) => {
                    top(&c.target, None, &mut reads);
                    for (i, a) in c.args.iter().enumerate() {
                        let w = c.arg_types.get(i).and_then(|t| match t { super::abi::PType::Float(w) => Some(*w), _ => None });
                        top(a, w, &mut reads);
                    }
                }
                s => for e in s.exprs() { top(e, None, &mut reads); },
            }
        }
        match &b.term {
            Term::Return(v) => for e in v { top(e, ret_float, &mut reads); },
            t => for e in t.exprs() { top(e, None, &mut reads); },
        }
    }
    // narrow: every read at most `w` bytes, phis followed (optimistic on cycles)
    fn narrow(v: VarId, w: u8, reads: &HashMap<VarId, Vec<Option<u8>>>, phis: &HashMap<VarId, Vec<VarId>>, seen: &mut HashSet<VarId>) -> bool {
        if !seen.insert(v) { return true; }
        if !reads.get(&v).map_or(true, |r| r.iter().all(|x| x.is_some_and(|x| x <= w))) { return false; }
        phis.iter().filter(|(_, a)| a.contains(&v)).all(|(d, _)| narrow(*d, w, reads, phis, seen))
    }
    let drop: HashSet<VarId> = merges.iter().filter(|(v, w)| narrow(**v, **w, &reads, &phis, &mut HashSet::new())).map(|(v, _)| *v).collect();
    if drop.is_empty() { return false; }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let Stmt::Assign(v, e) = s {
                if drop.contains(v) { if let Expr::Intrin(_, a, _) = e { *e = a[1].clone(); } }
            }
        }
    }
    true
}

#[cfg(test)]
mod magic_tests {
    use super::{magic_divisor, signed_divisor, sext_m};
    #[test]
    fn compiler_magic_constants() {
        assert_eq!(magic_divisor(0xcccccccccccccccd, 3, 64, false), Some(10));
        assert_eq!(magic_divisor(0xaaaaaaaaaaaaaaab, 1, 64, false), Some(3));
        assert_eq!(magic_divisor(0x4924924924924925, 4, 64, true), Some(56));
        assert_eq!(magic_divisor(0xcccccccd, 3, 32, false), Some(10));
        assert_eq!(magic_divisor(0x1234567, 3, 64, false), None);
        // signed, with and without the `+ x` of an n+1-bit magic
        assert_eq!(signed_divisor(0x6666666666666667, 2, 64), Some(10));
        assert_eq!(signed_divisor(sext_m(0x92492493, 32) as i128 + (1 << 32), 2, 32), Some(7));
        assert_eq!(signed_divisor(0x6666666666660001, 2, 64), None);
        // ceil(2^N / d) magics one bit too short: wrong near 2^64 only
        assert_eq!(magic_divisor(0xbe82fa0be82fa0c, 6, 64, false), None);
        assert_eq!(magic_divisor(0x87a2f0b90f48, 1, 64, false), None);
    }
}
