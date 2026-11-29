//! Stack frame passes, run on register SSA: drop callee-saved register
//! spills and the /GS cookie, then promote stack slots whose address never
//! escapes to variables (renamed by the second SSA phase).

use super::il::*;
use super::lift::Abi;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Calls `access(offset, width)` for loads/stores at a constant stack address
/// and `escape(offset)` for any other use of a stack address.
fn scan(e: &Expr, access: &mut dyn FnMut(i64, u8), escape: &mut dyn FnMut(i64)) {
    match e {
        Expr::Load(a, w) => match **a {
            Expr::StackAddr(o) => access(o, *w),
            _ => scan(a, access, escape),
        },
        Expr::StackAddr(o) => escape(*o),
        // the /GS cookie mixes rsp into a value: not a pointer
        Expr::Bin(BinOp::Xor, a, b, _) | Expr::Cmp(_, a, b, _) => {
            for x in [a, b] { if !matches!(**x, Expr::StackAddr(_)) { scan(x, access, escape) } }
        }
        _ => {
            let mut kids: Vec<&Expr> = Vec::new();
            match e {
                Expr::Un(_, a, _) | Expr::Ext(_, a, _, _) | Expr::Trunc(a, _) | Expr::Cond(_, a) => kids.push(a),
                Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) | Expr::LAnd(a, b) | Expr::LOr(a, b) => { kids.push(a); kids.push(b) }
                Expr::Flags(_, a, b, r, _) => { kids.push(a); kids.push(b); kids.push(r) }
                Expr::Select(c, a, b, _) => { kids.push(c); kids.push(a); kids.push(b) }
                Expr::Intrin(_, args, _) => kids.extend(args.iter()),
                _ => {}
            }
            for k in kids { scan(k, access, escape); }
        }
    }
}

pub fn scan_func(f: &Func, access: &mut dyn FnMut(i64, u8), escape: &mut dyn FnMut(i64)) {
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Store(a, v, w) => {
                    if let Expr::StackAddr(o) = a { access(*o, *w) } else { scan(a, access, escape) }
                    scan(v, access, escape);
                }
                _ => for e in s.exprs() { scan(e, access, escape) },
            }
        }
        for e in b.term.exprs() { scan(e, access, escape); }
    }
}

/// Loads at a constant stack offset, wherever they occur.
fn loaded_offsets(f: &Func) -> BTreeMap<i64, Vec<u8>> {
    let mut out: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
    let mut acc = |o: i64, w: u8| out.entry(o).or_default().push(w);
    for b in &f.blocks {
        for s in &b.stmts {
            let es: Vec<&Expr> = match s { Stmt::Store(a, v, _) => vec![a, v], _ => s.exprs() };
            for e in es {
                e.walk(&mut |x| if let Expr::Load(a, w) = x { if let Expr::StackAddr(o) = **a { acc(o, *w) } });
            }
        }
        for e in b.term.exprs() {
            e.walk(&mut |x| if let Expr::Load(a, w) = x { if let Expr::StackAddr(o) = **a { acc(o, *w) } });
        }
    }
    out
}

/// A pointer made from a stack address (copied, offset, through phis, kept
/// in a stack slot and read back) is stepped back somewhere: `p - k`,
/// `p + (negative)`, `p - i`.
fn steps_down(f: &Func) -> bool {
    let mut derived: BTreeSet<VarId> = BTreeSet::new();
    // stack slots a derived pointer is stored to
    let mut held: BTreeSet<i64> = BTreeSet::new();
    fn from(e: &Expr, d: &BTreeSet<VarId>, h: &BTreeSet<i64>) -> bool {
        match e {
            Expr::StackAddr(_) => true,
            Expr::Var(u) => d.contains(u),
            Expr::Load(a, _) => matches!(**a, Expr::StackAddr(o) if h.contains(&o)),
            _ => false,
        }
    }
    let deriv = |e: &Expr, d: &BTreeSet<VarId>, h: &BTreeSet<i64>| match e {
        Expr::Bin(BinOp::Add | BinOp::Sub, x, y, _) => from(x, d, h) || from(y, d, h),
        e => from(e, d, h),
    };
    loop {
        let n = (derived.len(), held.len());
        for b in &f.blocks {
            for s in &b.stmts {
                match s {
                    Stmt::Assign(v, e) if deriv(e, &derived, &held) => { derived.insert(*v); }
                    Stmt::Phi(v, args) if args.iter().any(|a| derived.contains(a)) => { derived.insert(*v); }
                    Stmt::Store(Expr::StackAddr(o), v, _) if deriv(v, &derived, &held) => { held.insert(*o); }
                    _ => {}
                }
            }
        }
        if (derived.len(), held.len()) == n { break; }
    }
    let back = |e: &Expr| match e {
        Expr::Bin(BinOp::Sub, x, y, w) => from(x, &derived, &held) && y.as_const().is_none_or(|k| sext(k, *w) > 0),
        Expr::Bin(BinOp::Add, x, y, w) => from(x, &derived, &held) && y.as_const().is_some_and(|k| sext(k, *w) < 0),
        _ => false,
    };
    f.blocks.iter().flat_map(|b| b.stmts.iter()).any(|s| match s {
        Stmt::Assign(_, e) => back(e),
        Stmt::Store(Expr::StackAddr(_), e, _) => back(e),
        _ => false,
    })
}

fn overlaps(map: &BTreeMap<i64, Vec<u8>>, o: i64, w: u8) -> bool {
    map.range(o - 64..o + w as i64).any(|(&p, ws)| p != o && ws.iter().any(|&pw| p < o + w as i64 && o < p + pw as i64))
}

/// Spills of callee-saved registers (pushes, `mov [rsp+8], rbx`, xmm6+):
/// the slot only ever holds the register's entry value.
pub fn remove_saves(f: &mut Func, abi: Abi) {
    let loads = loaded_offsets(f);
    let mut stores: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
    let mut cand: HashMap<i64, Option<(Loc, VarId)>> = HashMap::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Store(Expr::StackAddr(o), v, w) = s {
                stores.entry(*o).or_default().push(*w);
                let this = match v {
                    Expr::Var(x) if f.vars[*x as usize].version == 0 && abi.callee_saved(f.vars[*x as usize].loc) => Some((f.vars[*x as usize].loc, *x)),
                    _ => None,
                };
                let e = cand.entry(*o).or_insert(this);
                if *e != this { *e = None; }
            }
        }
    }
    let mut all = stores.clone();
    for (o, ws) in &loads { all.entry(*o).or_default().extend(ws); }
    let mut drop: HashMap<i64, (Loc, VarId)> = HashMap::new();
    for (o, c) in cand {
        let Some((loc, entry)) = c else { continue };
        let w = stores[&o][0];
        if overlaps(&all, o, w) { continue; }
        // every load of the slot must restore the same register
        let mut ok = true;
        for b in &f.blocks {
            for s in &b.stmts {
                let direct = matches!(s, Stmt::Assign(x, Expr::Load(a, _)) if **a == Expr::StackAddr(o) && f.vars[*x as usize].loc == loc);
                if direct { continue; }
                let es: Vec<&Expr> = match s { Stmt::Store(a, v, _) => vec![a, v], _ => s.exprs() };
                for e in es { e.walk(&mut |x| if let Expr::Load(a, _) = x { if **a == Expr::StackAddr(o) { ok = false } }); }
            }
            for e in b.term.exprs() { e.walk(&mut |x| if let Expr::Load(a, _) = x { if **a == Expr::StackAddr(o) { ok = false } }); }
        }
        if ok { drop.insert(o, (loc, entry)); }
    }
    if drop.is_empty() { return; }
    for b in &mut f.blocks {
        b.stmts.retain(|s| !matches!(s, Stmt::Store(Expr::StackAddr(o), _, _) if drop.contains_key(o)));
        for s in &mut b.stmts {
            if let Stmt::Assign(_, e) = s {
                if let Expr::Load(a, _) = e {
                    if let Expr::StackAddr(o) = **a { if let Some(&(_, entry)) = drop.get(&o) { *e = Expr::Var(entry); } }
                }
            }
        }
    }
}

/// The /GS cookie: a slot written with `cookie ^ rsp` and never read once
/// the check call is gone.
pub fn remove_cookie(f: &mut Func) {
    let loads = loaded_offsets(f);
    for b in &mut f.blocks {
        b.stmts.retain(|s| {
            if let Stmt::Store(Expr::StackAddr(o), Expr::Bin(BinOp::Xor, x, y, _), _) = s {
                let mixes_sp = matches!(**x, Expr::StackAddr(_)) || matches!(**y, Expr::StackAddr(_));
                if mixes_sp && !loads.contains_key(o) { return false; }
            }
            true
        });
    }
}

fn is_canary(e: &Expr) -> bool {
    matches!(e, Expr::Load(a, 8) if matches!(&**a, Expr::Bin(BinOp::Add, b, k, _)
        if matches!(&**b, Expr::Intrin(n, x, _) if n == "__fs_base" && x.is_empty()) && k.as_const() == Some(0x28)))
}

/// gcc's stack protector: `slot = fs:[0x28]` at entry and a test of the slot
/// against fs:[0x28] before returning that calls `__stack_chk_fail`.
pub fn remove_canary(f: &mut Func) {
    let slots: Vec<i64> = f.blocks.iter().flat_map(|b| b.stmts.iter()).filter_map(|s| match s {
        Stmt::Store(Expr::StackAddr(o), v, 8) if is_canary(v) => Some(*o),
        Stmt::Assign(v, e) if is_canary(e) && matches!(f.vars[*v as usize].loc, Loc::Slot(_)) => match f.vars[*v as usize].loc { Loc::Slot(o) => Some(o), _ => None },
        _ => None,
    }).collect();
    if slots.is_empty() { return; }
    // a copy loaded in another block counts too
    let defs: HashMap<VarId, Expr> = f.blocks.iter().flat_map(|b| b.stmts.iter())
        .filter_map(|s| match s { Stmt::Assign(v, e) => Some((*v, e.clone())), _ => None }).collect();
    let reads_slot = |e: &Expr, f: &Func| {
        let e = match e { Expr::Var(v) => defs.get(v).filter(|d| matches!(d, Expr::Load(..))).unwrap_or(e), e => e };
        match e {
            Expr::Load(a, 8) => matches!(**a, Expr::StackAddr(o) if slots.contains(&o)),
            Expr::Var(v) => matches!(f.vars[*v as usize].loc, Loc::Slot(o) if slots.contains(&o)),
            _ => false,
        }
    };
    let mut changed = false;
    for b in 0..f.blocks.len() {
        let Term::Branch(c, t, e) = f.blocks[b].term.clone() else { continue };
        let Expr::Cmp(cc @ (Cc::Eq | Cc::Ne), x, y, _) = &c else { continue };
        let follow = |e: &Expr| -> Expr { match e { Expr::Var(v) => defs.get(v).filter(|d| matches!(d, Expr::Load(..))).cloned().unwrap_or_else(|| e.clone()), e => e.clone() } };
        let (fx, fy) = (follow(x), follow(y));
        let hit = (reads_slot(x, f) && is_canary(&fy)) || (reads_slot(y, f) && is_canary(&fx));
        if !hit { continue; }
        // the mismatch side fails; keep the other
        let (ok, fail) = if *cc == Cc::Ne { (e, t) } else { (t, e) };
        f.blocks[b].term = Term::Jump(ok);
        super::ssa::drop_pred(f, fail, b);
        changed = true;
    }
    if !changed { return; }
    // the difference the check tested (`sub rax, fs:0x28`, left in rax and
    // read as the result) is zero on every path that remains
    let follow = |e: &Expr| -> Expr { match e { Expr::Var(v) => defs.get(v).filter(|d| matches!(d, Expr::Load(..))).cloned().unwrap_or_else(|| e.clone()), e => e.clone() } };
    // the tests read the variables' locations only: the blocks can change meanwhile
    let mut blocks = std::mem::take(&mut f.blocks);
    let test = |e: &Expr| -> Option<u8> {
        let Expr::Bin(BinOp::Sub | BinOp::Xor, x, y, w) = e else { return None };
        ((reads_slot(x, f) && is_canary(&follow(y))) || (reads_slot(y, f) && is_canary(&follow(x)))).then_some(*w)
    };
    fn zap(e: &mut Expr, test: &dyn Fn(&Expr) -> Option<u8>) {
        if let Some(w) = test(e) { *e = Expr::c(0, w); return; }
        for c in e.children_mut() { zap(c, test); }
    }
    for b in &mut blocks {
        for s in &mut b.stmts { for e in s.exprs_mut() { zap(e, &test); } }
        for e in b.term.exprs_mut() { zap(e, &test); }
    }
    f.blocks = blocks;
    for b in &mut f.blocks {
        b.stmts.retain(|s| match s {
            Stmt::Store(Expr::StackAddr(o), v, 8) => !(slots.contains(o) && is_canary(v)),
            _ => true,
        });
    }
}

/// Offsets of slots that hold a float: a float written there, or a read
/// there going straight to a vector register.
fn float_offsets(f: &Func, floatish: &std::collections::HashSet<VarId>) -> BTreeSet<i64> {
    let is_float = |e: &Expr| match e {
        Expr::Var(v) => f.vars[*v as usize].float,
        Expr::Bin(op, ..) => matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax),
        Expr::Un(op, ..) => matches!(op, UnOp::FNeg | UnOp::FAbs | UnOp::FSqrt | UnOp::SIToF | UnOp::UIToF | UnOp::FConv | UnOp::BitsToF),
        _ => false,
    };
    let mut out = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Store(Expr::StackAddr(o), v, _) if is_float(v) => { out.insert(*o); }
                Stmt::Assign(x, e) if floatish.contains(x) => {
                    e.walk(&mut |y| if let Expr::Load(a, _) = y { if let Expr::StackAddr(o) = **a { out.insert(o); } });
                }
                _ => {}
            }
        }
    }
    out
}

/// Variables holding a float: vector registers, and the temporaries whose
/// value reaches one (copy, phi) or a float operation.
fn floatish_vars(f: &Func) -> std::collections::HashSet<VarId> {
    let fop = |e: &Expr| matches!(e, Expr::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax, ..) | Expr::Un(UnOp::FNeg | UnOp::FAbs | UnOp::FSqrt | UnOp::FConv | UnOp::FToSI, ..) | Expr::Cmp(Cc::FEq | Cc::FNe | Cc::FLt | Cc::FLe | Cc::FGt | Cc::FGe | Cc::FUno, ..));
    let mut set: std::collections::HashSet<VarId> = (0..f.vars.len() as VarId).filter(|v| f.vars[*v as usize].float).collect();
    // operands of float operations
    for b in &f.blocks {
        let exprs: Vec<&Expr> = b.stmts.iter().flat_map(|s| s.exprs()).chain(b.term.exprs()).collect();
        for e in exprs {
            e.walk(&mut |x| if fop(x) {
                for c in match x { Expr::Bin(_, a, b, _) | Expr::Cmp(_, a, b, _) => vec![&**a, &**b], Expr::Un(_, a, _) => vec![&**a], _ => vec![] } {
                    if let Expr::Var(v) = c { set.insert(*v); }
                }
            });
        }
    }
    // backwards through copies and phis
    loop {
        let mut grew = false;
        for b in &f.blocks {
            for s in &b.stmts {
                match s {
                    Stmt::Assign(x, Expr::Var(t)) if set.contains(x) => { grew |= set.insert(*t); }
                    Stmt::Phi(x, args) if set.contains(x) => { for t in args { grew |= set.insert(*t); } }
                    _ => {}
                }
            }
        }
        if !grew { break; }
    }
    set
}

/// Offsets of slots holding both integers and floats: the bits of one read
/// as the other (`mov [rsp+8], rax; movsd xmm0, [rsp+8]`). As a variable
/// the integer would be converted by value.
fn punned_offsets(f: &Func, floats: &BTreeSet<i64>, floatish: &std::collections::HashSet<VarId>) -> BTreeSet<i64> {
    let mut ints = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            match s {
                Stmt::Store(Expr::StackAddr(o), v, _) if floats.contains(o) => {
                    let float = match v { Expr::Var(x) => floatish.contains(x), Expr::Const(..) => true, Expr::Bin(op, ..) => matches!(op, BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv | BinOp::FMin | BinOp::FMax), Expr::Un(op, ..) => matches!(op, UnOp::FNeg | UnOp::FAbs | UnOp::FSqrt | UnOp::SIToF | UnOp::UIToF | UnOp::FConv | UnOp::BitsToF), _ => false };
                    if !float { ints.insert(*o); }
                }
                Stmt::Assign(x, e) if !floatish.contains(x) => {
                    if let Expr::Load(a, _) = e { if let Expr::StackAddr(o) = **a { if floats.contains(&o) { ints.insert(o); } } }
                }
                _ => {}
            }
        }
    }
    ints
}

/// Promote non-escaping slots. Returns true when a slot was promoted.
pub fn promote(f: &mut Func) -> bool {
    if f.stack_unknown { return false; }
    let mut acc: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
    let mut esc: BTreeMap<i64, usize> = BTreeMap::new();
    scan_func(f, &mut |o, w| { let e = acc.entry(o).or_default(); if !e.contains(&w) { e.push(w) } }, &mut |o| { *esc.entry(o).or_default() += 1; });
    // 32-bit SEH: the exception record linked at fs:[0] (`mov fs:[0], eax`
    // with eax = its address) is read only while an exception unwinds: its
    // own 16 bytes escape, not the rest of the frame
    let mut records: BTreeMap<i64, usize> = BTreeMap::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Store(a, Expr::StackAddr(o), _) = s {
                let fs = |x: &Expr| matches!(x, Expr::Intrin(n, v, _) if n == "__fs_base" && v.is_empty());
                let at0 = fs(a) || matches!(a, Expr::Bin(BinOp::Add, x, k, _) if fs(x) && k.as_const() == Some(0));
                if at0 { *records.entry(*o).or_default() += 1; }
            }
        }
    }
    let record = |e: i64| records.get(&e).is_some_and(|n| esc.get(&e) == Some(n));
    let top = f.locals_top;
    // a pointer made from a stack address and stepped back (`dec si`: a
    // number's digits written backwards, a copy from the end) reaches the
    // slots below it too
    let down = steps_down(f);
    // an escaped address may reach up to the saved registers (or anywhere
    // above when it points into the caller's frame)
    let escaped = |o: i64| esc.keys().any(|&e| if record(e) { (e..e + 16).contains(&o) } else { (o >= e || down) && (e >= top || o < top) });
    // a slot used at several widths, all at its offset (gcc reuses a slot
    // for an int, then a pointer): the widest variable, a narrower write
    // merged into it like a partial register, a narrower read truncated.
    // Integers only: a float written or read in part would print as a value
    // conversion of the float
    let floatish = floatish_vars(f);
    let floats = float_offsets(f, &floatish);
    let punned = punned_offsets(f, &floats, &floatish);
    // a punned slot read into a float register: its bits as a float
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let Stmt::Assign(x, e) = s {
                if !floatish.contains(x) { continue; }
                if let Expr::Load(a, w) = e {
                    if matches!(**a, Expr::StackAddr(o) if punned.contains(&o)) && (*w == 4 || *w == 8) {
                        let w = *w;
                        *e = Expr::Un(UnOp::BitsToF, bx(e.clone()), w);
                    }
                }
            }
        }
    }
    // an outgoing stack argument stays in memory: the callee's prototype may
    // drop the argument read from it (variadic) and the write with it
    let mut outgoing: BTreeSet<i64> = BTreeSet::new();
    for b in &f.blocks {
        for s in &b.stmts {
            if let Stmt::Call(c) = s { for a in &c.args { if let Expr::Load(x, _) = a { if let Expr::StackAddr(o) = **x { outgoing.insert(o); } } } }
        }
    }
    let mut slots: BTreeMap<i64, u8> = BTreeMap::new();
    for (&o, ws) in &acc {
        if escaped(o) || o == 0 || punned.contains(&o) { continue; }
        let w = *ws.iter().max().unwrap();
        if ws.len() > 1 && (w > 8 || floats.contains(&o) || outgoing.contains(&o)) { continue; }
        if overlaps(&acc, o, w) { continue; }
        slots.insert(o, w);
    }
    if slots.is_empty() { return false; }
    let mut var_of: HashMap<i64, (VarId, u8)> = HashMap::new();
    for (&o, &w) in &slots { var_of.insert(o, (f.loc_var(Loc::Slot(o), w), w)); }
    fn rewrite(e: &mut Expr, var_of: &HashMap<i64, (VarId, u8)>) {
        if let Expr::Load(a, lw) = e {
            if let Expr::StackAddr(o) = **a {
                if let Some(&(v, w)) = var_of.get(&o) {
                    *e = if *lw == w { Expr::Var(v) } else { Expr::Trunc(bx(Expr::Var(v)), *lw) };
                    return;
                }
            }
        }
        for c in e.children_mut() { rewrite(c, var_of); }
    }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            if let Stmt::Store(Expr::StackAddr(o), v, sw) = s {
                if let Some(&(var, w)) = var_of.get(o) {
                    let mut v = std::mem::replace(v, Expr::Undef(0));
                    rewrite(&mut v, &var_of);
                    let v = if *sw == w { v } else {
                        let keep = !mask(*sw) & mask(w);
                        Expr::bin(BinOp::Or, Expr::bin(BinOp::And, Expr::Var(var), Expr::c(keep, w), w), Expr::Ext(false, bx(v), *sw, w), w)
                    };
                    *s = Stmt::Assign(var, v);
                    continue;
                }
            }
            for e in s.exprs_mut() { rewrite(e, &var_of); }
        }
        for e in b.term.exprs_mut() { rewrite(e, &var_of); }
    }
    true
}
