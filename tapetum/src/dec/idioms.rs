//! Compiler idioms rewritten back to the operation they implement.

use super::il::*;

/// x64 has no unsigned 64-bit → double conversion; compilers branch on the
/// sign: `x < 0 ? (double)(x >> 1 | x & 1) * 2 : (double)x`. Both arms
/// become `(double)(uint64_t)x`.
fn u64_to_float(f: &mut Func) -> bool {
    let mut changed = false;
    for a in 0..f.blocks.len() {
        let Term::Branch(c, t, e) = f.blocks[a].term.clone() else { continue };
        let (x, neg, pos) = match &c {
            Expr::Cmp(Cc::Slt, x, z, 8) if z.as_const() == Some(0) => ((**x).clone(), t, e),
            Expr::Cmp(Cc::Sge, x, z, 8) if z.as_const() == Some(0) => ((**x).clone(), e, t),
            _ => continue,
        };
        if neg == pos || f.blocks[neg].preds != [a] || f.blocks[pos].preds != [a] { continue; }
        let (Term::Jump(m1), Term::Jump(m2)) = (&f.blocks[neg].term, &f.blocks[pos].term) else { continue };
        if m1 != m2 { continue; }
        // positive arm: one signed conversion of x
        let w = match f.blocks[pos].stmts.as_slice() {
            [Stmt::Assign(_, Expr::Un(UnOp::SIToF, v, w))] if **v == x => *w,
            _ => continue,
        };
        // negative arm: halve, keep the low bit, convert, double
        let mut xs = Vec::new();
        x.vars(&mut xs);
        let neg_ok = {
            let st = &f.blocks[neg].stmts;
            let conv = st.iter().any(|s| matches!(s, Stmt::Assign(_, Expr::Un(UnOp::SIToF, ..))));
            let dbl = st.iter().any(|s| matches!(s, Stmt::Assign(_, Expr::Bin(BinOp::FAdd, p, q, _)) if p == q));
            let only_x = st.iter().all(|s| {
                let mut vs = Vec::new();
                for e in s.exprs() { e.vars(&mut vs); }
                vs.iter().all(|v| xs.contains(v) || st.iter().any(|d| d.def().contains(v)))
            });
            conv && dbl && only_x && st.len() <= 3
        };
        if !neg_ok { continue; }
        if let Stmt::Assign(_, e) = &mut f.blocks[pos].stmts[0] { *e = Expr::Un(UnOp::UIToF, bx(x.clone()), w); }
        f.blocks[a].term = Term::Jump(pos);
        f.recompute_preds();
        changed = true;
    }
    changed
}

fn strip(e: &Expr) -> &Expr {
    match e { Expr::Ext(_, x, _, _) | Expr::Trunc(x, _) => strip(x), e => e }
}

/// Switch on the source value: undo the index bias (`x - 5`) and read the
/// byte table of a two-level (sparse) switch to list every case value.
fn switches(f: &mut Func, img: &crate::image::Image) {
    for b in 0..f.blocks.len() {
        let Term::Switch(idx, cases, d) = f.blocks[b].term.clone() else { continue };
        let inner = strip(&idx).clone();
        // two-level: class = byte_table[x]
        if let Expr::Load(a, 1) = &inner {
            let (x, table) = match &**a {
                Expr::Bin(BinOp::Add, x, t, _) => match t.as_const() { Some(t) => ((**x).clone(), t), None => continue },
                _ => continue,
            };
            // bound from the guard `x > N` that skips the switch
            let mut bound = None;
            for &p in &f.blocks[b].preds {
                if let Term::Branch(c, t, e) = &f.blocks[p].term {
                    let (cc, y, n) = match c { Expr::Cmp(cc, y, n, _) => (*cc, &**y, n.as_const()), _ => continue };
                    let Some(n) = n else { continue };
                    if strip(y) != strip(&x) { continue; }
                    match cc {
                        Cc::Ugt if *e == b => bound = Some(n),
                        Cc::Ule if *t == b => bound = Some(n),
                        Cc::Uge if *e == b => bound = n.checked_sub(1),
                        Cc::Ult if *t == b => bound = n.checked_sub(1),
                        _ => {}
                    }
                }
            }
            // a byte index needs no guard: 256 values
            if bound.is_none() && x.width(&f.vars) == 1 || matches!(&x, Expr::Ext(false, _, 1, _)) && bound.is_none() { bound = Some(255); }
            let Some(n) = bound.filter(|n| *n < 4096) else { continue };
            let Some(bytes) = img.va_bytes(table, n as usize + 1) else { continue };
            let mut flat: Vec<(Vec<u64>, BlockId)> = Vec::new();
            let mut ok = true;
            for (i, &class) in bytes.iter().enumerate() {
                let Some(t) = cases.iter().find(|c| c.0.contains(&(class as u64))).map(|c| c.1) else { ok = false; break };
                match flat.iter_mut().find(|c| c.1 == t) { Some(c) => c.0.push(i as u64), None => flat.push((vec![i as u64], t)) }
            }
            if !ok { continue; }
            // every value of the byte is listed: the largest group is the default
            if n == 255 {
                if let Some(big) = flat.iter_mut().max_by_key(|c| c.0.len()) { big.0.clear(); }
            }
            f.blocks[b].term = Term::Switch(x, flat, d);
            continue;
        }
        // biased index
        let (y, bias, w) = match &inner {
            Expr::Bin(BinOp::Sub, y, k, w) => match k.as_const() { Some(k) => ((**y).clone(), k, *w), None => continue },
            Expr::Bin(BinOp::Add, y, k, w) => match k.as_const() { Some(k) => ((**y).clone(), k.wrapping_neg(), *w), None => continue },
            _ => continue,
        };
        let m = mask(w);
        let cases: Vec<(Vec<u64>, BlockId)> = cases.into_iter().map(|(vals, t)| (vals.into_iter().map(|v| v.wrapping_add(bias) & m).collect(), t)).collect();
        f.blocks[b].term = Term::Switch(y, cases, d);
    }
}

/// A block made of phis and `return v` is copied into each predecessor that
/// jumps to it (`return -3;` where the compiler merged the returns).
fn split_returns(f: &mut Func) -> bool {
    let mut uses: std::collections::HashMap<VarId, usize> = std::collections::HashMap::new();
    let mut tmp = Vec::new();
    for b in &f.blocks {
        for s in &b.stmts {
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            if let Stmt::Phi(_, a) = s { tmp.extend(a.iter().copied()); }
            for v in &tmp { *uses.entry(*v).or_default() += 1; }
        }
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        for v in &tmp { *uses.entry(*v).or_default() += 1; }
    }
    let mut changed = false;
    // a jump to an empty block that only returns is that return
    for b in 0..f.blocks.len() {
        if let Term::Jump(t) = f.blocks[b].term {
            if t != b && f.blocks[t].stmts.is_empty() && f.blocks[t].preds == [b] {
                if let Term::Return(v) = f.blocks[t].term.clone() { f.blocks[b].term = Term::Return(v); f.blocks[t].preds.clear(); changed = true; }
            }
        }
    }
    for r in 1..f.blocks.len() {
        let Term::Return(vals) = f.blocks[r].term.clone() else { continue };
        if !f.blocks[r].stmts.iter().all(|s| matches!(s, Stmt::Phi(..))) { continue; }
        let phis: Vec<(VarId, Vec<VarId>)> = f.blocks[r].stmts.iter().filter_map(|s| match s { Stmt::Phi(d, a) => Some((*d, a.clone())), _ => None }).collect();
        // each phi feeds only this return
        let mut in_ret = Vec::new();
        for e in &vals { e.vars(&mut in_ret); }
        if phis.iter().any(|(d, _)| uses.get(d).copied().unwrap_or(0) != in_ret.iter().filter(|x| *x == d).count()) { continue; }
        let preds = f.blocks[r].preds.clone();
        let mut keep = Vec::new();
        for (j, &p) in preds.iter().enumerate() {
            let mut v2 = vals.clone();
            for e in v2.iter_mut() { e.subst(&mut |x| phis.iter().find(|(d, _)| *d == x).map(|(_, a)| Expr::Var(a[j]))); }
            match f.blocks[p].term {
                Term::Jump(t) if t == r => f.blocks[p].term = Term::Return(v2),
                // a conditional edge gets its own return block
                Term::Branch(..) | Term::Switch(..) => {
                    let id = f.blocks.len();
                    let addr = f.blocks[r].addr;
                    f.blocks.push(Block { addr, stmts: vec![], term: Term::Return(v2), preds: vec![p] });
                    f.blocks[p].term.retarget(r, id);
                }
                _ => { keep.push(j); continue; }
            }
            changed = true;
        }
        if keep.len() == preds.len() { continue; }
        for s in &mut f.blocks[r].stmts {
            if let Stmt::Phi(_, args) = s { *args = keep.iter().map(|&j| args[j]).collect(); }
        }
        f.blocks[r].preds = keep.iter().map(|&j| preds[j]).collect();
    }
    changed
}

/// Sign-mask idioms through the mask's variable `s = x >> (n-1)`:
/// `(x ^ s) - s` is |x| (`x < 0 ? -x : x`); `((x + (s >>> (n-k))) & (2^k-1)) - (s >>> (n-k))`
/// (gcc) and `((|x| & (2^k-1)) ^ s) - s` (MSVC) are `x % 2^k`.
/// Signed division by a constant whose quotient is kept in a variable (read
/// twice: by the sign correction and the sum): `x / d`.
fn signed_divisions(f: &mut Func) -> bool {
    let mut defs: std::collections::HashMap<VarId, Expr> = std::collections::HashMap::new();
    for b in &f.blocks { for s in &b.stmts { if let Stmt::Assign(v, e) = s { defs.insert(*v, e.clone()); } } }
    let val = |e: &Expr| -> Expr { if let Expr::Var(v) = e { defs.get(v).cloned().unwrap_or_else(|| e.clone()) } else { e.clone() } };
    let find = |e: &Expr| -> Option<Expr> {
        let Expr::Bin(op, a, b, w) = e else { return None };
        // the dividend moves from the quotient's definition to here: no
        // memory read may cross a write on the way
        super::opt::signed_magic(*op, a, b, *w, &val).filter(|d| !matches!(d, Expr::Bin(_, x, _, _) if x.has_load()))
    };
    fn walk(e: &mut Expr, find: &dyn Fn(&Expr) -> Option<Expr>, changed: &mut bool) {
        if let Some(n) = find(e) { *e = n; *changed = true; return; }
        for c in e.children_mut() { walk(c, find, changed); }
    }
    let mut changed = false;
    for b in &mut f.blocks {
        for st in &mut b.stmts { for e in st.exprs_mut() { walk(e, &find, &mut changed); } }
        for e in b.term.exprs_mut() { walk(e, &find, &mut changed); }
    }
    changed
}

fn sign_masks(f: &mut Func) -> bool {
    let mut defs: std::collections::HashMap<VarId, Expr> = std::collections::HashMap::new();
    for b in &f.blocks { for s in &b.stmts { if let Stmt::Assign(v, e) = s { defs.insert(*v, e.clone()); } } }
    let val = |e: &Expr| -> Expr { if let Expr::Var(v) = e { defs.get(v).cloned().unwrap_or_else(|| e.clone()) } else { e.clone() } };
    // s = x >> (n-1): its x
    let mask_of = |s: &Expr, w: u8| -> Option<Expr> {
        match val(s) { Expr::Bin(BinOp::Sar, x, k, _) if k.as_const() == Some(8 * w as u64 - 1) => Some(*x), _ => None }
    };
    // |x| as (x ^ s) - s: its x
    let abs_of = |e: &Expr, w: u8| -> Option<Expr> {
        let Expr::Bin(BinOp::Sub, l, s, _) = val(e) else { return None };
        let Expr::Bin(BinOp::Xor, a, b, _) = val(&l) else { return None };
        let x = mask_of(&s, w)?;
        let ok = (*a == x && *b == *s) || (*b == x && *a == *s);
        ok.then_some(x)
    };
    let find = |e: &Expr| -> Option<Expr> {
        let Expr::Bin(BinOp::Sub, l, r, w) = e else { return None };
        let w = *w;
        if let Some(x) = abs_of(e, w) {
            return Some(Expr::Select(bx(Expr::Cmp(Cc::Slt, bx(x.clone()), bx(Expr::c(0, w)), w)), bx(Expr::Un(UnOp::Neg, bx(x.clone()), w)), bx(x), w));
        }
        match val(l) {
            // gcc: ((x + t) & m) - t, t = s >>> (n-k)
            Expr::Bin(BinOp::And, sum, m, _) => {
                let m = m.as_const()?;
                if m == 0 || !(m + 1).is_power_of_two() { return None; }
                let k = (m + 1).trailing_zeros() as u64;
                let Expr::Bin(BinOp::Shr, s, n, _) = val(r) else { return None };
                if n.as_const() != Some(8 * w as u64 - k) { return None; }
                let x = mask_of(&s, w)?;
                let Expr::Bin(BinOp::Add, a, b, _) = val(&sum) else { return None };
                ((*a == x && *b == **r) || (*b == x && *a == **r)).then(|| Expr::Bin(BinOp::SRem, bx(x), bx(Expr::c(m + 1, w)), w))
            }
            // MSVC: ((|x| & m) ^ s) - s
            Expr::Bin(BinOp::Xor, a, b, _) => {
                let x = mask_of(r, w)?;
                let masked = if *b == **r { val(&a) } else if *a == **r { val(&b) } else { return None };
                let Expr::Bin(BinOp::And, ab, m, _) = masked else { return None };
                let m = m.as_const()?;
                (m != 0 && (m + 1).is_power_of_two() && abs_of(&ab, w).as_ref() == Some(&x))
                    .then(|| Expr::Bin(BinOp::SRem, bx(x), bx(Expr::c(m + 1, w)), w))
            }
            _ => None,
        }
    };
    // outermost first: x % 8 holds an |x| of its own
    fn walk(e: &mut Expr, find: &dyn Fn(&Expr) -> Option<Expr>, changed: &mut bool) {
        if let Some(n) = find(e) { *e = n; *changed = true; }
        for c in e.children_mut() { walk(c, find, changed); }
    }
    let mut changed = false;
    for b in &mut f.blocks {
        for st in &mut b.stmts { for e in st.exprs_mut() { walk(e, &find, &mut changed); } }
        for e in b.term.exprs_mut() { walk(e, &find, &mut changed); }
    }
    changed
}

/// `q = x /exact d` whose only reads are the sign correction `q + (q < 0)`:
/// the `sar` was not an exact division after all but the first half of a
/// truncating one. `q = x / d` there, and the corrected sum is `q` (the
/// dividend stays where it was read).
fn corrected_exact(f: &mut Func) -> bool {
    let mut uses: std::collections::HashMap<VarId, usize> = std::collections::HashMap::new();
    for b in &f.blocks {
        let mut vs = Vec::new();
        for s in &b.stmts {
            for e in s.exprs() { e.vars(&mut vs); }
            if let Stmt::Phi(_, a) = s { vs.extend(a.iter().copied()); }
        }
        for e in b.term.exprs() { e.vars(&mut vs); }
        for v in vs { *uses.entry(v).or_default() += 1; }
    }
    let exact: std::collections::HashSet<VarId> = f.blocks.iter().flat_map(|b| b.stmts.iter())
        .filter_map(|s| match s { Stmt::Assign(v, Expr::Bin(BinOp::SDivExact, ..)) => Some(*v), _ => None }).collect();
    // `q + (q < 0)` (either order) for one of them: q
    let sum_of = |e: &Expr| -> Option<VarId> {
        let Expr::Bin(BinOp::Add, a, b, _) = e else { return None };
        for (q, c) in [(a, b), (b, a)] {
            let Expr::Var(q) = strip(q) else { continue };
            if !exact.contains(q) { continue; }
            if matches!(strip(c), Expr::Cmp(Cc::Slt, y, z, _) if matches!(strip(y), Expr::Var(v) if v == q) && z.as_const() == Some(0)) { return Some(*q); }
        }
        None
    };
    let mut sums: std::collections::HashMap<VarId, usize> = std::collections::HashMap::new();
    for b in &f.blocks {
        let mut see = |e: &Expr| e.walk(&mut |x| if let Some(q) = sum_of(x) { *sums.entry(q).or_default() += 1; });
        for s in &b.stmts { for e in s.exprs() { see(e); } }
        for e in b.term.exprs() { see(e); }
    }
    // every read of q is one of the two in a corrected sum
    let fix: std::collections::HashSet<VarId> = sums.iter().filter(|(q, n)| uses.get(q) == Some(&(2 * **n))).map(|(q, _)| *q).collect();
    if fix.is_empty() { return false; }
    // the sum keeps its width (`(int)q + (q < 0)` is the 32-bit quotient)
    fn rewrite(e: &mut Expr, sum_of: &dyn Fn(&Expr) -> Option<VarId>, fix: &std::collections::HashSet<VarId>, vars: &[VarInfo]) {
        if let Some(q) = sum_of(e).filter(|q| fix.contains(q)) {
            let w = match e { Expr::Bin(_, _, _, w) => *w, _ => 8 };
            let qw = vars[q as usize].w;
            *e = if qw == w { Expr::Var(q) } else if qw > w { Expr::Trunc(bx(Expr::Var(q)), w) } else { Expr::Ext(true, bx(Expr::Var(q)), qw, w) };
            return;
        }
        for c in e.children_mut() { rewrite(c, sum_of, fix, vars); }
    }
    let vars = f.vars.clone();
    let mut blocks = std::mem::take(&mut f.blocks);
    for b in &mut blocks {
        for s in &mut b.stmts {
            if let Stmt::Assign(v, Expr::Bin(op @ BinOp::SDivExact, ..)) = s { if fix.contains(v) { *op = BinOp::SDiv; } }
            for e in s.exprs_mut() { rewrite(e, &sum_of, &fix, &vars); }
        }
        for e in b.term.exprs_mut() { rewrite(e, &sum_of, &fix, &vars); }
    }
    f.blocks = blocks;
    true
}

pub fn run(f: &mut Func, img: &crate::image::Image) {
    if corrected_exact(f) { super::opt::optimize(f); }
    if sign_masks(f) { super::opt::optimize(f); }
    if signed_divisions(f) { super::opt::optimize(f); }
    // idioms that match a merge come before the returns are split
    if u64_to_float(f) {
        super::ssa::compact(f);
        super::opt::optimize(f);
    }
    if split_returns(f) {
        super::ssa::compact(f);
        super::opt::optimize(f);
    }
    switches(f, img);
}
