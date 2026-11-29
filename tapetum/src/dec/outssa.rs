//! Out of SSA: split critical edges, replace every phi by copies at the end
//! of its predecessors (each phi through its own fresh variable, so the
//! copies of one edge never read each other), then coalesce copy-related
//! variables whose live ranges do not interfere.

use super::il::*;
use std::collections::{HashMap, HashSet};

fn split_critical(f: &mut Func) {
    let n = f.blocks.len();
    for s in 0..n {
        let has_phi = f.blocks[s].stmts.iter().any(|x| matches!(x, Stmt::Phi(..)));
        if !has_phi || f.blocks[s].preds.len() < 2 { continue; }
        for k in 0..f.blocks[s].preds.len() {
            let p = f.blocks[s].preds[k];
            if f.blocks[p].term.succs().len() < 2 { continue; }
            let id = f.blocks.len();
            let addr = f.blocks[s].addr;
            f.blocks.push(Block { addr, stmts: vec![], term: Term::Jump(s), preds: vec![p] });
            f.blocks[p].term.retarget(s, id);
            f.blocks[s].preds[k] = id;
        }
    }
}

/// Live-in and live-out sets of `universe` variables per block.
fn live_sets(f: &Func, universe: &HashSet<VarId>) -> (Vec<HashSet<VarId>>, Vec<HashSet<VarId>>) {
    let n = f.blocks.len();
    let mut gen: Vec<HashSet<VarId>> = vec![HashSet::new(); n];
    let mut kill: Vec<HashSet<VarId>> = vec![HashSet::new(); n];
    let mut tmp = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        let (g, k) = (&mut gen[bi], &mut kill[bi]);
        let visit = |uses: &[VarId], defs: &[VarId], g: &mut HashSet<VarId>, k: &mut HashSet<VarId>| {
            for u in uses { if universe.contains(u) && !k.contains(u) { g.insert(*u); } }
            for d in defs { if universe.contains(d) { k.insert(*d); } }
        };
        for s in &b.stmts {
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            visit(&tmp, &s.def(), g, k);
        }
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        visit(&tmp, &[], g, k);
    }
    let succs: Vec<Vec<BlockId>> = f.blocks.iter().map(|b| b.term.succs()).collect();
    let mut live_in: Vec<HashSet<VarId>> = gen.clone();
    let mut live_out: Vec<HashSet<VarId>> = vec![HashSet::new(); n];
    let order = super::ssa::rpo(f);
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().rev() {
            let mut out: HashSet<VarId> = HashSet::new();
            for &s in &succs[b] { out.extend(live_in[s].iter().copied()); }
            if out.len() != live_out[b].len() || out.iter().any(|v| !live_out[b].contains(v)) {
                let mut inn = gen[b].clone();
                for v in &out { if !kill[b].contains(v) { inn.insert(*v); } }
                live_in[b] = inn;
                live_out[b] = out;
                changed = true;
            }
        }
    }
    (live_in, live_out)
}

pub fn run(f: &mut Func) {
    super::ssa::compact(f);
    split_critical(f);
    // phi -> copies
    let mut copies: Vec<(VarId, VarId)> = Vec::new(); // (dst, src), phi-related, priority order
    let mut late: Vec<(VarId, VarId)> = Vec::new();
    // an undefined input of a phi may hold anything: no copy for it
    let undef: HashSet<VarId> = f.blocks.iter().flat_map(|b| b.stmts.iter())
        .filter_map(|s| match s { Stmt::Assign(v, Expr::Undef(_)) => Some(*v), _ => None }).collect();
    for s in 0..f.blocks.len() {
        let preds = f.blocks[s].preds.clone();
        let mut k = 0;
        while k < f.blocks[s].stmts.len() {
            let Stmt::Phi(d, args) = f.blocks[s].stmts[k].clone() else { k += 1; continue };
            let info = f.vars[d as usize].clone();
            let tmp = f.new_var(info.loc, info.version, info.w, info.float);
            let mut copied = false;
            for (i, &p) in preds.iter().enumerate() {
                if undef.contains(&args[i]) { continue; }
                f.blocks[p].stmts.push(Stmt::Assign(tmp, Expr::Var(args[i])));
                late.push((tmp, args[i]));
                copied = true;
            }
            if copied {
                f.blocks[s].stmts[k] = Stmt::Assign(d, Expr::Var(tmp));
                copies.push((d, tmp));
            } else {
                f.blocks[s].stmts[k] = Stmt::Assign(d, Expr::Undef(info.w));
            }
            k += 1;
        }
    }
    copies.extend(late);
    if copies.is_empty() { return; }
    let universe: HashSet<VarId> = copies.iter().flat_map(|&(a, b)| [a, b]).collect();
    // interference among copy-related variables
    let (live_in, live_out) = live_sets(f, &universe);
    let mut adj: HashMap<VarId, HashSet<VarId>> = HashMap::new();
    // the values live into the function (parameters) are all defined at its
    // entry, by no statement: they interfere with each other
    let entry: Vec<VarId> = live_in.first().map(|s| s.iter().copied().collect()).unwrap_or_default();
    for (i, &a) in entry.iter().enumerate() {
        for &b in &entry[i + 1..] {
            adj.entry(a).or_default().insert(b);
            adj.entry(b).or_default().insert(a);
        }
    }
    let mut tmp = Vec::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut live = live_out[bi].clone();
        tmp.clear();
        for e in b.term.exprs() { e.vars(&mut tmp); }
        for u in &tmp { if universe.contains(u) { live.insert(*u); } }
        for s in b.stmts.iter().rev() {
            let copy_src = match s { Stmt::Assign(_, Expr::Var(src)) => Some(*src), _ => None };
            for d in s.def() {
                if !universe.contains(&d) { continue; }
                for &l in &live {
                    if l != d && Some(l) != copy_src {
                        adj.entry(d).or_default().insert(l);
                        adj.entry(l).or_default().insert(d);
                    }
                }
                live.remove(&d);
            }
            tmp.clear();
            for e in s.exprs() { e.vars(&mut tmp); }
            for u in &tmp { if universe.contains(u) { live.insert(*u); } }
        }
    }
    // union-find coalescing
    let mut rep: HashMap<VarId, VarId> = HashMap::new();
    fn find(rep: &mut HashMap<VarId, VarId>, x: VarId) -> VarId {
        let mut r = x;
        while let Some(&p) = rep.get(&r) { if p == r { break; } r = p; }
        let mut y = x;
        while let Some(&p) = rep.get(&y) { if p == r || p == y { break; } rep.insert(y, r); y = p; }
        r
    }
    let mut members: HashMap<VarId, Vec<VarId>> = HashMap::new();
    for &v in &universe { members.insert(v, vec![v]); }
    for &(d, s) in &copies {
        let (a, b) = (find(&mut rep, d), find(&mut rep, s));
        if a == b { continue; }
        // same kind of value only
        let (ia, ib) = (&f.vars[a as usize], &f.vars[b as usize]);
        if ia.float != ib.float || ia.w != ib.w { continue; }
        let interferes = members[&a].iter().any(|m| adj.get(m).is_some_and(|n| members[&b].iter().any(|x| n.contains(x))));
        if interferes { continue; }
        // the class keeps a parameter's entry variable, else the earliest one
        let entry = |v: VarId| f.vars[v as usize].version == 0;
        let (keep, gone) = if entry(a) != entry(b) { if entry(a) { (a, b) } else { (b, a) } } else if a < b { (a, b) } else { (b, a) };
        rep.insert(gone, keep);
        let moved = members.remove(&gone).unwrap();
        members.get_mut(&keep).unwrap().extend(moved);
    }
    let mut map: HashMap<VarId, VarId> = HashMap::new();
    for &v in &universe { let r = find(&mut rep, v); if r != v { map.insert(v, r); } }
    for b in &mut f.blocks {
        for s in &mut b.stmts {
            for e in s.exprs_mut() { e.subst(&mut |v| map.get(&v).map(|r| Expr::Var(*r))); }
            match s {
                Stmt::Assign(v, _) => if let Some(r) = map.get(v) { *v = *r },
                Stmt::Call(c) => { if let Some(r) = c.ret.and_then(|v| map.get(&v)) { c.ret = Some(*r) } if let Some(r) = c.fret.and_then(|v| map.get(&v)) { c.fret = Some(*r) } if let Some(r) = c.ret2.and_then(|v| map.get(&v)) { c.ret2 = Some(*r) } }
                Stmt::Asm { defs, .. } => for d in defs.iter_mut() { if let Some(r) = map.get(d) { *d = *r } },
                _ => {}
            }
        }
        for e in b.term.exprs_mut() { e.subst(&mut |v| map.get(&v).map(|r| Expr::Var(*r))); }
        b.stmts.retain(|s| !matches!(s, Stmt::Assign(d, Expr::Var(x)) if d == x));
    }
}
