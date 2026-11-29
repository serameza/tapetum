//! Dominators (Cooper, Harvey & Kennedy, "A Simple, Fast Dominance
//! Algorithm"), dominance frontiers and SSA construction (Cytron et al.,
//! semi-pruned), restricted to the locations a phase renames.

use super::il::*;
use std::collections::{HashMap, HashSet};

pub struct Dom {
    pub rpo: Vec<BlockId>,
    /// Position in `rpo`, usize::MAX when unreachable.
    pub order: Vec<usize>,
    pub idom: Vec<Option<BlockId>>,
    pub children: Vec<Vec<BlockId>>,
}

impl Dom {
    pub fn dominates(&self, a: BlockId, mut b: BlockId) -> bool {
        loop {
            if a == b { return true; }
            match self.idom[b] {
                Some(p) if p != b => b = p,
                _ => return false,
            }
        }
    }
    pub fn reachable(&self, b: BlockId) -> bool { self.order[b] != usize::MAX }
}

pub fn rpo(f: &Func) -> Vec<BlockId> {
    let n = f.blocks.len();
    let mut seen = vec![false; n];
    let mut post = Vec::with_capacity(n);
    let mut stack: Vec<(BlockId, usize)> = vec![(0, 0)];
    seen[0] = true;
    let succs: Vec<Vec<BlockId>> = f.blocks.iter().map(|b| b.term.succs()).collect();
    while let Some(&mut (b, ref mut i)) = stack.last_mut() {
        if *i < succs[b].len() {
            let s = succs[b][*i];
            *i += 1;
            if !seen[s] { seen[s] = true; stack.push((s, 0)); }
        } else {
            post.push(b);
            stack.pop();
        }
    }
    post.reverse();
    post
}

pub fn dominators(f: &Func) -> Dom {
    let n = f.blocks.len();
    let rpo = rpo(f);
    let mut order = vec![usize::MAX; n];
    for (i, &b) in rpo.iter().enumerate() { order[b] = i; }
    let mut idom: Vec<Option<BlockId>> = vec![None; n];
    idom[0] = Some(0);
    let intersect = |idom: &Vec<Option<BlockId>>, mut a: BlockId, mut b: BlockId| -> BlockId {
        while a != b {
            while order[a] > order[b] { a = idom[a].unwrap(); }
            while order[b] > order[a] { b = idom[b].unwrap(); }
        }
        a
    };
    let mut changed = true;
    while changed {
        changed = false;
        for &b in rpo.iter().skip(1) {
            let mut new: Option<BlockId> = None;
            for &p in &f.blocks[b].preds {
                if order[p] == usize::MAX || idom[p].is_none() { continue; }
                new = Some(match new { None => p, Some(x) => intersect(&idom, p, x) });
            }
            if new.is_some() && idom[b] != new { idom[b] = new; changed = true; }
        }
    }
    let mut children = vec![Vec::new(); n];
    for &b in rpo.iter().skip(1) {
        if let Some(p) = idom[b] { children[p].push(b); }
    }
    Dom { rpo, order, idom, children }
}

pub fn frontiers(f: &Func, dom: &Dom) -> Vec<Vec<BlockId>> {
    let mut df: Vec<Vec<BlockId>> = vec![Vec::new(); f.blocks.len()];
    for &b in &dom.rpo {
        let preds: Vec<BlockId> = f.blocks[b].preds.iter().copied().filter(|&p| dom.reachable(p)).collect();
        if preds.len() < 2 { continue; }
        for p in preds {
            let mut r = p;
            while Some(r) != dom.idom[b] {
                if !df[r].contains(&b) { df[r].push(b); }
                match dom.idom[r] { Some(i) if i != r => r = i, _ => break }
            }
        }
    }
    df
}

/// Forget the edge `p -> b` (the caller already changed p's terminator):
/// b's phis lose the matching argument.
pub fn drop_pred(f: &mut Func, b: BlockId, p: BlockId) {
    let Some(j) = f.blocks[b].preds.iter().position(|&x| x == p) else { return };
    f.blocks[b].preds.remove(j);
    for s in &mut f.blocks[b].stmts {
        if let Stmt::Phi(_, args) = s { if j < args.len() { args.remove(j); } }
    }
}

/// Remove unreachable blocks, renumbering the rest (entry stays 0).
pub fn compact(f: &mut Func) {
    let order = rpo(f);
    let mut keep = vec![false; f.blocks.len()];
    for &b in &order { keep[b] = true; }
    if keep.iter().all(|&k| k) { return; }
    let mut map = vec![usize::MAX; f.blocks.len()];
    let mut blocks = Vec::new();
    // values defined by the removed blocks
    let mut gone: HashSet<VarId> = HashSet::new();
    for (i, b) in std::mem::take(&mut f.blocks).into_iter().enumerate() {
        if keep[i] { map[i] = blocks.len(); blocks.push(b); }
        else { for s in &b.stmts { gone.extend(s.def().into_iter().filter(|v| f.vars[*v as usize].version != UNRENAMED)); } }
    }
    // still read elsewhere (a merge took them while the block was live):
    // no execution reaches their definition, they are undefined
    if !gone.is_empty() {
        let vars = &mut f.vars;
        let mut undef_of: HashMap<VarId, VarId> = HashMap::new();
        let mut entry_defs: Vec<Stmt> = Vec::new();
        for b in blocks.iter_mut() {
            for s in b.stmts.iter_mut() {
                if let Stmt::Phi(_, args) = s {
                    for a in args.iter_mut() {
                        if gone.contains(a) {
                            let v = *undef_of.entry(*a).or_insert_with(|| {
                                let i = vars[*a as usize].clone();
                                vars.push(VarInfo { loc: i.loc, version: i.version.wrapping_add(100_000), w: i.w, float: i.float });
                                let nv = (vars.len() - 1) as VarId;
                                entry_defs.push(Stmt::Assign(nv, Expr::Undef(i.w)));
                                nv
                            });
                            *a = v;
                        }
                    }
                } else {
                    for e in s.exprs_mut() { e.subst(&mut |v| gone.contains(&v).then(|| Expr::Undef(vars[v as usize].w))); }
                }
            }
            for e in b.term.exprs_mut() { e.subst(&mut |v| gone.contains(&v).then(|| Expr::Undef(vars[v as usize].w))); }
        }
        if !entry_defs.is_empty() {
            let rest = std::mem::take(&mut blocks[0].stmts);
            // after the entry's own phis (it has none) and before its statements
            blocks[0].stmts = entry_defs.into_iter().chain(rest).collect();
        }
    }
    for b in &mut blocks {
        match &mut b.term {
            Term::Jump(t) => *t = map[*t],
            Term::Branch(_, t, e) => { *t = map[*t]; *e = map[*e] }
            Term::Switch(_, cases, d) => { for c in cases.iter_mut() { c.1 = map[c.1] } if let Some(d) = d { *d = map[*d] } }
            _ => {}
        }
    }
    // phi arguments follow the predecessor order, rebuilt below
    let old_preds: Vec<Vec<BlockId>> = blocks.iter().map(|b| b.preds.iter().filter(|&&p| keep[p]).map(|&p| map[p]).collect()).collect();
    let dropped: Vec<Vec<bool>> = blocks.iter().map(|b| b.preds.iter().map(|&p| !keep[p]).collect()).collect();
    f.blocks = blocks;
    f.recompute_preds();
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        for s in &mut b.stmts {
            if let Stmt::Phi(_, args) = s {
                let mut kept: Vec<VarId> = args.iter().zip(&dropped[bi]).filter(|(_, d)| !**d).map(|(a, _)| *a).collect();
                // reorder to the recomputed predecessor list
                if old_preds[bi] != b.preds {
                    let mut re = Vec::new();
                    for p in &b.preds {
                        if let Some(i) = old_preds[bi].iter().position(|q| q == p) { re.push(kept[i]); }
                    }
                    kept = re;
                }
                *args = kept;
            }
        }
    }
}

/// Rename the unrenamed variables whose location passes `filter` into SSA.
pub fn build(f: &mut Func, filter: &dyn Fn(Loc) -> bool) {
    compact(f);
    let dom = dominators(f);
    let df = frontiers(f, &dom);
    let n = f.blocks.len();
    let target = |f: &Func, v: VarId| { let i = &f.vars[v as usize]; i.version == UNRENAMED && filter(i.loc) };

    // definitions and upward-exposed uses
    let mut defsites: HashMap<VarId, Vec<BlockId>> = HashMap::new();
    let mut global: HashSet<VarId> = HashSet::new();
    for b in 0..n {
        let mut defined: HashSet<VarId> = HashSet::new();
        let mut uses = Vec::new();
        for s in &f.blocks[b].stmts {
            uses.clear();
            for e in s.exprs() { e.vars(&mut uses); }
            for &u in &uses { if target(f, u) && !defined.contains(&u) { global.insert(u); } }
            for d in s.def() {
                if target(f, d) { defined.insert(d); let e = defsites.entry(d).or_default(); if e.last() != Some(&b) { e.push(b); } }
            }
        }
        uses.clear();
        for e in f.blocks[b].term.exprs() { e.vars(&mut uses); }
        for &u in &uses { if target(f, u) && !defined.contains(&u) { global.insert(u); } }
    }
    // phi placement on the iterated dominance frontier
    let mut phi_of: Vec<Vec<VarId>> = vec![Vec::new(); n]; // original var per inserted phi
    let mut globals: Vec<VarId> = global.into_iter().collect();
    globals.sort_unstable();
    for v in globals {
        let Some(sites) = defsites.get(&v) else { continue };
        let mut work: Vec<BlockId> = sites.clone();
        let mut has: HashSet<BlockId> = HashSet::new();
        let mut queued: HashSet<BlockId> = work.iter().copied().collect();
        while let Some(d) = work.pop() {
            for &y in &df[d] {
                if has.insert(y) {
                    phi_of[y].push(v);
                    if queued.insert(y) { work.push(y); }
                }
            }
        }
    }
    for b in 0..n {
        let np = f.blocks[b].preds.len();
        let phis: Vec<Stmt> = phi_of[b].iter().map(|&v| Stmt::Phi(v, vec![v; np])).collect();
        if !phis.is_empty() {
            let rest = std::mem::take(&mut f.blocks[b].stmts);
            f.blocks[b].stmts = phis.into_iter().chain(rest).collect();
        }
    }
    // renaming along the dominator tree
    let mut stacks: HashMap<VarId, Vec<VarId>> = HashMap::new();
    let mut entry: HashMap<VarId, VarId> = HashMap::new();
    let mut next_version: HashMap<Loc, u32> = HashMap::new();
    for v in &f.vars { if v.version != UNRENAMED { let e = next_version.entry(v.loc).or_insert(1); *e = (*e).max(v.version + 1); } }

    fn top(f: &mut Func, stacks: &HashMap<VarId, Vec<VarId>>, entry: &mut HashMap<VarId, VarId>, v: VarId) -> VarId {
        if let Some(&t) = stacks.get(&v).and_then(|s| s.last()) { return t; }
        *entry.entry(v).or_insert_with(|| {
            let i = f.vars[v as usize].clone();
            f.new_var(i.loc, 0, i.w, i.float)
        })
    }
    // iterative walk: (block, phase) where phase 1 = pop
    let mut walk: Vec<(BlockId, bool)> = vec![(0, false)];
    let mut pushed: Vec<Vec<VarId>> = vec![Vec::new(); n];
    while let Some((b, done)) = walk.pop() {
        if done {
            for v in pushed[b].drain(..) { stacks.get_mut(&v).unwrap().pop(); }
            continue;
        }
        let nphi = phi_of[b].len();
        let mut stmts = std::mem::take(&mut f.blocks[b].stmts);
        for (i, s) in stmts.iter_mut().enumerate() {
            if i >= nphi {
                for e in s.exprs_mut() {
                    e.subst(&mut |v| if target(f, v) { Some(Expr::Var(top(f, &stacks, &mut entry, v))) } else { None });
                }
            }
            let defs = s.def();
            for d in defs {
                if !target(f, d) { continue; }
                let loc = f.vars[d as usize].loc;
                let ver = next_version.entry(loc).or_insert(1);
                let w = match &*s { Stmt::Assign(_, e) => e.width(&f.vars).max(1), _ => f.vars[d as usize].w };
                let float = f.vars[d as usize].float;
                let nv = f.new_var(loc, *ver, w, float);
                *ver += 1;
                stacks.entry(d).or_default().push(nv);
                pushed[b].push(d);
                match s {
                    Stmt::Assign(v, _) | Stmt::Phi(v, _) => if *v == d { *v = nv },
                    Stmt::Call(c) => { if c.ret == Some(d) { c.ret = Some(nv) } if c.fret == Some(d) { c.fret = Some(nv) } if c.ret2 == Some(d) { c.ret2 = Some(nv) } }
                    Stmt::Asm { defs, .. } => for x in defs.iter_mut() { if *x == d { *x = nv } },
                    Stmt::Store(..) => {}
                }
            }
        }
        f.blocks[b].stmts = stmts;
        let mut term = std::mem::replace(&mut f.blocks[b].term, Term::Stop);
        for e in term.exprs_mut() {
            e.subst(&mut |v| if target(f, v) { Some(Expr::Var(top(f, &stacks, &mut entry, v))) } else { None });
        }
        let succs = term.succs();
        f.blocks[b].term = term;
        for s in succs {
            let j = f.blocks[s].preds.iter().position(|&p| p == b).unwrap();
            for k in 0..phi_of[s].len() {
                let orig = phi_of[s][k];
                let val = top(f, &stacks, &mut entry, orig);
                if let Stmt::Phi(_, args) = &mut f.blocks[s].stmts[k] { args[j] = val; }
            }
        }
        walk.push((b, true));
        for &c in dom.children[b].iter().rev() { walk.push((c, false)); }
    }
    // a phi's width is its widest argument
    for b in 0..n {
        for i in 0..phi_of[b].len() {
            if let Stmt::Phi(d, args) = &f.blocks[b].stmts[i] {
                let w = args.iter().map(|a| f.vars[*a as usize].w).max().unwrap_or(8);
                let d = *d;
                f.vars[d as usize].w = w;
            }
        }
    }
}
