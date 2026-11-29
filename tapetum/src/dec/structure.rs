//! Control-flow structuring after Ramsey, "Beyond Relooper: recursive
//! translation of unstructured control flow to structured control flow"
//! (ICFP 2022): walk the dominator tree; a node with several forward
//! predecessors (a merge node) is emitted after the code of its immediate
//! dominator, every other node inline at its only forward edge; back edges
//! become `continue`. Branches to merge nodes are resolved to fall-through,
//! `break`, `continue` or, as a last resort, `goto`.
//! Before that, empty blocks are threaded and condition chains merged into
//! `&&`/`||`; after it, loops become `while`/`do while` where the shape allows.

use super::il::*;
use super::opt::simplify;
use super::ssa;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq)]
pub enum Ast {
    /// Statements of a block (its terminator is structured separately).
    Stmts(BlockId),
    If(Expr, Vec<Ast>, Vec<Ast>),
    /// `while (cond) body`; `cond == None` is an endless loop.
    While(Option<Expr>, Vec<Ast>),
    DoWhile(Vec<Ast>, Expr),
    /// `for (init; cond; step) body`: init and step are statements of
    /// blocks (block, index), printed in the header instead of in place.
    For((BlockId, usize), Expr, (BlockId, usize), Vec<Ast>),
    /// `for (x = E(y); cond; x = E(x)) body`: the init statement (block,
    /// index) again as the step, `y` read as `x` (body ends with `y = x`).
    ForNext((BlockId, usize), Expr, (VarId, VarId), Vec<Ast>),
    Switch(Expr, Vec<(Vec<u64>, Vec<Ast>)>),
    Break,
    Continue,
    Goto(BlockId),
    Label(BlockId),
    Return(Option<Expr>),
    IndirectGoto(Expr),
    /// The path ends in a call that never returns (or a trap).
    NoReturn,
    /// Transient: branch to a merge node, resolved by `resolve`.
    Exit(BlockId),
    /// Transient: back edge to a loop header.
    Back(BlockId),
}

/// Retarget jumps through empty blocks.
fn thread_jumps(f: &mut Func) {
    loop {
        let mut changed = false;
        for b in 1..f.blocks.len() {
            let blk = &f.blocks[b];
            let Term::Jump(t) = blk.term else { continue };
            if !blk.stmts.is_empty() || t == b || blk.preds.is_empty() { continue; }
            for p in blk.preds.clone() {
                // keep two-way branches two-way
                if let Term::Branch(_, x, y) = &f.blocks[p].term {
                    if (*x == b && *y == t) || (*y == b && *x == t) { continue; }
                }
                f.blocks[p].term.retarget(b, t);
                changed = true;
            }
            f.recompute_preds();
        }
        if !changed { break; }
    }
    ssa::compact(f);
}

/// Equalities an edge establishes: (value, constant, equal?).
fn edge_facts(c: &Expr, taken: bool, out: &mut Vec<(Expr, u64, bool)>) {
    match c {
        Expr::Cmp(Cc::Eq, x, k, _) => if let Some(k) = k.as_const() { out.push(((**x).clone(), k, taken)) },
        Expr::Cmp(Cc::Ne, x, k, _) => if let Some(k) = k.as_const() { out.push(((**x).clone(), k, !taken)) },
        Expr::LAnd(a, b) if taken => { edge_facts(a, true, out); edge_facts(b, true, out); }
        Expr::LOr(a, b) if !taken => { edge_facts(a, false, out); edge_facts(b, false, out); }
        Expr::Un(UnOp::LNot, a, _) => edge_facts(a, !taken, out),
        _ => {}
    }
}

/// The value of condition `d` under `facts`, when they decide it.
fn decide(d: &Expr, facts: &[(Expr, u64, bool)]) -> Option<bool> {
    match d {
        Expr::Cmp(cc @ (Cc::Eq | Cc::Ne), x, k, _) => {
            let k = k.as_const()?;
            let eq = facts.iter().find_map(|(fx, fk, feq)| {
                if **x != *fx { return None; }
                if *feq { Some(*fk == k) } else if *fk == k { Some(false) } else { None }
            })?;
            Some(if *cc == Cc::Eq { eq } else { !eq })
        }
        Expr::LAnd(a, b) => match (decide(a, facts), decide(b, facts)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        Expr::LOr(a, b) => match (decide(a, facts), decide(b, facts)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        Expr::Un(UnOp::LNot, a, _) => decide(a, facts).map(|v| !v),
        _ => None,
    }
}

/// Jump threading on known equalities: after `x == 4`, a test of `x == 0x40`
/// that follows directly is false; that edge goes straight to its outcome.
fn thread_known(f: &mut Func) -> bool {
    let mut any = false;
    for _ in 0..1000 {
        let mut changed = false;
        for p in 0..f.blocks.len() {
            let Term::Branch(c, t, e) = f.blocks[p].term.clone() else { continue };
            for (succ, taken) in [(t, true), (e, false)] {
                if succ == p || succ == 0 { continue; }
                let blk = &f.blocks[succ];
                if !blk.stmts.is_empty() { continue; }
                let Term::Branch(d, bt, be) = &blk.term else { continue };
                let mut facts = Vec::new();
                edge_facts(&c, taken, &mut facts);
                if facts.is_empty() { continue; }
                let Some(v) = decide(d, &facts) else { continue };
                let to = if v { *bt } else { *be };
                if to == succ { continue; }
                // keep a two-way branch two-way
                let other = if taken { e } else { t };
                if to == other {
                    f.blocks[p].term = Term::Jump(to);
                } else if taken {
                    f.blocks[p].term = Term::Branch(c.clone(), to, e);
                } else {
                    f.blocks[p].term = Term::Branch(c.clone(), t, to);
                }
                f.recompute_preds();
                changed = true;
                break;
            }
        }
        if !changed { break; }
        any = true;
    }
    if any { ssa::compact(f); }
    any
}

/// `if (a) { if (b) X } ` chains into `&&` / `||`.
fn merge_conditions(f: &mut Func) {
    for _ in 0..10_000 {
        let mut changed = false;
        let dom = ssa::dominators(f);
        for a in 0..f.blocks.len() {
            let Term::Branch(c1, t, e) = f.blocks[a].term.clone() else { continue };
            for (bb, other, first) in [(t, e, true), (e, t, false)] {
                if bb == a || bb == 0 { continue; }
                let blk = &f.blocks[bb];
                if !blk.stmts.is_empty() { continue; }
                // a test shared by several paths is copied into this one when
                // small and not a loop head (`a && (b || c) && d` shapes)
                if blk.preds.len() != 1 {
                    let small = matches!(&blk.term, Term::Branch(c, ..) if c.size() <= 12);
                    let head = blk.preds.iter().any(|&p| dom.dominates(bb, p));
                    if !small || head { continue; }
                }
                let Term::Branch(c2, bt, be) = blk.term.clone() else { continue };
                let c1n = Expr::not(c1.clone());
                let (cond, yes, no) = if first {
                    // a: c1 ? B : other
                    if bt == other { (Expr::LOr(bx(c1n), bx(c2)), other, be) }
                    else if be == other { (Expr::LAnd(bx(c1.clone()), bx(c2)), bt, other) }
                    else { continue }
                } else if bt == other { (Expr::LOr(bx(c1.clone()), bx(c2)), other, be) }
                else if be == other { (Expr::LAnd(bx(c1n), bx(c2)), bt, other) }
                else { continue };
                if yes == no { continue; }
                let vars = std::mem::take(&mut f.vars);
                let cond = simplify(cond, &vars);
                f.vars = vars;
                f.blocks[a].term = Term::Branch(cond, yes, no);
                f.recompute_preds();
                changed = true;
                break;
            }
            if changed { break; }
        }
        if !changed { break; }
        ssa::compact(f);
    }
}

fn strip(e: &Expr) -> &Expr { match e { Expr::Ext(_, x, _, _) | Expr::Trunc(x, _) => strip(x), e => e } }

/// `if (x > N) goto D; switch (x) {…}` -> `switch (x) {…; default: D}` when the
/// switch block holds nothing else and has no other predecessor; cases that
/// lead to D (holes of the table) become part of the default.
fn fold_switch_guards(f: &mut Func) {
    for s in 0..f.blocks.len() {
        let Term::Switch(idx, cases, None) = f.blocks[s].term.clone() else { continue };
        if !f.blocks[s].stmts.is_empty() || f.blocks[s].preds.len() != 1 { continue; }
        let g = f.blocks[s].preds[0];
        let Term::Branch(c, t, e) = f.blocks[g].term.clone() else { continue };
        let Expr::Cmp(cc, y, _, _) = &c else { continue };
        // the guard tests the index (or its biased form)
        let yi = strip(y);
        let same = yi == strip(&idx) || matches!(yi, Expr::Bin(BinOp::Add | BinOp::Sub, z, k, _) if k.as_const().is_some() && strip(z) == strip(&idx));
        if !same { continue; }
        let d = match (cc, t == s, e == s) {
            (Cc::Ugt | Cc::Uge, false, true) => t,
            (Cc::Ule | Cc::Ult, true, false) => e,
            _ => continue,
        };
        // a group without values already stands for every other value
        // (a byte switch's largest group): the guard's target cannot join it
        if cases.iter().any(|c| c.0.is_empty()) { continue; }
        let cases: Vec<(Vec<u64>, BlockId)> = cases.into_iter().filter(|c| c.1 != d).collect();
        if cases.is_empty() { continue; }
        f.blocks[g].term = Term::Switch(idx, cases, Some(d));
        f.blocks[s].term = Term::Stop;
        f.recompute_preds();
    }
    ssa::compact(f);
}

struct Ctx<'a> {
    f: &'a Func,
    dom: ssa::Dom,
    /// Placement parent of nodes emitted after another node's code.
    placed_under: HashMap<BlockId, BlockId>,
    children: HashMap<BlockId, Vec<BlockId>>,
    loops: HashMap<BlockId, HashSet<BlockId>>,
    visited: HashSet<BlockId>,
    /// Small terminal blocks copied at each use instead of a goto.
    dup: HashSet<BlockId>,
}

impl<'a> Ctx<'a> {
    fn is_back(&self, from: BlockId, to: BlockId) -> bool { self.dom.dominates(to, from) }

    fn do_tree(&mut self, x: BlockId) -> Vec<Ast> {
        if !self.visited.insert(x) && !self.dup.contains(&x) { return vec![Ast::Goto(x)]; }
        let kids = self.children.get(&x).cloned().unwrap_or_default();
        if let Some(body) = self.loops.get(&x).cloned() {
            let (inside, outside): (Vec<BlockId>, Vec<BlockId>) = kids.into_iter().partition(|k| body.contains(k));
            let mut out = vec![Ast::While(None, self.node_within(x, &inside))];
            for y in outside { out.push(Ast::Label(y)); out.extend(self.do_tree(y)); }
            out
        } else {
            self.node_within(x, &kids)
        }
    }

    fn node_within(&mut self, x: BlockId, ys: &[BlockId]) -> Vec<Ast> {
        // a placed node gets its label from the parent
        let mut out = if self.placed_under.contains_key(&x) { vec![Ast::Stmts(x)] } else { vec![Ast::Label(x), Ast::Stmts(x)] };
        out.extend(self.term(x));
        for &y in ys { out.push(Ast::Label(y)); out.extend(self.do_tree(y)); }
        out
    }

    fn branch(&mut self, from: BlockId, to: BlockId) -> Vec<Ast> {
        if self.is_back(from, to) { vec![Ast::Back(to)] }
        else if self.placed_under.contains_key(&to) { vec![Ast::Exit(to)] }
        else { self.do_tree(to) }
    }

    fn term(&mut self, x: BlockId) -> Vec<Ast> {
        match self.f.blocks[x].term.clone() {
            Term::Jump(t) => self.branch(x, t),
            Term::Branch(c, t, e) => {
                let a = self.branch(x, t);
                let b = self.branch(x, e);
                vec![Ast::If(c, a, b)]
            }
            Term::Switch(e, cases, d) => {
                let mut out = Vec::new();
                for (vals, t) in cases { let body = self.branch(x, t); out.push((vals, body)); }
                // the default: an empty value list
                if let Some(d) = d { let body = self.branch(x, d); out.push((vec![], body)); }
                vec![Ast::Switch(e, out)]
            }
            Term::Return(v) => vec![Ast::Return(v.into_iter().next())],
            Term::Stop => vec![Ast::NoReturn],
            Term::IndirectJump(e) => vec![Ast::IndirectGoto(e)],
        }
    }
}

fn size_of(f: &Func, dom: &ssa::Dom, b: BlockId, memo: &mut HashMap<BlockId, usize>) -> usize {
    if let Some(&s) = memo.get(&b) { return s; }
    let mut s = f.blocks[b].stmts.len() + 1;
    for &c in &dom.children[b] { s += size_of(f, dom, c, memo); }
    memo.insert(b, s);
    s
}

/// What runs when control reaches the end of an item list.
#[derive(Clone)]
struct Res {
    /// Fall-through target.
    ft: Option<BlockId>,
    /// Innermost loop: header and the node after it.
    lp: Option<(BlockId, Option<BlockId>)>,
    /// Innermost break target (loop or switch follow): Some(follow).
    brk: Option<Option<BlockId>>,
}

fn entry_of(a: &Ast) -> Option<BlockId> {
    match a {
        Ast::Label(y) | Ast::Stmts(y) => Some(*y),
        Ast::While(None, body) => body.first().and_then(entry_of),
        _ => None,
    }
}

fn resolve(list: &mut Vec<Ast>, r: &Res, gotos: &mut HashSet<BlockId>) {
    let n = list.len();
    let entries: Vec<Option<BlockId>> = list.iter().map(entry_of).collect();
    // fall-through for item i: skip the following labels/empty markers
    let ft_at = |i: usize| -> Option<BlockId> { if i + 1 < n { entries[i + 1] } else { r.ft } };
    for i in 0..n {
        let ft = ft_at(i);
        let last = i + 1 == n || matches!(list[i + 1..].iter().find(|x| !matches!(x, Ast::Label(_))), None);
        let here = Res { ft, ..r.clone() };
        match &mut list[i] {
            Ast::Exit(t) | Ast::Back(t) => {
                let t = *t;
                let is_back = matches!(list[i], Ast::Back(_));
                let tail_ft = if last { r.ft } else { ft };
                list[i] = if tail_ft == Some(t) && (i + 1 == n || entries[i + 1] == Some(t)) { Ast::Label(usize::MAX) }
                    else if r.brk == Some(Some(t)) && !is_back { Ast::Break }
                    else if r.lp.is_some_and(|(h, _)| h == t) { Ast::Continue }
                    else { gotos.insert(t); Ast::Goto(t) };
            }
            Ast::If(_, a, b) => { resolve(a, &here, gotos); resolve(b, &here, gotos); }
            Ast::While(_, body) => {
                let h = body.first().and_then(entry_of);
                let inner = Res { ft: h, lp: h.map(|h| (h, ft)), brk: Some(ft) };
                resolve(body, &inner, gotos);
            }
            Ast::Switch(_, cases) => {
                let inner = Res { ft: None, lp: r.lp, brk: Some(ft) };
                for (_, body) in cases.iter_mut() { resolve(body, &inner, gotos); }
            }
            _ => {}
        }
    }
    list.retain(|a| !matches!(a, Ast::Label(usize::MAX)));
}

/// The statements never fall through their end (a label last may be
/// reached by a goto and fall through).
pub fn ends_in_jump(list: &[Ast]) -> bool {
    match list.last() {
        Some(Ast::Break | Ast::Continue | Ast::Goto(_) | Ast::Return(_) | Ast::IndirectGoto(_) | Ast::NoReturn) => true,
        Some(Ast::If(_, a, b)) => ends_in_jump(a) && ends_in_jump(b),
        _ => false,
    }
}

/// Every path through `list` leaves the function.
fn exits_function(list: &[Ast]) -> bool {
    match list.last() {
        Some(Ast::Return(_) | Ast::NoReturn | Ast::IndirectGoto(_)) => true,
        Some(Ast::If(_, a, b)) => exits_function(a) && exits_function(b),
        _ => false,
    }
}

fn count_continue(list: &[Ast]) -> usize {
    list.iter().map(|a| match a {
        Ast::Continue => 1,
        Ast::If(_, x, y) => count_continue(x) + count_continue(y),
        Ast::Switch(_, cases) => cases.iter().map(|c| count_continue(&c.1)).sum(),
        _ => 0,
    }).sum()
}

/// `break`s that leave the loop holding `list` (not an inner loop or switch).
fn count_breaks(list: &[Ast]) -> usize {
    list.iter().map(|a| match a {
        Ast::Break => 1,
        Ast::If(_, x, y) => count_breaks(x) + count_breaks(y),
        _ => 0,
    }).sum()
}

/// A live label inside `a` (a goto may enter there).
fn has_label(a: &Ast, labels: &HashSet<BlockId>) -> bool {
    match a {
        Ast::Label(l) => labels.contains(l),
        Ast::If(_, x, y) => x.iter().chain(y.iter()).any(|i| has_label(i, labels)),
        Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => b.iter().any(|i| has_label(i, labels)),
        Ast::Switch(_, cases) => cases.iter().any(|c| c.1.iter().any(|i| has_label(i, labels))),
        _ => false,
    }
}

fn ast_size(list: &[Ast]) -> usize {
    list.iter().map(|a| 1 + match a {
        Ast::If(_, x, y) => ast_size(x) + ast_size(y),
        Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => ast_size(b),
        Ast::Switch(_, cases) => cases.iter().map(|c| ast_size(&c.1)).sum(),
        _ => 0,
    }).sum()
}

fn is_empty_stmts(a: &Ast, f: &Func) -> bool {
    match a { Ast::Stmts(b) => f.blocks[*b].stmts.is_empty(), Ast::Label(_) => true, _ => false }
}

fn refine(list: &mut Vec<Ast>, f: &Func, labels: &HashSet<BlockId>, vars: &[VarInfo]) {
    for a in list.iter_mut() {
        match a {
            Ast::If(_, x, y) => { refine(x, f, labels, vars); refine(y, f, labels, vars); }
            Ast::While(_, body) | Ast::DoWhile(body, _) => refine(body, f, labels, vars),
            Ast::Switch(_, cases) => for c in cases.iter_mut() { refine(&mut c.1, f, labels, vars) },
            _ => {}
        }
    }
    // a test with nothing on either side does nothing (conditions are pure)
    list.retain(|a| match a {
        Ast::Label(l) => labels.contains(l),
        Ast::Stmts(b) => !f.blocks[*b].stmts.is_empty(),
        Ast::If(_, x, y) => !(x.is_empty() && y.is_empty()),
        _ => true,
    });
    // nothing after a loop no break leaves is reached (unless a label is)
    if let Some(k) = list.iter().position(|a| matches!(a, Ast::While(None, b) if count_breaks(b) == 0)) {
        if !list[k + 1..].iter().any(|a| has_label(a, labels)) { list.truncate(k + 1); }
    }
    let mut i = 0;
    while i < list.len() {
        // if (c) {} else {B} -> if (!c) {B}
        if let Ast::If(c, x, y) = &mut list[i] {
            if x.is_empty() && !y.is_empty() {
                *c = simplify(Expr::not(c.clone()), vars);
                std::mem::swap(x, y);
            }
            // if (c) { ...; jump } else { B }  ->  if (c) { ...; jump } B
            if !y.is_empty() && ends_in_jump(x) {
                let rest = std::mem::take(y);
                list.splice(i + 1..i + 1, rest);
            } else if !x.is_empty() && !y.is_empty() && !ends_in_jump(y) && (matches!(x.as_slice(), [Ast::If(..)] | [Ast::Stmts(_), Ast::If(..)]) && ast_size(y) < ast_size(x) || ast_size(y) <= 2 && ast_size(x) >= 4 && !ends_in_jump(x)) {
                // the short branch first, the nested test as `else if`
                if let Ast::If(c, x, y) = &mut list[i] {
                    *c = simplify(Expr::not(c.clone()), vars);
                    std::mem::swap(x, y);
                }
            } else if !x.is_empty() && !y.is_empty() && ends_in_jump(y) && !ends_in_jump(x) {
                // put the short jumping branch first
                if let Ast::If(c, x, y) = &mut list[i] {
                    *c = simplify(Expr::not(c.clone()), vars);
                    std::mem::swap(x, y);
                    let rest = std::mem::take(y);
                    list.splice(i + 1..i + 1, rest);
                }
            }
        }
        // while (1) { if (c) break; ... } -> while (!c) { ... }
        if let Ast::While(None, body) = &mut list[i] {
            let first = body.iter().position(|a| !is_empty_stmts(a, f));
            if let Some(k) = first {
                if let Ast::If(c, x, y) = &body[k] {
                    // a label before the test would let a goto skip it
                    if y.is_empty() && matches!(x.as_slice(), [Ast::Break]) && body[..k].iter().all(|a| matches!(a, Ast::Stmts(_)) && is_empty_stmts(a, f)) {
                        let cond = simplify(Expr::not(c.clone()), vars);
                        body.remove(k);
                        list[i] = Ast::While(Some(cond), std::mem::take(body));
                        continue;
                    }
                }
            }
            // while (1) { ...; if (c) continue; break; }  /  { ...; if (!c) break; } -> do { ... } while (c)
            let n = body.len();
            if n >= 1 && count_continue(body) == 0 {
                if let Ast::If(c, x, y) = &body[n - 1] {
                    if y.is_empty() && matches!(x.as_slice(), [Ast::Break]) {
                        let cond = simplify(Expr::not(c.clone()), vars);
                        body.pop();
                        list[i] = Ast::DoWhile(std::mem::take(body), cond);
                        continue;
                    }
                }
            }
            if n >= 2 && count_continue(&body[..n - 2]) == 0 && matches!(body[n - 1], Ast::Break) {
                if let Ast::If(c, x, y) = &body[n - 2] {
                    if y.is_empty() && matches!(x.as_slice(), [Ast::Continue]) {
                        let cond = c.clone();
                        body.truncate(n - 2);
                        list[i] = Ast::DoWhile(std::mem::take(body), cond);
                        continue;
                    }
                }
            }
        }
        // while (1) { x = E(y); if (C(x)) break; ...; y = x; }
        //   ->  for (x = E(y); !C(x); x = E(x)) { ...; y = x; }
        if let Ast::While(None, body) = &list[i] {
            if let Some(n) = for_next(body, f, vars) { list[i] = n; }
        }
        // if (!c(x)) { while (1) { B; if (c(y)) break; x = y; } }
        //   ->  while (!c(x)) { B; x = y; }   (the test reads the copy's value)
        if let Some(n) = rotate_walk(&list[i], f, vars) { list[i] = n; continue; }
        // while (1) { if (c) { ...; return; } B }  ->  while (!c) { B } ...; return;
        // (B leaves the loop no other way than by that test)
        if let Ast::While(None, body) = &list[i] {
            if let Some(Ast::If(c, x, y)) = body.first() {
                if y.is_empty() && exits_function(x) && count_breaks(x) == 0 && count_continue(x) == 0 && count_breaks(&body[1..]) == 0 && body.len() > 1 {
                    let (c, x) = (simplify(Expr::not(c.clone()), vars), x.clone());
                    let rest = body[1..].to_vec();
                    list[i] = Ast::While(Some(c), rest);
                    for (k, a) in x.into_iter().enumerate() { list.insert(i + 1 + k, a); }
                    continue;
                }
            }
        }
        // v = init; while (c(v)) { ...; v = v + k; }  ->  for (v = init; c; v += k)
        if i > 0 {
            if let Some(f2) = for_loop(&list[i - 1], &list[i], f, vars) {
                list[i] = f2;
            }
        }
        // the same with the exit first: if (g) { X } do B while (!g); X
        // (X never falls through) -> while (!g) B; X
        if let (Ast::If(g, x, y), Some(Ast::DoWhile(body, c))) = (&list[i], list.get(i + 1)) {
            if y.is_empty() && !x.is_empty() && ends_in_jump(x) && list[i + 2..].starts_with(x)
                && simplify(Expr::not(g.clone()), vars) == simplify(c.clone(), vars) {
                let w = Ast::While(Some(c.clone()), body.clone());
                list.splice(i..i + 2, [w]);
                continue;
            }
        }
        if goto_exit(list, i, f, labels, vars) { continue; }
        // loop inversion undone: if (c) { do B while (c); } -> while (c) B
        if let Ast::If(g, x, y) = &list[i] {
            if y.is_empty() && x.len() == 1 {
                if let Ast::DoWhile(body, c) = &x[0] {
                    if simplify(g.clone(), vars) == simplify(c.clone(), vars) {
                        list[i] = Ast::While(Some(c.clone()), body.clone());
                        continue;
                    }
                }
            }
        }
        // if (g) { v = init; do { ...; v += k; } while (c); } with g == c[v := init]
        // and v not read after the loop
        if let Ast::If(g, x, y) = &list[i] {
            if y.is_empty() && x.len() == 2 {
                if let Some((bi, ki, v)) = last_assign(&x[0], f) {
                    if f.blocks[bi].stmts.len() == 1 {
                        if let Some(Ast::For(init, c, st, body)) = for_loop(&x[0], &x[1], f, vars) {
                            let inside: usize = blocks_of(x).iter().map(|b| reads_in(f, *b, v)).sum();
                            let total: usize = (0..f.blocks.len()).map(|b| reads_in(f, b, v)).sum();
                            if inside == total && guard_matches(g, &c, &f.blocks[bi].stmts[ki], vars) {
                                list[i] = Ast::For(init, c, st, body);
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

/// Blocks whose statements an AST holds.
fn blocks_of(list: &[Ast]) -> Vec<BlockId> {
    let mut out = Vec::new();
    for a in list {
        match a {
            Ast::Stmts(b) => out.push(*b),
            Ast::If(_, x, y) => { out.extend(blocks_of(x)); out.extend(blocks_of(y)); }
            Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => out.extend(blocks_of(b)),
            Ast::Switch(_, c) => for k in c { out.extend(blocks_of(&k.1)) },
            _ => {}
        }
    }
    out
}

/// Reads of `v` in block `b` (statements and terminator).
fn reads_in(f: &Func, b: BlockId, v: VarId) -> usize {
    let mut vs = Vec::new();
    for s in &f.blocks[b].stmts { for e in s.exprs() { e.vars(&mut vs); } }
    for e in f.blocks[b].term.exprs() { e.vars(&mut vs); }
    vs.iter().filter(|x| **x == v).count()
}

fn last_assign(a: &Ast, f: &Func) -> Option<(BlockId, usize, VarId)> {
    let Ast::Stmts(b) = a else { return None };
    let k = f.blocks[*b].stmts.len().checked_sub(1)?;
    match &f.blocks[*b].stmts[k] { Stmt::Assign(v, _) => Some((*b, k, *v)), _ => None }
}

fn mentions(e: &Expr, v: VarId) -> bool { let mut vs = Vec::new(); e.vars(&mut vs); vs.contains(&v) }

/// The condition `c` evaluated right after `init` equals `g`.
fn guard_matches(g: &Expr, c: &Expr, init: &Stmt, vars: &[VarInfo]) -> bool {
    let Stmt::Assign(v, e0) = init else { return false };
    let mut first = c.clone();
    first.subst(&mut |x| (x == *v).then(|| e0.clone()));
    let a = simplify(first, vars);
    let b = simplify(g.clone(), vars);
    a == b
}

/// The test of a do-while with `init` before it is true on entry.
fn true_on_entry(c: &Expr, init: &Stmt, vars: &[VarInfo]) -> bool {
    let Stmt::Assign(v, e0) = init else { return false };
    let mut first = c.clone();
    first.subst(&mut |x| (x == *v).then(|| e0.clone()));
    simplify(first, vars).as_const().is_some_and(|k| k != 0)
}

/// `if (g) { while (1) { B; if (c) break; x = y; } }` with `g` the
/// negation of `c` once `y` is read as `x`: `while (g) { B; x = y; }`. The
/// final block holds the copy only, the break is the loop's only exit.
/// Without the guard the body runs once first: `do { B; x = y; } while (g)`.
/// The rotated loop leaves with `x == y`: `c` does not read `x`, dead at
/// every exit of the loop.
fn rotate_walk(a: &Ast, f: &Func, vars: &[VarInfo]) -> Option<Ast> {
    let (g, body) = match a {
        Ast::If(g, x, y) if y.is_empty() && x.len() == 1 => match &x[0] { Ast::While(None, b) => (Some(g), b), _ => return None },
        Ast::While(None, b) => (None, b),
        _ => return None,
    };
    let n = body.len();
    if n < 3 || count_breaks(body) != 1 || count_continue(body) != 0 { return None; }
    let Ast::If(c, yes, no) = &body[n - 2] else { return None };
    if !no.is_empty() || !matches!(yes.as_slice(), [Ast::Break]) { return None; }
    let Ast::Stmts(bl) = &body[n - 1] else { return None };
    let [Stmt::Assign(dst, Expr::Var(src))] = f.blocks[*bl].stmts.as_slice() else { return None };
    if dst == src || mentions(c, *dst) { return None; }
    if !dead_at_exits(f, *bl, *dst) { return None; }
    // the test before the copy, read after it
    let mut c2 = c.clone();
    c2.subst(&mut |v| (v == *src).then(|| Expr::Var(*dst)));
    let cond = simplify(Expr::not(c2), vars);
    let mut nb = body[..n - 2].to_vec();
    nb.push(body[n - 1].clone());
    match g {
        Some(g) if simplify(g.clone(), vars) == cond => Some(Ast::While(Some(cond), nb)),
        Some(_) => None,
        None => Some(Ast::DoWhile(nb, cond)),
    }
}

/// `loop { …; if (x) goto L; … } T; L:` with the goto the loop's only exit
/// besides its test `c`: `loop { …; if (x) break; … } if (!c) { T } L:`.
/// `c` is false at the normal exit and holds at the goto: nothing that may
/// run before the goto in the body changes what it reads.
fn goto_exit(list: &mut Vec<Ast>, i: usize, f: &Func, labels: &HashSet<BlockId>, vars: &[VarInfo]) -> bool {
    let (c, body) = match &list[i] {
        Ast::While(Some(c), b) | Ast::For(_, c, _, b) | Ast::ForNext(_, c, _, b) => (c, b),
        _ => return false,
    };
    if count_breaks(body) != 0 { return false; }
    let targets = collect_goto_targets(body);
    let [l] = targets.as_slice() else { return false };
    let l = *l;
    let Some(m) = list[i + 1..].iter().position(|a| matches!(a, Ast::Label(x) if *x == l)).map(|k| k + i + 1) else { return false };
    if m == i + 1 || list[i + 1..m].iter().any(|a| has_label(a, labels)) { return false; }
    let mut before = Vec::new();
    if path_to_goto(body, l, &mut before) != Ok(true) { return false; }
    let mut cv = Vec::new();
    c.vars(&mut cv);
    let loads = c.has_load();
    for &b in &before {
        for s in &f.blocks[b].stmts {
            if s.def().iter().any(|d| cv.contains(d)) { return false; }
            if loads && matches!(s, Stmt::Store(..) | Stmt::Call(..) | Stmt::Asm { .. }) { return false; }
        }
    }
    let cond = simplify(Expr::not(c.clone()), vars);
    if let Ast::While(_, b) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) = &mut list[i] { goto_to_break(b, l); }
    // the moved statements were not yet refined as a list
    let mut tail: Vec<Ast> = list.drain(i + 1..m).collect();
    refine(&mut tail, f, labels, vars);
    list.insert(i + 1, Ast::If(cond, tail, vec![]));
    true
}

/// Blocks whose statements may run before `goto l` in `list`: `Ok(true)`
/// when the goto is reached through tests only, `Err` when it sits in a
/// nested loop or switch (a break there would leave that one).
fn path_to_goto(list: &[Ast], l: BlockId, out: &mut Vec<BlockId>) -> Result<bool, ()> {
    for a in list {
        match a {
            Ast::Goto(x) if *x == l => return Ok(true),
            Ast::Stmts(b) => out.push(*b),
            Ast::If(_, x, y) => {
                if path_to_goto(x, l, out)? || path_to_goto(y, l, out)? { return Ok(true); }
            }
            other => {
                let one = std::slice::from_ref(other);
                if collect_goto_targets(one).contains(&l) { return Err(()); }
                out.extend(blocks_of(one));
            }
        }
    }
    Ok(false)
}

/// `goto l` as `break` (through tests only).
fn goto_to_break(list: &mut [Ast], l: BlockId) {
    for a in list.iter_mut() {
        match a {
            Ast::Goto(x) if *x == l => *a = Ast::Break,
            Ast::If(_, x, y) => { goto_to_break(x, l); goto_to_break(y, l); }
            _ => {}
        }
    }
}

/// Labels no goto targets any more.
fn prune_labels(list: &mut Vec<Ast>, live: &HashSet<BlockId>) {
    list.retain(|a| !matches!(a, Ast::Label(l) if !live.contains(l)));
    for a in list.iter_mut() {
        match a {
            Ast::If(_, x, y) => { prune_labels(x, live); prune_labels(y, live); }
            Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => prune_labels(b, live),
            Ast::Switch(_, cases) => for c in cases.iter_mut() { prune_labels(&mut c.1, live) },
            _ => {}
        }
    }
}

/// `v` is dead on entry to every exit of the natural loop whose back edge
/// leaves `latch` (its only successor is the header).
fn dead_at_exits(f: &Func, latch: BlockId, v: VarId) -> bool {
    let succs = f.blocks[latch].term.succs();
    let [h] = succs.as_slice() else { return false };
    let mut preds: Vec<Vec<BlockId>> = vec![Vec::new(); f.blocks.len()];
    for (b, blk) in f.blocks.iter().enumerate() { for s in blk.term.succs() { preds[s].push(b) } }
    let mut body: HashSet<BlockId> = HashSet::from([*h, latch]);
    let mut work = vec![latch];
    while let Some(b) = work.pop() {
        if b == *h { continue; }
        for &p in &preds[b] { if body.insert(p) { work.push(p) } }
    }
    // from the exits: a path that reads `v` before writing it
    let mut seen: HashSet<BlockId> = HashSet::new();
    let mut work: Vec<BlockId> = body.iter().flat_map(|&b| f.blocks[b].term.succs()).filter(|s| !body.contains(s)).collect();
    while let Some(b) = work.pop() {
        if !seen.insert(b) { continue; }
        let blk = &f.blocks[b];
        let mut killed = false;
        for st in &blk.stmts {
            if st.exprs().iter().any(|e| mentions(e, v)) { return false; }
            if st.def().contains(&v) { killed = true; break; }
        }
        if killed { continue; }
        if blk.term.exprs().iter().any(|e| mentions(e, v)) { return false; }
        work.extend(blk.term.succs());
    }
    true
}

/// The walk `while (1) { x = E(y); if (C(x)) break; S; y = x; }` as
/// `for (x = E(y); !C(x); x = E(x)) { S; y = x; }`: at the step `y == x`.
fn for_next(body: &[Ast], f: &Func, vars: &[VarInfo]) -> Option<Ast> {
    let [Ast::Stmts(b1), Ast::If(c, yes, no), Ast::Stmts(b2)] = body else { return None };
    if !no.is_empty() || !matches!(yes.as_slice(), [Ast::Break]) { return None; }
    let [Stmt::Assign(x, e)] = f.blocks[*b1].stmts.as_slice() else { return None };
    let x = *x;
    if !mentions(c, x) { return None; }
    let s2 = &f.blocks[*b2].stmts;
    let Some(Stmt::Assign(y, Expr::Var(src))) = s2.last() else { return None };
    let y = *y;
    if *src != x || y == x || !mentions(e, y) { return None; }
    let rest = &s2[..s2.len() - 1];
    let touches = |s: &Stmt, v: VarId| s.def().contains(&v) || s.exprs().iter().any(|q| mentions(q, v));
    let mut reads = Vec::new();
    e.vars(&mut reads);
    if rest.iter().any(|s| touches(s, x) || touches(s, y) || s.def().iter().any(|d| reads.contains(d))) { return None; }
    if e.has_load() && rest.iter().any(|s| matches!(s, Stmt::Store(..) | Stmt::Call(..) | Stmt::Asm { .. })) { return None; }
    let cond = simplify(Expr::not(c.clone()), vars);
    Some(Ast::ForNext((*b1, 0), cond, (y, x), vec![Ast::Stmts(*b2)]))
}

fn for_loop(prev: &Ast, cur: &Ast, f: &Func, vars: &[VarInfo]) -> Option<Ast> {
    let (c, body) = match cur {
        Ast::While(Some(c), body) => (c, body),
        // a do-while runs its body once regardless: only when the test
        // holds on entry (checked with the init below)
        Ast::DoWhile(body, c) => (c, body),
        _ => return None,
    };
    if count_continue(body) != 0 { return None; }
    let touches = |s: &Stmt, v: VarId| s.def().contains(&v) || s.exprs().iter().any(|e| mentions(e, v));
    // the step: the last update `v = f(v)` of a variable the test reads, in
    // the body's final statements, nothing after it reading `v`; else any
    // last assignment of such a variable (`v = next` of a list walk)
    let Ast::Stmts(bs) = body.last()? else { return None };
    let bs = *bs;
    let body_st = &f.blocks[bs].stmts;
    let mut cv = Vec::new();
    c.vars(&mut cv);
    let ks = (0..body_st.len()).rev().find(|&k| matches!(&body_st[k], Stmt::Assign(v, e) if cv.contains(v) && mentions(e, *v)))
        .or_else(|| (0..body_st.len()).rev().find(|&k| matches!(&body_st[k], Stmt::Assign(v, _) if cv.contains(v))))?;
    let Stmt::Assign(v, step) = &body_st[ks] else { return None };
    let v = *v;
    // moved after the statements that follow it: they must not touch `v`
    // nor change what the step reads
    let rest = &body_st[ks + 1..];
    let mut sreads = Vec::new();
    step.vars(&mut sreads);
    if rest.iter().any(|s| touches(s, v) || s.def().iter().any(|d| sreads.contains(d))) { return None; }
    if step.has_load() && rest.iter().any(|s| matches!(s, Stmt::Store(..) | Stmt::Call(..) | Stmt::Asm { .. })) { return None; }
    // the init: the last assignment of `v` before the loop; what follows it
    // neither touches `v` nor changes what the init reads
    let Ast::Stmts(bi) = prev else { return None };
    let bi = *bi;
    let pre = &f.blocks[bi].stmts;
    let ki = (0..pre.len()).rev().find(|&k| matches!(&pre[k], Stmt::Assign(x, _) if *x == v))?;
    let Stmt::Assign(_, e0) = &pre[ki] else { return None };
    let later = &pre[ki + 1..];
    let mut reads = Vec::new();
    e0.vars(&mut reads);
    if later.iter().any(|s| touches(s, v) || s.def().iter().any(|d| reads.contains(d))) { return None; }
    if e0.has_load() && later.iter().any(|s| matches!(s, Stmt::Store(..) | Stmt::Call(..) | Stmt::Asm { .. })) { return None; }
    if let Ast::DoWhile(..) = cur {
        if !true_on_entry(c, &pre[ki], vars) { return None; }
    }
    Some(Ast::For((bi, ki), c.clone(), (bs, ks), body.clone()))
}

pub struct Structured {
    pub ast: Vec<Ast>,
    pub func: Func,
}

/// Copy block `b` for every predecessor but the first.
fn duplicate(f: &mut Func, b: BlockId) {
    let preds = f.blocks[b].preds.clone();
    for &p in preds.iter().skip(1) {
        let id = f.blocks.len();
        let copy = Block { addr: f.blocks[b].addr, stmts: f.blocks[b].stmts.clone(), term: f.blocks[b].term.clone(), preds: vec![] };
        f.blocks.push(copy);
        f.blocks[p].term.retarget(b, id);
    }
    f.recompute_preds();
}

fn goto_count(list: &[Ast]) -> usize {
    list.iter().map(|a| match a {
        Ast::Goto(_) => 1,
        Ast::If(_, x, y) => goto_count(x) + goto_count(y),
        Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => goto_count(b),
        Ast::Switch(_, cases) => cases.iter().map(|c| goto_count(&c.1)).sum(),
        _ => 0,
    }).sum()
}

pub fn structure(f: &Func) -> Structured {
    // threading decided tests removes impossible paths but can also cut a
    // shared test out of a nest: keep it when it adds no goto and no code
    let mut probe = f.clone();
    thread_jumps(&mut probe);
    let early = thread_known(&mut probe);
    merge_conditions(&mut probe);
    if !early && !thread_known(&mut probe) { return structure_with(f, false); }
    let plain = structure_with(f, false);
    let threaded = structure_with(f, true);
    let key = |s: &Structured| (goto_count(&s.ast), s.func.blocks.iter().map(|b| b.stmts.len()).sum::<usize>());
    if key(&threaded) <= key(&plain) { threaded } else { plain }
}

fn structure_with(f: &Func, thread: bool) -> Structured {
    let mut f = f.clone();
    // undefined values print as nothing: such blocks are empty
    for b in &mut f.blocks { b.stmts.retain(|s| !matches!(s, Stmt::Assign(_, Expr::Undef(_)))); }
    thread_jumps(&mut f);
    if thread { thread_known(&mut f); }
    merge_conditions(&mut f);
    if thread && thread_known(&mut f) { thread_jumps(&mut f); merge_conditions(&mut f); }
    fold_switch_guards(&mut f);
    // error paths (a few statements then a call that never returns) are
    // repeated at each use, as compilers merged them
    let noret: Vec<BlockId> = (1..f.blocks.len()).filter(|&b| {
        let blk = &f.blocks[b];
        matches!(blk.term, Term::Stop) && blk.stmts.len() <= 4 && blk.preds.len() >= 2
    }).collect();
    for b in noret { duplicate(&mut f, b); }
    let mut best = structure_once(f.clone());
    // undo cross-jumping: copy a short merge block when that removes gotos
    let mut tries = 0;
    while goto_count(&best.ast) > 0 && tries < 12 {
        let cur = &best.func;
        let cands: Vec<BlockId> = (1..cur.blocks.len()).filter(|&b| {
            let blk = &cur.blocks[b];
            blk.preds.len() >= 2 && blk.preds.len() <= 4 && blk.stmts.len() <= 3 && matches!(blk.term, Term::Jump(_) | Term::Return(_))
        }).collect();
        let mut improved = false;
        for b in cands {
            tries += 1;
            if tries > 12 { break; }
            let mut g = cur.clone();
            duplicate(&mut g, b);
            let st = structure_once(g);
            if goto_count(&st.ast) < goto_count(&best.ast) { best = st; improved = true; break; }
        }
        if !improved { break; }
    }
    best
}

/// A block that only jumps to a block with no other predecessor absorbs it.
fn merge_chains(f: &mut Func) {
    f.recompute_preds();
    for b in 0..f.blocks.len() {
        loop {
            let Term::Jump(t) = f.blocks[b].term else { break };
            if t == b || t == 0 || f.blocks[t].preds != [b] { break; }
            let tail = std::mem::take(&mut f.blocks[t].stmts);
            let term = std::mem::replace(&mut f.blocks[t].term, Term::Stop);
            f.blocks[b].stmts.extend(tail);
            f.blocks[b].term = term;
            f.blocks[t].preds.clear();
            f.recompute_preds();
        }
    }
    ssa::compact(f);
}

fn structure_once(mut f: Func) -> Structured {
    merge_chains(&mut f);
    let dom = ssa::dominators(&f);
    // natural loops
    let mut loops: HashMap<BlockId, HashSet<BlockId>> = HashMap::new();
    for &u in &dom.rpo {
        for s in f.blocks[u].term.succs() {
            if dom.dominates(s, u) {
                let body = loops.entry(s).or_insert_with(|| HashSet::from([s]));
                let mut work = vec![u];
                while let Some(n) = work.pop() {
                    if body.insert(n) { work.extend(f.blocks[n].preds.iter().copied()); }
                }
            }
        }
    }
    // merge nodes: two or more forward predecessors
    let mut placed_under: HashMap<BlockId, BlockId> = HashMap::new();
    for &b in dom.rpo.iter().skip(1) {
        let fwd = f.blocks[b].preds.iter().filter(|&&p| dom.reachable(p) && !dom.dominates(b, p)).count();
        if fwd >= 2 { if let Some(i) = dom.idom[b] { placed_under.insert(b, i); } }
    }
    // a loop's main exit is emitted after the loop instead of inside it
    let innermost = |n: BlockId, skip: BlockId| -> Option<BlockId> {
        loops.iter().filter(|(h, body)| **h != skip && body.contains(&n)).min_by_key(|(_, body)| body.len()).map(|(h, _)| *h)
    };
    let mut memo = HashMap::new();
    let mut headers: Vec<BlockId> = loops.keys().copied().collect();
    headers.sort_by_key(|h| dom.order[*h]);
    for &h in &headers {
        let body = &loops[&h];
        let parent = innermost(h, h);
        let mut exits: Vec<BlockId> = Vec::new();
        for &n in body {
            for s in f.blocks[n].term.succs() {
                if !body.contains(&s) && dom.dominates(h, s) && !exits.contains(&s) && innermost(s, usize::MAX) == parent { exits.push(s); }
            }
        }
        // the loop already leaves to a merge point placed elsewhere: its
        // other exits stay inside (they end the function), `break` reaches it
        let elsewhere = body.iter().any(|&n| f.blocks[n].term.succs().iter().any(|s| !body.contains(s) && !dom.dominates(h, *s)));
        if elsewhere { continue; }
        exits.sort_by_key(|s| (std::cmp::Reverse(size_of(&f, &dom, *s, &mut memo)), dom.order[*s]));
        if let Some(&follow) = exits.first() {
            if placed_under.get(&follow).is_none_or(|p| dom.dominates(h, *p) && *p != h) {
                placed_under.insert(follow, h);
            }
        }
    }
    let dup: HashSet<BlockId> = HashSet::new();
    let mut children: HashMap<BlockId, Vec<BlockId>> = HashMap::new();
    for (&y, &p) in &placed_under { children.entry(p).or_default().push(y); }
    for v in children.values_mut() { v.sort_by_key(|y| dom.order[*y]); }
    let mut ctx = Ctx { f: &f, dom, placed_under, children, loops, visited: HashSet::new(), dup };
    let mut ast = ctx.do_tree(0);
    // anything the walk missed (unreachable from the placement) is appended
    let missing: Vec<BlockId> = ctx.dom.rpo.iter().copied().filter(|b| !ctx.visited.contains(b)).collect();
    for b in missing { if !ctx.visited.contains(&b) { ast.push(Ast::Label(b)); let t = ctx.do_tree(b); ast.extend(t); } }
    let mut gotos = HashSet::new();
    resolve(&mut ast, &Res { ft: None, lp: None, brk: None }, &mut gotos);
    // a goto to a short block that ends the function becomes a copy of it
    let small: HashSet<BlockId> = (0..f.blocks.len()).filter(|&b| {
        let blk = &f.blocks[b];
        matches!(blk.term, Term::Return(_) | Term::Stop) && blk.stmts.len() <= 4
    }).collect();
    copy_terminal(&mut ast, &f, &small);
    let gotos: HashSet<BlockId> = collect_goto_targets(&ast).into_iter().collect();
    drop_dead(&mut ast, &gotos);
    let vars = f.vars.clone();
    refine(&mut ast, &f, &gotos, &vars);
    let live: HashSet<BlockId> = collect_goto_targets(&ast).into_iter().collect();
    prune_labels(&mut ast, &live);
    Structured { ast, func: f }
}

fn copy_terminal(list: &mut [Ast], f: &Func, small: &HashSet<BlockId>) {
    for a in list.iter_mut() {
        match a {
            Ast::Goto(t) if small.contains(t) => {
                let t = *t;
                let tail = match &f.blocks[t].term { Term::Return(v) => Ast::Return(v.first().cloned()), _ => Ast::NoReturn };
                *a = Ast::If(Expr::Const(1, 1), vec![Ast::Stmts(t), tail], vec![]);
            }
            Ast::If(_, x, y) => { copy_terminal(x, f, small); copy_terminal(y, f, small); }
            Ast::While(_, b) | Ast::DoWhile(b, _) => copy_terminal(b, f, small),
            Ast::Switch(_, cases) => for c in cases.iter_mut() { copy_terminal(&mut c.1, f, small) },
            _ => {}
        }
    }
}

fn contains_label(a: &Ast, live: &HashSet<BlockId>) -> bool {
    match a {
        Ast::Label(l) => live.contains(l),
        Ast::If(_, x, y) => x.iter().chain(y.iter()).any(|i| contains_label(i, live)),
        Ast::While(_, b) | Ast::DoWhile(b, _) => b.iter().any(|i| contains_label(i, live)),
        Ast::Switch(_, cases) => cases.iter().any(|c| c.1.iter().any(|i| contains_label(i, live))),
        _ => false,
    }
}

/// Splice the `if (1)` copies and drop code no path can reach (after a
/// jump, before the next live label).
fn drop_dead(list: &mut Vec<Ast>, live: &HashSet<BlockId>) {
    let mut out: Vec<Ast> = Vec::new();
    for a in std::mem::take(list) {
        match a {
            Ast::If(Expr::Const(1, 1), x, y) if y.is_empty() => out.extend(x),
            a => out.push(a),
        }
    }
    for a in out.iter_mut() {
        match a {
            Ast::If(_, x, y) => { drop_dead(x, live); drop_dead(y, live); }
            Ast::While(_, b) | Ast::DoWhile(b, _) => drop_dead(b, live),
            Ast::Switch(_, cases) => for c in cases.iter_mut() { drop_dead(&mut c.1, live) },
            _ => {}
        }
    }
    let mut res: Vec<Ast> = Vec::new();
    let mut dead = false;
    for a in out {
        if dead && !contains_label(&a, live) { continue; }
        dead = false;
        let jumps = ends_in_jump(std::slice::from_ref(&a));
        res.push(a);
        if jumps { dead = true; }
    }
    *list = res;
}

fn collect_goto_targets(list: &[Ast]) -> Vec<BlockId> {
    let mut out = Vec::new();
    for a in list {
        match a {
            Ast::Goto(b) => out.push(*b),
            Ast::If(_, x, y) => { out.extend(collect_goto_targets(x)); out.extend(collect_goto_targets(y)); }
            Ast::While(_, b) | Ast::DoWhile(b, _) | Ast::For(_, _, _, b) | Ast::ForNext(_, _, _, b) => out.extend(collect_goto_targets(b)),
            Ast::Switch(_, cases) => for c in cases { out.extend(collect_goto_targets(&c.1)) },
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn func(n: usize) -> Func {
        Func { entry_va: 0, blocks: (0..n).map(|_| Block { addr: 0, stmts: vec![], term: Term::Stop, preds: vec![] }).collect(),
            vars: Vec::new(), loc_vars: Default::default(), next_tmp: 0, stack_unknown: false, locals_top: 0,
            warnings: vec![], n_instructions: 0, n_opaque: 0, addr_consts: Default::default(), str_consts: Default::default(), num_consts: Default::default() }
    }

    #[test]
    fn a_goto_out_of_a_loop_is_a_break_only_while_the_test_still_holds() {
        // while (v) { B0; if (x) goto L; } T; L:
        let mut f = func(3);
        let v = f.new_var(Loc::Tmp(0), 1, 8, false);
        let x = f.new_var(Loc::Tmp(1), 1, 8, false);
        f.blocks[0].stmts = vec![Stmt::Assign(x, Expr::Load(bx(Expr::Var(v)), 8))];
        f.blocks[1].stmts = vec![Stmt::Assign(x, Expr::c(0, 8))];
        let labels: HashSet<BlockId> = [2].into();
        let mk = || vec![Ast::While(Some(Expr::Var(v)), vec![Ast::Stmts(0), Ast::If(Expr::Var(x), vec![Ast::Goto(2)], vec![])]), Ast::Stmts(1), Ast::Label(2)];
        let vars = f.vars.clone();
        let mut list = mk();
        assert!(goto_exit(&mut list, 0, &f, &labels, &vars));
        assert!(matches!(&list[1], Ast::If(_, t, _) if t.as_slice() == [Ast::Stmts(1)]), "{list:?}");
        // B0 moves v before the goto: `!v` after the loop would not tell
        // how it was left
        f.blocks[0].stmts.push(Stmt::Assign(v, Expr::Var(x)));
        let mut list = mk();
        assert!(!goto_exit(&mut list, 0, &f, &labels, &vars));
        // a goto inside a nested loop cannot become a break of this one
        f.blocks[0].stmts.pop();
        let mut list = vec![Ast::While(Some(Expr::Var(v)), vec![Ast::Stmts(0), Ast::While(None, vec![Ast::If(Expr::Var(x), vec![Ast::Goto(2)], vec![])])]), Ast::Stmts(1), Ast::Label(2)];
        assert!(!goto_exit(&mut list, 0, &f, &labels, &vars));
    }
}
