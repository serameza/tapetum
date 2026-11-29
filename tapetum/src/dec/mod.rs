//! x86-64 decompiler: lift to an IL, SSA (registers, then promoted stack
//! slots), expression propagation, ABI-aware calls, out-of-SSA, control-flow
//! structuring and C emission.
//!
//! Algorithms are the classic published ones: Cooper/Harvey/Kennedy
//! dominators, Cytron et al. SSA, Briggs-style phi elimination with
//! interference-checked coalescing, and Ramsey's dominator-tree structuring
//! ("Beyond Relooper", 2022) adapted to C with break/continue/goto.

pub mod abi;
pub mod consts;
pub mod emit;
pub mod idioms;
pub mod msvc_type;
pub mod il;
pub mod lift;
pub mod opt;
pub mod outssa;
pub mod ssa;
pub mod stack;
pub mod structure;
pub mod verify;

use crate::analysis::Analysis;
use crate::image::Image;
use abi::{PType, Proto};
use il::*;
use lift::Abi;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Calls the decompiler hides: they preserve every register a caller sees
/// and only guard the frame.
const INVISIBLE: &[&str] = &["__security_check_cookie", "__chkstk", "_chkstk", "__chkstk_ms", "___chkstk_ms", "_alloca_probe", "__alloca_probe"];

/// A decompiler over an image and its analysis. Front-ends that decompile
/// more than once keep one (`Session::program`): the image and the analysis
/// are shared, and what is inferred about the functions is remembered.
pub struct Program {
    pub img: std::sync::Arc<Image>,
    pub an: std::sync::Arc<Analysis>,
    pub abi: Abi,
    /// Names of functions and data (symbols, FLIRT, sidecar renames).
    pub names: std::sync::Arc<BTreeMap<u64, String>>,
    /// The prototypes the analyst gave (`<image>.rstype`): used before the
    /// table of the known libraries, and where the code agrees with them.
    pub user: BTreeMap<u64, Proto>,
    /// Import address table slot → imported name.
    pub imports: BTreeMap<u64, String>,
    /// GOT entries holding the address of a data symbol (ELF).
    pub got_data: HashSet<u64>,
    pub table: abi::Table,
    index: HashMap<u64, usize>,
    protos: RefCell<HashMap<u64, Option<Proto>>>,
    /// Functions defined here whose code agrees with the table's prototype
    /// of their name (memoized).
    table_ok: RefCell<HashMap<u64, bool>>,
    busy: RefCell<HashSet<u64>>,
    /// Registers each call target may change (see `clobbers`).
    clob: RefCell<HashMap<u64, u32>>,
    /// Identifiers of the functions defined here (see `import_ident`).
    defined: RefCell<Option<HashSet<String>>>,
    depth: Cell<usize>,
    pub max_depth: usize,
    /// Globals referenced so far: identifier -> declared width (first use).
    pub globals: RefCell<BTreeMap<String, u8>>,
    /// Called functions: identifier -> C return type.
    pub externs: RefCell<BTreeMap<String, String>>,
    /// Pseudo-functions the output uses (`__rol64`, vector ops…).
    pub intrinsics: RefCell<std::collections::BTreeSet<String>>,
    /// C identifier -> the function that owns it (overloads get a suffix).
    idents: RefCell<HashMap<String, u64>>,
    /// Symbolic constants the output uses (defined in the preamble).
    pub consts: RefCell<BTreeMap<String, u64>>,
    /// Recovered structure names (forward-declared in the preamble).
    pub structs: RefCell<std::collections::BTreeSet<String>>,
    /// Out-of-line parts (gcc `.cold`): only jumped to, from one function.
    /// fragment -> parent.
    pub fragment_of: HashMap<u64, u64>,
    /// C++ landing pads analysed as functions -> the function they clean up.
    pub landing_pad_of: HashMap<u64, u64>,
    /// block start -> (block end, owning function)
    blockmap: BTreeMap<u64, (u64, u64)>,
    /// x86: the library of each import slot (stdcall or C runtime).
    import_libs: HashMap<u64, String>,
    /// x86: bytes a function pops on return (`ret N`), memoized.
    pops: RefCell<HashMap<u64, Option<i64>>>,
    /// What each lifted call did to the stack pointer (32-bit code: the bytes
    /// the callee pops), by call address: the verifier's machine applies the same.
    pub(crate) deltas: RefCell<HashMap<u64, i64>>,
    /// x86: calls whose pops are a guess (the bytes pushed before them), and
    /// the guesses a later call proved too large (see `call_delta`).
    /// (the fewest and the most bytes seen pushed before the call: the
    /// analysis reaches it by several paths)
    guesses: RefCell<HashMap<u64, (i64, i64)>>,
    fixes: RefCell<HashMap<u64, i64>>,
    /// A fix was found while lifting: lift again.
    refix: Cell<bool>,
    /// x86-16: functions that return with `retf` (memoized).
    far: RefCell<HashMap<u64, bool>>,
    /// x86-16: functions whose result is dx:ax (memoized, see `returns_pair`).
    pairs: RefCell<HashMap<u64, bool>>,
}

/// `strcmp@plt` -> `strcmp`, `stderr@GLIBC_2.2.5` -> `stderr`.
pub fn display_name(n: &str) -> String {
    let n = n.strip_suffix("@plt").unwrap_or(n);
    match n.find('@') { Some(i) if i > 0 && !n.starts_with('?') => n[..i].to_string(), _ => n.to_string() }
}

/// A valid C identifier for a symbol (C++ names are demangled first).
pub fn c_ident(n: &str) -> String {
    let d = crate::symbols_ext::demangle(n).unwrap_or_else(|| n.to_string());
    // drop the parameter list and the return type / calling convention
    // (spaces outside template brackets)
    let mut depth = 0i32;
    let mut cut_end = d.len();
    let mut start = 0;
    for (i, c) in d.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            '(' if depth == 0 && i > 0 => { cut_end = i; break; }
            ' ' if depth == 0 => start = i + 1,
            _ => {}
        }
    }
    let d = d[start.min(cut_end)..cut_end].to_string();
    let mut out: String = d.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if out.is_empty() || out.chars().next().unwrap().is_ascii_digit() { out.insert(0, '_'); }
    out
}

pub struct Decompiled {
    pub text: String,
    pub stats: emit::Stats,
    /// `ret name(params)` of the function.
    pub signature: String,
    pub ident: String,
}

impl Program {
    /// `shared`, over copies of the image, the analysis and the names (the
    /// image is the large one: a program kept for long is built `shared`).
    pub fn new(img: &Image, an: Analysis, names: BTreeMap<u64, String>) -> Self {
        Program::shared(std::sync::Arc::new(img.clone()), std::sync::Arc::new(an), std::sync::Arc::new(names))
    }

    /// Use the prototypes the analyst gave: `ret name(type arg, …)` by
    /// address. One the reader of C declarations cannot read (a function
    /// pointer among the parameters) is left out: the code is inferred.
    pub fn with_signatures(mut self, decls: impl IntoIterator<Item = (u64, String)>) -> Self {
        let lp64 = !self.img.is_pe;
        for (va, decl) in decls {
            let plain = decl.split_once('(').is_none_or(|(_, rest)| !rest.contains('('));
            if plain {
                if let Some((_, p)) = abi::parse_proto_abi(&decl, lp64) { self.user.insert(va, p); }
            }
        }
        self
    }

    /// Whether the prototype given for `va` is used: `None` when none was
    /// given; `Some(false)` when the machine code disagrees with it (it reads
    /// more parameters, or floats where none are given).
    pub fn signature_applies(&self, va: u64) -> Option<bool> {
        self.user.contains_key(&va).then(|| self.table_for(va).is_some())
    }

    /// Over an image and an analysis the program shares with its owner.
    pub fn shared(img: std::sync::Arc<Image>, an: std::sync::Arc<Analysis>, names: std::sync::Arc<BTreeMap<u64, String>>) -> Self {
        let abi = match img.bitness() { 16 => Abi::X16 { far: false }, 32 => Abi::X86, _ if img.is_pe => Abi::Win64, _ => Abi::SysV };
        il::set_ptr_width(abi.ptr());
        il::set_dgroup16(if abi.is16() { img.dgroup() } else { None });
        let mut imports: BTreeMap<u64, String> = img.import_slots().into_iter().collect();
        // ELF GOT entries: calls through them name their symbol; loads of a
        // data symbol's entry are that symbol's address
        let got = img.got_slots();
        let got_data: HashSet<u64> = got.iter().filter(|g| g.2).map(|g| g.0).collect();
        for (slot, n, _) in got { imports.entry(slot).or_insert(n); }
        let index = an.functions.iter().enumerate().map(|(i, f)| (f.va, i)).collect();
        // fragments: every reference is a jump from one other function
        let mut blockmap: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for f in &an.functions { for b in &f.blocks { blockmap.insert(b.start, (b.end, f.va)); } }
        let owner = |a: u64| blockmap.range(..=a).next_back().filter(|(_, (e, _))| a < *e).map(|(_, (_, fv))| *fv);
        let exported: HashSet<u64> = img.exports.iter().map(|e| e.0).collect();
        let mut fragment_of = HashMap::new();
        // landing pads that are function entries of their own
        let mut landing_pad_of = HashMap::new();
        let entries: HashSet<u64> = an.functions.iter().map(|f| f.va).collect();
        let pads = crate::image::landing_pads(&img);
        // pad -> function it cleans up
        let mut pad_parent: BTreeMap<u64, u64> = BTreeMap::new();
        for (fstart, pad) in pads { pad_parent.entry(pad).or_insert(owner(fstart).unwrap_or(fstart)); }
        for f in &an.functions {
            let called = an.code_refs.get(&f.va).is_some_and(|r| r.iter().any(|(_, k)| *k == crate::analysis::RefKind::Call));
            if called { continue; }
            // a pad at the entry, or the code a pad runs into just before it
            let near = pad_parent.range(f.va.saturating_sub(0x80)..=f.va).next_back().map(|(_, p)| *p);
            if let Some(p) = near.filter(|p| *p != f.va && entries.contains(p)) { landing_pad_of.insert(f.va, p); }
        }
        for f in &an.functions {
            let named = names.get(&f.va).is_some_and(|n| !n.ends_with(".cold") && !n.contains(".cold."));
            if f.va == img.entry || exported.contains(&f.va) || named || an.data_refs.contains_key(&f.va) { continue; }
            // 32-bit code setting up its own frame is a function (a throw
            // helper tail-jumped to), not a part split out of its caller
            if img.bitness() == 32 && img.va_bytes(f.va, 5).is_some_and(|b| b.starts_with(&[0x55, 0x8b, 0xec]) || b == [0x8b, 0xff, 0x55, 0x8b, 0xec]) { continue; }
            let Some(refs) = an.code_refs.get(&f.va) else { continue };
            if refs.is_empty() || refs.iter().any(|(_, k)| *k == crate::analysis::RefKind::Call) { continue; }
            let owners: HashSet<u64> = refs.iter().filter_map(|(s, _)| owner(*s)).collect();
            if owners.len() == 1 && refs.iter().all(|(s, _)| owner(*s).is_some()) {
                let p = *owners.iter().next().unwrap();
                // a part, not a function reached by one tail jump: it never
                // returns, or jumps back into its parent
                let parent_blocks: HashSet<u64> = an.functions.iter().find(|x| x.va == p).map(|x| x.blocks.iter().map(|b| b.start).collect()).unwrap_or_default();
                let back = f.blocks.iter().any(|b| b.successors.iter().any(|s| parent_blocks.contains(s)));
                if p != f.va && (f.noreturn || back) { fragment_of.insert(f.va, p); }
            }
        }
        let (lp64, import_libs) = (!img.is_pe, img.import_slot_libs().into_iter().collect());
        Program { img, an, abi, names, user: BTreeMap::new(), imports, got_data, table: abi::Table::for_abi(lp64), index,
            protos: RefCell::new(HashMap::new()), table_ok: RefCell::new(HashMap::new()), busy: RefCell::new(HashSet::new()), clob: RefCell::new(HashMap::new()), defined: RefCell::new(None), depth: Cell::new(0), max_depth: 24,
            globals: RefCell::new(BTreeMap::new()), externs: RefCell::new(BTreeMap::new()), intrinsics: RefCell::new(Default::default()), idents: RefCell::new(HashMap::new()), structs: RefCell::new(Default::default()), fragment_of, consts: RefCell::new(BTreeMap::new()), landing_pad_of, blockmap, import_libs, pops: RefCell::new(HashMap::new()), deltas: RefCell::new(HashMap::new()), guesses: RefCell::new(HashMap::new()), fixes: RefCell::new(HashMap::new()), refix: Cell::new(false), far: RefCell::new(HashMap::new()), pairs: RefCell::new(HashMap::new()) }
    }

    /// x86-16: the function at `va` returns a 32-bit value in dx:ax (a
    /// `long`, a far pointer): a caller reads dx after the call before
    /// setting it, or returns it on to its own callers (the result's storage
    /// is read from its uses).
    pub fn returns_pair(&self, va: u64) -> bool {
        if !self.abi.is16() { return false; }
        if let Some(&p) = self.pairs.borrow().get(&va) { return p; }
        // (a function that never writes dx passes it through: no result there)
        if self.clobbers(va) & (1 << lift::RDX) == 0 { self.pairs.borrow_mut().insert(va, false); return false; }
        // (false while computed: a cycle of tail returns)
        self.pairs.borrow_mut().insert(va, false);
        let sites: Vec<u64> = self.an.code_refs.get(&va).map(|r| r.iter().filter(|(_, k)| *k == crate::analysis::RefKind::Call).map(|(s, _)| *s).collect()).unwrap_or_default();
        let mut info = iced_x86::InstructionInfoFactory::new();
        let mut pair = false;
        'sites: for site in sites {
            let Some(call) = lift::decode(&self.img, site) else { continue };
            let mut ip = call.next_ip();
            for _ in 0..8 {
                let Some(ins) = lift::decode(&self.img, ip) else { continue 'sites };
                let mut read = false;
                let mut written = false;
                for u in info.info(&ins).used_registers() {
                    if !matches!(u.register(), iced_x86::Register::DX | iced_x86::Register::DL | iced_x86::Register::DH) { continue; }
                    match u.access() {
                        iced_x86::OpAccess::Read | iced_x86::OpAccess::CondRead | iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::ReadCondWrite => read = true,
                        iced_x86::OpAccess::Write => written = true,
                        _ => {}
                    }
                }
                // (`xor dx, dx` reads nothing)
                let zeroing = matches!(ins.mnemonic(), iced_x86::Mnemonic::Xor | iced_x86::Mnemonic::Sub) && ins.op_count() == 2 && ins.op0_kind() == iced_x86::OpKind::Register && ins.op1_kind() == iced_x86::OpKind::Register && ins.op0_register() == ins.op1_register();
                if read && !zeroing { pair = true; break 'sites; }
                if written || zeroing { continue 'sites; }
                match ins.flow_control() {
                    iced_x86::FlowControl::Next => ip = ins.next_ip(),
                    // returned on: the caller's own result
                    iced_x86::FlowControl::Return => {
                        if self.owner(site).is_some_and(|c| c != va && self.returns_pair(c)) { pair = true; break 'sites; }
                        continue 'sites;
                    }
                    _ => continue 'sites,
                }
            }
        }
        self.pairs.borrow_mut().insert(va, pair);
        pair
    }

    /// The prototype inferred from the code of `va` (x86-16: a dx:ax result
    /// is 4 bytes).
    fn infer_own(&self, f: &Func, va: u64) -> Proto {
        abi::infer(f, self.abi_of(va), self.returns_pair(va), &mut |c| self.call_ret(c))
    }

    /// The calling convention of the function at `va` (x86-16: far when it
    /// returns with `retf`).
    pub fn abi_of(&self, va: u64) -> Abi {
        if !self.abi.is16() { return self.abi; }
        if let Some(&f) = self.far.borrow().get(&va) { return Abi::X16 { far: f }; }
        // (near while being computed: a cycle of tail jumps)
        self.far.borrow_mut().insert(va, false);
        let lasts: Vec<iced_x86::Instruction> = self.function(va).map(|f| f.blocks.iter()
            .filter_map(|b| b.instructions.last().and_then(|&l| lift::decode(&self.img, l))).collect()).unwrap_or_default();
        use iced_x86::Mnemonic as M;
        let far = if lasts.iter().any(|i| matches!(i.mnemonic(), M::Ret | M::Retf)) {
            lasts.iter().any(|i| i.mnemonic() == M::Retf)
        } else if self.an.callers(va).iter().any(|&c| lift::decode(&self.img, c).is_some_and(|i| crate::realmode::is_far(&i))) {
            // no return found (an unresolved jump): called far, it is far
            true
        } else {
            // only tail jumps (an overlay stub to a stub of the resident
            // code to the page's function): it returns as their targets do
            let f = self.function(va);
            lasts.iter().filter(|i| i.mnemonic() == M::Jmp && matches!(i.op0_kind(), iced_x86::OpKind::NearBranch32))
                .map(|i| i.near_branch_target())
                .filter(|&t| f.is_some_and(|f| !f.blocks.iter().any(|b| b.start == t)) && self.function(t).is_some())
                .any(|t| self.abi_of(t) == (Abi::X16 { far: true }))
        };
        self.far.borrow_mut().insert(va, far);
        Abi::X16 { far }
    }

    pub fn function(&self, va: u64) -> Option<&crate::analysis::Func> { self.index.get(&va).map(|&i| &self.an.functions[i]) }

    /// Name of a call target: import slot, function, thunk target.
    pub fn name(&self, va: u64) -> Option<String> {
        self.raw_name(va).map(|n| display_name(&n))
    }

    fn raw_name(&self, va: u64) -> Option<String> {
        if let Some(n) = self.imports.get(&va) { return Some(n.clone()); }
        if let Some(n) = self.names.get(&va).filter(|n| !n.is_empty() && *n != crate::flirt::UNKNOWN_LIBNAME) { return Some(n.clone()); }
        if let Some(t) = self.function(va).and_then(|f| f.thunk) {
            if t != va { if let Some(n) = self.imports.get(&t).or_else(|| self.names.get(&t)) { return Some(n.clone()); } }
        }
        None
    }

    /// MSVC RTTI: `va` is a vftable when the qword before it points to a
    /// Complete Object Locator (signature 1, `pSelf` = its own RVA) whose
    /// TypeDescriptor names the class (`.?AVName@@`). Returns `Name`.
    pub fn rtti_class(&self, va: u64) -> Option<String> {
        if !self.img.is_pe { return None; }
        let rd = |a: u64, n: usize| self.img.va_bytes(a, n);
        let q = |a: u64| rd(a, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let d = |a: u64| rd(a, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let col = q(va.checked_sub(8)?)?;
        if d(col)? != 1 { return None; }
        let base = self.img.image_base;
        if base + d(col + 20)? as u64 != col { return None; }
        let td = base + d(col + 12)? as u64;
        let name = abi::c_string(&self.img, td + 16, 512)?;
        let name = String::from_utf8(name).ok()?;
        let body = name.strip_prefix(".?AV").or_else(|| name.strip_prefix(".?AU"))?;
        let body = body.strip_suffix("@@")?;
        msvc_type::class_name(body).or_else(|| Some(body.replace(['@', '?', '$'], "_")))
    }

    /// The function whose blocks contain `va`.
    pub fn owner(&self, va: u64) -> Option<u64> {
        self.blockmap.range(..=va).next_back().filter(|(_, (e, _))| va < *e).map(|(_, (_, f))| *f)
    }

    /// The C identifier of the function at `va`, unique per address
    /// (C++ overloads demangle to one name).
    pub fn ident(&self, va: u64) -> String {
        let base = c_ident(&self.name(va).unwrap_or_else(|| format!("sub_{va:x}")));
        let mut m = self.idents.borrow_mut();
        match m.get(&base) {
            None => { m.insert(base.clone(), va); base }
            Some(&o) if o == va => base,
            Some(_) => format!("{base}_{va:x}"),
        }
    }

    pub(crate) fn invisible(&self, va: u64) -> bool {
        self.name(va).is_some_and(|n| INVISIBLE.contains(&n.as_str()))
            // 32-bit `__security_check_cookie` without a name: `cmp ecx,
            // [cookie]; jne fail; ret` (with or without `bnd` prefixes)
            || self.abi == Abi::X86 && self.img.va_bytes(va, 12).is_some_and(|b| b[..2] == [0x3b, 0x0d]
                && (b[6..9] == [0x75, 0x01, 0xc3] || b[6..11] == [0xf2, 0x75, 0x02, 0xf2, 0xc3]))
            // 16-bit Open Watcom `__STK` stack check without a name (its
            // graph stays incomplete: the overflow path jumps to a routine
            // of its own): `cmp ax,sp; jae; sub ax,sp; neg ax`, `mov ax,ss`
            // and a `retf` soon after. It reads stack limits nothing in the
            // binary writes and preserves everything the caller observes
            // (the caller pops ax right after the call)
            || self.abi.is16() && self.img.va_bytes(va, 40).is_some_and(|b|
                b[0..2] == [0x3b, 0xc4] && b[2] == 0x73 && b[4..8] == [0x2b, 0xc4, 0xf7, 0xd8]
                && b[8..28].windows(2).any(|w| w == [0x8c, 0xd0]) && b[8..40].contains(&0xcb))
    }

    /// The C identifier of an import: its name, or `__imp_<name>` when a
    /// function of this binary has that name (a DLL forwarding to another).
    pub fn import_ident(&self, va: u64) -> String {
        let base = c_ident(&self.name(va).unwrap_or_default());
        let mut d = self.defined.borrow_mut();
        let set = d.get_or_insert_with(|| self.an.functions.iter().filter_map(|f| self.name(f.va).map(|n| c_ident(&n))).collect());
        if set.contains(&base) { format!("__imp_{base}") } else { base }
    }

    /// Registers (general: bit = number, vector: bit 16 + number) a call to `va` may
    /// change: the volatile ones its code and its callees write. Unknown
    /// code (imports, indirect jumps, recursion, incomplete graphs) may
    /// change all of them.
    pub(crate) fn clobbers(&self, va: u64) -> u32 {
        if let Some(&m) = self.clob.borrow().get(&va) { return m; }
        let all = u32::MAX;
        let m = self.clobbers_of(va, &mut HashSet::new()).unwrap_or(all);
        self.clob.borrow_mut().insert(va, m);
        m
    }

    fn clobbers_of(&self, va: u64, busy: &mut HashSet<u64>) -> Option<u32> {
        if let Some(&m) = self.clob.borrow().get(&va) { return Some(m); }
        if busy.len() > 48 || !busy.insert(va) { return None; }
        let f = self.function(va)?;
        if f.incomplete || f.thunk.is_some() || self.table_for(va).is_some() { return None; }
        // the function's own blocks and its out-of-line parts
        let mut blocks: Vec<&crate::analysis::BasicBlock> = f.blocks.iter().collect();
        for (g, p) in &self.fragment_of { if *p == va { blocks.extend(self.function(*g)?.blocks.iter()); } }
        let inside = |t: u64| blocks.iter().any(|b| b.start <= t && t < b.end);
        let mut info = iced_x86::InstructionInfoFactory::new();
        let mut m = 0u32;
        for b in &blocks {
            if b.indirect { return None; }
            for &ia in &b.instructions {
                let ins = lift::decode(&self.img, ia)?;
                use iced_x86::FlowControl as F;
                match ins.flow_control() {
                    F::Call => {
                        if !ins.is_call_near() { return None; }
                        let t = ins.near_branch_target();
                        if !self.invisible(t) { m |= self.clobbers_of(t, busy)?; }
                    }
                    F::IndirectCall | F::Interrupt => return None,
                    _ => m |= lift::written_regs(&mut info, &ins),
                }
            }
            // a jump out of the function continues in another one
            for &t in &b.successors { if !inside(t) { m |= self.clobbers_of(t, busy)?; } }
        }
        busy.remove(&va);
        self.clob.borrow_mut().insert(va, m);
        Some(m)
    }

    /// A constant that reads as an address: seen rip-relative, or large
    /// enough not to be a count. A position-independent ELF maps its image
    /// from 0, where hash and size constants land too: there only the
    /// rip-relative ones count.
    pub fn addr_like(&self, f: &Func, v: u64) -> bool {
        // (x86-16: every constant is small; only those the code addresses
        // memory with, or that point at a string)
        f.addr_consts.contains(&v) || (f.str_consts.contains(&v) && !f.num_consts.contains(&v))
            || (!self.abi.is16() && v > 0xffff && !(self.img.image_base == 0 && !self.img.is_pe))
    }

    /// The address a constant designates as a data pointer (x86-16: a near
    /// pointer, an offset in DGROUP).
    pub fn data_va(&self, v: u64) -> u64 {
        match il::dgroup16() { Some(g) if self.abi.is16() && v <= 0xffff => g * 16 + v, _ => v }
    }

    /// The section a constant used as a data pointer points into.
    pub fn data_section(&self, v: u64) -> Option<&crate::image::Section> { self.img.section_of(self.data_va(v)) }

    /// Stack parameters of a callee with a known prototype.
    fn stack_params(&self, va: u64) -> usize {
        let p = self.table_for(va)
            .or_else(|| self.function(va).is_none_or(|f| f.thunk.is_some()).then(|| self.raw_name(va).and_then(|n| abi::cxx_proto(&n))).flatten())
            // x86: a local function's own (a tail jump passes on the stack
            // parameters it was given: `_malloc` jumping to `_malloc_base`)
            .or_else(|| self.abi.stack_args().then(|| self.proto(va)).flatten());
        let Some(p) = p else { return 0 };
        match self.abi {
            lift::Abi::Win64 => p.params.len().saturating_sub(4),
            lift::Abi::SysV => {
                let fl = p.params.iter().filter(|t| t.is_float()).count();
                (p.params.len() - fl).saturating_sub(6) + fl.saturating_sub(8)
            }
            // all on the stack but those passed in ecx/edx
            lift::Abi::X86 | lift::Abi::X16 { .. } => p.params.len().saturating_sub(p.regs as usize),
        }
    }

    /// The table's prototype for the name of `va`: for an import, a thunk or
    /// a function without code here; for a function defined here only when
    /// its code agrees (a local `log(int level, …)` is not libm's).
    fn table_for(&self, va: u64) -> Option<Proto> {
        // (what the analyst gave comes first)
        let p = self.user.get(&va).cloned().or_else(|| self.name(va).and_then(|n| self.table.get(&n).cloned()))?;
        if self.function(va).is_none_or(|f| f.thunk.is_some() || f.incomplete) { return Some(p); }
        if let Some(&ok) = self.table_ok.borrow().get(&va) { return ok.then_some(p); }
        if self.busy.borrow().contains(&va) || self.depth.get() >= self.max_depth { return Some(p); }
        self.busy.borrow_mut().insert(va);
        self.depth.set(self.depth.get() + 1);
        let inferred = self.analyze(va).ok().map(|f| self.infer_own(&f, va));
        self.depth.set(self.depth.get() - 1);
        self.busy.borrow_mut().remove(&va);
        let ok = inferred.as_ref().is_none_or(|i| abi::agrees(&p, i));
        self.table_ok.borrow_mut().insert(va, ok);
        ok.then_some(p)
    }

    /// Prototype of a call target: the table by name, else inferred from its code.
    pub fn proto(&self, va: u64) -> Option<Proto> {
        if let Some(p) = self.table_for(va) { return Some(p); }
        // a C++ import: the signature in its decorated name
        if self.function(va).is_none_or(|f| f.thunk.is_some()) {
            if let Some(p) = self.raw_name(va).and_then(|n| abi::cxx_proto(&n)) { return Some(p); }
        }
        if let Some(p) = self.protos.borrow().get(&va) { return p.clone(); }
        // a thunk has its target's prototype
        if let Some(t) = self.function(va).and_then(|f| f.thunk) {
            if t != va && self.function(t).is_some() { return self.proto(t); }
        }
        self.function(va)?;
        if self.busy.borrow().contains(&va) || self.depth.get() >= self.max_depth { return None; }
        self.busy.borrow_mut().insert(va);
        self.depth.set(self.depth.get() + 1);
        let p = self.analyze(va).ok().map(|f| self.infer_own(&f, va));
        self.depth.set(self.depth.get() - 1);
        self.busy.borrow_mut().remove(&va);
        if std::env::var_os("REA_DEC_DEBUG").is_some() { eprintln!("proto {va:#x}: {p:?}"); }
        self.protos.borrow_mut().insert(va, p.clone());
        p
    }

    fn call_proto(&self, c: &Call) -> Option<Proto> {
        if let Expr::Intrin(..) = c.target { return None; }
        self.proto(c.callee?)
    }

    fn call_ret(&self, c: &Call) -> Option<PType> {
        if !c.resolved { return None; }
        let callee = c.callee?;
        if let Some(p) = self.table_for(callee) { return Some(p.ret); }
        self.protos.borrow().get(&callee).cloned().flatten().map(|p| p.ret)
    }

/// Phi inputs that are the entry value of a callee-saved register become an
/// undefined value (see `analyze`).
fn stale_saved(f: &mut Func, abi: Abi) {
    let mut undef: HashMap<u8, VarId> = HashMap::new();
    let mut inits = Vec::new();
    for bi in 0..f.blocks.len() {
        for si in 0..f.blocks[bi].stmts.len() {
            let Stmt::Phi(_, args) = &f.blocks[bi].stmts[si] else { continue };
            let mut args = args.clone();
            let mut changed = false;
            for a in args.iter_mut() {
                let info = &f.vars[*a as usize];
                if info.version != 0 || !abi.callee_saved(info.loc) || matches!(info.loc, Loc::Gpr(4)) || !matches!(info.loc, Loc::Gpr(_)) { continue; }
                let w = info.w;
                let u = *undef.entry(w).or_insert_with(|| { let u = f.tmp(w); inits.push(Stmt::Assign(u, Expr::Undef(w))); u });
                *a = u;
                changed = true;
            }
            if changed { if let Stmt::Phi(_, x) = &mut f.blocks[bi].stmts[si] { *x = args; } }
        }
    }
    for (k, s) in inits.into_iter().enumerate() { f.blocks[0].stmts.insert(k, s); }
}

/// With REA_DEC_VALIDATE set, stop at the first pass that breaks an IL invariant.
fn check(&self, f: &Func, pass: &str, ssa: bool) {
    // REA_DEC_DUMP=pass: the IL after that pass
    if std::env::var("REA_DEC_DUMP").is_ok_and(|p| p == pass) { eprintln!("== after {pass}
{}", emit::dump(self, f)); }
    if std::env::var_os("REA_DEC_PASSES").is_some() {
        // time since the previous pass (any function)
        static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        let mut last = LAST.lock().unwrap();
        let ms = last.map_or(0, |t| t.elapsed().as_millis());
        *last = Some(std::time::Instant::now());
        eprintln!("{:#x} {pass} {} blocks (+{ms} ms)", f.entry_va, f.blocks.len());
    }
    let Some(mode) = std::env::var_os("REA_DEC_VALIDATE") else { return };
    let errs = f.validate(ssa);
    if !errs.is_empty() {
        if mode == "2" { eprintln!("{}", emit::dump(self, f)); }
        panic!("IL invariant broken after {pass} in {:#x}: {}", f.entry_va, errs.join("; "));
    }
}

    /// Bytes the function at `va` pops on return (`ret N`, x86 stdcall /
    /// thiscall): None when its returns disagree or it has none it reaches.
    pub fn ret_pops(&self, va: u64) -> Option<i64> {
        if let Some(&p) = self.pops.borrow().get(&va) { return p; }
        let f = self.function(va)?;
        // (a function being computed reads as unknown: a cycle of tail jumps)
        self.pops.borrow_mut().insert(va, None);
        let mut found: Option<i64> = None;
        let mut agree = true;
        let mut through = false;
        for b in &f.blocks {
            let Some(&last) = b.instructions.last() else { continue };
            let Some(ins) = lift::decode(&self.img, last) else { continue };
            let n = match ins.mnemonic() {
                iced_x86::Mnemonic::Ret | iced_x86::Mnemonic::Retf => if ins.op_count() > 0 { ins.immediate(0) as i64 } else { 0 },
                // a tail jump returns as its target does
                iced_x86::Mnemonic::Jmp if matches!(ins.op0_kind(), iced_x86::OpKind::NearBranch32 | iced_x86::OpKind::NearBranch64)
                    && !f.blocks.iter().any(|x| x.start == ins.near_branch_target()) =>
                    match self.ret_pops(ins.near_branch_target()) { Some(n) => n, None => continue },
                // a tail jump through a pointer (an import): unknown, unless
                // the function also returns by itself
                iced_x86::Mnemonic::Jmp if b.successors.is_empty() && !matches!(ins.op0_kind(), iced_x86::OpKind::NearBranch32 | iced_x86::OpKind::NearBranch64) => { through = true; continue }
                _ => continue,
            };
            if found.is_some_and(|x| x != n) { agree = false; }
            found = Some(n);
        }
        // no return at all: a function that never returns pops nothing
        let p = if !agree || found.is_none() && through { None } else { Some(found.unwrap_or(0)) };
        self.pops.borrow_mut().insert(va, p);
        p
    }

    /// What a call does to the stack pointer besides its return address
    /// (`lift::CallDelta`). x86-64: nothing. x86-32: the callee's `ret N`
    /// when its code is here; an import pops its arguments unless it is the
    /// C runtime (cdecl); otherwise the caller's own cleanup after the call
    /// (`add esp, K`) tells cdecl from a callee that pops what was pushed.
    pub(crate) fn call_delta(&self, ins: &iced_x86::Instruction, sp: &lift::Sp, next: Option<&iced_x86::Instruction>) -> Option<i64> {
        if !self.abi.stack_args() { return Some(0); }
        let d = self.call_delta_x86(ins, sp, next);
        if let Some(d) = d { self.deltas.borrow_mut().insert(ins.ip(), d); }
        d
    }

    fn call_delta_x86(&self, ins: &iced_x86::Instruction, sp: &lift::Sp, next: Option<&iced_x86::Instruction>) -> Option<i64> {
        if let Some(&d) = self.fixes.borrow().get(&ins.ip()) { return Some(d); }
        use iced_x86::{Mnemonic as M, OpKind as K};
        // a guess: the bytes pushed since the previous call
        let guess = |d: i64| {
            let mut g = self.guesses.borrow_mut();
            let e = g.entry(ins.ip()).or_insert((d, d));
            *e = (e.0.min(d), e.1.max(d));
            Some(e.0)
        };
        let caller_cleans = next.is_some_and(|n| n.mnemonic() == M::Add && n.op_kind(0) == K::Register
            && lift::gpr_index(n.op_register(0)) == Some(lift::RSP) && matches!(n.op_kind(1), K::Immediate8to32 | K::Immediate32 | K::Immediate8 | K::Immediate8to16 | K::Immediate16));
        // x86-16: the return address the call pushes and the one the
        // callee pops (`retf`: cs too; `push cs; call near` makes a far call)
        let ret_bytes = |mut t: u64| -> i64 {
            if !self.abi.is16() { return 0; }
            // (a thunk, `jmp far` to resident code or into an overlay page,
            // returns as its target does)
            for _ in 0..4 { match self.function(t).and_then(|f| f.thunk) { Some(g) if self.function(g).is_some() => t = g, _ => break } }
            let pushed = if crate::realmode::is_far(ins) { 4 } else { 2 };
            (if self.abi_of(t) == (Abi::X16 { far: true }) { 4 } else { 2 }) - pushed
        };
        if matches!(ins.op0_kind(), K::NearBranch32 | K::NearBranch64) {
            let t = ins.near_branch_target();
            if let Some(n) = self.name(t) {
                // the x86 stack probe allocates eax bytes itself
                if matches!(n.as_str(), "__chkstk" | "_chkstk" | "_alloca_probe" | "__alloca_probe") { return sp.rax_k.map(|k| -k); }
            }
            // (an unnamed helper too: the 16-bit Watcom __STK is matched by
            // its bytes)
            if self.invisible(t) { return Some(0); }
            if let Some(f) = self.function(t) {
                // (a thunk to a function here returns as its target does)
                let pops = if f.thunk.is_none_or(|g| self.function(g).is_some()) { self.ret_pops(t) } else { None };
                // (unknown: a guess like a call through a pointer, below)
                if pops.is_some() {
                    // fewer bytes pushed than it pops: the previous call, a
                    // guess, took some of them (MSVC pushes an outer call's
                    // last arguments, then makes the inner call)
                    if let (Some(n), Some(prev)) = (pops, sp.last_call) {
                        let g = self.guesses.borrow().get(&prev).map(|g| g.0);
                        if let Some(g) = g.filter(|_| n > sp.pushed) {
                            let fixed = (g - (n - sp.pushed)).max(0);
                            if self.fixes.borrow_mut().insert(prev, fixed) != Some(fixed) { self.refix.set(true); }
                        }
                    }
                    return pops.map(|n| n + ret_bytes(t));
                }
            }
        }
        // through an import slot
        let slot = if ins.op0_kind() == K::Memory && ins.memory_base() == iced_x86::Register::None && ins.memory_index() == iced_x86::Register::None {
            Some(ins.memory_displacement64() & il::mask(4))
        } else { None };
        if let Some(lib) = slot.and_then(|s| self.import_libs.get(&s)) {
            let l = lib.to_ascii_lowercase();
            let crt = l.starts_with("msvcr") || l.starts_with("ucrtbase") || l.starts_with("api-ms-win-crt") || l.starts_with("vcruntime") || l.starts_with("msvcp");
            // an API of known prototype pops its parameters (stdcall)
            let known = slot.and_then(|s| self.imports.get(&s)).and_then(|n| self.table.get(n)).filter(|p| !p.varargs);
            if let (false, Some(p)) = (crt, known) {
                return Some(p.params.iter().map(|t| (t.width().max(4) as i64 + 3) & !3).sum());
            }
            return if crt { Some(0) } else { guess(sp.pushed) };
        }
        if caller_cleans { Some(0) } else { guess(sp.pushed) }
    }

    /// A jump to `t` leaves the function for another one (a tail call).
    pub(crate) fn is_entry(&self, t: u64) -> bool {
        self.function(t).is_some() || self.imports.contains_key(&t) || self.img.section_of(t).is_none_or(|s| !s.executable) || self.owner(t).is_none()
    }

    /// Lift and optimize one function (no structuring).
    pub fn analyze(&self, va: u64) -> Result<Func, String> {
        let func = self.gather(va)?;
        let func = if self.abi.stack_args() { self.settle_stack(func) } else { func };
        let func = &func;
        // x86: lifting may prove a guessed stack adjustment wrong (see
        // `call_delta`): lift again with the fix
        // (the flag of a caller being lifted is kept: `analyze` nests)
        let saved = self.refix.get();
        let mut tries = 0;
        let lifted = loop {
            self.refix.set(false);
            let r = lift::lift(&self.img, func, &self.an.switches, self.abi_of(va), &|t| self.invisible(t), &|t| self.stack_params(t), &|t| self.clobbers(t),
                &|t| self.is_entry(t), &|ins, sp, next| {
                    let d = self.call_delta(ins, sp, next);
                    if let Some(d) = d { self.deltas.borrow_mut().insert(ins.ip(), d); }
                    // REA_DEC_SP: each call's stack adjustment and what it rests on
                    if std::env::var_os("REA_DEC_SP").is_some() { eprintln!("call {:#x}: esp {:?} pushed {} floor {:?} -> {d:?}", ins.ip(), sp.r[4], sp.pushed, sp.floor); }
                    d
                });
            tries += 1;
            if r.is_err() || !self.refix.get() || tries == 3 { break r; }
        };
        self.refix.set(saved);
        let mut f = lifted?;
        // a jump to a function that never returns (a throw helper) stops
        // there: no value comes back through it
        for b in &mut f.blocks {
            if !matches!(b.term, Term::Return(_)) { continue; }
            let last = b.stmts.iter().rev().find_map(|s| if let Stmt::Call(c) = s { Some(c) } else { None });
            if last.is_some_and(|c| c.callee.is_some_and(|t| t == c.va && self.function(t).is_some_and(|g| g.noreturn))) { b.term = Term::Stop; }
        }
        if let Some(p) = self.fragment_of.get(&va) { f.warnings.push(format!("out-of-line part of sub_{p:x} (decompiled with it)")); }
        if func.incomplete { f.warnings.push("the function graph is incomplete (unresolved indirect jump or cut edge)".into()); }
        self.optimize_lifted(va, f)
    }

    /// The blocks the decompiler lifts for `va`: the function's own, its
    /// out-of-line fragments, and code only it jumps to.
    pub fn gather(&self, va: u64) -> Result<crate::analysis::Func, String> {
        let base = self.function(va).ok_or_else(|| format!("no function at {va:#x}"))?;
        // out-of-line fragments join their parent's graph
        let mut func = base.clone();
        let mut todo: Vec<u64> = self.fragment_of.iter().filter(|(_, p)| **p == va).map(|(g, _)| *g).collect();
        let mut seen: HashSet<u64> = HashSet::new();
        let starts: HashSet<u64> = func.blocks.iter().map(|b| b.start).collect();
        let mut starts = starts;
        while let Some(g) = todo.pop() {
            if !seen.insert(g) { continue; }
            if let Some(gf) = self.function(g) {
                for b in &gf.blocks { if starts.insert(b.start) { func.blocks.push(b.clone()); } }
                todo.extend(self.fragment_of.iter().filter(|(_, p)| **p == g).map(|(x, _)| *x));
            }
        }
        // edges into code no function owns (gcc's cold parts the analysis
        // cut off): decode it as part of this function
        let entries: std::collections::BTreeSet<u64> = self.an.functions.iter().map(|f| f.va).collect();
        let mut noret: Option<crate::analysis::NoReturn> = None;
        for _ in 0..8 {
            let have: HashSet<u64> = func.blocks.iter().map(|b| b.start).collect();
            let inside = |t: u64| func.blocks.iter().any(|b| b.start <= t && t < b.end);
            let orphans: Vec<u64> = func.blocks.iter().flat_map(|b| b.successors.iter().copied())
                .filter(|t| !have.contains(t) && !inside(*t) && !entries.contains(t) && self.owner(*t).is_none()
                    && self.img.section_of(*t).is_some_and(|s| s.executable))
                .collect::<std::collections::BTreeSet<u64>>().into_iter().collect();
            if orphans.is_empty() { break; }
            let mut added = false;
            // calls that never return end their block there too
            let noret = noret.get_or_insert_with(|| {
                let mut n = crate::analysis::NoReturn::from_names(&self.img, &Default::default());
                n.targets.extend(self.an.functions.iter().filter(|f| f.noreturn).map(|f| f.va));
                n
            });
            for t in orphans {
                let g = crate::analysis::collect_function_with(&self.img, t, &entries, None, &[], noret);
                for b in g.blocks {
                    if self.owner(b.start).is_none() && !func.blocks.iter().any(|x| x.start == b.start) { func.blocks.push(b); added = true; }
                }
            }
            if !added { break; }
            // still incomplete: an unresolved indirect jump or an edge cut off
            let have: HashSet<u64> = func.blocks.iter().map(|b| b.start).collect();
            let cut = func.blocks.iter().flat_map(|b| b.successors.iter()).any(|t| !have.contains(t) && !entries.contains(t)
                && !func.blocks.iter().any(|b| b.start <= *t && *t < b.end));
            func.incomplete = func.blocks.iter().any(|b| b.indirect) || cut;
        }
        Ok(func)
    }

    /// x86: the stack adjustments the code leaves open. A call through a
    /// pointer or to a DLL pops a guessed number of bytes; when the guesses
    /// make two paths meet with different stack pointers (or a `ret` find
    /// the stack off its entry level), try for each guessed call every
    /// adjustment from 0 to the bytes pushed (the largest first: as many
    /// pushes as possible are assigned to a call), keep the one that
    /// removes most conflicts, repeat. (A call taken for one that never
    /// returns, its arguments left on the stack, also removes conflicts,
    /// but MSVC defers cleanups: tried, it cut `free` or `strcspn` calls.)
    /// The same approach as the published "simplex" stack pointer analysis,
    /// by search instead of a solver.
    fn settle_stack(&self, func: crate::analysis::Func) -> crate::analysis::Func {
        let delta = |ins: &iced_x86::Instruction, sp: &lift::Sp, next: Option<&iced_x86::Instruction>| self.call_delta(ins, sp, next);
        let count = |f: &crate::analysis::Func| lift::sp_conflicts(&self.img, f, self.abi_of(f.va), &delta, &|t| self.invisible(t)).unwrap_or(0);
        let mut cur = count(&func);
        if cur == 0 { return func; }
        let calls: Vec<u64> = func.blocks.iter().flat_map(|b| b.instructions.iter().copied())
            .filter(|&ip| lift::decode(&self.img, ip).is_some_and(|i| i.mnemonic() == iced_x86::Mnemonic::Call)).collect();
        for _ in 0..8 {
            let guessed: Vec<(u64, i64)> = calls.iter().filter_map(|c| self.guesses.borrow().get(c).filter(|g| g.1 > 0).map(|g| (*c, g.1))).collect();
            let mut best: Option<(usize, u64, i64)> = None;
            for &(c, g) in &guessed {
                let now = self.fixes.borrow().get(&c).copied().unwrap_or_else(|| self.guesses.borrow()[&c].0);
                let w = self.abi.ptr() as i64;
                for v in (0..=g / w).rev().map(|k| k * w) {
                    if v == now { continue; }
                    let saved = self.fixes.borrow().clone();
                    self.fixes.borrow_mut().insert(c, v);
                    let n = count(&func);
                    *self.fixes.borrow_mut() = saved;
                    if n < cur && best.as_ref().is_none_or(|b| n < b.0) { best = Some((n, c, v)); }
                }
            }
            let Some((n, c, v)) = best else { break };
            self.fixes.borrow_mut().insert(c, v);
            if std::env::var_os("REA_DEC_SP").is_some() { eprintln!("settle: call {c:#x} pops {v} -> {n} conflict(s)"); }
            cur = n;
            if cur == 0 { break; }
        }
        func
    }

    fn optimize_lifted(&self, va: u64, mut f: Func) -> Result<Func, String> {
        self.check(&f, "lift", false);
        ssa::build(&mut f, &|l| !matches!(l, Loc::Slot(_)));
        self.check(&f, "ssa", true);
        opt::optimize(&mut f);
        self.check(&f, "optimize", true);
        let abi = self.abi_of(va);
        stack::remove_saves(&mut f, abi);
        stack::remove_cookie(&mut f);
        stack::remove_canary(&mut f);
        // the caller's value of a callee-saved register merged with values
        // set here is an uninitialized variable on that path (a landing pad
        // or out-of-line part does read its enclosing frame's registers)
        if !self.landing_pad_of.contains_key(&va) && !self.fragment_of.contains_key(&va) { Self::stale_saved(&mut f, abi); }
        self.check(&f, "stack frame", true);
        opt::optimize(&mut f);
        if stack::promote(&mut f) {
            ssa::build(&mut f, &|l| matches!(l, Loc::Slot(_)));
            self.check(&f, "ssa of slots", true);
            opt::optimize(&mut f);
        }
        abi::resolve_calls(&mut f, abi, &self.img, &mut |c| self.call_proto(c));
        self.check(&f, "calls", true);
        opt::optimize(&mut f);
        if opt::narrow(&mut f) { opt::optimize(&mut f); }
        self.check(&f, "narrow", true);
        Ok(f)
    }

    /// The function's own prototype and its returns rewritten to match.
    pub fn finish(&self, va: u64, f: &mut Func) -> Proto {
        // the prototype callers were given (memoized), so that every call
        // site matches the definition
        let own = self.table_for(va)
            .or_else(|| self.protos.borrow().get(&va).cloned().flatten())
            .unwrap_or_else(|| {
                let p = self.infer_own(f, va);
                self.protos.borrow_mut().insert(va, Some(p.clone()));
                p
            });
        for b in &mut f.blocks {
            if let Term::Return(v) = &mut b.term {
                *v = match own.ret {
                    PType::Void => vec![],
                    // x86-16: dx:ax
                    PType::Int(4, _) if v.len() > 2 => {
                        let word = |e: &Expr| Expr::Ext(false, bx(Expr::Trunc(bx(e.clone()), 2)), 2, 4);
                        vec![Expr::bin(BinOp::Or, word(&v[0]), Expr::bin(BinOp::Shl, word(&v[2]), Expr::c(16, 1), 4), 4)]
                    }
                    PType::Float(w) => vec![if w < 8 { Expr::Trunc(bx(v[1].clone()), w) } else { v[1].clone() }],
                    t => vec![if t.width() < 8 { Expr::Trunc(bx(v[0].clone()), t.width()) } else { v[0].clone() }],
                };
            }
        }
        // scalar moves whose upper lanes nobody reads are plain copies
        if opt::scalar_merges(f, match own.ret { PType::Float(w) => Some(w), _ => None }) { opt::optimize(f); }
        opt::optimize(f);
        // the result's width is known now: values only it kept wide narrow
        if opt::narrow(f) { opt::optimize(f); }
        own
    }

    /// Everything up to structuring: the final IL, its AST and prototype.
    pub fn structured(&self, va: u64) -> Result<(structure::Structured, Proto), String> {
        let mut f = self.analyze(va)?;
        let proto = self.finish(va, &mut f);
        self.check(&f, "finish", true);
        idioms::run(&mut f, &self.img);
        self.check(&f, "idioms", true);
        opt::sink_pure(&mut f);
        outssa::run(&mut f);
        self.check(&f, "out of ssa", false);
        let st = structure::structure(&f);
        self.check(&st.func, "structure", false);
        Ok((st, proto))
    }

    pub fn decompile(&self, va: u64) -> Result<Decompiled, String> {
        let (st, proto) = self.structured(va)?;
        if std::env::var_os("REA_DEC_AST").is_some() { eprintln!("{:#?}", st.ast); }
        let name = self.ident(va);
        let (text, stats, signature) = emit::function(self, &st.func, &proto, &name, &st.ast);
        Ok(Decompiled { text, stats, signature, ident: name })
    }

    /// Declarations that make a file of decompiled functions compile:
    /// types, prototypes of the functions defined, externs for the rest.
    pub fn preamble(&self, defined: &[(String, String)]) -> String {
        let mut s = String::from("/* generated by tapetum decompile */\n#include <stdint.h>\n#include <stddef.h>\n");
        // vector registers: GCC vector types (assignable, bitwise operators)
        s.push_str("typedef long long __m128 __attribute__((vector_size(16)));\n");
        s.push_str("typedef long long __m256 __attribute__((vector_size(32)));\n");
        s.push_str("typedef long long __m512 __attribute__((vector_size(64)));\n");
        s.push_str("extern int64_t __undef, __rdx;\n");
        for st in self.structs.borrow().iter() { s.push_str(&format!("struct {st};\n")); }
        for (n, v) in self.consts.borrow().iter() { s.push_str(&format!("#ifndef {n}\n#define {n} {v:#x}\n#endif\n")); }
        let names: HashSet<&str> = defined.iter().map(|d| d.0.as_str()).collect();
        for (_, sig) in defined { s.push_str(sig); s.push_str(";\n"); }
        for (n, ret) in self.externs.borrow().iter() {
            if !names.contains(n.as_str()) { s.push_str(&format!("{ret} {n}();\n")); }
        }
        for n in self.intrinsics.borrow().iter() {
            if !names.contains(n.as_str()) && !self.externs.borrow().contains_key(n) { s.push_str(&format!("int64_t {n}();\n")); }
        }
        for (g, w) in self.globals.borrow().iter() {
            if names.contains(g.as_str()) || self.externs.borrow().contains_key(g) { continue; }
            let t = if *w > 8 { emit::vec_type(*w) } else { emit::int_type(*w, false) };
            s.push_str(&format!("extern {t} {g};\n"));
        }
        s.push('\n');
        s
    }

    /// Debug listing of the optimized IL.
    pub fn dump(&self, va: u64) -> Result<String, String> {
        let f = self.analyze(va)?;
        Ok(emit::dump(self, &f))
    }
}
