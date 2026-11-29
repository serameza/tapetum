//! The decompiler's differential check (`dec::verify`): its reference
//! emulator against the host CPU, then the check itself — fixtures it must
//! accept, and faults injected into the decompiled code it must catch.
// The tests that compare the emulator with the real processor exist on Windows
// x86-64 only: elsewhere their helpers are unused.
#![cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code, unused_macros))]
use iced_x86::code_asm::*;
use tapetum::{analysis::Analysis, dec::{il, structure::Ast, verify, Program}, image::{Image, Section}};
use std::collections::BTreeMap;

const BASE: u64 = 0x1000;
/// Where the oracle snippets store their results (rcx at entry).
const BUF: u64 = 0x5000_0000;

fn image(code: &[u8], pe: bool) -> Image {
    Image { architecture: Some("x64".into()), path: "fixture.bin".into(), image_base: BASE, entry: BASE,
        sections: vec![Section { name: ".text".into(), va_start: BASE, va_end: BASE + code.len() as u64,
            executable: true, file_offset: 0 }], exports: vec![], imports: vec![], data: code.to_vec(),
        mapped: code.to_vec(), is_pe: pe, symbols: Vec::new() }
}

fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(BASE).unwrap()
}

// ---- the emulator against the CPU

/// Flags compared: CF, OF, ZF, SF, PF (bit order of the stored results).
const CF: u8 = 1;
const OF: u8 = 2;
const ZF: u8 = 4;
const SF: u8 = 8;
const PF: u8 = 16;
const ALL: u8 = CF | OF | ZF | SF | PF;

/// A snippet (Win64, rcx = result buffer): load rax, rcx, rdx; CF = `cin`;
/// run `body`; store rax, rcx, rdx and the five flags as bytes.
fn snippet(a: u64, c: u64, d: u64, cin: bool, body: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    assemble(|x| {
        x.push(rsi)?; x.push(rdi)?;
        x.mov(r9, rcx)?;
        x.mov(rsi, cin as u64)?;
        x.mov(rax, a)?; x.mov(rcx, c)?; x.mov(rdx, d)?;
        x.bt(rsi, 0)?;
        body(x)?;
        for r in [rsi, rdi, r8, r10, r11] { x.mov(r, 0u64)?; }
        x.setb(r8b)?; x.seto(r10b)?; x.sete(r11b)?; x.sets(sil)?; x.setp(dil)?;
        x.mov(qword_ptr(r9), rax)?; x.mov(qword_ptr(r9 + 8), rcx)?; x.mov(qword_ptr(r9 + 16), rdx)?;
        x.mov(qword_ptr(r9 + 24), r8)?; x.mov(qword_ptr(r9 + 32), r10)?; x.mov(qword_ptr(r9 + 40), r11)?;
        x.mov(qword_ptr(r9 + 48), rsi)?; x.mov(qword_ptr(r9 + 56), rdi)?;
        x.pop(rdi)?; x.pop(rsi)?;
        x.ret()
    })
}

/// rax, rcx, rdx and the flags byte.
type Out = ([u64; 3], u8);

fn pack(q: &[u64; 8]) -> Out {
    let f = (q[3] as u8 & 1) | (q[4] as u8 & 1) << 1 | (q[5] as u8 & 1) << 2 | (q[6] as u8 & 1) << 3 | (q[7] as u8 & 1) << 4;
    ([q[0], q[1], q[2]], f)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn native(code: &[u8]) -> Out {
    use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE};
    let mut out = [0u64; 8];
    unsafe {
        let p = VirtualAlloc(std::ptr::null(), code.len(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) as *mut u8;
        assert!(!p.is_null());
        std::ptr::copy_nonoverlapping(code.as_ptr(), p, code.len());
        let f: extern "win64" fn(*mut u64) = std::mem::transmute(p);
        f(out.as_mut_ptr());
        VirtualFree(p as _, 0, MEM_RELEASE);
    }
    pack(&out)
}

/// The emulator's results, and the flags it leaves undefined.
fn emulated(code: &[u8], name: &str) -> (Out, u8) {
    let img = image(code, true);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let func = prog.gather(BASE).unwrap();
    let mut inp = verify::inputs(0, 0);
    inp.gpr[1] = BUF;
    let m = verify::machine::run(&prog, &func, &Default::default(), &inp, 10_000);
    assert_eq!(m.exit, verify::Exit::Ret, "{name}: emulator stopped");
    let mut q = [0u64; 8];
    let mut undef_flags = 0u8;
    for (k, w) in q.iter_mut().enumerate() {
        for i in 0..8 {
            let (b, undef) = m.mem[&(BUF + 8 * k as u64 + i)];
            if undef {
                assert!(k >= 3, "{name}: register result {k} byte {i} undefined");
                undef_flags |= 1 << (k - 3);
            }
            *w |= (b as u64) << (8 * i);
        }
    }
    (pack(&q), undef_flags)
}

const VALUES: [u64; 16] = [0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff,
    0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, u64::MAX, 0x1234_5678_9abc_def1];

#[cfg(all(windows, target_arch = "x86_64"))]
fn oracle(name: &str, flags: u8, a: u64, c: u64, d: u64, cin: bool, body: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>) {
    let code = snippet(a, c, d, cin, body);
    let (n, (e, undef)) = (native(&code), emulated(&code, name));
    assert_eq!(undef & flags, 0, "{name}: the emulator leaves compared flags undefined ({undef:05b})");
    assert_eq!(n.0, e.0, "{name} a={a:#x} c={c:#x} d={d:#x} cf={cin}: registers (cpu, emulator)");
    assert_eq!(n.1 & flags, e.1 & flags, "{name} a={a:#x} c={c:#x} d={d:#x} cf={cin}: flags CF OF ZF SF PF (cpu {:05b}, emulator {:05b}) compared {flags:05b}", n.1, e.1);
}

macro_rules! ops2 {
    ($flags:expr, $cin:expr, $( $n:ident ),*) => {{
        let mut v: Vec<(&str, u8, bool, Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>)> = Vec::new();
        $(
            v.push((concat!(stringify!($n), " rax,rcx"), $flags, $cin, Box::new(|x| x.$n(rax, rcx))));
            v.push((concat!(stringify!($n), " eax,ecx"), $flags, $cin, Box::new(|x| x.$n(eax, ecx))));
            v.push((concat!(stringify!($n), " ax,cx"), $flags, $cin, Box::new(|x| x.$n(ax, cx))));
            v.push((concat!(stringify!($n), " al,cl"), $flags, $cin, Box::new(|x| x.$n(al, cl))));
            v.push((concat!(stringify!($n), " ah,cl"), $flags, $cin, Box::new(|x| x.$n(ah, cl))));
        )*
        v
    }};
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_integer_instructions() {
    let mut cases = ops2!(ALL, false, add, sub, cmp, and, or, xor, test);
    cases.extend(ops2!(ALL, true, adc, sbb, add, sub));
    for (n, f, cin, body) in &cases {
        for &a in &VALUES { for &c in &VALUES { oracle(n, *f, a, c, 0, *cin, body.as_ref()); } }
    }
    let unary: Vec<(&str, u8, Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>)> = vec![
        ("inc rax", ALL, Box::new(|x| x.inc(rax))), ("inc eax", ALL, Box::new(|x| x.inc(eax))), ("inc al", ALL, Box::new(|x| x.inc(al))),
        ("dec rax", ALL, Box::new(|x| x.dec(rax))), ("dec ax", ALL, Box::new(|x| x.dec(ax))), ("dec ah", ALL, Box::new(|x| x.dec(ah))),
        ("neg rax", ALL, Box::new(|x| x.neg(rax))), ("neg eax", ALL, Box::new(|x| x.neg(eax))), ("neg al", ALL, Box::new(|x| x.neg(al))),
        // no flag changed: only CF (from `bt`) is defined
        ("not eax", CF, Box::new(|x| x.not(eax))), ("bswap rax", CF, Box::new(|x| x.bswap(rax))), ("bswap eax", CF, Box::new(|x| x.bswap(eax))),
        ("cbw", CF, Box::new(|x| x.cbw())), ("cwde", CF, Box::new(|x| x.cwde())), ("cdqe", CF, Box::new(|x| x.cdqe())),
        ("cwd", CF, Box::new(|x| x.cwd())), ("cdq", CF, Box::new(|x| x.cdq())), ("cqo", CF, Box::new(|x| x.cqo())),
        ("movsx rcx,al", CF, Box::new(|x| x.movsx(rcx, al))), ("movsx ecx,ax", CF, Box::new(|x| x.movsx(ecx, ax))),
        ("movsxd rcx,eax", CF, Box::new(|x| x.movsxd(rcx, eax))), ("movzx ecx,ah", CF, Box::new(|x| x.movzx(ecx, ah))),
        ("lea ecx,[rax+rax*2+7]", CF, Box::new(|x| x.lea(ecx, rax + rax * 2 + 7))),
        ("xchg eax,ecx", CF, Box::new(|x| x.xchg(eax, ecx))),
    ];
    for (n, f, body) in &unary {
        for &a in &VALUES { for cin in [false, true] { oracle(n, *f, a, 0x55, 0, cin, body.as_ref()); } }
    }
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_shifts_and_rotates() {
    type B = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
    let shifts: Vec<(&str, B)> = vec![
        ("shl rax,cl", Box::new(|x| x.shl(rax, cl))), ("shl eax,cl", Box::new(|x| x.shl(eax, cl))), ("shl al,cl", Box::new(|x| x.shl(al, cl))),
        ("shr rax,cl", Box::new(|x| x.shr(rax, cl))), ("shr ax,cl", Box::new(|x| x.shr(ax, cl))), ("shr al,cl", Box::new(|x| x.shr(al, cl))),
        ("sar rax,cl", Box::new(|x| x.sar(rax, cl))), ("sar eax,cl", Box::new(|x| x.sar(eax, cl))), ("sar al,cl", Box::new(|x| x.sar(al, cl))),
    ];
    let rot: Vec<(&str, B)> = vec![
        ("rol rax,cl", Box::new(|x| x.rol(rax, cl))), ("rol eax,cl", Box::new(|x| x.rol(eax, cl))), ("rol al,cl", Box::new(|x| x.rol(al, cl))),
        ("ror rax,cl", Box::new(|x| x.ror(rax, cl))), ("ror ax,cl", Box::new(|x| x.ror(ax, cl))), ("ror al,cl", Box::new(|x| x.ror(al, cl))),
    ];
    for &a in &VALUES {
        for c in [0u64, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
            for cin in [false, true] {
                for (n, body) in &shifts {
                    let w: u64 = if n.contains("rax") { 64 } else if n.contains("eax") { 32 } else if n.contains("ax") { 16 } else { 8 };
                    let k = c & if w == 64 { 63 } else { 31 };
                    // a count of one defines OF; a count past an 8/16-bit width leaves CF undefined
                    // a zero count changes nothing (only CF, from `bt`, is defined)
                    let mut f = if k == 0 { CF } else { ALL };
                    if k > 1 { f &= !OF; }
                    // SDM: CF undefined for shl/shr when the count reaches the width
                    if k >= w && !n.starts_with("sar") { f &= !CF; }
                    oracle(n, f, a, c, 0, cin, body.as_ref());
                }
                for (n, body) in &rot {
                    let w: u64 = if n.contains("rax") { 64 } else if n.contains("eax") { 32 } else if n.contains("ax") { 16 } else { 8 };
                    let k = c & if w == 64 { 63 } else { 31 };
                    // rotates change CF (OF for a count of one) and leave the
                    // rest as `bt` made it: undefined
                    let f = if k == 1 { CF | OF } else { CF };
                    oracle(n, f, a, c, 0, cin, body.as_ref());
                }
            }
        }
    }
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_double_shifts_and_rotates_through_carry() {
    type B = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
    let double: Vec<(&str, B)> = vec![
        ("shld eax,edx,cl", Box::new(|x| x.shld(eax, edx, cl))), ("shrd eax,edx,cl", Box::new(|x| x.shrd(eax, edx, cl))),
        ("shld rax,rdx,cl", Box::new(|x| x.shld(rax, rdx, cl))), ("shrd rax,rdx,cl", Box::new(|x| x.shrd(rax, rdx, cl))),
        ("shrd eax,edx,5", Box::new(|x| x.shrd(eax, edx, 5u32))), ("shld eax,edx,31", Box::new(|x| x.shld(eax, edx, 31u32))),
    ];
    let carry: Vec<(&str, B)> = vec![
        ("rcl eax,1", Box::new(|x| x.rcl(eax, 1u32))), ("rcr eax,1", Box::new(|x| x.rcr(eax, 1u32))),
        ("rcr rax,1", Box::new(|x| x.rcr(rax, 1u32))), ("rcl al,1", Box::new(|x| x.rcl(al, 1u32))),
        ("rcl eax,cl", Box::new(|x| x.rcl(eax, cl))), ("rcr ax,cl", Box::new(|x| x.rcr(ax, cl))),
    ];
    for &a in &VALUES {
        for &d in &[0u64, 1, 0x8000_0000, u64::MAX, 0x1234_5678_9abc_def1] {
            for c in [0u64, 1, 2, 7, 8, 31, 32, 33, 63] {
                for cin in [false, true] {
                    for (n, body) in &double {
                        let k = if n.ends_with("cl") { c & if n.contains("rax") { 63 } else { 31 } } else if n.ends_with(",5") { 5 } else { 31 };
                        // CF, ZF, SF, PF of a non-zero count (OF only for one: not
                        // modelled); a zero count changes nothing (CF from `bt`)
                        oracle(n, if k == 0 { CF } else { CF | ZF | SF | PF }, a, c, d, cin, body.as_ref());
                    }
                    for (n, body) in &carry {
                        // CF in and out (OF is defined for a count of one only)
                        oracle(n, CF, a, c, d, cin, body.as_ref());
                    }
                }
            }
        }
    }
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_x87() {
    type B = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
    // st0 = a, st1 = c (doubles in rax, rcx); the result back in rax, the
    // register stack left empty (`lea` restores rsp: the flags stay the x87's)
    let two = |op: B| -> B { Box::new(move |x| {
        x.push(rcx)?; x.push(rax)?;
        x.fld(qword_ptr(rsp + 8))?; x.fld(qword_ptr(rsp))?;
        op(x)?;
        x.fstp(qword_ptr(rsp))?; x.mov(rax, qword_ptr(rsp))?; x.lea(rsp, qword_ptr(rsp + 16))?;
        Ok(())
    }) };
    let one = |op: B| -> B { Box::new(move |x| {
        x.push(rax)?; x.fld(qword_ptr(rsp))?;
        op(x)?;
        x.fstp(qword_ptr(rsp))?; x.mov(rax, qword_ptr(rsp))?; x.lea(rsp, qword_ptr(rsp + 8))?;
        Ok(())
    }) };
    let cases: Vec<(&str, u8, B)> = vec![
        ("faddp", CF, two(Box::new(|x| x.faddp(st1, st0)))), ("fsubp", CF, two(Box::new(|x| x.fsubp(st1, st0)))),
        ("fsubrp", CF, two(Box::new(|x| x.fsubrp(st1, st0)))), ("fmulp", CF, two(Box::new(|x| x.fmulp(st1, st0)))),
        ("fdivp", CF, two(Box::new(|x| x.fdivp(st1, st0)))), ("fdivrp", CF, two(Box::new(|x| x.fdivrp(st1, st0)))),
        ("fsub st0,st1", CF, two(Box::new(|x| { x.fsub_2(st0, st1)?; x.fstp(st1) }))),
        ("fxch", CF, two(Box::new(|x| { x.fxch(st0, st1)?; x.fstp(st1) }))),
        ("fcomip", ZF | PF | CF | OF | SF, two(Box::new(|x| { x.fcomip(st0, st1) }))),
        ("fchs", CF, one(Box::new(|x| x.fchs()))), ("fabs", CF, one(Box::new(|x| x.fabs()))),
        ("fsqrt", CF, one(Box::new(|x| x.fsqrt()))), ("frndint", CF, one(Box::new(|x| x.frndint()))),
        ("fld st0 faddp", CF, one(Box::new(|x| { x.fld(st0)?; x.faddp(st1, st0) }))),
        // C3 C2 C0 through fnstsw (the exception flags in al aside)
        ("fcompp fnstsw", CF, Box::new(|x| {
            x.push(rcx)?; x.push(rax)?; x.fld(qword_ptr(rsp + 8))?; x.fld(qword_ptr(rsp))?;
            x.fcompp()?; x.fnstsw(ax)?; x.movzx(eax, ah)?; x.and(eax, 0x45)?; x.lea(rsp, qword_ptr(rsp + 16))?; Ok(())
        })),
        ("fistp", CF, Box::new(|x| {
            x.push(rax)?; x.fld(qword_ptr(rsp))?; x.fistp(dword_ptr(rsp))?; x.mov(eax, dword_ptr(rsp))?; x.lea(rsp, qword_ptr(rsp + 8))?; Ok(())
        })),
        ("fld m32", CF, Box::new(|x| {
            x.push(rax)?; x.fld(dword_ptr(rsp))?; x.fstp(qword_ptr(rsp))?; x.mov(rax, qword_ptr(rsp))?; x.lea(rsp, qword_ptr(rsp + 8))?; Ok(())
        })),
        ("fild m32 fiadd", CF, Box::new(|x| {
            x.push(rax)?; x.fild(dword_ptr(rsp))?; x.fiadd(dword_ptr(rsp + 4))?; x.fstp(qword_ptr(rsp))?; x.mov(rax, qword_ptr(rsp))?; x.lea(rsp, qword_ptr(rsp + 8))?; Ok(())
        })),
    ];
    let vals: Vec<u64> = [0.0, -0.0, 1.5, -2.25, 2.5, 3.0, 1e10, 1e-300, f64::NAN, f64::INFINITY, -7.75, 3.5e9]
        .iter().map(|f: &f64| f.to_bits()).chain([0x4049_0fdb_0000_0003u64, 0x0000_0007_c0a0_0000]).collect();
    for &a in &vals {
        for &c in &vals {
            for (n, f, body) in &cases { oracle(n, *f, a, c, 0, false, body.as_ref()); }
        }
    }
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_multiply_divide_and_bits() {
    type B = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
    let mul: Vec<(&str, B)> = vec![
        ("imul rax,rcx", Box::new(|x| x.imul_2(rax, rcx))), ("imul eax,ecx", Box::new(|x| x.imul_2(eax, ecx))), ("imul ax,cx", Box::new(|x| x.imul_2(ax, cx))),
        ("imul eax,ecx,-7", Box::new(|x| x.imul_3(eax, ecx, -7))), ("imul rcx", Box::new(|x| x.imul(rcx))), ("imul ecx", Box::new(|x| x.imul(ecx))), ("imul cl", Box::new(|x| x.imul(cl))),
        ("mul rcx", Box::new(|x| x.mul(rcx))), ("mul ecx", Box::new(|x| x.mul(ecx))), ("mul cx", Box::new(|x| x.mul(cx))), ("mul cl", Box::new(|x| x.mul(cl))),
    ];
    for &a in &VALUES { for &c in &VALUES { for (n, body) in &mul { oracle(n, CF | OF, a, c, 0x77, false, body.as_ref()); } } }
    // division: only operands that do not fault
    let div: Vec<(&str, u32, bool, B)> = vec![
        ("div rcx", 64, false, Box::new(|x| x.div(rcx))), ("div ecx", 32, false, Box::new(|x| x.div(ecx))), ("div cx", 16, false, Box::new(|x| x.div(cx))), ("div cl", 8, false, Box::new(|x| x.div(cl))),
        ("idiv rcx", 64, true, Box::new(|x| x.idiv(rcx))), ("idiv ecx", 32, true, Box::new(|x| x.idiv(ecx))), ("idiv cx", 16, true, Box::new(|x| x.idiv(cx))), ("idiv cl", 8, true, Box::new(|x| x.idiv(cl))),
    ];
    let m = |v: u64, bits: u32| if bits == 64 { v } else { v & ((1u64 << bits) - 1) };
    let s = |v: u64, bits: u32| (((m(v, bits) as u128) << (128 - bits)) as i128) >> (128 - bits);
    for &a in &VALUES {
        for &c in &VALUES {
            for d in [0u64, 1, u64::MAX, 0x8000_0000] {
                for (n, bits, signed, body) in &div {
                    let bits = *bits;
                    if m(c, bits) == 0 { continue; }
                    let ok = if bits == 8 {
                        let n16 = m(a, 16);
                        if *signed { let q = s(n16, 16) / s(c, 8); (-128..=127).contains(&q) } else { n16 as u128 / m(c, 8) as u128 <= 0xff }
                    } else {
                        let num = ((m(d, bits) as u128) << bits) | m(a, bits) as u128;
                        if *signed {
                            let num = ((num << (128 - 2 * bits)) as i128) >> (128 - 2 * bits);
                            let lim = 1i128 << (bits - 1);
                            num != i128::MIN && { let q = num / s(c, bits); q >= -lim && q < lim }
                        } else { num / (m(c, bits) as u128) < (1u128 << bits) }
                    };
                    if ok { oracle(n, 0, a, c, d, false, body.as_ref()); }
                }
            }
        }
    }
    let bits: Vec<(&str, u8, B)> = vec![
        ("bt rax,13", CF, Box::new(|x| x.bt(rax, 13))), ("bts eax,ecx", CF, Box::new(|x| x.bts(eax, ecx))), ("btr rax,rcx", CF, Box::new(|x| x.btr(rax, rcx))),
        ("btc ax,cx", CF, Box::new(|x| x.btc(ax, cx))), ("xadd eax,ecx", ALL, Box::new(|x| x.xadd(eax, ecx))), ("xadd al,cl", ALL, Box::new(|x| x.xadd(al, cl))),
        ("cmpxchg ecx,edx", ALL, Box::new(|x| x.cmpxchg(ecx, edx))), ("cmpxchg rcx,rdx", ALL, Box::new(|x| x.cmpxchg(rcx, rdx))),
        ("cmovl rax,rcx", ALL, Box::new(|x| { x.cmp(rax, rcx)?; x.cmovl(rax, rcx) })), ("cmovb eax,ecx", ALL, Box::new(|x| { x.cmp(eax, ecx)?; x.cmovb(eax, ecx) })),
        ("setg cl", ALL, Box::new(|x| { x.cmp(eax, ecx)?; x.setg(cl) })), ("setbe dl", ALL, Box::new(|x| { x.cmp(al, cl)?; x.setbe(dl) })),
    ];
    for &a in &VALUES { for &c in &VALUES { for (n, f, body) in &bits { oracle(n, *f, a, c, a, false, body.as_ref()); } } }
    let scan: Vec<(&str, B)> = vec![("bsf rcx,rax", Box::new(|x| x.bsf(rcx, rax))), ("bsr ecx,eax", Box::new(|x| x.bsr(ecx, eax))), ("bsr cx,ax", Box::new(|x| x.bsr(cx, ax)))];
    // a zero source leaves the destination undefined on some processors: not compared
    for &a in VALUES.iter().filter(|v| **v & 0xffff != 0) { for (n, body) in &scan { oracle(n, ZF, a, 0x99, 0, false, body.as_ref()); } }
}

/// Vector snippet: xmm0 = (a, b), xmm1 = (c, d), eax = 0; run `body`;
/// store xmm0 then rax at [rcx].
fn vsnippet(a: u64, b: u64, c: u64, d: u64, body: &dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    assemble(|x| {
        x.mov(r9, rcx)?;
        x.mov(rax, a)?; x.movq(xmm0, rax)?; x.mov(rax, b)?; x.movq(xmm2, rax)?; x.punpcklqdq(xmm0, xmm2)?;
        x.mov(rax, c)?; x.movq(xmm1, rax)?; x.mov(rax, d)?; x.movq(xmm2, rax)?; x.punpcklqdq(xmm1, xmm2)?;
        x.xor(eax, eax)?;
        x.sub(rsp, 16)?;
        body(x)?;
        x.add(rsp, 16)?;
        x.movups(xmmword_ptr(r9), xmm0)?; x.mov(qword_ptr(r9 + 16), rax)?;
        x.ret()
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn native_raw(code: &[u8]) -> [u64; 8] {
    use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE};
    let mut out = [0u64; 8];
    unsafe {
        let p = VirtualAlloc(std::ptr::null(), code.len(), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) as *mut u8;
        assert!(!p.is_null());
        std::ptr::copy_nonoverlapping(code.as_ptr(), p, code.len());
        let f: extern "win64" fn(*mut u64) = std::mem::transmute(p);
        f(out.as_mut_ptr());
        VirtualFree(p as _, 0, MEM_RELEASE);
    }
    out
}

fn emulated_words(code: &[u8], n: usize, name: &str) -> Vec<u64> {
    let img = image(code, true);
    let prog = Program::new(&img, Analysis::run(&img), BTreeMap::new());
    let func = prog.gather(BASE).unwrap();
    let mut inp = verify::inputs(0, 0);
    inp.gpr[1] = BUF;
    let m = verify::machine::run(&prog, &func, &Default::default(), &inp, 10_000);
    assert_eq!(m.exit, verify::Exit::Ret, "{name}: emulator stopped");
    (0..n).map(|k| (0..8).fold(0u64, |acc, i| {
        let (b, undef) = m.mem[&(BUF + 8 * k as u64 + i)];
        assert!(!undef, "{name}: word {k} byte {i} undefined");
        acc | (b as u64) << (8 * i)
    })).collect()
}

#[test]
#[cfg(all(windows, target_arch = "x86_64"))]
fn emulator_matches_the_cpu_on_vector_lanes() {
    type B = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
    let mut cases: Vec<(String, B)> = vec![
        ("punpcklqdq".into(), Box::new(|x| x.punpcklqdq(xmm0, xmm1))), ("punpckhqdq".into(), Box::new(|x| x.punpckhqdq(xmm0, xmm1))),
        ("punpckldq".into(), Box::new(|x| x.punpckldq(xmm0, xmm1))), ("punpckhdq".into(), Box::new(|x| x.punpckhdq(xmm0, xmm1))),
        ("unpcklps".into(), Box::new(|x| x.unpcklps(xmm0, xmm1))), ("unpckhpd".into(), Box::new(|x| x.unpckhpd(xmm0, xmm1))),
        ("movhlps".into(), Box::new(|x| x.movhlps(xmm0, xmm1))), ("movlhps".into(), Box::new(|x| x.movlhps(xmm0, xmm1))),
        ("pshuflw".into(), Box::new(|x| x.pshuflw(xmm0, xmm1, 0x1b))), ("pshufhw".into(), Box::new(|x| x.pshufhw(xmm0, xmm1, 0x9c))),
        ("shufpd".into(), Box::new(|x| x.shufpd(xmm0, xmm1, 1))),
        ("psrldq".into(), Box::new(|x| x.psrldq(xmm0, 3))), ("pslldq".into(), Box::new(|x| x.pslldq(xmm0, 5))),
        ("psrlq".into(), Box::new(|x| x.psrlq(xmm0, 7))), ("psllq".into(), Box::new(|x| x.psllq(xmm0, 63))),
        ("psrad".into(), Box::new(|x| x.psrad(xmm0, 5))), ("psraw".into(), Box::new(|x| x.psraw(xmm0, 17))),
        ("psrld xmm".into(), Box::new(|x| x.psrld(xmm0, xmm1))),
        ("paddq".into(), Box::new(|x| x.paddq(xmm0, xmm1))), ("psubq".into(), Box::new(|x| x.psubq(xmm0, xmm1))),
        ("paddd".into(), Box::new(|x| x.paddd(xmm0, xmm1))), ("psubd".into(), Box::new(|x| x.psubd(xmm0, xmm1))),
        ("pcmpeqd".into(), Box::new(|x| x.pcmpeqd(xmm0, xmm1))), ("pcmpeqb".into(), Box::new(|x| x.pcmpeqb(xmm0, xmm1))),
        ("pandn".into(), Box::new(|x| x.pandn(xmm0, xmm1))),
        ("movmskpd".into(), Box::new(|x| x.movmskpd(eax, xmm0))), ("movmskps".into(), Box::new(|x| x.movmskps(eax, xmm1))),
        ("pmovmskb".into(), Box::new(|x| x.pmovmskb(eax, xmm0))),
        ("movhps load".into(), Box::new(|x| { x.movq(qword_ptr(rsp), xmm1)?; x.movhps(xmm0, qword_ptr(rsp)) })),
        ("movhps store".into(), Box::new(|x| { x.movhps(qword_ptr(rsp), xmm1)?; x.mov(rax, qword_ptr(rsp)) })),
    ];
    for i in [0u32, 0x1b, 0x4e, 0xe4, 0xff] {
        cases.push((format!("pshufd {i:#x}"), Box::new(move |x| x.pshufd(xmm0, xmm1, i))));
        cases.push((format!("shufps {i:#x}"), Box::new(move |x| x.shufps(xmm0, xmm1, i))));
    }
    for p in 0..8u32 {
        cases.push((format!("cmpsd {p}"), Box::new(move |x| x.cmpsd_3(xmm0, xmm1, p))));
        cases.push((format!("cmpss {p}"), Box::new(move |x| x.cmpss(xmm0, xmm1, p))));
    }
    // doubles, NaNs, equal halves and the integer edge values
    let mut vals: Vec<u64> = vec![1.5f64.to_bits(), (-2.0f64).to_bits(), f64::NAN.to_bits(), 0x3fc0_0000_3fc0_0000, 0x7fc0_0000_0000_0001];
    vals.extend_from_slice(&VALUES);
    for &a in &vals {
        for &c in &vals {
            let (b, d) = (a.rotate_left(17) ^ c, c.rotate_left(29) ^ a);
            for (name, body) in &cases {
                let code = vsnippet(a, b, c, d, body.as_ref());
                let n = native_raw(&code);
                let e = emulated_words(&code, 3, name);
                assert_eq!(&n[..3], &e[..], "{name} a={a:#x} b={b:#x} c={c:#x} d={d:#x}: xmm0 lo, hi, rax (cpu, emulator)");
            }
        }
    }
}

// ---- the check on decompiled fixtures

fn program(code: &[u8], pe: bool) -> (Image, Analysis) {
    let img = image(code, pe);
    let an = Analysis::run(&img);
    (img, an)
}

fn verdict_of(code: &[u8], pe: bool, edit: &mut dyn FnMut(&mut tapetum::dec::structure::Structured)) -> verify::Verdict {
    let (img, an) = program(code, pe);
    let prog = Program::new(&img, an, BTreeMap::new());
    verify::check_with(&prog, BASE, &verify::Options::default(), edit).unwrap().verdict
}

/// Fixtures: System V functions with arithmetic, branches, a loop, memory,
/// calls (the callee at BASE + 0x80 is a stub).
fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("abs", assemble(|a| { a.mov(eax, edi)?; a.neg(eax)?; a.cmovl(eax, edi)?; a.ret() })),
        ("max3", assemble(|a| {
            let mut l1 = a.create_label(); let mut l2 = a.create_label();
            a.mov(eax, edi)?; a.cmp(eax, esi)?; a.jge(l1)?; a.mov(eax, esi)?; a.set_label(&mut l1)?;
            a.cmp(eax, edx)?; a.jge(l2)?; a.mov(eax, edx)?; a.set_label(&mut l2)?; a.ret()
        })),
        ("sum", assemble(|a| {
            // int sum(int *p, int n) { int s = 0; for (i = 0; i < n; i++) s += p[i]; return s; }
            let mut top = a.create_label(); let mut done = a.create_label();
            a.xor(eax, eax)?; a.test(esi, esi)?; a.jle(done)?; a.xor(ecx, ecx)?;
            a.set_label(&mut top)?; a.add(eax, dword_ptr(rdi + rcx * 4))?; a.inc(rcx)?; a.cmp(ecx, esi)?; a.jl(top)?;
            a.set_label(&mut done)?; a.ret()
        })),
        ("store", assemble(|a| { a.mov(dword_ptr(rdi + 8), esi)?; a.lea(eax, rsi + rsi * 2 + 1)?; a.mov(byte_ptr(rdi), al)?; a.ret() })),
        ("divmod", assemble(|a| { a.mov(eax, edi)?; a.cdq()?; a.idiv(esi)?; a.add(eax, edx)?; a.ret() })),
        ("call", assemble(|a| {
            let mut f = a.create_label();
            a.push(rbx)?; a.mov(ebx, edi)?; a.lea(edi, rdi + 5)?; a.call(f)?; a.add(eax, ebx)?; a.pop(rbx)?; a.ret()?;
            a.set_label(&mut f)?; a.lea(eax, rdi * 2)?; a.ret()
        })),
        ("shift", assemble(|a| { a.mov(eax, edi)?; a.mov(ecx, esi)?; a.shr(eax, cl)?; a.xor(eax, 0x55)?; a.ret() })),
    ]
}

#[test]
fn the_check_accepts_correct_decompilations() {
    for (name, code) in fixtures() {
        let v = verdict_of(&code, false, &mut |_| {});
        assert_eq!(v, verify::Verdict::Agree, "{name}");
    }
}

/// Visit every expression and sub-expression of the decompiled result
/// (pre-order) until `f` returns true.
fn exprs(st: &mut tapetum::dec::structure::Structured, f: &mut dyn FnMut(&mut il::Expr) -> bool) -> bool {
    fn deep(e: &mut il::Expr, f: &mut dyn FnMut(&mut il::Expr) -> bool) -> bool {
        f(e) || e.children_mut().into_iter().any(|c| deep(c, f))
    }
    let f = &mut |e: &mut il::Expr| deep(e, f);
    for b in &mut st.func.blocks {
        for s in &mut b.stmts { for e in s.exprs_mut() { if f(e) { return true; } } }
        for e in b.term.exprs_mut() { if f(e) { return true; } }
    }
    fn ast(list: &mut [Ast], f: &mut dyn FnMut(&mut il::Expr) -> bool) -> bool {
        for a in list {
            let hit = match a {
                Ast::If(c, x, y) => f(c) || ast(x, f) || ast(y, f),
                Ast::While(c, b) => c.as_mut().is_some_and(|c| f(c)) || ast(b, f),
                Ast::DoWhile(b, c) => ast(b, f) || f(c),
                Ast::For(_, c, _, b) | Ast::ForNext(_, c, _, b) => f(c) || ast(b, f),
                Ast::Switch(e, cases) => f(e) || cases.iter_mut().any(|c| ast(&mut c.1, f)),
                Ast::Return(Some(e)) => f(e),
                _ => false,
            };
            if hit { return true; }
        }
        false
    }
    ast(&mut st.ast, f)
}

#[test]
fn the_check_catches_injected_faults() {
    use il::{BinOp, Cc, Expr};
    // each mutation changes one matching expression of the result
    let mutations: Vec<(&str, Box<dyn Fn(&mut Expr) -> bool>)> = vec![
        ("add -> sub", Box::new(|e| if let Expr::Bin(op @ BinOp::Add, ..) = e { *op = BinOp::Sub; true } else { false })),
        ("constant + 1", Box::new(|e| if let Expr::Const(v, w) = e { if *v != 0 && *w <= 8 { *v = v.wrapping_add(1) & il::mask(*w); return true; } false } else { false })),
        ("signed < -> unsigned <", Box::new(|e| if let Expr::Cmp(cc, ..) = e { let n = match cc { Cc::Slt => Cc::Ult, Cc::Sge => Cc::Uge, Cc::Sgt => Cc::Ugt, Cc::Sle => Cc::Ule, _ => return false }; *cc = n; true } else { false })),
        ("condition negated", Box::new(|e| if let Expr::Cmp(cc, ..) = e { *cc = cc.negate(); true } else { false })),
        ("shift right -> left", Box::new(|e| if let Expr::Bin(op @ BinOp::Shr, ..) = e { *op = BinOp::Shl; true } else { false })),
        ("signed division -> unsigned", Box::new(|e| if let Expr::Bin(op @ (BinOp::SDiv | BinOp::SRem), ..) = e { *op = if *op == BinOp::SDiv { BinOp::UDiv } else { BinOp::URem }; true } else { false })),
        ("narrower load", Box::new(|e| if let Expr::Load(_, w) = e { if *w > 1 { *w /= 2; return true; } false } else { false })),
    ];
    // mutants that change nothing: `i < n` read unsigned where the guard
    // `n > 0` and `i >= 0` hold (the graph's test and the C's), and the
    // constant target of a direct call (the C names the callee, kept apart)
    let equivalent = [("sum", "signed < -> unsigned <", 1), ("sum", "signed < -> unsigned <", 3), ("call", "constant + 1", 0)];
    let mut missed = Vec::new();
    let mut caught = 0;
    let mut applied = 0;
    for (fname, code) in fixtures() {
        for (mname, m) in &mutations {
            // the k-th place the mutation applies to, for every k
            for k in 0.. {
                let mut hit = false;
                let v = verdict_of(&code, false, &mut |st| {
                    let mut seen = 0;
                    hit = exprs(st, &mut |e| {
                        if !m(&mut e.clone()) { return false; }
                        if seen == k { m(e); return true; }
                        seen += 1;
                        false
                    });
                });
                if !hit { break; }
                applied += 1;
                match v {
                    verify::Verdict::Wrong { .. } | verify::Verdict::Undefined { .. } => caught += 1,
                    v => if !equivalent.contains(&(fname, *mname, k)) { missed.push(format!("{fname} / {mname} #{k}: {v:?}")) },
                }
            }
        }
    }
    println!("{caught}/{applied} injected faults caught");
    assert!(applied >= 40, "only {applied} mutations applied");
    assert!(missed.is_empty(), "faults not caught: {missed:#?}");
    assert_eq!(caught + equivalent.len(), applied);
}

#[test]
fn the_check_catches_a_dropped_store_and_a_dropped_call() {
    let code = &fixtures().into_iter().find(|f| f.0 == "store").unwrap().1;
    let v = verdict_of(code, false, &mut |st| { for b in &mut st.func.blocks { if let Some(i) = b.stmts.iter().position(|s| matches!(s, il::Stmt::Store(..))) { b.stmts.remove(i); return; } } });
    assert!(matches!(v, verify::Verdict::Wrong { .. }), "{v:?}");
    let code = &fixtures().into_iter().find(|f| f.0 == "call").unwrap().1;
    let v = verdict_of(code, false, &mut |st| { for b in &mut st.func.blocks { if let Some(i) = b.stmts.iter().position(|s| matches!(s, il::Stmt::Call(..))) { b.stmts.remove(i); return; } } });
    assert!(matches!(v, verify::Verdict::Wrong { .. } | verify::Verdict::Undefined { .. }), "{v:?}");
}
