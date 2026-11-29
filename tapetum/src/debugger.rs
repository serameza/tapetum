//! Local Windows debugger: `CreateProcessW` with `DEBUG_PROCESS`, software
//! breakpoints (`int3`), and a register/stack dump on each hit.
//!
//! A WOW64 (32-bit) debuggee is read with `Wow64GetThreadContext`. That is the
//! check that tells a 32-bit process on 64-bit Windows apart.
//! The AMD64 `CONTEXT` describes the emulator thunk, not `eip`/`eax`.
//!
//! The first breakpoint delivered by the loader is continued. Any other
//! exception is passed back with `DBG_EXCEPTION_NOT_HANDLED`. The debuggee
//! is terminated when every requested breakpoint has been hit once.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, FALSE, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, DebugSetProcessKillOnExit,
    FlushInstructionCache, GetThreadContext, ReadProcessMemory, SetThreadContext, WaitForDebugEvent,
    WriteProcessMemory, Wow64GetThreadContext, Wow64SetThreadContext, CONTEXT,
    CONTEXT_DEBUG_REGISTERS_AMD64, CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
    LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, RIP_EVENT, UNLOAD_DLL_DEBUG_EVENT,
    WOW64_CONTEXT, WOW64_CONTEXT_DEBUG_REGISTERS, WOW64_CONTEXT_FULL,
};
use windows_sys::Win32::System::Memory::{VirtualProtectEx, PAGE_EXECUTE_READWRITE};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, IsWow64Process, OpenThread, TerminateProcess, CREATE_NEW_CONSOLE,
    DEBUG_ONLY_THIS_PROCESS, DEBUG_PROCESS, PROCESS_INFORMATION, STARTUPINFOW, THREAD_ALL_ACCESS,
};

/// `CONTEXT_FULL` on AMD64 (control + integer + segments).
const CONTEXT_FULL: u32 = 0x10000B;
/// Breakpoint and single-step reported for a 32-bit image under a 64-bit debugger.
/// `ExceptionCode` is `NTSTATUS` (`i32`) in windows-sys.
const WX86_BREAKPOINT: i32 = 0x4000_001F;
const WX86_SINGLE_STEP: i32 = 0x4000_001E;
const WAIT_SLICE_MS: u32 = 200;
/// `WaitForDebugEvent` reports a slice timeout as `WAIT_TIMEOUT` (258) or, on
/// this host, `ERROR_SEM_TIMEOUT` (121). Both mean "call again".
const WAIT_TIMEOUT: u32 = 258;
const SEM_TIMEOUT: u32 = 121;
const BUDGET: Duration = Duration::from_secs(20);

#[repr(C, align(16))]
struct AlignedContext {
    ctx: CONTEXT,
}

#[repr(C, align(16))]
struct AlignedWow {
    ctx: WOW64_CONTEXT,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    X64,
    X86,
}

struct Bp {
    user_va: u64,
    original: u8,
    hit: bool,
}

/// Extra controls on the software-breakpoint loop.
///
/// Hardware slots are `Dr0`–`Dr3`, one-shot. `pid` attaches and detaches
/// instead of terminating. `hold` leaves a spawned process running after the
/// last hit. An empty software list is accepted when `hw` is not empty.
#[derive(Clone, Debug, Default)]
pub struct DebugOpt {
    pub hold: bool,
    pub pid: Option<u32>,
    pub hw: Vec<u64>,
    pub mem: Vec<(u64, u32)>,
}

struct HwBp {
    user: u64,
    runtime: u64,
    hit: bool,
}

/// Run `path` under a local debugger.
///
/// `breakpoints` are virtual addresses in the preferred image (the VAs
/// `tapetum` prints). If the loader rebases the image they are slid by
/// `actual_base - preferred_base`. Returns how many distinct breakpoints fired.
pub fn debug_process(
    path: &str,
    preferred_base: u64,
    image_len: u64,
    extra_args: &str,
    breakpoints: &[u64],
    log: &mut dyn FnMut(&str),
    opt: &DebugOpt,
) -> Result<usize, String> {
    if breakpoints.is_empty() && opt.hw.is_empty() {
        return Err("at least one --bp or --hwbp is required".into());
    }
    if opt.hw.len() > 4 {
        return Err("at most 4 hardware breakpoints (Dr0-Dr3)".into());
    }
    let attached = opt.pid.is_some();
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    if let Some(pid) = opt.pid {
        if unsafe { DebugActiveProcess(pid) } == 0 {
            return Err(format!("DebugActiveProcess({pid}) failed ({})", last_error()));
        }
        pi.dwProcessId = pid;
        unsafe { DebugSetProcessKillOnExit(0) };
        log(&format!("attached to pid {pid}"));
    } else {
        let app = wide(path);
        let mut cmdline_buf = if extra_args.is_empty() {
            Vec::new()
        } else {
            wide(&format!("\"{path}\" {extra_args}"))
        };
        let cmdline_ptr = if cmdline_buf.is_empty() {
            std::ptr::null_mut()
        } else {
            cmdline_buf.as_mut_ptr()
        };
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let flags = DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE;
        let ok = unsafe {
            CreateProcessW(
                app.as_ptr(),
                cmdline_ptr,
                std::ptr::null(),
                std::ptr::null(),
                FALSE,
                flags,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(format!("CreateProcessW failed ({})", last_error()));
        }
        unsafe { DebugSetProcessKillOnExit(1) };
        log(&format!("debugging {path}"));
    }
    log(&format!("preferred base {preferred_base:#x}"));
    let mut guard = KillOnDrop { pi, attached };
    let mut proc = pi.hProcess;

    let mut planted: BTreeMap<u64, Bp> = BTreeMap::new();
    let mut hw: Vec<HwBp> = Vec::new();
    let mut mem: Vec<(u64, u64, u32)> = Vec::new();
    let mut width = Width::X64;
    let mut rearm: Option<u64> = None;
    let mut hits = 0usize;
    let deadline = Instant::now() + BUDGET;
    let mut events = 0u32;

    loop {
        if Instant::now() >= deadline {
            eprintln!("debug: timed out after {}s ({hits} hit(s))", BUDGET.as_secs());
            break;
        }
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        let waited = unsafe { WaitForDebugEvent(&mut ev, WAIT_SLICE_MS) };
        if waited == 0 {
            let err = last_error();
            if err == WAIT_TIMEOUT || err == SEM_TIMEOUT {
                continue;
            }
            return Err(format!("WaitForDebugEvent failed ({err})"));
        }
        events += 1;
        if events > 200_000 {
            eprintln!("debug: event limit reached");
            break;
        }

        let mut cont = DBG_CONTINUE;
        let mut stop = false;
        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = unsafe { ev.u.CreateProcessInfo };
                let base = info.lpBaseOfImage as u64;
                if proc.is_null() {
                    proc = info.hProcess;
                    guard.pi.hProcess = info.hProcess;
                    guard.pi.hThread = info.hThread;
                    guard.pi.dwProcessId = ev.dwProcessId;
                    guard.pi.dwThreadId = ev.dwThreadId;
                }
                width = if is_wow64(proc) { Width::X86 } else { Width::X64 };
                log(&format!("loaded at {base:#x}"));
                log(&format!(
                    "machine {}",
                    match width {
                        Width::X86 => "x86 (wow64)",
                        Width::X64 => "x64",
                    }
                ));
                plant(
                    proc,
                    preferred_base,
                    image_len,
                    base,
                    breakpoints,
                    &mut planted,
                    log,
                )?;
                for (i, &user) in opt.hw.iter().take(4).enumerate() {
                    let runtime = slide(user, preferred_base, image_len, base);
                    log(&format!("hw breakpoint planted at {runtime:#x} (va {user:#x}, dr{i})"));
                    hw.push(HwBp { user, runtime, hit: false });
                }
                for &(user, len) in &opt.mem {
                    mem.push((user, slide(user, preferred_base, image_len, base), len.min(64)));
                }
                if !hw.is_empty() {
                    apply_drs(info.hThread, width, &hw);
                }
                close_handle(info.hFile);
            }
            CREATE_THREAD_DEBUG_EVENT => {
                if !hw.is_empty() {
                    let info = unsafe { ev.u.CreateThread };
                    apply_drs(info.hThread, width, &hw);
                }
            }
            EXIT_THREAD_DEBUG_EVENT => {}
            EXIT_PROCESS_DEBUG_EVENT => {
                let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                if hits == 0 {
                    for (addr, bp) in &planted {
                        if let Some(b) = read_byte(proc, *addr) {
                            log(&format!(
                                "unhit breakpoint at {addr:#x} now {b:02x} (original {:02x})",
                                bp.original
                            ));
                        }
                    }
                }
                let _ = unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE)
                };
                log(&format!(
                    "process exited code={exit_code:#x} ({hits} breakpoint hit(s))"
                ));
                return Ok(hits);
            }
            LOAD_DLL_DEBUG_EVENT => {
                let info = unsafe { ev.u.LoadDll };
                let base = info.lpBaseOfDll as u64;
                let named = if info.lpImageName.is_null() {
                    None
                } else {
                    dll_name(proc, info.lpImageName as u64, info.fUnicode != 0, width)
                };
                match named {
                    Some(name) => log(&format!("dll {base:#x} {name}")),
                    None => log(&format!("dll {base:#x}")),
                }
                close_handle(info.hFile);
            }
            UNLOAD_DLL_DEBUG_EVENT => {}
            OUTPUT_DEBUG_STRING_EVENT | RIP_EVENT => {}
            EXCEPTION_DEBUG_EVENT => {
                let ex = unsafe { ev.u.Exception };
                let code = ex.ExceptionRecord.ExceptionCode;
                let addr = ex.ExceptionRecord.ExceptionAddress as u64;
                let step = code == EXCEPTION_SINGLE_STEP || code == WX86_SINGLE_STEP;
                let breakpoint = code == EXCEPTION_BREAKPOINT || code == WX86_BREAKPOINT;
                if step {
                    if let Some(idx) = hw_slot(ev.dwThreadId, width, &hw) {
                        let user = hw[idx].user;
                        let runtime = hw[idx].runtime;
                        dump_hit(proc, ev.dwThreadId, user, runtime, width, log);
                        probe_mem(proc, &mem, log);
                        if !hw[idx].hit {
                            hw[idx].hit = true;
                            hits += 1;
                        }
                        apply_drs_tid(ev.dwThreadId, width, &hw);
                        if all_hit(&planted, &hw) {
                            stop = finish_hits(
                                opt.hold, guard.attached, proc, &planted, None,
                                ev.dwThreadId, width, hits, log,
                            );
                        }
                    } else if let Some(bp) = rearm.take() {
                        let _ = write_byte(proc, bp, 0xcc);
                        clear_trap(ev.dwThreadId, width);
                    } else {
                        clear_trap(ev.dwThreadId, width);
                    }
                } else if breakpoint {
                    // The loader breakpoint arrives after the image is mapped.
                    // A WOW64 target can replace the pages created at
                    // CREATE_PROCESS, which drops a breakpoint written too early.
                    if rearm.is_none() {
                        for (bp_at, slot) in &planted {
                            if !slot.hit {
                                let _ = write_byte(proc, *bp_at, 0xcc);
                            }
                        }
                    }
                    if let Some(bp_va) = match_bp(addr, &planted) {
                        let user = planted.get(&bp_va).map(|b| b.user_va).unwrap_or(bp_va);
                        dump_hit(proc, ev.dwThreadId, user, bp_va, width, log);
                        probe_mem(proc, &mem, log);
                        if let Some(slot) = planted.get_mut(&bp_va) {
                            if !slot.hit {
                                slot.hit = true;
                                hits += 1;
                            }
                        }
                        if all_hit(&planted, &hw) {
                            stop = finish_hits(
                                opt.hold, guard.attached, proc, &planted, Some(bp_va),
                                ev.dwThreadId, width, hits, log,
                            );
                        } else if let Some(slot) = planted.get(&bp_va) {
                            // Restore the real opcode and single-step over it so a
                            // later breakpoint can still be reached.
                            let original = slot.original;
                            let _ = write_byte(proc, bp_va, original);
                            if arm_step(ev.dwThreadId, bp_va, width) {
                                rearm = Some(bp_va);
                            }
                        }
                    }
                    // Loader breakpoint, or one of ours: DBG_CONTINUE.
                } else {
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                    log(&format!(
                        "exception {code:#x} at {addr:#x} first={}",
                        ex.dwFirstChance
                    ));
                }
            }
            _ => {}
        }

        let continued = unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont) };
        if continued == 0 {
            return Err(format!("ContinueDebugEvent failed ({})", last_error()));
        }
        if stop {
            return Ok(hits);
        }
    }
    Ok(hits)
}

struct KillOnDrop {
    pi: PROCESS_INFORMATION,
    attached: bool,
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        unsafe {
            if self.attached {
                if self.pi.dwProcessId != 0 {
                    DebugActiveProcessStop(self.pi.dwProcessId);
                }
            } else if !self.pi.hProcess.is_null() {
                TerminateProcess(self.pi.hProcess, 0);
            }
            if !self.pi.hProcess.is_null() {
                CloseHandle(self.pi.hProcess);
            }
            if !self.pi.hThread.is_null() {
                CloseHandle(self.pi.hThread);
            }
        }
    }
}

fn all_hit(planted: &BTreeMap<u64, Bp>, hw: &[HwBp]) -> bool {
    planted.values().all(|b| b.hit) && hw.iter().all(|h| h.hit)
}

fn finish_hits(
    hold: bool,
    attached: bool,
    process: HANDLE,
    planted: &BTreeMap<u64, Bp>,
    rewind: Option<u64>,
    tid: u32,
    width: Width,
    hits: usize,
    log: &mut dyn FnMut(&str),
) -> bool {
    log(&format!("all {hits} breakpoint(s) hit"));
    if hold {
        log("hold: process kept alive");
        for (addr, slot) in planted {
            let _ = write_byte(process, *addr, slot.original);
        }
        if let Some(bp) = rewind {
            let _ = arm_step(tid, bp, width);
        }
        return false;
    }
    if attached {
        log("detach: process kept alive");
        for (addr, slot) in planted {
            let _ = write_byte(process, *addr, slot.original);
        }
        return true;
    }
    unsafe { TerminateProcess(process, 0) };
    true
}

fn slide(user: u64, preferred: u64, image_len: u64, actual: u64) -> u64 {
    let delta = actual.wrapping_sub(preferred);
    if preferred != 0 && user >= preferred && user < preferred.saturating_add(image_len.max(1)) {
        user.wrapping_add(delta)
    } else {
        user
    }
}

/// Local-enable bits 0,2,4,6. Execute breakpoints keep R/W and LEN at 0.
/// Bit 10 is the reserved 1 required by DR7.
fn dr7_mask(hw: &[HwBp]) -> u64 {
    let mut dr7 = 1u64 << 10;
    for (i, slot) in hw.iter().enumerate().take(4) {
        if !slot.hit {
            dr7 |= 1u64 << (i * 2);
        }
    }
    dr7
}

fn apply_drs(th: HANDLE, width: Width, hw: &[HwBp]) {
    if th.is_null() {
        return;
    }
    match width {
        Width::X64 => {
            let mut aligned = AlignedContext { ctx: unsafe { std::mem::zeroed() } };
            aligned.ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            if unsafe { GetThreadContext(th, &mut aligned.ctx) } == 0 {
                return;
            }
            aligned.ctx.Dr0 = hw.first().map(|h| h.runtime).unwrap_or(0);
            aligned.ctx.Dr1 = hw.get(1).map(|h| h.runtime).unwrap_or(0);
            aligned.ctx.Dr2 = hw.get(2).map(|h| h.runtime).unwrap_or(0);
            aligned.ctx.Dr3 = hw.get(3).map(|h| h.runtime).unwrap_or(0);
            aligned.ctx.Dr6 = 0;
            aligned.ctx.Dr7 = dr7_mask(hw);
            aligned.ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            unsafe { SetThreadContext(th, &aligned.ctx) };
        }
        Width::X86 => {
            let mut wow = AlignedWow { ctx: unsafe { std::mem::zeroed() } };
            wow.ctx.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            if unsafe { Wow64GetThreadContext(th, &mut wow.ctx) } == 0 {
                return;
            }
            wow.ctx.Dr0 = hw.first().map(|h| h.runtime as u32).unwrap_or(0);
            wow.ctx.Dr1 = hw.get(1).map(|h| h.runtime as u32).unwrap_or(0);
            wow.ctx.Dr2 = hw.get(2).map(|h| h.runtime as u32).unwrap_or(0);
            wow.ctx.Dr3 = hw.get(3).map(|h| h.runtime as u32).unwrap_or(0);
            wow.ctx.Dr6 = 0;
            wow.ctx.Dr7 = dr7_mask(hw) as u32;
            wow.ctx.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            unsafe { Wow64SetThreadContext(th, &wow.ctx) };
        }
    }
}

fn apply_drs_tid(tid: u32, width: Width, hw: &[HwBp]) {
    let Some(th) = open_thread(tid) else { return };
    apply_drs(th, width, hw);
    close_handle(th);
}

fn read_dr6(tid: u32, width: Width) -> Option<u64> {
    let th = open_thread(tid)?;
    let dr6 = match width {
        Width::X64 => {
            let mut aligned = AlignedContext { ctx: unsafe { std::mem::zeroed() } };
            aligned.ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            if unsafe { GetThreadContext(th, &mut aligned.ctx) } == 0 {
                None
            } else {
                Some(aligned.ctx.Dr6)
            }
        }
        Width::X86 => {
            let mut wow = AlignedWow { ctx: unsafe { std::mem::zeroed() } };
            wow.ctx.ContextFlags = WOW64_CONTEXT_DEBUG_REGISTERS;
            if unsafe { Wow64GetThreadContext(th, &mut wow.ctx) } == 0 {
                None
            } else {
                Some(wow.ctx.Dr6 as u64)
            }
        }
    };
    close_handle(th);
    dr6
}

fn hw_slot(tid: u32, width: Width, hw: &[HwBp]) -> Option<usize> {
    if hw.is_empty() {
        return None;
    }
    let dr6 = read_dr6(tid, width)?;
    hw.iter().enumerate().find(|(i, slot)| !slot.hit && dr6 & (1u64 << i) != 0).map(|(i, _)| i)
}

fn probe_mem(process: HANDLE, mem: &[(u64, u64, u32)], log: &mut dyn FnMut(&str)) {
    for &(user, runtime, len) in mem {
        let n = (len as usize).min(64);
        if n == 0 {
            continue;
        }
        let bytes = read_block(process, runtime, n);
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        log(&format!("mem {user:#x} {hex}"));
    }
}

fn dll_name(process: HANDLE, slot: u64, unicode: bool, width: Width) -> Option<String> {
    let ptr = match width {
        Width::X86 => 4,
        Width::X64 => 8,
    };
    let psz = read_uint(process, slot, ptr)?;
    if psz == 0 {
        return None;
    }
    if unicode {
        let raw = read_block(process, psz, 520);
        let mut units = Vec::new();
        for c in raw.chunks_exact(2) {
            let u = u16::from_le_bytes([c[0], c[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        let s = String::from_utf16_lossy(&units);
        if s.is_empty() { None } else { Some(s) }
    } else {
        let raw = read_block(process, psz, 260);
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let s = String::from_utf8_lossy(&raw[..end]).into_owned();
        if s.is_empty() { None } else { Some(s) }
    }
}

fn read_uint(process: HANDLE, addr: u64, size: usize) -> Option<u64> {
    let b = read_block(process, addr, size);
    if b.len() < size {
        return None;
    }
    match size {
        4 => Some(u32::from_le_bytes(b[..4].try_into().ok()?) as u64),
        8 => Some(u64::from_le_bytes(b[..8].try_into().ok()?)),
        _ => None,
    }
}

fn read_block(process: HANDLE, addr: u64, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const _,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            &mut got,
        )
    };
    if ok == 0 {
        return Vec::new();
    }
    buf.truncate(got);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dr7_local_enable_skips_a_hit_slot() {
        let hw = [
            HwBp { user: 1, runtime: 1, hit: false },
            HwBp { user: 2, runtime: 2, hit: true },
        ];
        assert_eq!(dr7_mask(&hw), (1 << 10) | 1);
    }
}

fn plant(
    process: HANDLE,
    preferred: u64,
    image_len: u64,
    actual: u64,
    user_bps: &[u64],
    out: &mut BTreeMap<u64, Bp>,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let delta = actual.wrapping_sub(preferred);
    for &user in user_bps {
        let runtime = if preferred != 0
            && user >= preferred
            && user < preferred.saturating_add(image_len.max(1))
        {
            user.wrapping_add(delta)
        } else {
            user
        };
        let original = read_byte(process, runtime).ok_or_else(|| {
            format!("cannot read breakpoint at {runtime:#x} (user {user:#x})")
        })?;
        if !write_byte(process, runtime, 0xcc) {
            return Err(format!(
                "WriteProcessMemory failed at {runtime:#x} ({})",
                last_error()
            ));
        }
        log(&format!(
            "breakpoint planted at {runtime:#x} (va {user:#x}, was {original:02x})"
        ));
        out.insert(
            runtime,
            Bp { user_va: user, original, hit: false },
        );
    }
    Ok(())
}

fn match_bp(addr: u64, planted: &BTreeMap<u64, Bp>) -> Option<u64> {
    if planted.contains_key(&addr) {
        return Some(addr);
    }
    // Some deliveries report the address of the following instruction.
    let prev = addr.wrapping_sub(1);
    if planted.contains_key(&prev) {
        return Some(prev);
    }
    None
}

fn dump_hit(
    process: HANDLE,
    tid: u32,
    user_va: u64,
    runtime: u64,
    width: Width,
    log: &mut dyn FnMut(&str),
) {
    log(&format!("breakpoint hit va={user_va:#x} runtime={runtime:#x}"));
    let Some(th) = open_thread(tid) else {
        eprintln!("OpenThread({tid}) failed ({})", last_error());
        return;
    };
    match width {
        Width::X64 => dump_x64(process, th, log),
        Width::X86 => dump_x86(process, th, log),
    }
    close_handle(th);
}

fn dump_x64(process: HANDLE, th: HANDLE, log: &mut dyn FnMut(&str)) {
    let Some(ctx) = get_context(th) else {
        eprintln!("GetThreadContext failed ({})", last_error());
        return;
    };
    log(&format!(
        "rip={:#x} rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x}",
        ctx.Rip, ctx.Rax, ctx.Rbx, ctx.Rcx, ctx.Rdx
    ));
    log(&format!(
        "rsi={:#x} rdi={:#x} rbp={:#x} rsp={:#x} flags={:#x}",
        ctx.Rsi, ctx.Rdi, ctx.Rbp, ctx.Rsp, ctx.EFlags
    ));
    log(&format!(
        "r8={:#x} r9={:#x} r10={:#x} r11={:#x}",
        ctx.R8, ctx.R9, ctx.R10, ctx.R11
    ));
    log(&format!(
        "r12={:#x} r13={:#x} r14={:#x} r15={:#x}",
        ctx.R12, ctx.R13, ctx.R14, ctx.R15
    ));
    let stack = read_words(process, ctx.Rsp, 8, 8);
    log("stack:");
    for (i, q) in stack.iter().enumerate() {
        log(&format!("  +{:<2x} {:#x}", i * 8, q));
    }
}

fn dump_x86(process: HANDLE, th: HANDLE, log: &mut dyn FnMut(&str)) {
    let Some(ctx) = get_wow(th) else {
        eprintln!("Wow64GetThreadContext failed ({})", last_error());
        return;
    };
    log(&format!(
        "eip={:#x} eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",
        ctx.Eip, ctx.Eax, ctx.Ebx, ctx.Ecx, ctx.Edx
    ));
    log(&format!(
        "esi={:#x} edi={:#x} ebp={:#x} esp={:#x} eflags={:#x}",
        ctx.Esi, ctx.Edi, ctx.Ebp, ctx.Esp, ctx.EFlags
    ));
    let stack = read_words(process, ctx.Esp as u64, 8, 4);
    log("stack:");
    for (i, w) in stack.iter().enumerate() {
        log(&format!("  +{:<2x} {:#x}", i * 4, w));
    }
}

fn arm_step(tid: u32, bp: u64, width: Width) -> bool {
    let Some(th) = open_thread(tid) else {
        return false;
    };
    let set = match width {
        Width::X64 => {
            let mut aligned = AlignedContext { ctx: unsafe { std::mem::zeroed() } };
            aligned.ctx.ContextFlags = CONTEXT_FULL;
            if unsafe { GetThreadContext(th, &mut aligned.ctx) } == 0 {
                close_handle(th);
                return false;
            }
            aligned.ctx.Rip = bp;
            aligned.ctx.EFlags |= 0x100;
            aligned.ctx.ContextFlags = CONTEXT_FULL;
            unsafe { SetThreadContext(th, &aligned.ctx) }
        }
        Width::X86 => {
            let mut wow = AlignedWow { ctx: unsafe { std::mem::zeroed() } };
            wow.ctx.ContextFlags = WOW64_CONTEXT_FULL;
            if unsafe { Wow64GetThreadContext(th, &mut wow.ctx) } == 0 {
                close_handle(th);
                return false;
            }
            wow.ctx.Eip = bp as u32;
            wow.ctx.EFlags |= 0x100;
            wow.ctx.ContextFlags = WOW64_CONTEXT_FULL;
            unsafe { Wow64SetThreadContext(th, &wow.ctx) }
        }
    };
    close_handle(th);
    set != 0
}

fn clear_trap(tid: u32, width: Width) {
    let Some(th) = open_thread(tid) else {
        return;
    };
    match width {
        Width::X64 => {
            let mut aligned = AlignedContext { ctx: unsafe { std::mem::zeroed() } };
            aligned.ctx.ContextFlags = CONTEXT_FULL;
            if unsafe { GetThreadContext(th, &mut aligned.ctx) } != 0 {
                aligned.ctx.EFlags &= !0x100;
                aligned.ctx.ContextFlags = CONTEXT_FULL;
                unsafe { SetThreadContext(th, &aligned.ctx) };
            }
        }
        Width::X86 => {
            let mut wow = AlignedWow { ctx: unsafe { std::mem::zeroed() } };
            wow.ctx.ContextFlags = WOW64_CONTEXT_FULL;
            if unsafe { Wow64GetThreadContext(th, &mut wow.ctx) } != 0 {
                wow.ctx.EFlags &= !0x100;
                wow.ctx.ContextFlags = WOW64_CONTEXT_FULL;
                unsafe { Wow64SetThreadContext(th, &wow.ctx) };
            }
        }
    }
    close_handle(th);
}

fn is_wow64(process: HANDLE) -> bool {
    let mut wow: i32 = 0;
    let ok = unsafe { IsWow64Process(process, &mut wow) };
    ok != 0 && wow != 0
}

fn get_wow(th: HANDLE) -> Option<WOW64_CONTEXT> {
    let mut aligned = AlignedWow { ctx: unsafe { std::mem::zeroed() } };
    aligned.ctx.ContextFlags = WOW64_CONTEXT_FULL;
    let ok = unsafe { Wow64GetThreadContext(th, &mut aligned.ctx) };
    if ok == 0 { None } else { Some(aligned.ctx) }
}

fn get_context(th: HANDLE) -> Option<CONTEXT> {
    let mut aligned = AlignedContext { ctx: unsafe { std::mem::zeroed() } };
    aligned.ctx.ContextFlags = CONTEXT_FULL;
    let ok = unsafe { GetThreadContext(th, &mut aligned.ctx) };
    if ok == 0 { None } else { Some(aligned.ctx) }
}

fn open_thread(tid: u32) -> Option<HANDLE> {
    let th = unsafe { OpenThread(THREAD_ALL_ACCESS, FALSE, tid) };
    if th.is_null() { None } else { Some(th) }
}

fn read_byte(process: HANDLE, addr: u64) -> Option<u8> {
    let mut b = 0u8;
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const _,
            &mut b as *mut u8 as *mut _,
            1,
            &mut got,
        )
    };
    if ok == 0 || got != 1 { None } else { Some(b) }
}

fn write_byte(process: HANDLE, addr: u64, byte: u8) -> bool {
    if write_raw(process, addr, byte) {
        return true;
    }
    // `.text` is executable. Ask for write access, then retry.
    let mut old = 0u32;
    let prot = unsafe {
        VirtualProtectEx(process, addr as *const _, 1, PAGE_EXECUTE_READWRITE, &mut old)
    };
    if prot == 0 {
        return false;
    }
    let ok = write_raw(process, addr, byte);
    unsafe { VirtualProtectEx(process, addr as *const _, 1, old, &mut old) };
    ok
}

fn write_raw(process: HANDLE, addr: u64, byte: u8) -> bool {
    let mut wrote = 0usize;
    let ok = unsafe {
        WriteProcessMemory(
            process,
            addr as *const _,
            &byte as *const u8 as *const _,
            1,
            &mut wrote,
        )
    };
    if ok == 0 {
        return false;
    }
    unsafe { FlushInstructionCache(process, addr as *const _, 1) };
    true
}

fn read_words(process: HANDLE, addr: u64, n: usize, width: usize) -> Vec<u64> {
    let mut buf = vec![0u8; n * width];
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const _,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            &mut got,
        )
    };
    if ok == 0 {
        return Vec::new();
    }
    buf.truncate(got);
    buf.chunks_exact(width)
        .map(|c| {
            if width == 8 {
                u64::from_le_bytes(c.try_into().unwrap())
            } else {
                u32::from_le_bytes(c.try_into().unwrap()) as u64
            }
        })
        .collect()
}

fn close_handle(h: HANDLE) {
    if !h.is_null() {
        unsafe { CloseHandle(h) };
    }
}

fn last_error() -> u32 {
    unsafe { windows_sys::Win32::Foundation::GetLastError() }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
