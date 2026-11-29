//! Unix debug agents for the same `rea-dbg` request the Windows server runs.
//!
//! Linux uses `ptrace` on a spawned child (software `int3`, one-shot, written
//! through `/proc/<pid>/mem`, PIE slide read from `/proc/<pid>/maps`). macOS
//! gets the task port but plants no breakpoint yet and says so. Neither path is
//! compiled into the Windows binary; both pass `cargo check` for their target
//! but have not run on a real host. `debug_path` on Windows returns an error
//! that names the host.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[allow(dead_code)]
pub fn debug_path(path: &str, bps: &[u64], _log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    let _ = (path, bps);
    Err("the ptrace agent is built on Linux or macOS; this host runs the Windows debugger".into())
}

#[cfg(target_os = "linux")]
pub fn debug_path(path: &str, bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    linux::run(path, bps, log)
}

#[cfg(target_os = "macos")]
pub fn debug_path(path: &str, bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    macos::run(path, bps, log)
}

/// Host tag printed by `dbg-serve` so a client can see which agent answered.
pub fn host_tag() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux-ptrace"
    } else if cfg!(target_os = "macos") {
        "macos-ptrace"
    } else {
        "windows"
    }
}

pub fn note() -> String {
    format!("agent {}", host_tag())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::OpenOptions;
    use std::os::unix::fs::FileExt;

    const TRACEME: i32 = 0;
    const CONT: i32 = 7;
    const GETREGS: i32 = 12;
    const SETREGS: i32 = 13;
    const SIGKILL: i32 = 9;
    // user_regs_struct (x86_64) field indexes
    const RAX: usize = 10;
    const RIP: usize = 16;

    unsafe extern "C" {
        fn fork() -> i32;
        fn ptrace(req: i32, pid: i32, addr: usize, data: usize) -> i64;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn execv(path: *const std::ffi::c_char, argv: *const *const std::ffi::c_char) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn _exit(code: i32) -> !;
    }

    /// Kills and reaps the child however `run` returns.
    struct Child(i32);
    impl Drop for Child {
        fn drop(&mut self) {
            let mut status = 0;
            unsafe {
                kill(self.0, SIGKILL);
                waitpid(self.0, &mut status, 0);
            }
        }
    }

    /// Start of the executable's first mapping (file offset 0) in the child.
    fn load_base(pid: i32, exe: &std::path::Path) -> Option<u64> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
        maps.lines().find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (range, offset, file) = (f.first()?, f.get(2)?, f.get(5)?);
            if u64::from_str_radix(offset, 16).ok()? != 0 || std::path::Path::new(file) != exe {
                return None;
            }
            u64::from_str_radix(range.split('-').next()?, 16).ok()
        })
    }

    pub fn run(path: &str, bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
        if bps.is_empty() {
            return Err("at least one --bp is required".into());
        }
        let img = crate::image::Image::load(path)?;
        let exe = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
        // Everything the child needs is built before fork: allocating after
        // fork in a multithreaded process can deadlock.
        let c = std::ffi::CString::new(path).map_err(|_| "path contains NUL".to_string())?;
        let argv = [c.as_ptr(), std::ptr::null()];
        let pid = unsafe { fork() };
        if pid < 0 {
            return Err("fork failed".into());
        }
        if pid == 0 {
            unsafe {
                ptrace(TRACEME, 0, 0, 0);
                execv(c.as_ptr(), argv.as_ptr());
                _exit(127);
            }
        }
        let child = Child(pid);
        let mut status = 0i32;
        if unsafe { waitpid(pid, &mut status, 0) } < 0 || !stopped(status) {
            return Err("child did not stop at exec".into());
        }
        log(&format!("linux ptrace child {pid}"));
        // PIE images run away from their preferred base: slide addresses that
        // fall inside the image, keep the others absolute.
        let preferred = img.image_base & !0xfff;
        let image_end = img.sections.iter().map(|s| s.va_end).max().unwrap_or(img.image_base);
        let slide = load_base(pid, &exe).map_or(0, |b| b.wrapping_sub(preferred));
        let mem = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
            .map_err(|e| format!("/proc/{pid}/mem: {e}"))?;
        let mut saved = Vec::new();
        for &bp in bps {
            let at = if bp >= img.image_base && bp < image_end { bp.wrapping_add(slide) } else { bp };
            let mut orig = [0u8; 1];
            if let Err(e) = mem.read_exact_at(&mut orig, at).and_then(|_| mem.write_all_at(&[0xcc], at)) {
                log(&format!("breakpoint {bp:#x} at {at:#x} not planted: {e}"));
                continue;
            }
            saved.push((at, orig[0]));
            log(&format!("breakpoint planted at {bp:#x} runtime={at:#x}"));
        }
        if saved.is_empty() {
            return Err("no breakpoint could be planted".into());
        }
        unsafe { ptrace(CONT, pid, 0, 0) };
        let mut hits = 0usize;
        for _ in 0..200_000 {
            if unsafe { waitpid(pid, &mut status, 0) } < 0 || !stopped(status) {
                break;
            }
            let mut regs = [0u64; 27];
            unsafe { ptrace(GETREGS, pid, 0, regs.as_mut_ptr() as usize) };
            let rip = regs[RIP];
            if let Some(&(at, orig)) = saved.iter().find(|(at, _)| *at == rip.wrapping_sub(1)) {
                hits += 1;
                log(&format!("breakpoint hit runtime={at:#x}"));
                log(&format!("rip={at:#x} rax={:#x}", regs[RAX]));
                // one-shot: restore the byte and re-execute it
                let _ = mem.write_all_at(&[orig], at);
                regs[RIP] = at;
                unsafe { ptrace(SETREGS, pid, 0, regs.as_ptr() as usize) };
                if hits >= saved.len() {
                    log(&format!("all {hits} breakpoint(s) hit"));
                    break;
                }
            }
            unsafe { ptrace(CONT, pid, 0, 0) };
        }
        drop(child);
        Ok(hits)
    }

    fn stopped(status: i32) -> bool {
        status & 0xff == 0x7f
    }
}

#[cfg(target_os = "macos")]
mod macos {
    const PT_TRACE_ME: i32 = 0;
    const PT_CONTINUE: i32 = 7;
    const X86_THREAD_STATE64: u32 = 4;

    unsafe extern "C" {
        fn fork() -> i32;
        fn ptrace(req: i32, pid: i32, addr: *mut u8, data: i32) -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn execv(path: *const i8, argv: *const *const i8) -> i32;
        fn _exit(code: i32) -> !;
        fn task_for_pid(task: u32, pid: i32, out: *mut u32) -> i32;
        fn mach_task_self() -> u32;
        fn thread_get_state(thread: u32, flavor: u32, state: *mut u64, count: *mut u32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub fn run(path: &str, bps: &[u64], log: &mut dyn FnMut(&str)) -> Result<usize, String> {
        if bps.is_empty() {
            return Err("at least one --bp is required".into());
        }
        let pid = unsafe { fork() };
        if pid < 0 {
            return Err("fork failed".into());
        }
        if pid == 0 {
            unsafe {
                ptrace(PT_TRACE_ME, 0, std::ptr::null_mut(), 0);
                let c = std::ffi::CString::new(path).unwrap_or_default();
                let argv = [c.as_ptr(), std::ptr::null()];
                execv(c.as_ptr(), argv.as_ptr());
                _exit(127);
            }
        }
        let mut status = 0i32;
        if unsafe { waitpid(pid, &mut status, 0) } < 0 {
            return Err("waitpid failed".into());
        }
        log(&format!("macos ptrace child {pid}"));
        let mut task = 0u32;
        let kr = unsafe { task_for_pid(mach_task_self(), pid, &mut task) };
        if kr != 0 {
            log("task_for_pid failed; the process needs the debugger entitlement");
            unsafe { ptrace(PT_CONTINUE, pid, 1 as *mut u8, 0) };
            return Err("task_for_pid failed".into());
        }
        let _ = (bps, task, X86_THREAD_STATE64, thread_get_state);
        // Breakpoints need mach_vm_protect/mach_vm_write, not written yet: say
        // so rather than report an attach that debugs nothing.
        unsafe {
            kill(pid, 9);
            waitpid(pid, &mut status, 0);
        }
        Err("macOS agent: task acquired, but breakpoints are not implemented".into())
    }
}

#[cfg(all(test, not(any(target_os = "linux", target_os = "macos"))))]
mod tests {
    use super::*;

    #[test]
    fn windows_build_names_the_host() {
        let err = debug_path("unused", &[1], &mut |_| {}).unwrap_err();
        assert!(err.contains("Windows"), "{err}");
        assert_eq!(host_tag(), "windows");
        assert!(note().contains("windows"));
    }
}
