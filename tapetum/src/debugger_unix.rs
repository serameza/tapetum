//! `debugger` API on Linux and macOS: the same entry point as the Win32
//! engine, served by the ptrace agent in `linuxdbg`. Software breakpoints
//! only; the Windows-specific controls are reported as ignored.

#[derive(Clone, Debug, Default)]
pub struct DebugOpt {
    pub hold: bool,
    pub pid: Option<u32>,
    pub hw: Vec<u64>,
    pub mem: Vec<(u64, u32)>,
}

/// Run `path` under the ptrace agent. The preferred base and length are
/// re-read from the file by the agent, which slides PIE addresses itself.
pub fn debug_process(
    path: &str,
    _preferred_base: u64,
    _image_len: u64,
    extra_args: &str,
    breakpoints: &[u64],
    log: &mut dyn FnMut(&str),
    opt: &DebugOpt,
) -> Result<usize, String> {
    if opt.hold || opt.pid.is_some() || !opt.hw.is_empty() || !opt.mem.is_empty() || !extra_args.is_empty() {
        log("ptrace agent ignores --args, --hold, --pid, --hwbp and --mem");
    }
    crate::linuxdbg::debug_path(path, breakpoints, log)
}
