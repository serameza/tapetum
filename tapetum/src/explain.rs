//! `explain`: what a program is and what it can do, in one reading. The
//! facts come from the file's headers, from the functions' calls to the
//! library functions it imports, and from the texts the code reads — each
//! said with the function it comes from, so it can be checked.

use crate::session::Session;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// What a capability is recognised by: library functions it calls, by name
/// (exact) or by the start of their name (`prefix`: `internet` recognises
/// `InternetOpenA`, `InternetConnectW`…).
struct Recognised {
    name: &'static str,
    what: &'static str,
    exact: &'static [&'static str],
    prefix: &'static [&'static str],
}

const CAPABILITIES: &[Recognised] = &[
    Recognised { name: "network", what: "talks to the network or the Internet",
        exact: &["socket", "connect", "send", "recv", "sendto", "recvfrom", "bind", "listen", "accept", "select", "shutdown", "setsockopt", "getsockopt",
            "getaddrinfo", "gethostbyname", "getnameinfo", "inet_addr", "inet_ntoa", "inet_ntop", "inet_pton", "htons", "htonl", "ntohs", "ntohl",
            "getpeername", "getsockname"],
        prefix: &["wsa", "internet", "winhttp", "http", "url", "curl", "ssl"] },
    Recognised { name: "files", what: "reads and writes files",
        exact: &["fopen", "freopen", "fdopen", "fread", "fwrite", "fgets", "fputs", "fclose", "open", "close", "read", "write", "unlink", "rename", "mkdir", "rmdir",
            "opendir", "readdir", "stat", "lstat", "fstat", "access", "chmod", "chown", "realpath", "fileno", "fsync", "ftruncate", "lseek", "fseek", "ftell"],
        prefix: &["createfile", "readfile", "writefile", "deletefile", "movefile", "copyfile", "findfirstfile", "findnextfile", "findfirst", "findnext", "findclose",
            "getfileattributes", "setfileattributes", "createdirectory", "removedirectory", "gettemppath", "gettempfilename", "getmodulefilename",
            "shgetfolderpath", "shgetspecialfolderpath", "getcurrentdirectory", "setcurrentdirectory", "pathfileexists", "getfilesize", "setendoffile",
            "lockfile", "unlockfile", "flushfilebuffers", "getfiletime", "setfiletime"] },
    Recognised { name: "registry", what: "reads or writes the Windows registry",
        exact: &[],
        prefix: &["regopen", "regcreate", "regset", "regquery", "regdelete", "regenum", "regclose", "regload", "regsave", "regrestore", "regconnect", "regflush"] },
    Recognised { name: "runs programs", what: "starts other programs or commands",
        exact: &["fork", "vfork", "execve", "execvp", "execl", "execlp", "execle", "system", "popen", "posix_spawn", "posix_spawnp", "waitpid", "wait"],
        prefix: &["createprocess", "shellexecute", "winexec"] },
    Recognised { name: "other processes", what: "reaches into other processes (what an injector does)",
        exact: &["ptrace"],
        prefix: &["openprocess", "terminateprocess", "virtualallocex", "virtualprotectex", "writeprocessmemory", "readprocessmemory", "createremotethread",
            "setthreadcontext", "queueuserapc", "ntunmapviewofsection", "ntreadvirtualmemory", "ntwritevirtualmemory", "ntopenprocess", "ntcreatethreadex",
            "createtoolhelp", "process32first", "process32next", "thread32first", "thread32next", "module32first", "module32next"] },
    Recognised { name: "run-time code", what: "loads libraries or changes the rights of memory while it runs",
        exact: &["dlopen", "dlsym", "dlclose", "mprotect"],
        prefix: &["loadlibrary", "getprocaddress", "freelibrary", "virtualprotect", "ntprotectvirtualmemory"] },
    Recognised { name: "services", what: "installs or starts Windows services",
        exact: &[],
        prefix: &["openscmanager", "createservice", "openservice", "startservice", "controlservice", "deleteservice", "queryservicestatus", "changeserviceconfig",
            "schrpc", "closeservicehandle"] },
    Recognised { name: "cryptography", what: "encrypts, decrypts or signs (or only encodes)",
        exact: &[],
        prefix: &["crypt", "bcrypt", "ncrypt", "evp", "aes", "rsa", "dsa", "ecdsa", "md5", "sha1", "sha256", "sha512", "hmac", "cert"] },
    Recognised { name: "anti-analysis", what: "looks for a debugger or measures time (the compiler's own code often does)",
        exact: &["isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "ntquerysysteminformation", "ntsetinformationthread", "gettickcount",
            "gettickcount64", "queryperformancecounter", "timegettime"],
        prefix: &["ntqueryobject", "zwqueryinformationprocess"] },
    Recognised { name: "the machine", what: "asks the machine its name, its user, its system",
        exact: &["uname", "getuid", "getgid", "getlogin", "gethostname"],
        prefix: &["getcomputername", "getusername", "getvolumeinformation", "getsystemdirectory", "getwindowsdirectory", "getnativesysteminfo",
            "globalmemorystatusex", "getsysteminfo", "iswow64process", "getproductinfo", "getlogicaldrivestring", "getdrivetype", "getdiskfreespace",
            "enumdisplaydevices"] },
    Recognised { name: "screen and keyboard", what: "reads the screen, the clipboard, the mouse or the keyboard",
        exact: &[],
        prefix: &["getasynckeystate", "getkeystate", "getkeyboardstate", "setwindowshookex", "getcursorpos", "bitblt", "getdibits", "printwindow",
            "getclipboarddata", "setclipboarddata", "getforegroundwindow", "getwindowtext", "sendinput", "keybd_event", "mouse_event"] },
    Recognised { name: "privileges", what: "changes its privileges",
        exact: &["setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid"],
        prefix: &["adjusttokenprivileges", "lookupprivilegevalue", "openprocesstoken", "openthreadtoken", "impersonate", "reverttoself", "duplicatetoken",
            "setthreadtoken"] },
];

/// The capabilities a reader looks for first: their calls are named before
/// the others in "where to start".
const REMARKABLE: &[&str] = &["network", "registry", "other processes", "run-time code", "services", "cryptography", "anti-analysis", "privileges"];

/// The names of the functions of the compiler's own library (start-up code,
/// checks, the standard C++ library): what they import is not what the
/// author wrote. Recognised by name, so only where the file has names.
const RUNTIME: &[&str] = &[
    "__scrt_", "__security_", "__gshandler", "__gs_handler", "__std_", "__acrt", "__crt", "__dcrt", "__report_", "__dllonexit", "__doserrno",
    "__c_specific", "__cxx", "_cxx", "_rtc_", "_seh_", "_eh_", "__eh_", "_purecall", "_invalid_parameter", "_validate", "_initterm", "_tls_",
    "__dyn_tls", "__guard_", "_pei", "_isa_available", "_setargv", "_set_new_mode",
    "__libc_csu", "__libc_start", "__do_global", "__cxx_global", "_global__sub_i", "__static_initialization", "frame_dummy", "register_tm_clones",
    "deregister_tm_clones", "__cxa_", "__gxx_personality", "_unwind_",
];

/// A mark a tool-chain leaves in a file: what it says was used, and where a
/// version number follows it (`GCC: (…) 11.4.0`).
struct Tool {
    mark: &'static str,
    name: &'static str,
    version: &'static str,
}

const TOOLS: &[Tool] = &[
    Tool { mark: "\\vc\\crt\\src\\", name: "Microsoft Visual C++", version: "" },
    Tool { mark: "vctools\\crt", name: "Microsoft Visual C++", version: "" },
    Tool { mark: "microsoft visual c++", name: "Microsoft Visual C++", version: "" },
    Tool { mark: "gcc: (", name: "GCC", version: "gcc: (" },
    Tool { mark: "clang version", name: "clang", version: "clang version" },
    Tool { mark: "mingw", name: "MinGW", version: "" },
    Tool { mark: "rustc version", name: "Rust", version: "rustc version" },
    Tool { mark: "/rustc/", name: "Rust", version: "" },
    Tool { mark: "go1.", name: "Go", version: "go" },
    Tool { mark: "embarcadero", name: "Delphi or C++Builder (Borland, Embarcadero)", version: "" },
    Tool { mark: "borland", name: "Delphi or C++Builder (Borland, Embarcadero)", version: "" },
    Tool { mark: "autoit", name: "AutoIt", version: "" },
    Tool { mark: "au3!ea", name: "AutoIt", version: "" },
];

/// The sections a known packer creates.
const PACKER_SECTIONS: &[&str] = &["upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".winlice", ".vmp0", ".vmp1", ".petite", ".nspack", ".mpress", ".pecompact", ".gentee"];

/// The texts worth a look, by kind.
const KINDS: &[&str] = &["web address", "domain", "registry key", "command", "path", "e-mail", "credential", "encoded blob"];

/// The most a reading lists of one thing.
const MOST: usize = 12;

#[derive(Serialize)]
pub struct Capability {
    pub name: &'static str,
    pub what: &'static str,
    /// The library functions it uses.
    pub apis: Vec<String>,
    /// The functions that call them, the compiler's own library left out.
    pub functions: Vec<(u64, String)>,
}

#[derive(Serialize)]
pub struct TextFinding {
    pub kind: &'static str,
    pub address: u64,
    pub excerpt: String,
    pub functions: Vec<(u64, String)>,
}

#[derive(Serialize)]
pub struct Report {
    /// The reading in one sentence.
    pub summary: String,
    /// The file, fact by fact: (what, value).
    pub file: Vec<(String, String)>,
    pub capabilities: Vec<Capability>,
    /// A capability only the compiler's own library shows: (name, its calls).
    pub startup_only: Vec<(String, Vec<String>)>,
    /// What was looked for and not found.
    pub nothing_for: Vec<&'static str>,
    pub texts: Vec<TextFinding>,
    /// Signs of packing or encryption; empty when there is none.
    pub packing: Vec<String>,
    /// (address, name, why): the functions worth reading first.
    pub start: Vec<(u64, String, String)>,
}

/// The name of a library function as the tables know it: `__imp_X`, `_X`,
/// `X@plt`, `X@12` are `x`.
fn base(name: &str) -> String {
    let mut n = name.trim();
    if let Some(rest) = n.strip_prefix("__imp_") { n = rest; }
    else if let Some(rest) = n.strip_prefix('_') { n = rest; }
    if let Some(rest) = n.strip_suffix("@plt") { n = rest; }
    else if let Some(at) = n.rfind('@') { n = &n[..at]; }
    n.to_lowercase()
}

/// The functions that call each imported function, by its name as the file
/// gives it: a call or a jump through its slot, a call to a stub of it, and
/// on ARM64 the `adrp`/`ldr` pair that fills the register `blr` calls.
fn import_users(s: &Session) -> BTreeMap<String, BTreeSet<u64>> {
    use crate::aarch64::{Base, Flow, Op};
    let mut users: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
    let import_names: Vec<String> = s.img.imports.iter().map(|(_, name)| name.clone()).chain(s.imports.values().cloned()).collect();
    if import_names.is_empty() { return users; }
    let Some(an) = s.an.as_deref() else { return users };
    // (Mach-O: the slots dyld fills are not among `s.imports`)
    let bound: BTreeMap<u64, String> = match goblin::Object::parse(&s.img.data) {
        Ok(goblin::Object::Mach(goblin::mach::Mach::Binary(mo))) => crate::image::macho_imports(&mo, &s.img.data)
            .map_or_else(BTreeMap::new, |list| list.iter().map(|i| (i.address, i.name.to_string())).collect()),
        _ => BTreeMap::new(),
    };
    let slot_name = |slot: u64| s.imports.get(&slot).or_else(|| bound.get(&slot)).cloned();
    if matches!(s.img.arch(), "x86" | "x64") {
        for f in &an.functions {
            // (a stub jumps through its slot: its callers are counted below)
            if f.thunk.is_some() { continue; }
            for b in &f.blocks {
                for &ip in &b.instructions {
                    let Some(bytes) = s.img.va_bytes(ip, 15) else { continue };
                    let ins = s.img.decode_x86(bytes, ip);
                    if !matches!(ins.flow_control(), iced_x86::FlowControl::IndirectCall | iced_x86::FlowControl::IndirectBranch) { continue; }
                    let slot = if ins.is_ip_rel_memory_operand() { Some(ins.ip_rel_memory_address()) }
                        else if ins.op0_kind() == iced_x86::OpKind::Memory && ins.memory_base() == iced_x86::Register::None && ins.memory_index() == iced_x86::Register::None {
                            Some(ins.memory_displacement64())
                        } else { None };
                    if let Some(name) = slot.and_then(slot_name) { users.entry(name).or_default().insert(f.va); }
                }
            }
        }
    }
    if s.img.arch() == "arm64" {
        'function: for f in &an.functions {
            // (a stub of an import ends in a `br` through x16 or x17: that is the stub, not a call)
            if f.thunk.is_some() { continue 'function; }
            for b in &f.blocks {
                // (register, the 4 KiB page `adrp` gave it; register, an address it holds)
                let (mut pages, mut addresses): (BTreeMap<u8, u64>, BTreeMap<u8, u64>) = (BTreeMap::new(), BTreeMap::new());
                for &ip in &b.instructions {
                    let Some(w) = s.img.va_bytes(ip, 4) else { continue 'function };
                    let w = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    let ins = crate::aarch64::decode(w, ip);
                    // what the instruction reads, before what it writes is forgotten
                    let loaded = ins.mem.filter(|m| m.load).and_then(|m| match m.base {
                        Base::Reg(rn) => pages.get(&rn).map(|&page| ((w & 31) as u8, page.wrapping_add_signed(m.disp))),
                        _ => None,
                    });
                    let summed = match ins.op {
                        Op::AddSub { rd, rn, imm, shifted } => pages.get(&rn).map(|&page| (rd, page.wrapping_add_signed(if shifted { imm.wrapping_shl(12) } else { imm }))),
                        _ => None,
                    };
                    let moved = match ins.op {
                        Op::Mov { rd, rm } => addresses.get(&rm).map(|&a| (rd, a)),
                        _ => None,
                    };
                    let called = match ins.flow {
                        Flow::CallReg(r) => addresses.get(&r).copied(),
                        // (a `br` through x16 or x17 is a stub's own end)
                        Flow::Indirect(r) if !(16..=17).contains(&r) => addresses.get(&r).copied(),
                        _ => None,
                    };
                    for r in 0..32u8 {
                        if ins.writes >> r & 1 != 0 { pages.remove(&r); addresses.remove(&r); }
                    }
                    match ins.op {
                        Op::Adrp { rd, page } => { pages.insert(rd, page); }
                        Op::Adr { rd, addr } => { addresses.insert(rd, addr); }
                        Op::Imm { rd, value } => { addresses.insert(rd, value); }
                        _ => {}
                    }
                    if let Some((r, a)) = loaded { addresses.insert(r, a); }
                    if let Some((r, a)) = summed.or(moved) { addresses.insert(r, a); }
                    if let Some(name) = called.and_then(slot_name) { users.entry(name).or_default().insert(f.va); }
                }
            }
        }
    }
    // a stub of an import (the PLT of a Linux program, an import thunk of a PE, a stub of a Mach-O): its callers use it
    for f in &an.functions {
        let Some(name) = f.thunk.and_then(slot_name) else { continue };
        let callers = an.code_refs.get(&f.va).into_iter().flatten()
            .filter_map(|&(site, _)| s.function_containing(site)).filter(|c| c.va != f.va).map(|c| c.va).collect::<BTreeSet<u64>>();
        users.entry(name).or_default().extend(callers);
    }
    // a stub that is not a function of its own and takes the import's name (Mach-O on ARM64): its callers use it
    let imported: BTreeSet<String> = import_names.iter().map(|n| base(n)).collect();
    for (target, sources) in &an.code_refs {
        // (inside a function, but not where it starts: a stub the file does not set apart)
        if s.function_containing(*target).is_some_and(|f| f.va == *target) || !imported.contains(&base(&s.name(*target))) { continue; }
        for &(site, _) in sources {
            if let Some(f) = s.function_containing(site).filter(|f| f.va != *target) { users.entry(s.name(*target)).or_default().insert(f.va); }
        }
    }
    users
}

/// A function of the compiler's own library, by its name.
fn runtime(name: &str) -> bool {
    // (only the C library: a C++ template holds the author's own code, an inlined lambda, as much as the library's)
    RUNTIME.iter().any(|m| name.to_lowercase().starts_with(m))
}

/// The start-up code of Microsoft's C library by its calls, where the file
/// does not name it: it walks the stack the Windows way (`RtlCaptureContext`,
/// `RtlLookupFunctionEntry`, `RtlVirtualUnwind`) and installs its handler.
fn startup_by_calls(calls: &BTreeSet<String>) -> bool {
    calls.contains("rtlcapturecontext") && calls.contains("rtllookupfunctionentry") && calls.contains("rtlvirtualunwind")
        && (calls.contains("setunhandledexceptionfilter") || calls.contains("unhandledexceptionfilter"))
}

fn entropy(bytes: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in bytes { counts[b as usize] += 1; }
    let n = bytes.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

/// `1 234 567`
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 { out.push(' '); }
        out.push(d);
    }
    out
}

/// A text as the reading shows it: on one line, in at most `width` characters.
fn excerpt(text: &str, width: usize) -> String {
    let mut out = String::new();
    for c in text.trim().chars() {
        if c == '\n' { out.push_str("\\n"); }
        else if c == '\t' { out.push_str("\\t"); }
        else if c.is_control() { out.push('.'); }
        else { out.push(c); }
        if out.chars().count() > width { out.push('…'); break; }
    }
    out
}

fn has(text: &str, needles: &[&str]) -> bool {
    let low = text.to_lowercase();
    needles.iter().any(|n| low.contains(n))
}

/// The kind of a text worth a look, and the part of it that says why.
fn classify(text: &str) -> Option<(&'static str, String)> {
    for scheme in ["http://", "https://", "ftp://"] {
        if let Some(at) = text.to_lowercase().find(scheme) {
            let rest = &text[at..];
            let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | ')')).unwrap_or(rest.len());
            return Some(("web address", rest[..end].to_string()));
        }
    }
    let low = text.to_lowercase();
    let trimmed = text.trim_start();
    if ["hklm", "hkcu", "hkcr", "hku", "hkey_", "software\\", "system\\", "microsoft\\windows\\"].iter().any(|p| low.starts_with(p))
        || ["\\currentversion\\", "\\services\\", "\\runonce"].iter().any(|p| low.contains(p)) {
        return Some(("registry key", trimmed.to_string()));
    }
    if has(text, &["cmd /c", "cmd.exe", "powershell", "sh -c", "bash -c", "/system/bin/sh", "mshta", "rundll32", "regsvr32", "certutil", "schtasks", "wscript", "cscript", "/bin/su", "/system/xbin/su"]) {
        return Some(("command", trimmed.to_string()));
    }
    if (trimmed.starts_with('/') && ["/etc/", "/tmp/", "/var/", "/usr/", "/data/", "/sdcard/", "/system/", "/proc/", "/dev/", "/home/", "/opt/", "/root/", "/mnt/"].iter().any(|p| low.starts_with(p)))
        || has(text, &["c:\\", "%appdata%", "%temp%", "%userprofile%", "%programfiles%", "%systemroot%", "\\\\.\\"]) {
        return Some(("path", trimmed.to_string()));
    }
    if let Some((kind, part)) = domain_or_mail(text) { return Some((kind, part)); }
    if has(text, &["password", "passwd", "secret", "credential", "api key", "api_key", "apikey", "private key", "passphrase"]) {
        return Some(("credential", trimmed.to_string()));
    }
    let t = text.trim();
    if t.len() >= 80 && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
        && t.chars().any(|c| c.is_ascii_digit()) && t.chars().any(|c| c.is_ascii_alphabetic()) {
        return Some(("encoded blob", format!("{} characters: {}", t.len(), excerpt(t, 40))));
    }
    None
}

/// A domain name (`example.com`) or an e-mail address in a text.
fn domain_or_mail(text: &str) -> Option<(&'static str, String)> {
    const TLDS: &[&str] = &["com", "net", "org", "io", "ru", "cn", "xyz", "top", "info", "biz", "cc", "su", "tk", "me", "co", "uk", "de", "fr", "site", "online", "club", "pw", "in", "to", "cz"];
    let chars: Vec<char> = text.chars().collect();
    let token = |i: usize| i < chars.len() && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '.' | '-' | '_' | '@'));
    let mut i = 0;
    while i < chars.len() {
        if !token(i) { i += 1; continue; }
        let start = i;
        while token(i) { i += 1; }
        let word: String = chars[start..i].iter().collect();
        let low = word.to_lowercase();
        // an e-mail address
        if let Some(at) = low.find('@') {
            let (local, host) = (&low[..at], &low[at + 1..]);
            if !local.is_empty() && !host.is_empty() && host.contains('.')
                && host.rsplit('.').next().is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic())) {
                return Some(("e-mail", low));
            }
        }
        // a domain name: a label, a dot, a known extension, nothing after
        let core = low.trim_end_matches('.');
        let Some((label, tld)) = core.rsplit_once('.') else { continue };
        if tld.len() >= 2 && TLDS.contains(&tld) && !label.is_empty()
            && !label.starts_with(['.', '-']) && !label.ends_with('-') && !label.contains("..") && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            return Some(("domain", core.to_string()));
        }
    }
    None
}

/// Days since 1970-01-01 as a date.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Whether the file has the Rich header Microsoft's linkers write (`DanS`
/// and `Rich`, each mixed with the same key).
fn rich_header(data: &[u8]) -> bool {
    let head = &data[..data.len().min(0x200)];
    for i in (0..head.len().saturating_sub(8)).step_by(4) {
        if head[i..i + 4] != *b"Rich" { continue; }
        let key = u32::from_le_bytes([head[i + 4], head[i + 5], head[i + 6], head[i + 7]]);
        let dans = 0x536E_6144u32 ^ key;
        return head[..i].chunks_exact(4).any(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == dans);
    }
    false
}

/// A Mach-O file's type, from the numbers of `mach-o/loader.h`.
fn mach_kind(filetype: u32) -> String {
    match filetype {
        1 => "an object file",
        2 => "a program",
        6 => "a dynamic library",
        7 => "the dynamic loader",
        8 => "a bundle (a plug-in)",
        0xa => "debug symbols (a dSYM file)",
        0xb => "a kernel extension",
        0xc => "a file set (a core or a disk image)",
        n => return format!("a Mach-O file (type {n})"),
    }.to_string()
}

/// What the file is, as its header says. Empty where the format says nothing.
fn kind(s: &Session) -> String {
    match goblin::Object::parse(&s.img.data) {
        Ok(goblin::Object::PE(pe)) => {
            let sub = pe.header.optional_header.as_ref().map_or(0, |oh| oh.windows_fields.subsystem);
            if pe.is_lib { return "a library (a DLL other programs load)".to_string(); }
            match sub {
                2 => "a windowed program",
                3 => "a command-line program",
                1 => "a driver or a native program",
                10 => "a UEFI application",
                11 => "a UEFI boot-service driver",
                12 => "a UEFI runtime driver",
                13 => "a UEFI ROM",
                14 => "an Xbox program",
                16 => "a Windows boot application",
                n => return format!("a program (subsystem {n})"),
            }.to_string()
        }
        Ok(goblin::Object::Elf(elf)) => match elf.header.e_type {
            1 => "an object file (to link with others, not to run)",
            4 => "a memory dump of a process (a core file)",
            // (DF_1_PIE says a file that loads anywhere is a program)
            3 if elf.interpreter.is_some() || elf.dynamic.as_ref().is_some_and(|d| d.info.flags_1 & 0x0800_0000 != 0) => "a program (position-independent)",
            3 if elf.soname.is_some() => "a shared library (other programs load it)",
            3 if elf.dynamic.is_none() => "a static program (position-independent)",
            3 => "a shared library, or a static program: nothing here tells them apart",
            _ => "a program",
        }.to_string(),
        Ok(goblin::Object::Mach(goblin::mach::Mach::Binary(mo))) => mach_kind(mo.header.filetype),
        Ok(goblin::Object::Mach(goblin::mach::Mach::Fat(mf))) => match mf.get(0) {
            // (the first architecture stands for all)
            Ok(goblin::mach::SingleArch::MachO(mo)) => mach_kind(mo.header.filetype),
            _ => "a program for several processors".to_string(),
        },
        _ => match s.img.format() {
            crate::image::Format::Mz => "a DOS program",
            crate::image::Format::Com => "a DOS program in 64 KB",
            crate::image::Format::Raw => "code without a format",
            _ => return String::new(),
        }.to_string(),
    }
}

/// The first version number after `before` in a text (`GCC: (…) 11.4.0`).
fn version_after(text: &str, before: &str) -> Option<String> {
    text[before.len()..].split_whitespace().find_map(|word| {
        let v: String = word.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let v = v.trim_end_matches('.');
        (v.contains('.') && v.starts_with(|c: char| c.is_ascii_digit())).then(|| v.to_string())
    })
}

/// What the file says it was made with.
fn made_with(s: &Session) -> Vec<String> {
    // each tool, with a version if one was found
    let mut versions: BTreeMap<&'static str, Option<String>> = BTreeMap::new();
    let mut note = |text: &str| {
        let low = text.to_lowercase();
        for tool in TOOLS {
            let Some(at) = low.find(tool.mark) else { continue };
            let version = if tool.version.is_empty() { None } else { version_after(&low[at..], tool.version) };
            match versions.entry(tool.name) {
                std::collections::btree_map::Entry::Occupied(e) => if e.get().is_none() { *e.into_mut() = version; },
                std::collections::btree_map::Entry::Vacant(e) => { e.insert(version); }
            }
        }
    };
    for item in s.strings() { note(&item.text); }
    // what a tool-chain writes outside the loaded part of an ELF (`.comment`)
    if let Ok(goblin::Object::Elf(elf)) = goblin::Object::parse(&s.img.data) {
        for sec in elf.section_headers.iter().filter(|x| elf.shdr_strtab.get_at(x.sh_name) == Some(".comment")) {
            let (lo, hi) = (sec.sh_offset as usize, sec.sh_offset.saturating_add(sec.sh_size) as usize);
            if hi <= s.img.data.len() {
                for text in String::from_utf8_lossy(&s.img.data[lo..hi]).split('\0') { note(text); }
            }
        }
    }
    let rich = s.img.is_pe && rich_header(&s.img.data);
    let visual_c = versions.remove("Microsoft Visual C++").is_some();
    let mut out = Vec::new();
    if rich || visual_c { out.push(format!("Microsoft Visual C++ ({})", if rich { "the Rich header" } else { "a text in the file says so" })); }
    for (name, version) in versions {
        out.push(format!("{name}{} (a text in the file says so)", version.map_or(String::new(), |v| format!(" {v}"))));
    }
    out
}

/// A function as the reading names it: its C++ name spelled out where it
/// has one, and in at most 60 characters.
fn readable(name: &str) -> String {
    let full = crate::symbols_ext::demangle(name).unwrap_or_else(|| name.to_string());
    let mut chars = full.chars();
    let mut out: String = chars.by_ref().take(60).collect();
    if chars.next().is_some() { out.push('…'); }
    out
}

fn named(s: &Session, set: &BTreeSet<u64>) -> Vec<(u64, String)> {
    set.iter().map(|&va| (va, readable(&s.name(va)))).collect()
}

/// The reading of the open program.
pub fn explain(s: &Session) -> Report {
    let info = s.info();
    let users = import_users(s);
    let an = s.an.as_deref();

    // the file
    let mut file: Vec<(String, String)> = vec![
        ("file".into(), s.img.path.clone()),
        ("format".into(), format!("{} ({}-bit)", info.format.name(), info.bitness)),
        ("size".into(), format!("{} bytes", thousands(info.file_size))),
        ("sha256".into(), info.sha256.clone()),
    ];
    let kind = kind(s);
    if !kind.is_empty() { file.push(("kind".into(), kind.clone())); }
    let made = made_with(s);
    if !made.is_empty() { file.push(("made with".into(), made.join("; "))); }
    // the end of the last section and of the file's tables: what follows is an overlay
    let mut raw_end = 0usize;
    let mut signed = 0usize;
    let mut entropy_max = 0f64;
    let mut packed_section: Option<(String, f64, usize)> = None;
    match goblin::Object::parse(&s.img.data) {
        Ok(goblin::Object::PE(pe)) => {
            raw_end = pe.sections.iter().map(|x| x.pointer_to_raw_data as usize + x.size_of_raw_data as usize).max().unwrap_or(0);
            use goblin::pe::data_directories::DataDirectories;
            let dir = |get: fn(&DataDirectories) -> Option<&goblin::pe::data_directories::DataDirectory>| {
                pe.header.optional_header.as_ref().and_then(|oh| get(&oh.data_directories)).map_or(0, |d| d.size)
            };
            let time = pe.header.coff_header.time_date_stamp as i64;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(i64::MAX, |d| d.as_secs() as i64);
            if time >= 315_532_800 {
                let (y, m, day) = civil(time / 86_400);
                file.push(("built".into(), format!("{y:04}-{m:02}-{day:02}{}", if time > now + 86_400 { " (in the future, so wrong: a date in the file can be anything)" } else { " (the date written in the file: it can be anything)" })));
            }
            signed = dir(DataDirectories::get_certificate_table) as usize;
            file.push(("digital signature".into(), if signed > 8 { format!("present ({} bytes)", thousands(signed)) } else { "none".into() }));
            file.push((".NET".into(), if dir(DataDirectories::get_clr_runtime_header) > 0 { "yes".into() } else { "no".into() }));
            file.push(("code before the entry point".into(), if dir(DataDirectories::get_tls_table) > 0 { "yes: TLS callbacks".into() } else { "none".into() }));
        }
        Ok(goblin::Object::Elf(elf)) => {
            let table_end = elf.header.e_shoff as usize + elf.section_headers.len() * elf.header.e_shentsize as usize;
            // (a section that occupies no bytes in the file, `.bss`, ends where its data would)
            let last = elf.section_headers.iter().filter(|x| x.sh_type != 8).map(|x| x.sh_offset as usize + x.sh_size as usize).max().unwrap_or(0);
            raw_end = table_end.max(last);
            file.push(("dynamic loader".into(), elf.interpreter.map_or("none: a static program".to_string(), |i| format!("{i}"))));
        }
        Ok(goblin::Object::Mach(goblin::mach::Mach::Binary(mo))) => {
            use goblin::mach::load_command::CommandVariant;
            raw_end = mo.segments.iter().map(|x| x.fileoff as usize + x.filesize as usize).max().unwrap_or(0);
            // the signature Apple's tools append
            if let Some(end) = mo.load_commands.iter().find_map(|lc| match &lc.command {
                CommandVariant::CodeSignature(c) => Some(c.dataoff as usize + c.datasize as usize), _ => None }) {
                raw_end = raw_end.max(end);
            }
        }
        _ => {}
    }
    for sec in s.img.sections.iter().filter(|x| x.executable) {
        let (lo, len) = ((sec.va_start.saturating_sub(s.img.image_base)) as usize, (sec.va_end.saturating_sub(sec.va_start)).min(1 << 26) as usize);
        let Some(bytes) = s.img.rva_slice(lo, len) else { continue };
        let e = entropy(bytes);
        if e > entropy_max { entropy_max = e; }
        if e >= 7.2 && bytes.len() >= 16_384 { packed_section = Some((sec.name.clone(), e, bytes.len())); }
    }
    if !info.exports.is_empty() {
        let names = info.exports.iter().take(8).map(|e| e.name.as_str()).collect::<Vec<_>>().join(", ");
        file.push(("offers".into(), format!("{} exported functions: {names}{}", thousands(info.exports.len()), if info.exports.len() > 8 { ", …" } else { "" })));
    }
    if !info.libraries.is_empty() {
        let shown = info.libraries.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        file.push(("needs".into(), format!("{shown}{}: {} imported functions", if info.libraries.len() > 6 { ", …" } else { "" }, thousands(info.imports.len()))));
    }
    file.push(("found".into(), format!("{} functions ({} named, {} thunks, {} incomplete, {} never returning), {} strings",
        thousands(info.functions), thousands(info.named), thousands(info.thunks), thousands(info.incomplete), thousands(info.noreturn), thousands(info.strings))));

    // what it can do: what the author's functions call, the compiler's own library left out
    let import_names: Vec<String> = s.img.imports.iter().map(|(_, name)| name.clone()).chain(s.imports.values().cloned()).collect();
    let is_cap = |cap: &Recognised, name: &str| {
        let b = base(name);
        cap.exact.contains(&b.as_str()) || cap.prefix.iter().any(|p| b.starts_with(p) && b.len() > p.len())
    };
    let callers_of = |b: &str| users.iter().filter(|(used, _)| base(used) == b).flat_map(|(_, w)| w.iter().copied()).collect::<BTreeSet<u64>>();
    // (function, the library functions it calls, by their base name)
    let mut calls_of: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for (name, who) in &users {
        for &f in who { calls_of.entry(f).or_default().insert(base(name)); }
    }
    let library_code = |f: u64| runtime(&s.name(f)) || calls_of.get(&f).is_some_and(startup_by_calls);
    let author = |who: &BTreeSet<u64>| who.iter().any(|f| !library_code(*f));
    let mut capabilities = Vec::new();
    let mut startup_only = Vec::new();
    let mut nothing_for = Vec::new();
    // how many capabilities each function touches
    let mut weight: BTreeMap<u64, usize> = BTreeMap::new();
    for cap in CAPABILITIES.iter().filter(|_| !import_names.is_empty()) {
        // each imported function that says it, and the functions that call it
        let mut known: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        for name in &import_names {
            if is_cap(cap, name) { known.entry(name.clone()).or_default().extend(callers_of(&base(name))); }
        }
        if known.is_empty() { nothing_for.push(cap.name); continue; }
        // (a call nobody was found to make stays: the author may make it)
        let (own, library): (Vec<(String, BTreeSet<u64>)>, Vec<(String, BTreeSet<u64>)>) =
            known.into_iter().partition(|(_, who)| who.is_empty() || author(who));
        if own.is_empty() {
            startup_only.push((cap.name.to_string(), library.into_iter().map(|(n, _)| n).collect()));
            continue;
        }
        let mut functions = BTreeSet::new();
        for who in own.iter().map(|(_, who)| who) { functions.extend(who.iter().copied().filter(|f| !library_code(*f))); }
        for &f in &functions { *weight.entry(f).or_default() += 1; }
        capabilities.push(Capability { name: cap.name, what: cap.what, apis: own.into_iter().map(|(n, _)| n).collect(), functions: named(s, &functions) });
    }

    // (function, the imported functions it calls), the remarkable ones first
    let mut uses: BTreeMap<u64, Vec<(bool, String)>> = BTreeMap::new();
    for (name, who) in &users {
        let remarkable = CAPABILITIES.iter().filter(|c| REMARKABLE.contains(&c.name)).any(|c| is_cap(c, name));
        for &f in who { uses.entry(f).or_default().push((!remarkable, name.clone())); }
    }
    for list in uses.values_mut() { list.sort(); }

    // the texts worth a look
    let mut texts = Vec::new();
    let mut by_kind: BTreeMap<&str, Vec<TextFinding>> = BTreeMap::new();
    for item in s.strings() {
        let Some((item_kind, part)) = classify(&item.text) else { continue };
        let sites = an.and_then(|a| a.data_refs.get(&item.address)).map_or(&[][..], |v| v.as_slice());
        let mut functions = BTreeSet::new();
        for &site in sites { if let Some(f) = s.function_containing(site) { functions.insert(f.va); } }
        by_kind.entry(item_kind).or_default().push(TextFinding { kind: item_kind, address: item.address, excerpt: part, functions: named(s, &functions) });
    }
    for item_kind in KINDS {
        if let Some(list) = by_kind.remove(item_kind) {
            let mut list = list;
            // what the code reads first, then by address
            list.sort_by_key(|t| (t.functions.is_empty(), t.address));
            texts.extend(list.into_iter().take(MOST));
        }
    }

    // packing
    let mut packing = Vec::new();
    for sec in &s.img.sections {
        let low = sec.name.to_lowercase();
        if PACKER_SECTIONS.contains(&low.as_str()) { packing.push(format!("a section is named `{}`: a packer's", sec.name)); }
    }
    let head = &s.img.data[..s.img.data.len().min(4096)];
    if head.windows(4).any(|w| w == b"UPX!") { packing.push("the file carries the mark `UPX!`".into()); }
    if let Some((name, e, len)) = packed_section {
        packing.push(format!("section {name} has an entropy of {e:.2} over {} bytes: packed or encrypted", thousands(len)));
    }
    if s.img.is_pe && s.img.imports.len() <= 12 && s.img.data.len() >= 200_000 && !made.iter().any(|m| m.starts_with("Go") || m.starts_with("Rust")) {
        packing.push(format!("only {} imported functions for a file of {} bytes: a packer hides the rest (so does a program with its whole run-time inside)", thousands(s.img.imports.len()), thousands(s.img.data.len())));
    }
    let overlay = s.img.data.len().saturating_sub(raw_end).saturating_sub(signed);
    if overlay > 512 && matches!(info.format, crate::image::Format::Pe | crate::image::Format::Elf | crate::image::Format::MachO) {
        packing.push(format!("{} bytes follow the sections and the tables (an overlay)", thousands(overlay)));
    }
    if s.img.entry != 0 && s.img.section_of(s.img.entry).is_none_or(|x| !x.executable)
        && matches!(info.format, crate::image::Format::Pe | crate::image::Format::Elf | crate::image::Format::MachO) {
        packing.push(format!("the entry point ({:#x}) is outside the sections marked as code", s.img.entry));
    }
    file.push(("packing".into(), if packing.is_empty() { format!("no sign of it (the highest entropy of a code section: {entropy_max:.2})") } else { "see below".into() }));

    // where to start
    let mut start: Vec<(u64, String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |va: u64, why: String| {
        if seen.insert(va) { start.push((va, readable(&s.name(va)), why)); }
    };
    if let Some(f) = an.and_then(|a| a.function_containing(s.img.entry)) {
        push(f.va, "the entry point".into());
    }
    if let Some(an) = an {
        // the functions that touch the most of what the program can do
        let mut used = weight.into_iter().collect::<Vec<_>>();
        used.sort_by_key(|(f, w)| std::cmp::Reverse((*w, std::cmp::Reverse(*f))));
        for (f, w) in used.into_iter().take(6) {
            let calls = uses.get(&f).into_iter().flatten().take(6).map(|(_, n)| n.as_str()).collect::<Vec<_>>().join(", ");
            push(f, format!("touches {w} of the above, calls {calls}"));
        }
        let mut largest = an.functions.iter().collect::<Vec<_>>();
        largest.sort_by_key(|f| std::cmp::Reverse(f.code_size()));
        for f in largest.into_iter().take(3) {
            push(f.va, format!("the largest function ({} bytes of code)", thousands(f.code_size() as usize)));
        }
    }

    // the reading in one sentence
    let made_names = made.iter().map(|m| m.split(" (").next().unwrap_or(m)).collect::<Vec<_>>().join(", ");
    let mut summary = format!("A {}-bit {}: {} of {} bytes{}.", info.bitness, info.format.name(), if kind.is_empty() { "a file" } else { kind.as_str() },
        thousands(info.file_size), if made_names.is_empty() { String::new() } else { format!(", made with {made_names}") });
    if capabilities.is_empty() && !import_names.is_empty() {
        summary.push_str(" What its calls say: nothing recognised among the functions it imports.");
    } else if !capabilities.is_empty() {
        summary.push_str(&format!(" What its calls say: {}.", capabilities.iter().map(|c| format!("{} ({})", c.what, c.name)).collect::<Vec<_>>().join("; ")));
    }
    if !nothing_for.is_empty() { summary.push_str(&format!(" Nothing imported for: {}.", nothing_for.join(", "))); }
    summary.push_str(&format!(" {}", if packing.is_empty() { "No sign of packing.".to_string() } else { format!("Signs of packing: {}.", packing[0].trim_end_matches('.')) }));

    Report { summary, file, capabilities, startup_only, nothing_for, texts, packing, start }
}

/// The reading as a person reads it.
pub fn render(r: &Report) -> String {
    // a function nothing names shows its address
    let shown = |(va, name): &(u64, String)| if name.starts_with("sub_") { format!("{va:#x}") } else { name.clone() };
    let mut out = format!("In short: {}\n\n", r.summary);
    for (what, value) in &r.file {
        out.push_str(&format!("{:<26} {value}\n", format!("{what}:")));
    }
    out.push_str("\nWhat it can do\n");
    if r.capabilities.is_empty() && r.startup_only.is_empty() {
        out.push_str(if r.nothing_for.is_empty() {
            "  nothing to read in: the file imports no function (a DOS or a raw program calls the system by interrupts, which this reading does not follow)\n"
        } else {
            "  nothing recognised among the functions it imports\n"
        });
    }
    for c in &r.capabilities {
        out.push_str(&format!("  {:<14} {}\n", c.name, c.what));
        let apis = c.apis.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        out.push_str(&format!("  {:<14} {apis}{}\n", "", if c.apis.len() > 6 { ", …" } else { "" }));
        let who = c.functions.iter().take(4).map(shown).collect::<Vec<_>>().join(", ");
        if !who.is_empty() { out.push_str(&format!("  {:<14} used by {who}{}\n", "", if c.functions.len() > 4 { ", …" } else { "" })); }
    }
    for (name, apis) in &r.startup_only {
        out.push_str(&format!("  {:<14} only the compiler's own code calls {}\n", name, apis.join(", ")));
    }
    if !r.nothing_for.is_empty() {
        out.push_str(&format!("  nothing found for: {}\n", r.nothing_for.join(", ")));
    }
    out.push_str("\nTexts worth a look\n");
    if r.texts.is_empty() { out.push_str("  none\n"); }
    let mut last = "";
    for t in &r.texts {
        if t.kind != last { out.push_str(&format!("  {}\n", t.kind)); last = t.kind; }
        let who = t.functions.iter().take(3).map(shown).collect::<Vec<_>>().join(", ");
        out.push_str(&format!("      {:#018x}  \"{}\"{}\n", t.address, t.excerpt, if who.is_empty() { String::new() } else { format!("   read by {who}") }));
    }
    out.push_str("\nPacking\n");
    if r.packing.is_empty() {
        let said = r.file.iter().find(|(w, _)| w.as_str() == "packing").map_or(String::from("no sign of it"), |(_, v)| v.clone());
        out.push_str(&format!("  {said}\n"));
    }
    for hint in &r.packing { out.push_str(&format!("  {hint}\n")); }
    out.push_str("\nWhere to start\n");
    for (va, name, why) in &r.start {
        out.push_str(&format!("  {va:#018x}  {:<24} {why}\n", if name.starts_with("sub_") { String::new() } else { name.clone() }));
    }
    if r.start.is_empty() { out.push_str("  (no function was found to read)\n"); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_sorted_by_what_it_holds() {
        assert_eq!(classify("see https://example.org/a?b=1\" end"), Some(("web address", "https://example.org/a?b=1".into())));
        assert_eq!(classify(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"), Some(("registry key", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into())));
        assert_eq!(classify("cmd /c whoami"), Some(("command", "cmd /c whoami".into())));
        assert_eq!(classify(r"C:\Windows\System32\x.dll"), Some(("path", r"C:\Windows\System32\x.dll".into())));
        assert_eq!(classify("write to admin@example.com"), Some(("e-mail", "admin@example.com".into())));
        assert_eq!(classify("download from evil.example.net now"), Some(("domain", "evil.example.net".into())));
        assert_eq!(classify("api_key=abcd"), Some(("credential", "api_key=abcd".into())));
        assert_eq!(classify(&"QkFTRTY0RERSU0dGRw==".repeat(8)).unwrap().0, "encoded blob");
        for plain in ["hello", "kernel32.dll", "version 1.2.3", "x.y", "a@b"] { assert_eq!(classify(plain), None, "{plain}"); }
    }

    #[test]
    fn a_version_follows_the_tool_s_name() {
        assert_eq!(version_after("gcc: (ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0", "gcc: ("), Some("11.4.0".into()));
        assert_eq!(version_after("go1.22.3", "go"), Some("1.22.3".into()));
        assert_eq!(version_after("clang version 14.0.0-1ubuntu1.1", "clang version"), Some("14.0.0".into()));
        assert_eq!(version_after("rustc version 1.78.0 (9b00956e5 2024-04-29)", "rustc version"), Some("1.78.0".into()));
        assert_eq!(version_after("linker: lld", "linker: "), None);
    }

    #[test]
    fn the_rich_header_is_read_by_its_key() {
        let key = 0x1234_5678u32;
        let mut pe = vec![0u8; 0x100];
        pe[0x40..0x44].copy_from_slice(&(0x536E_6144u32 ^ key).to_le_bytes());
        pe[0x4c..0x50].copy_from_slice(b"Rich"); pe[0x50..0x54].copy_from_slice(&key.to_le_bytes());
        assert!(rich_header(&pe));
        pe[0x40] ^= 1;
        assert!(!rich_header(&pe));
        assert!(!rich_header(b"Rich\0\0\0\0"));
    }

    #[test]
    fn names_are_compared_without_their_decoration() {
        assert_eq!(base("__imp_X"), "x");
        assert_eq!(base("_printf"), "printf");
        assert_eq!(base("foo@plt"), "foo");
        assert_eq!(base("Bar@12"), "bar");
        assert_eq!(base("WSAStartup"), "wsastartup");
    }

    #[test]
    fn the_library_of_the_compiler_is_known_by_its_name_or_its_calls() {
        assert!(runtime("__security_init_cookie") && runtime("__scrt_common_main_seh") && runtime("frame_dummy"));
        // (a C++ template holds the author's own code as much as the library's)
        assert!(!runtime("main") && !runtime("?resizeWindow@Agent@@AEAAXHH@Z") && !runtime("_ZNSt6__ndk16vectorIiNS_9allocatorIiEEE9push_backERKi"));
        let walk = ["rtlcapturecontext", "rtllookupfunctionentry", "rtlvirtualunwind", "setunhandledexceptionfilter"].into_iter().map(String::from).collect();
        assert!(startup_by_calls(&walk));
        let timing = ["gettickcount", "queryperformancecounter"].into_iter().map(String::from).collect();
        assert!(!startup_by_calls(&timing));
    }

    #[test]
    fn days_become_dates_and_numbers_breathe() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_723), (2024, 1, 1));
        assert_eq!(civil(19_724), (2024, 1, 2));
        assert_eq!(thousands(1_234_567), "1 234 567");
        assert_eq!(thousands(999), "999");
        assert_eq!(mach_kind(2), "a program");
        assert_eq!(mach_kind(6), "a dynamic library");
    }

    #[test]
    fn a_long_name_is_cut_short() {
        assert_eq!(readable("sub_140001000"), "sub_140001000");
        let long = readable(&"?".to_string().repeat(200));
        assert_eq!(long.chars().count(), 61);
        assert!(long.ends_with('…'));
    }
}
