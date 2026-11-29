//! Symbolic constants for arguments of well-known functions (`open` flags,
//! `lseek` whence, `open` modes in octal), with the values of the platform:
//! the Microsoft CRT for PE files, Linux for ELF.

/// (name, value) pairs: an access mode (exclusive values in the low bits)
/// and flags (single bits) for `open`.
const LINUX_ACCESS: &[(&str, u64)] = &[("O_RDONLY", 0), ("O_WRONLY", 1), ("O_RDWR", 2)];
const LINUX_OPEN: &[(&str, u64)] = &[("O_CREAT", 0x40), ("O_EXCL", 0x80), ("O_NOCTTY", 0x100), ("O_TRUNC", 0x200),
    ("O_APPEND", 0x400), ("O_NONBLOCK", 0x800), ("O_DIRECTORY", 0x10000), ("O_NOFOLLOW", 0x20000), ("O_CLOEXEC", 0x80000)];
const MS_ACCESS: &[(&str, u64)] = &[("_O_RDONLY", 0), ("_O_WRONLY", 1), ("_O_RDWR", 2)];
const MS_OPEN: &[(&str, u64)] = &[("_O_APPEND", 0x8), ("_O_RANDOM", 0x10), ("_O_SEQUENTIAL", 0x20), ("_O_TEMPORARY", 0x40),
    ("_O_NOINHERIT", 0x80), ("_O_CREAT", 0x100), ("_O_TRUNC", 0x200), ("_O_EXCL", 0x400), ("_O_SHORT_LIVED", 0x1000),
    ("_O_TEXT", 0x4000), ("_O_BINARY", 0x8000), ("_O_WTEXT", 0x10000), ("_O_U16TEXT", 0x20000), ("_O_U8TEXT", 0x40000)];
const MS_MODE: &[(&str, u64)] = &[("_O_TEXT", 0x4000), ("_O_BINARY", 0x8000), ("_O_WTEXT", 0x10000), ("_O_U16TEXT", 0x20000), ("_O_U8TEXT", 0x40000)];
const MS_PERM: &[(&str, u64)] = &[("_S_IWRITE", 0x80), ("_S_IREAD", 0x100)];
const WHENCE: &[(&str, u64)] = &[("SEEK_SET", 0), ("SEEK_CUR", 1), ("SEEK_END", 2)];
const LINUX_SIGNALS: &[(&str, u64)] = &[("SIGHUP", 1), ("SIGINT", 2), ("SIGQUIT", 3), ("SIGILL", 4), ("SIGTRAP", 5), ("SIGABRT", 6),
    ("SIGBUS", 7), ("SIGFPE", 8), ("SIGKILL", 9), ("SIGUSR1", 10), ("SIGSEGV", 11), ("SIGUSR2", 12), ("SIGPIPE", 13),
    ("SIGALRM", 14), ("SIGTERM", 15), ("SIGCHLD", 17)];
const MS_SIGNALS: &[(&str, u64)] = &[("SIGINT", 2), ("SIGILL", 4), ("SIGFPE", 8), ("SIGSEGV", 11), ("SIGTERM", 15), ("SIGBREAK", 21), ("SIGABRT", 22)];

pub enum Kind {
    /// Access mode in the low two bits, then flags.
    OpenFlags,
    /// Flags only.
    Flags(&'static [(&'static str, u64)]),
    /// One value among these.
    Enum(&'static [(&'static str, u64)]),
    /// A permission mode: octal.
    Octal,
    /// A character: 'c'.
    Char,
}

/// What argument `i` of `func` holds.
pub fn kind(func: &str, i: usize, pe: bool) -> Option<Kind> {
    let f = func.trim_start_matches('_');
    Some(match (f, i) {
        ("open" | "open64" | "openat", 1) if f != "openat" => Kind::OpenFlags,
        ("openat", 2) => Kind::OpenFlags,
        ("open", 2) if pe => Kind::Flags(MS_PERM),
        ("open" | "open64" | "creat", 2) | ("openat", 3) | ("mkdir" | "chmod" | "fchmod", 1) | ("umask", 0) if !pe => Kind::Octal,
        ("setmode", 1) if pe => Kind::Flags(MS_MODE),
        ("lseek" | "lseek64" | "fseek" | "fseeko" | "_lseeki64" | "lseeki64" | "fseeki64", 2) => Kind::Enum(WHENCE),
        ("signal" | "raise" | "kill", _) if (f == "kill" && i == 1) || (f != "kill" && i == 0) =>
            Kind::Enum(if pe { MS_SIGNALS } else { LINUX_SIGNALS }),
        // functions taking a character
        ("strchr" | "strrchr" | "wcschr" | "wcsrchr" | "memchr" | "wmemchr" | "strchrnul" | "index" | "rindex", 1)
        | ("putchar" | "toupper" | "tolower" | "towupper" | "towlower" | "isalpha" | "isdigit" | "isspace" | "isalnum" | "isupper"
            | "islower" | "isxdigit" | "isprint" | "ispunct" | "iscntrl" | "isgraph" | "putwchar", 0)
        | ("fputc" | "putc" | "ungetc" | "fputwc" | "putwc", 0) | ("memset", 1) => Kind::Char,
        _ => return None,
    })
}

/// The symbolic form of `v`, and the names it uses with their values.
pub fn render(k: &Kind, v: u64, pe: bool) -> Option<(String, Vec<(&'static str, u64)>)> {
    match k {
        Kind::Octal => (v <= 0o7777).then(|| (format!("0{v:o}"), vec![])),
        Kind::Char => char_literal(v).map(|c| (c, vec![])),
        Kind::Enum(t) => t.iter().find(|(_, x)| *x == v).map(|(n, x)| (n.to_string(), vec![(*n, *x)])),
        Kind::Flags(t) => flags(t, v).map(|(s, u)| (s, u)),
        Kind::OpenFlags => {
            let (acc, fl) = if pe { (MS_ACCESS, MS_OPEN) } else { (LINUX_ACCESS, LINUX_OPEN) };
            let (an, av) = *acc.iter().find(|(_, x)| *x == v & 3)?;
            let mut used = vec![(an, av)];
            let mut parts = vec![an.to_string()];
            if v & !3 != 0 {
                let (s, u) = flags(fl, v & !3)?;
                parts.push(s);
                used.extend(u);
            }
            Some((parts.join(" | "), used))
        }
    }
}

/// `'c'` for a printable ASCII character (and the usual escapes); none for 0
/// (memset(p, 0, n) reads better as 0).
pub fn char_literal(v: u64) -> Option<String> {
    Some(match v {
        0x0a => r"'\n'".into(),
        0x09 => r"'\t'".into(),
        0x0d => r"'\r'".into(),
        0x27 => r"'\''".into(),
        0x5c => r"'\\'".into(),
        0x20..=0x7e => format!("'{}'", v as u8 as char),
        _ => return None,
    })
}

/// Exact decomposition of `v` into the single-bit flags of `t`.
fn flags(t: &'static [(&'static str, u64)], v: u64) -> Option<(String, Vec<(&'static str, u64)>)> {
    let mut rest = v;
    let mut used = Vec::new();
    for &(n, x) in t {
        if x != 0 && rest & x == x { rest &= !x; used.push((n, x)); }
    }
    (rest == 0 && !used.is_empty()).then(|| (used.iter().map(|u| u.0).collect::<Vec<_>>().join(" | "), used))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn open_flags_and_modes() {
        let k = kind("open", 1, false).unwrap();
        assert_eq!(render(&k, 0x241, false).unwrap().0, "O_WRONLY | O_CREAT | O_TRUNC");
        assert_eq!(render(&kind("open", 2, false).unwrap(), 0x1a4, false).unwrap().0, "0644");
        assert_eq!(render(&kind("_open", 1, true).unwrap(), 0x8301, true).unwrap().0, "_O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY");
        assert_eq!(render(&kind("_setmode", 1, true).unwrap(), 0x8000, true).unwrap().0, "_O_BINARY");
        assert!(render(&kind("open", 1, false).unwrap(), 0x3, false).is_none());
    }
    #[test]
    fn characters() {
        let k = kind("strrchr", 1, true).unwrap();
        assert_eq!(render(&k, 0x2e, true).unwrap().0, "'.'");
        assert_eq!(render(&kind("putchar", 0, false).unwrap(), 10, false).unwrap().0, r"'\n'");
        assert_eq!(render(&kind("strchr", 1, false).unwrap(), 0x5c, false).unwrap().0, r"'\\'");
        assert!(render(&kind("memset", 1, false).unwrap(), 0, false).is_none());
    }
}
