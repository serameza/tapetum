//! The native window is Win32. Other hosts get the CLI only.

pub fn run(_path: Option<String>) -> Result<(), String> {
    Err("the `ui` window is Windows-only; use the CLI commands on this host".into())
}
