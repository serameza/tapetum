//! Remote debug session.
//!
//! The shape follows what established debuggers expose (a server that listens,
//! an agent that calls back), without their wire formats. Here the server is
//! `dbg-serve` and the client is `dbg --remote host:port`. The payload is our
//! own length-prefixed framing. Loopback may omit `--key`. Any other address
//! requires a key of at least 8 characters.
//!
//! Security model: an authenticated client may spawn any program with any
//! arguments, or attach to any process, as the user running `dbg-serve`. The
//! key is a shared secret sent in clear text (no TLS), so off loopback it must
//! only cross a trusted network. Without a key, any local process can do the
//! same through loopback. One session runs at a time.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

#[cfg(windows)]
use crate::debugger::{self, DebugOpt};
use crate::dosdbg;
use crate::linuxdbg;

const TAG_HELLO: u8 = 1;
const TAG_OK: u8 = 2;
const TAG_DEBUG: u8 = 3;
const TAG_LOG: u8 = 4;
const TAG_RESULT: u8 = 5;
const TAG_ERR: u8 = 6;
const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Largest frame accepted before the key is checked.
const MAX_HELLO: usize = 256;

#[derive(Clone, Debug)]
pub struct DebugReq {
    pub bits: u32,
    pub base: u64,
    pub image_len: u64,
    pub bps: Vec<u64>,
    pub path: String,
    pub args: String,
    /// Keep the debuggee after the last hit. The 16-bit emulator ignores this.
    pub hold: bool,
    /// `0` spawns `path`. Any other value attaches. Ignored for 16-bit.
    pub pid: u32,
    pub hw: Vec<u64>,
    pub mem: Vec<(u64, u32)>,
}

pub fn serve(addr: &str, key: &str) -> Result<(), String> {
    let (host, _) = split_host(addr)?;
    if !is_loopback(&host) && key.len() < 8 {
        return Err("--key of at least 8 characters is required when --listen is not loopback".into());
    }
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    eprintln!("rea-dbg listening on {addr} ({})", linuxdbg::note());
    eprintln!("warning: clients holding the key can run any program as this user");
    if key.is_empty() {
        eprintln!("warning: no --key: any local process can use this server");
    } else if !is_loopback(&host) {
        eprintln!("warning: the key travels in clear text, use a trusted network only");
    }
    for conn in listener.incoming() {
        match conn {
            Ok(sock) => {
                if let Err(e) = session(sock, key) {
                    eprintln!("session: {e}");
                }
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
    Ok(())
}

pub fn session(mut sock: TcpStream, key: &str) -> Result<(), String> {
    // The accept loop is serial: an unauthenticated peer gets a short timeout
    // and a small frame so it cannot hold the server or a large buffer.
    sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(60))).ok();
    let (tag, hello) = read_frame(&mut sock, MAX_HELLO)?;
    if tag != TAG_HELLO {
        return write_err(&mut sock, "expected HELLO");
    }
    if !same_key(&hello, key.as_bytes()) {
        return write_err(&mut sock, "bad key");
    }
    sock.set_read_timeout(Some(Duration::from_secs(60))).ok();
    write_frame(&mut sock, TAG_OK, b"rea-dbg/1")?;
    let (tag, body) = read_frame(&mut sock, MAX_FRAME)?;
    if tag != TAG_DEBUG {
        return write_err(&mut sock, "expected DEBUG");
    }
    let req = decode_req(&body)?;
    let mut sock2 = sock.try_clone().map_err(|e| e.to_string())?;
    let result = run_req(&req, &mut |line| {
        let _ = write_frame(&mut sock2, TAG_LOG, line.as_bytes());
    });
    match result {
        Ok(hits) => write_frame(&mut sock, TAG_RESULT, &hits.to_le_bytes()),
        Err(e) => write_err(&mut sock, &e),
    }
}

pub fn client_debug(
    addr: &str,
    key: &str,
    req: &DebugReq,
    log: &mut dyn FnMut(&str),
) -> Result<usize, String> {
    let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(60))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(60))).ok();
    write_frame(&mut sock, TAG_HELLO, key.as_bytes())?;
    let (tag, body) = read_frame(&mut sock, MAX_FRAME)?;
    if tag == TAG_ERR {
        return Err(frame_text(&body));
    }
    if tag != TAG_OK {
        return Err(format!("remote hello rejected (tag {tag})"));
    }
    write_frame(&mut sock, TAG_DEBUG, &encode_req(req))?;
    loop {
        let (tag, body) = read_frame(&mut sock, MAX_FRAME)?;
        match tag {
            TAG_LOG => log(&frame_text(&body)),
            TAG_RESULT => {
                if body.len() < 8 {
                    return Err("short RESULT".into());
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&body[..8]);
                return Ok(u64::from_le_bytes(b) as usize);
            }
            TAG_ERR => return Err(frame_text(&body)),
            _ => return Err(format!("unexpected tag {tag}")),
        }
    }
}

fn run_req(req: &DebugReq, log: &mut dyn FnMut(&str)) -> Result<usize, String> {
    log(&linuxdbg::note());
    if req.bits == 16 {
        if req.pid != 0 || !req.hw.is_empty() || req.hold || !req.mem.is_empty() {
            log("16-bit emulator ignores --pid, --hwbp, --hold and --mem");
        }
        return dosdbg::debug_path(&req.path, &req.bps, log);
    }
    #[cfg(windows)]
    {
        let opt = DebugOpt {
            hold: req.hold,
            pid: if req.pid == 0 { None } else { Some(req.pid) },
            hw: req.hw.clone(),
            mem: req.mem.clone(),
        };
        return debugger::debug_process(
            &req.path,
            req.base,
            req.image_len,
            &req.args,
            &req.bps,
            log,
            &opt,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = (req.hold, req.pid, &req.hw, &req.mem);
        linuxdbg::debug_path(&req.path, &req.bps, log)
    }
}

pub fn is_loopback(host: &str) -> bool {
    host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
}

fn split_host(addr: &str) -> Result<(String, String), String> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("address {addr} needs host:port"))?;
    if host.is_empty() || port.is_empty() {
        return Err(format!("address {addr} needs host:port"));
    }
    Ok((host.to_string(), port.to_string()))
}

fn encode_req(r: &DebugReq) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&r.bits.to_le_bytes());
    v.extend_from_slice(&r.base.to_le_bytes());
    v.extend_from_slice(&r.image_len.to_le_bytes());
    v.extend_from_slice(&(r.bps.len() as u32).to_le_bytes());
    for b in &r.bps {
        v.extend_from_slice(&b.to_le_bytes());
    }
    push_str(&mut v, &r.path);
    push_str(&mut v, &r.args);
    v.push(u8::from(r.hold));
    v.extend_from_slice(&r.pid.to_le_bytes());
    v.extend_from_slice(&(r.hw.len() as u32).to_le_bytes());
    for h in &r.hw {
        v.extend_from_slice(&h.to_le_bytes());
    }
    v.extend_from_slice(&(r.mem.len() as u32).to_le_bytes());
    for (addr, len) in &r.mem {
        v.extend_from_slice(&addr.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
    }
    v
}

fn decode_req(mut body: &[u8]) -> Result<DebugReq, String> {
    let bits = take_u32(&mut body)?;
    let base = take_u64(&mut body)?;
    let image_len = take_u64(&mut body)?;
    let n = take_u32(&mut body)? as usize;
    if n > 64 {
        return Err("too many breakpoints".into());
    }
    let mut bps = Vec::with_capacity(n);
    for _ in 0..n {
        bps.push(take_u64(&mut body)?);
    }
    let path = take_str(&mut body)?;
    let args = take_str(&mut body)?;
    if body.is_empty() {
        return Ok(DebugReq {
            bits, base, image_len, bps, path, args,
            hold: false, pid: 0, hw: Vec::new(), mem: Vec::new(),
        });
    }
    let hold = take_u8(&mut body)? != 0;
    let pid = take_u32(&mut body)?;
    let n_hw = take_u32(&mut body)? as usize;
    if n_hw > 4 {
        return Err("too many hardware breakpoints".into());
    }
    let mut hw = Vec::with_capacity(n_hw);
    for _ in 0..n_hw {
        hw.push(take_u64(&mut body)?);
    }
    let n_mem = take_u32(&mut body)? as usize;
    if n_mem > 16 {
        return Err("too many memory probes".into());
    }
    let mut mem = Vec::with_capacity(n_mem);
    for _ in 0..n_mem {
        let addr = take_u64(&mut body)?;
        let len = take_u32(&mut body)?.min(64);
        mem.push((addr, len));
    }
    Ok(DebugReq { bits, base, image_len, bps, path, args, hold, pid, hw, mem })
}

fn take_u8(body: &mut &[u8]) -> Result<u8, String> {
    if body.is_empty() {
        return Err("truncated request".into());
    }
    let b = body[0];
    *body = &body[1..];
    Ok(b)
}

fn push_str(v: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    v.extend_from_slice(&(b.len() as u32).to_le_bytes());
    v.extend_from_slice(b);
}

fn take_u32(body: &mut &[u8]) -> Result<u32, String> {
    if body.len() < 4 {
        return Err("truncated request".into());
    }
    let mut b = [0u8; 4];
    b.copy_from_slice(&body[..4]);
    *body = &body[4..];
    Ok(u32::from_le_bytes(b))
}

fn take_u64(body: &mut &[u8]) -> Result<u64, String> {
    if body.len() < 8 {
        return Err("truncated request".into());
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&body[..8]);
    *body = &body[8..];
    Ok(u64::from_le_bytes(b))
}

fn take_str(body: &mut &[u8]) -> Result<String, String> {
    let n = take_u32(body)? as usize;
    if body.len() < n {
        return Err("truncated string".into());
    }
    let s = std::str::from_utf8(&body[..n]).map_err(|_| "path is not utf-8".to_string())?;
    *body = &body[n..];
    Ok(s.to_string())
}

fn frame_text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).into_owned()
}

fn write_err(sock: &mut TcpStream, msg: &str) -> Result<(), String> {
    write_frame(sock, TAG_ERR, msg.as_bytes())
}

fn write_frame(sock: &mut TcpStream, tag: u8, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_FRAME {
        return Err("frame too large".into());
    }
    let n = payload.len() as u32;
    sock.write_all(&[tag]).map_err(|e| e.to_string())?;
    sock.write_all(&n.to_le_bytes()).map_err(|e| e.to_string())?;
    sock.write_all(payload).map_err(|e| e.to_string())?;
    sock.flush().map_err(|e| e.to_string())
}

/// Key comparison whose time does not depend on where the bytes differ.
fn same_key(got: &[u8], want: &[u8]) -> bool {
    let mut diff = u8::from(got.len() != want.len());
    for (i, w) in want.iter().enumerate() {
        diff |= w ^ got.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn read_frame(sock: &mut TcpStream, max: usize) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).map_err(|e| format!("read frame: {e}"))?;
    let tag = hdr[0];
    let n = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if n > max {
        return Err("frame too large".into());
    }
    let mut body = vec![0u8; n];
    if n > 0 {
        sock.read_exact(&mut body).map_err(|e| format!("read body: {e}"))?;
    }
    Ok((tag, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn loopback_session_debugs_a_com_image() {
        let dir = std::env::temp_dir().join(format!("rea-dbg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("add.com");
        std::fs::write(&path, [0xB8u8, 0x34, 0x12, 0xBB, 0x78, 0x56, 0x01, 0xD8, 0xCC]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = "secret";
        thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            session(sock, key).unwrap();
        });
        let req = DebugReq {
            bits: 16,
            base: 0,
            image_len: 9,
            bps: vec![0x108],
            path: path.to_string_lossy().into_owned(),
            args: String::new(),
            hold: false,
            pid: 0,
            hw: Vec::new(),
            mem: Vec::new(),
        };
        let mut lines = Vec::new();
        let hits = client_debug(&format!("127.0.0.1:{port}"), key, &req, &mut |s| {
            lines.push(s.to_string());
        })
        .unwrap();
        assert_eq!(hits, 1, "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("ax=0x68ac")), "{lines:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_key_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let _ = session(sock, "secret");
        });
        let req = DebugReq {
            bits: 16,
            base: 0,
            image_len: 0,
            bps: vec![0x100],
            path: "unused".into(),
            args: String::new(),
            hold: false,
            pid: 0,
            hw: Vec::new(),
            mem: Vec::new(),
        };
        let err = client_debug(&format!("127.0.0.1:{port}"), "nope", &req, &mut |_| {}).unwrap_err();
        assert!(err.contains("bad key"), "{err}");
    }

    #[test]
    fn oversized_hello_is_refused_before_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            session(sock, "secret")
        });
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut hdr = vec![TAG_HELLO];
        hdr.extend_from_slice(&((MAX_HELLO as u32) + 1).to_le_bytes());
        c.write_all(&hdr).unwrap();
        let err = server.join().unwrap().unwrap_err();
        assert!(err.contains("frame too large"), "{err}");
        assert!(same_key(b"secret", b"secret"));
        assert!(!same_key(b"secre", b"secret"));
        assert!(!same_key(b"secret!", b"secret"));
        assert!(!same_key(b"", b"secret"));
    }

    #[test]
    fn debug_req_tail_roundtrips_and_old_body_defaults() {
        let req = DebugReq {
            bits: 64,
            base: 0x140000000,
            image_len: 0x1000,
            bps: vec![0x1400017b0],
            path: "lzfse.exe".into(),
            args: "--help".into(),
            hold: true,
            pid: 44,
            hw: vec![0x1400017b0],
            mem: vec![(0x1400017b0, 8)],
        };
        let back = decode_req(&encode_req(&req)).unwrap();
        assert!(back.hold);
        assert_eq!(back.pid, 44);
        assert_eq!(back.hw, vec![0x1400017b0]);
        assert_eq!(back.mem, vec![(0x1400017b0, 8)]);
        let mut old = encode_req(&req);
        old.truncate(old.len() - (1 + 4 + 4 + 8 + 4 + 8 + 4));
        let plain = decode_req(&old).unwrap();
        assert!(!plain.hold);
        assert_eq!(plain.pid, 0);
        assert!(plain.hw.is_empty());
        assert!(plain.mem.is_empty());
        assert_eq!(plain.path, "lzfse.exe");
    }
}
