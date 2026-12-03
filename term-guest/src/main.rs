//! `pavilion-term`: the computer's side of a text terminal (docs/TERMINAL.md, docs/STREAMS.md §4a item 4). Run
//! **inside** a cloud computer, as the computer's user, written in by the Gate each time it is used.
//!
//!   pavilion-term serve <app> [--cols 80] [--rows 24] [--scrollback 1048576] [--dir /tmp/.pavilion-term] [--shell PATH]
//!   pavilion-term attach <app> [--control] [--dir …]
//!   pavilion-term tail <app> [--bytes 2048] [--dir …]
//!   pavilion-term close <app> [--dir …]
//!   pavilion-term init -- <command> [args…]
//!
//! `serve` holds one shell (bash, else sh, as a login shell) on a pseudo-terminal for the app `<app>` and keeps its last
//! output (1 MiB, at most 4 MiB) in memory. It listens on `<dir>/<app>.sock` (the folder 0700, the socket 0600) and lives
//! until the shell ends or it is closed; the shell outlives every viewer, so a terminal is there to come back to.
//! `attach` joins it and is a pipe: framed input on stdin, framed output on stdout (frame.rs). First the size, the
//! output kept (HISTORY), READY, then live output, and EXIT when the shell ends. `--control` gets no output, for a resize.
//! `tail` writes the last bytes of output, raw (a tile's text thumbnail). `close` ends the shell and its whole session.
//!
//! The Gate treats all of this as untrusted (the agent in the computer can replace this program or talk to the socket):
//! it checks every frame it reads, as the server checks every frame a client sends. Nothing here logs or stores what
//! goes through the terminal; the scrollback dies with the process.
//!
//! `init` is something else: the computer's first process (PID 1), baked into its image, that runs `<command>` and
//! collects every orphan so none stays a zombie (init.rs, docs/TERMINAL.md §10).
mod frame;
mod init;
mod pty;
mod ring;

use frame::*;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_DIR: &str = "/tmp/.pavilion-term";
const DEFAULT_SCROLLBACK: usize = 1024 * 1024;
const MAX_SCROLLBACK: usize = 4 * 1024 * 1024;
const MAX_CLIENTS: usize = 16;
/// Frames waiting for one client (64 × 16 KiB = 1 MiB at most). When it is full the shell waits, as on a real
/// terminal; a client that takes nothing for STUCK is dropped, so a dead viewer never stops the shell for good.
const QUEUE: usize = 64;
const STUCK: Duration = Duration::from_secs(10);

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}
fn flag(name: &str) -> bool { std::env::args().any(|a| a == name) }
fn die(code: i32, why: &str) -> ! { eprintln!("pavilion-term: {why}"); std::process::exit(code) }

/// An app's id, as the Gate makes them (src/apps.ts APP_ID): `app_` and 8 of [a-z0-9]. Nothing else names a file.
pub fn valid_id(s: &str) -> bool { s.len() == 12 && s.starts_with("app_") && s[4..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) }

fn main() {
    // First, and on its own arguments only: `--version` or `--dir` after `--` belong to the command it runs.
    let all: Vec<String> = std::env::args().collect();
    if all.get(1).map(String::as_str) == Some("init") { init::run(&all[2..]) }
    if flag("--version") { println!("pavilion-term {}", env!("CARGO_PKG_VERSION")); return; }
    let a: Vec<String> = std::env::args().collect();
    let (cmd, id) = (a.get(1).map(String::as_str).unwrap_or(""), a.get(2).cloned().unwrap_or_default());
    if !valid_id(&id) { die(2, "usage: pavilion-term serve|attach|tail|close <app_xxxxxxxx>") }
    let dir = PathBuf::from(arg("--dir").unwrap_or_else(|| DEFAULT_DIR.into()));
    let sock = dir.join(format!("{id}.sock"));
    match cmd {
        "serve" => serve(&id, &dir),
        "attach" => attach(&sock, flag("--control")),
        "tail" => tail(&sock, arg("--bytes").and_then(|s| s.parse().ok()).unwrap_or(2048)),
        "close" => close(&sock),
        _ => die(2, "usage: pavilion-term serve|attach|tail|close <app_xxxxxxxx>"),
    }
}

fn connect(sock: &Path) -> UnixStream {
    UnixStream::connect(sock).unwrap_or_else(|e| die(4, &format!("no terminal here: {e}")))
}

/// A pipe between stdin/stdout and the terminal. Ends when either side does.
fn attach(sock: &Path, control: bool) {
    let mut s = connect(sock);
    s.write_all(&encode(ATTACH, &[control as u8])).unwrap_or_else(|e| die(4, &e.to_string()));
    let mut up = s.try_clone().unwrap_or_else(|e| die(4, &e.to_string()));
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => { if up.write_all(&buf[..n]).is_err() { break; } }
            }
        }
        // The Gate is done (or the control frame is sent): give the server a moment to read it, then go.
        let _ = up.shutdown(std::net::Shutdown::Write);
        std::thread::sleep(Duration::from_millis(if control { 100 } else { 0 }));
        std::process::exit(0);
    });
    let mut out = io::stdout().lock();
    let mut buf = [0u8; 32 * 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => { if out.write_all(&buf[..n]).and_then(|_| out.flush()).is_err() { break; } }
        }
    }
}

fn tail(sock: &Path, n: usize) {
    let mut s = connect(sock);
    let _ = s.write_all(&encode(TAIL, &(n.min(MAX_TAIL) as u32).to_be_bytes()));
    let mut out = io::stdout().lock();
    while let Ok(Some((kind, p))) = read_frame(&mut s, MAX_FRAME) { if kind == HISTORY { let _ = out.write_all(&p); } }
}

fn close(sock: &Path) {
    let mut s = connect(sock);
    let _ = s.write_all(&encode(ATTACH, &[1]));
    let _ = s.write_all(&encode(CLOSE, &[]));
    // Wait for the server to go (it closes every client as it ends), 3 s at most.
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let mut b = [0u8; 256];
    while let Ok(n) = s.read(&mut b) { if n == 0 { break; } }
}

struct Client { id: u64, tx: SyncSender<Vec<u8>>, quiet: bool }
struct State { ring: ring::Ring, clients: Vec<Client>, size: (u16, u16), exited: Option<i32>, next: u64 }
struct Shared { st: Mutex<State>, master: File, shell: i32, sock: PathBuf, files: Vec<PathBuf> }

fn serve(id: &str, dir: &Path) {
    let (cols, rows) = clamp_size(arg("--cols").and_then(|s| s.parse().ok()).unwrap_or(80), arg("--rows").and_then(|s| s.parse().ok()).unwrap_or(24));
    let cap = arg("--scrollback").and_then(|s| s.parse().ok()).unwrap_or(DEFAULT_SCROLLBACK).clamp(64 * 1024, MAX_SCROLLBACK);
    pty::private_umask();
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => { let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)); }
        Ok(_) => die(3, "its folder is not a folder"),
        Err(_) => std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).unwrap_or_else(|e| die(3, &e.to_string())),
    }
    let sock = dir.join(format!("{id}.sock"));
    if UnixStream::connect(&sock).is_ok() { die(5, "that terminal runs already") }
    let _ = std::fs::remove_file(&sock);
    let shell = arg("--shell").map(PathBuf::from).or_else(|| ["/bin/bash", "/usr/bin/bash", "/bin/sh"].iter().map(PathBuf::from).find(|p| p.exists()))
        .unwrap_or_else(|| die(7, "no shell in this computer"));
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| "/root".into());
    let cwd = arg("--cwd").map(PathBuf::from).filter(|p| p.is_dir()).or_else(|| Some(PathBuf::from("/work")).filter(|p| p.is_dir())).unwrap_or(home);
    let (master, slave) = pty::open(cols, rows).unwrap_or_else(|e| die(6, &format!("no terminal: {e}")));
    let mut child = pty::spawn_shell(&slave, &shell, &cwd, id).unwrap_or_else(|e| die(7, &format!("the shell didn't start: {e}")));
    drop(slave); // only the shell holds it now, so its end reads as the end here
    let listener = UnixListener::bind(&sock).unwrap_or_else(|e| die(6, &format!("no socket: {e}")));
    let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
    let pid_file = dir.join(format!("{id}.pid"));
    let _ = std::fs::write(&pid_file, format!("{} {}\n", std::process::id(), child.id()));
    let _ = std::fs::remove_file(dir.join(format!("{id}.exit")));
    let sh = Arc::new(Shared {
        st: Mutex::new(State { ring: ring::Ring::new(cap), clients: vec![], size: (cols, rows), exited: None, next: 1 }),
        master, shell: child.id() as i32, sock: sock.clone(), files: vec![sock.clone(), pid_file],
    });
    { let sh = sh.clone(); std::thread::spawn(move || pump(&sh)); }
    { let sh = sh.clone(); std::thread::spawn(move || for s in listener.incoming().flatten() { let sh = sh.clone(); std::thread::spawn(move || client(s, &sh)); }); }
    let code = match child.wait() { Ok(s) => s.code().unwrap_or_else(|| 128 + std::os::unix::process::ExitStatusExt::signal(&s).unwrap_or(0)), Err(_) => -1 };
    std::thread::sleep(Duration::from_millis(150)); // the shell's last words reach the pump first
    finish(&sh, code, false);
}

/// The shell ended (or the app was closed): every client is told, the files go, the process ends.
fn finish(sh: &Shared, code: i32, kill: bool) -> ! {
    if kill { pty::end_session(sh.shell, Duration::from_millis(400)); }
    let targets: Vec<SyncSender<Vec<u8>>> = {
        let mut st = sh.st.lock().unwrap_or_else(|e| e.into_inner());
        st.exited = Some(code);
        st.clients.drain(..).map(|c| c.tx).collect()
    };
    for tx in targets { let _ = send(&tx, encode(EXIT, &code.to_be_bytes()), Duration::from_secs(1)); }
    for f in &sh.files { let _ = std::fs::remove_file(f); }
    if let Some(dir) = sh.sock.parent() { let id = sh.sock.file_stem().and_then(|s| s.to_str()).unwrap_or(""); let _ = std::fs::write(dir.join(format!("{id}.exit")), format!("{code}\n")); }
    std::thread::sleep(Duration::from_millis(200)); // the writers send EXIT
    std::process::exit(0);
}

/// Waits up to `wait` for room in a client's queue: false when it was full that long, or it is gone.
fn send(tx: &SyncSender<Vec<u8>>, mut f: Vec<u8>, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        match tx.try_send(f) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(back)) => {
                if Instant::now() >= until { return false; }
                f = back;
                std::thread::sleep(Duration::from_millis(3));
            }
        }
    }
}

/// The terminal's output: into the scrollback, then to every attached client, in order.
fn pump(sh: &Shared) {
    let mut buf = vec![0u8; MAX_OUT];
    let mut m = &sh.master;
    loop {
        let n = match m.read(&mut buf) { Ok(0) => break, Ok(n) => n, Err(e) if e.kind() == io::ErrorKind::Interrupted => continue, Err(_) => break };
        let targets: Vec<(u64, SyncSender<Vec<u8>>)> = {
            let mut st = sh.st.lock().unwrap_or_else(|e| e.into_inner());
            st.ring.push(&buf[..n]);
            st.clients.iter().filter(|c| !c.quiet).map(|c| (c.id, c.tx.clone())).collect()
        };
        let f = encode(OUT, &buf[..n]);
        for (id, tx) in targets {
            if !send(&tx, f.clone(), STUCK) { sh.st.lock().unwrap_or_else(|e| e.into_inner()).clients.retain(|c| c.id != id); }
        }
    }
}

/// One client: its first frame says what it wants; an attached one may then type and resize.
fn client(mut s: UnixStream, sh: &Shared) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(Some((kind, p))) = read_frame(&mut s, 16) else { return };
    match kind {
        TAIL if p.len() == 4 => {
            let n = (u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize).min(MAX_TAIL);
            let snap = sh.st.lock().unwrap_or_else(|e| e.into_inner()).ring.snapshot(n);
            for c in snap.chunks(MAX_OUT) { if write_frame(&mut s, HISTORY, c).is_err() { return; } }
        }
        ATTACH if p.len() == 1 => attached(s, sh, p[0] & 1 == 1),
        _ => {}
    }
}

fn attached(mut s: UnixStream, sh: &Shared, quiet: bool) {
    let (tx, rx) = sync_channel::<Vec<u8>>(QUEUE);
    let (me, hist, size, exited) = {
        let mut st = sh.st.lock().unwrap_or_else(|e| e.into_inner());
        if st.clients.len() >= MAX_CLIENTS { return; }
        let me = st.next; st.next += 1;
        let hist = if quiet { vec![] } else { st.ring.snapshot(usize::MAX) };
        if st.exited.is_none() { st.clients.push(Client { id: me, tx: tx.clone(), quiet }); }
        (me, hist, st.size, st.exited)
    };
    drop(tx);
    let Ok(mut w) = s.try_clone() else { return };
    let _ = w.set_write_timeout(Some(STUCK));
    let writer = std::thread::spawn(move || {
        if !quiet {
            let mut first = encode(SIZE, &size_payload(size.0, size.1));
            for c in hist.chunks(MAX_OUT) { first.extend(encode(HISTORY, c)); }
            first.extend(encode(READY, &[]));
            if w.write_all(&first).is_err() { return; }
        }
        if let Some(code) = exited { let _ = w.write_all(&encode(EXIT, &code.to_be_bytes())); return; }
        for f in rx { if w.write_all(&f).is_err() { break; } }
        let _ = w.shutdown(std::net::Shutdown::Both);
    });
    let _ = s.set_read_timeout(None);
    let mut m = &sh.master;
    loop {
        let Ok(Some((kind, p))) = read_frame(&mut s, 1 + MAX_IN) else { break };
        if check_in(kind, &p).is_err() { break; }
        match kind {
            IN => { if m.write_all(&p).is_err() { break; } }
            RESIZE => {
                let (c, r) = read_size(&p).unwrap_or((80, 24));
                if pty::resize(&sh.master, c, r).is_err() { continue; }
                let targets: Vec<SyncSender<Vec<u8>>> = {
                    let mut st = sh.st.lock().unwrap_or_else(|e| e.into_inner());
                    st.size = (c, r);
                    st.clients.iter().filter(|x| !x.quiet).map(|x| x.tx.clone()).collect()
                };
                for t in targets { let _ = t.try_send(encode(SIZE, &size_payload(c, r))); }
            }
            CLOSE => finish(sh, 129, true),
            _ => break,
        }
    }
    sh.st.lock().unwrap_or_else(|e| e.into_inner()).clients.retain(|c| c.id != me);
    let _ = s.shutdown(std::net::Shutdown::Both);
    let _ = writer.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids() {
        assert!(valid_id("app_ab12cd34"));
        for bad in ["app_AB12cd34", "app_ab12cd3", "app_ab12cd345", "../etc/pass", "app_ab12cd3/", ""] { assert!(!valid_id(bad), "{bad}"); }
    }
}
