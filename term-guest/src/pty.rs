//! A pseudo-terminal and the shell on it, with the few C library calls that takes (musl on Linux, libSystem on a Mac
//! for the tests). No outside crate: each call is declared here.
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::raw::{c_char, c_int};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

#[cfg(target_os = "linux")]
type Req = c_int;
#[cfg(not(target_os = "linux"))]
type Req = std::os::raw::c_ulong;

#[cfg(target_os = "linux")]
const TIOCSWINSZ: Req = 0x5414;
#[cfg(target_os = "linux")]
const TIOCSCTTY: Req = 0x540E;
#[cfg(target_os = "linux")]
const O_NOCTTY: c_int = 0o400;
#[cfg(not(target_os = "linux"))]
const TIOCSWINSZ: Req = 0x8008_7467;
#[cfg(not(target_os = "linux"))]
const TIOCSCTTY: Req = 0x2000_7461;
#[cfg(not(target_os = "linux"))]
const O_NOCTTY: c_int = 0x20000;
const O_RDWR: c_int = 2;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
pub const SIGHUP: c_int = 1;
pub const SIGKILL: c_int = 9;

#[repr(C)]
struct Winsize { ws_row: u16, ws_col: u16, ws_xpixel: u16, ws_ypixel: u16 }

extern "C" {
    fn posix_openpt(flags: c_int) -> c_int;
    fn grantpt(fd: c_int) -> c_int;
    fn unlockpt(fd: c_int) -> c_int;
    fn ptsname(fd: c_int) -> *const c_char;
    fn ioctl(fd: c_int, req: Req, ...) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn setsid() -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn umask(mask: u32) -> u32;
}

fn check(r: c_int) -> io::Result<c_int> { if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) } }

/// Only this user may reach what this process creates from now on (its socket).
pub fn private_umask() { unsafe { umask(0o077); } }

/// A new pseudo-terminal: its master side (kept here) and its slave side (the shell's).
pub fn open(cols: u16, rows: u16) -> io::Result<(File, File)> {
    unsafe {
        let m = check(posix_openpt(O_RDWR | O_NOCTTY))?;
        let master = File::from_raw_fd(m);
        check(fcntl(m, F_SETFD, FD_CLOEXEC))?;
        check(grantpt(m))?;
        check(unlockpt(m))?;
        let name = ptsname(m);
        if name.is_null() { return Err(io::Error::last_os_error()); }
        let path = CStr::from_ptr(name).to_string_lossy().into_owned(); // copied at once: ptsname's buffer is shared
        let slave = std::fs::OpenOptions::new().read(true).write(true).custom_flags_noctty().open(path)?;
        resize(&master, cols, rows)?;
        Ok((master, slave))
    }
}

trait NoCtty { fn custom_flags_noctty(&mut self) -> &mut Self; }
impl NoCtty for std::fs::OpenOptions {
    fn custom_flags_noctty(&mut self) -> &mut Self { use std::os::unix::fs::OpenOptionsExt; self.custom_flags(O_NOCTTY) }
}

/// Tells the terminal its size; the kernel tells the shell's foreground job (SIGWINCH).
pub fn resize(master: &File, cols: u16, rows: u16) -> io::Result<()> {
    let ws = Winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    unsafe { check(ioctl(master.as_raw_fd(), TIOCSWINSZ, &ws as *const Winsize)) }.map(|_| ())
}

/// The shell, a login shell in a session of its own with the terminal as its controlling terminal.
pub fn spawn_shell(slave: &File, shell: &Path, cwd: &Path, id: &str) -> io::Result<Child> {
    let mut c = Command::new(shell);
    c.arg("-l")
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave.try_clone()?))
        .current_dir(cwd)
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("PAVILION_TERMINAL", id);
    if std::env::var_os("LANG").is_none() { c.env("LANG", "C.UTF-8"); }
    if std::env::var_os("HOME").is_none() { c.env("HOME", "/root"); }
    unsafe {
        c.pre_exec(|| {
            // Only async-signal-safe calls between fork and exec: a new session, then the terminal as its own.
            if setsid() < 0 { return Err(io::Error::last_os_error()); }
            if ioctl(0, TIOCSCTTY, 0 as c_int) < 0 { return Err(io::Error::last_os_error()); }
            Ok(())
        });
    }
    c.spawn()
}

pub fn signal(pid: i32, sig: c_int) -> bool { unsafe { kill(pid, sig) == 0 } }

/// Every process in the session `sid` (the shell's), read from /proc. Empty where there is no /proc (a Mac).
pub fn session_members(sid: i32) -> Vec<i32> {
    let mut out = vec![];
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        // "pid (comm) state ppid pgrp session …": comm may hold spaces or parentheses, so read after the last ')'.
        let Some(after) = stat.rfind(')').map(|i| &stat[i + 1..]) else { continue };
        let f: Vec<&str> = after.split_whitespace().collect();
        if f.get(3).and_then(|s| s.parse::<i32>().ok()) == Some(sid) { out.push(pid); }
    }
    out
}

/// Ends the shell's whole session: a hangup first, then, after `grace`, whatever is left is killed.
pub fn end_session(shell: i32, grace: std::time::Duration) {
    if shell <= 1 { return; }
    for p in session_members(shell) { signal(p, SIGHUP); }
    signal(-shell, SIGHUP);
    signal(shell, SIGHUP);
    std::thread::sleep(grace);
    for p in session_members(shell) { if p != std::process::id() as i32 { signal(p, SIGKILL); } }
    signal(-shell, SIGKILL);
}
