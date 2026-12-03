//! `pavilion-term init -- <cmd> [args…]`: the cloud computer's first process (PID 1), ours instead of `sleep`.
//!
//! A PID 1 inherits every process whose parent ends (an agent's background tools, what a closed terminal left behind)
//! and must collect each one when it ends, or it stays a zombie for the computer's whole life. It also gets the stop
//! signal and must pass it on. So this: runs `<cmd>` as its one child (in a process group of its own), reaps every
//! child that ends, and passes TERM, INT, HUP, QUIT, USR1 and USR2 on to that group.
//!
//! When `<cmd>` exits with a non-zero code (a real setup failure, pavilion-entry's `set -e`), init ends too: it asks
//! everything left to end (SIGTERM), gives it GRACE, kills what remains and exits with that code. When `<cmd>` exits 0
//! or a signal ends it (an agent's `pkill sleep` reaching the entry's `sleep infinity`), init stays: it keeps reaping
//! until it is itself asked to stop (SIGTERM or SIGINT), so nothing inside the computer ends the computer by accident.
//! A stop it was asked for ends the same way and exits 0 (or `<cmd>`'s non-zero code if it gave one). It reads nothing
//! from outside, opens nothing and listens on nothing.
//!
//! Not PID 1 (the tests): on Linux it becomes a child subreaper, so orphans still come to it; at the end it signals
//! only its own children and `<cmd>`'s group, never "every process" (`kill(-1)`), which only PID 1 may do.
use std::io;
use std::os::raw::c_int;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

/// How long what is left may take to end once `<cmd>` has ended, before it is killed.
const GRACE: Duration = Duration::from_secs(3);

pub const SIGHUP: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGQUIT: c_int = 3;
pub const SIGKILL: c_int = 9;
pub const SIGTERM: c_int = 15;
const SIGTTOU: c_int = 22;
#[cfg(target_os = "linux")]
pub const SIGUSR1: c_int = 10;
#[cfg(target_os = "linux")]
pub const SIGUSR2: c_int = 12;
#[cfg(target_os = "linux")]
const SIGCHLD: c_int = 17;
#[cfg(target_os = "linux")]
const SIG_BLOCK: c_int = 0;
#[cfg(target_os = "linux")]
const SIG_SETMASK: c_int = 2;
#[cfg(not(target_os = "linux"))]
pub const SIGUSR1: c_int = 30;
#[cfg(not(target_os = "linux"))]
pub const SIGUSR2: c_int = 31;
#[cfg(not(target_os = "linux"))]
const SIGCHLD: c_int = 20;
#[cfg(not(target_os = "linux"))]
const SIG_BLOCK: c_int = 1;
#[cfg(not(target_os = "linux"))]
const SIG_SETMASK: c_int = 3;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const WNOHANG: c_int = 1;
const ECHILD: i32 = 10;
const EINTR: i32 = 4;

/// The signals passed on to `<cmd>`'s group.
const FORWARD: [c_int; 6] = [SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2];

/// A sigset_t, opaque: 128 bytes holds musl's and glibc's (128) and a Mac's (4).
#[repr(C)]
struct SigSet([u64; 16]);

extern "C" {
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigaddset(set: *mut SigSet, sig: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
    fn sigwait(set: *const SigSet, sig: *mut c_int) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn setpgid(pid: c_int, pgid: c_int) -> c_int;
    fn getpid() -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn tcsetpgrp(fd: c_int, pgrp: c_int) -> c_int;
    #[cfg(target_os = "linux")]
    fn prctl(option: c_int, ...) -> c_int;
}

/// Never runs: the signals are blocked and taken with sigwait. A handler (not SIG_DFL) makes sure a blocked SIGCHLD is
/// kept pending everywhere, and that the kernel delivers them to a PID 1 at all.
extern "C" fn noop(_: c_int) {}

fn set_of(sigs: &[c_int]) -> SigSet {
    let mut s = SigSet([0; 16]);
    unsafe {
        sigemptyset(&mut s);
        for &g in sigs { sigaddset(&mut s, g); }
    }
    s
}

/// An exit status as a shell would give it: the code, or 128 + the signal.
fn status_code(st: c_int) -> i32 {
    let sig = st & 0x7f;
    if sig == 0 { (st >> 8) & 0xff } else { 128 + sig }
}

/// Whether `<cmd>` ended in a way that ends the computer: it exited by itself with a non-zero code.
fn failed(st: c_int) -> bool { st & 0x7f == 0 && (st >> 8) & 0xff != 0 }

/// Collects every child that has ended. Keeps the main child's raw wait status once it has ended; returns whether any
/// child is left at all.
fn reap(main: c_int, main_status: &mut Option<i32>) -> bool {
    loop {
        let mut st: c_int = 0;
        let p = unsafe { waitpid(-1, &mut st, WNOHANG) };
        if p > 0 {
            if p == main { *main_status = Some(st); }
            continue;
        }
        if p == 0 { return true; }
        match io::Error::last_os_error().raw_os_error() {
            Some(EINTR) => continue,
            Some(ECHILD) => return false,
            _ => return false,
        }
    }
}

/// This process's own children, read from /proc (Linux, when not PID 1: the orphans it took in as a subreaper).
#[cfg(target_os = "linux")]
fn my_children() -> Vec<c_int> {
    let me = std::process::id() as c_int;
    let mut out = vec![];
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<c_int>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let Some(after) = stat.rfind(')').map(|i| &stat[i + 1..]) else { continue };
        if after.split_whitespace().nth(1).and_then(|s| s.parse::<c_int>().ok()) == Some(me) { out.push(pid); }
    }
    out
}
#[cfg(not(target_os = "linux"))]
fn my_children() -> Vec<c_int> { vec![] }

/// Everything left gets `sig`: as PID 1, every process in the computer; otherwise `<cmd>`'s group and our children.
fn signal_rest(pid1: bool, group: c_int, sig: c_int) {
    unsafe {
        if pid1 { kill(-1, sig); return; }
        kill(-group, sig);
        for p in my_children() { kill(p, sig); }
    }
}

pub fn run(args: &[String]) -> ! {
    let usage = || -> ! { eprintln!("pavilion-term: usage: pavilion-term init -- <command> [args…]"); std::process::exit(2) };
    if args.first().map(String::as_str) != Some("--") || args.len() < 2 { usage() }
    let (cmd, rest) = (&args[1], &args[2..]);
    let pid1 = unsafe { getpid() } == 1;
    #[cfg(target_os = "linux")]
    if !pid1 { unsafe { prctl(36 /* PR_SET_CHILD_SUBREAPER */, 1 as std::os::raw::c_ulong); } }

    let mut waited = vec![SIGCHLD];
    waited.extend_from_slice(&FORWARD);
    let set = set_of(&waited);
    unsafe {
        for &g in &waited { signal(g, noop as *const () as usize); }
        sigprocmask(SIG_BLOCK, &set, std::ptr::null_mut());
    }

    let mut c = Command::new(cmd);
    c.args(rest);
    unsafe {
        c.pre_exec(|| {
            // Between fork and exec, async-signal-safe calls only: no signal blocked, a process group of its own, and
            // that group in the foreground of a terminal if one is there (`docker run -t`), so it can read from it.
            let empty = set_of(&[]);
            sigprocmask(SIG_SETMASK, &empty, std::ptr::null_mut());
            setpgid(0, 0);
            if isatty(0) == 1 {
                signal(SIGTTOU, SIG_IGN);
                tcsetpgrp(0, getpid());
                signal(SIGTTOU, SIG_DFL);
            }
            Ok(())
        });
    }
    let main = match c.spawn() {
        Ok(ch) => ch.id() as c_int,
        Err(e) => {
            eprintln!("pavilion-term: init: {cmd}: {e}");
            std::process::exit(if e.kind() == io::ErrorKind::PermissionDenied { 126 } else { 127 })
        }
    };

    let (mut status, mut gone, mut stop) = (None, false, false);
    loop {
        reap(main, &mut status);
        if let (false, Some(st)) = (gone, status) {
            gone = true;
            if failed(st) { end(pid1, main, status_code(st)) }
            if stop { end(pid1, main, 0) }
            eprintln!("pavilion-term: init: {cmd} ended ({}); staying until asked to stop", status_code(st));
        }
        let mut sig: c_int = 0;
        if unsafe { sigwait(&set, &mut sig) } != 0 || sig == SIGCHLD { continue; }
        if sig == SIGTERM || sig == SIGINT {
            stop = true;
            if gone { end(pid1, main, 0) }
        }
        if !gone && unsafe { kill(-main, sig) } != 0 { unsafe { kill(main, sig); } }
    }
}

/// The end: whatever is left is asked to end, killed after GRACE, and init exits with `code`.
fn end(pid1: bool, main: c_int, code: i32) -> ! {
    signal_rest(pid1, main, SIGTERM);
    let until = Instant::now() + GRACE;
    let mut ignore = None;
    while reap(main, &mut ignore) && Instant::now() < until { std::thread::sleep(Duration::from_millis(20)); }
    if reap(main, &mut ignore) {
        signal_rest(pid1, main, SIGKILL);
        let until = Instant::now() + Duration::from_millis(500);
        while reap(main, &mut ignore) && Instant::now() < until { std::thread::sleep(Duration::from_millis(10)); }
    }
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn statuses() {
        assert_eq!(status_code(0), 0);
        assert_eq!(status_code(7 << 8), 7);
        assert_eq!(status_code(SIGTERM), 128 + SIGTERM);
        assert_eq!(status_code(SIGKILL | 0x80), 128 + SIGKILL); // core dumped
        assert!(failed(7 << 8) && !failed(0) && !failed(SIGTERM) && !failed(SIGKILL | 0x80));
    }
}
