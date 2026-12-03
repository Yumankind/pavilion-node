// `pavilion-term init` as a cloud computer runs it, but not as PID 1: on Linux it is a child subreaper, so orphans
// still come to it (docs/TERMINAL.md §10). Statuses pass through, signals reach the command, nothing is left behind.
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pavilion-term");

fn init(script: &str) -> Command {
    let mut c = Command::new(BIN);
    c.args(["init", "--", "/bin/sh", "-c", script]);
    c
}
fn wait_for(c: &mut Child, within: Duration) -> std::process::ExitStatus {
    let until = Instant::now() + within;
    loop {
        if let Some(s) = c.try_wait().unwrap() { return s; }
        if Instant::now() > until { let _ = c.kill(); panic!("init didn't end within {within:?}"); }
        std::thread::sleep(Duration::from_millis(10));
    }
}
extern "C" { fn kill(pid: i32, sig: i32) -> i32; }
const TERM: i32 = 15;
const HUP: i32 = 1;
const INT: i32 = 2;
#[cfg(target_os = "linux")]
const USR1: i32 = 10;
#[cfg(not(target_os = "linux"))]
const USR1: i32 = 30;
fn signal(pid: u32, sig: i32) { assert_eq!(unsafe { kill(pid as i32, sig) }, 0); }
fn alive(pid: &str) -> bool { unsafe { kill(pid.parse().unwrap(), 0) == 0 } }

#[test]
fn a_failure_passes_through() {
    // A non-zero exit is a real failure (pavilion-entry's `set -e`): init ends with it.
    assert_eq!(init("exit 7").status().unwrap().code(), Some(7));
    // Its own flags are only before `--`: these belong to the command.
    let o = Command::new(BIN).args(["init", "--", "/bin/sh", "-c", "echo \"$0\"; exit 4", "--version"]).output().unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "--version\n");
}

/// Starts init on `script` (which prints its own pid first), and returns init and that pid.
fn started(script: &str) -> (Child, u32) {
    let mut c = init(&format!("echo $$; {script}")).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    (c, line.trim().parse().unwrap())
}

#[test]
fn init_stays_when_its_command_ends_well_or_is_killed() {
    // An agent's `pkill sleep` reaching the entry's `sleep infinity`, a command killed outright, one that exits 0:
    // none of them ends the computer. Only a stop sent to init does, and promptly.
    for (script, sig) in [("exec sleep 30", Some(TERM)), ("exec sleep 30", Some(9)), ("exit 0", None)] {
        let (mut c, cmd) = started(script);
        if let Some(s) = sig { signal(cmd, s); }
        std::thread::sleep(Duration::from_millis(400));
        assert!(c.try_wait().unwrap().is_none(), "init ended after `{script}` / {sig:?}");
        let t = Instant::now();
        signal(c.id(), TERM);
        assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(0), "`{script}` / {sig:?}");
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    }
    // SIGINT stops it too.
    let (mut c, _) = started("exit 0");
    std::thread::sleep(Duration::from_millis(200));
    signal(c.id(), INT);
    assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(0));
}

#[test]
fn a_bad_command_line() {
    assert_eq!(Command::new(BIN).args(["init"]).stderr(Stdio::null()).status().unwrap().code(), Some(2));
    assert_eq!(Command::new(BIN).args(["init", "/bin/true"]).stderr(Stdio::null()).status().unwrap().code(), Some(2));
    assert_eq!(Command::new(BIN).args(["init", "--"]).stderr(Stdio::null()).status().unwrap().code(), Some(2));
    assert_eq!(Command::new(BIN).args(["init", "--", "/no/such/program"]).stderr(Stdio::null()).status().unwrap().code(), Some(127));
}

#[test]
fn signals_reach_the_command() {
    for (sig, code) in [(TERM, 15), (USR1, 31), (HUP, 32), (INT, 33)] {
        let mut c = init("trap 'exit 15' TERM; trap 'exit 31' USR1; trap 'exit 32' HUP; trap 'exit 33' INT; echo ready; while :; do sleep 0.05; done")
            .stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        signal(c.id(), sig);
        assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(code), "signal {sig}");
    }
    // A command that doesn't catch it ends by it, and init, asked to stop, ends with 0.
    let (mut c, _) = started("while :; do sleep 0.05; done");
    signal(c.id(), TERM);
    assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(0));
    // Any other signal reaches it, and init stays when it ends by it.
    let (mut c, _) = started("while :; do sleep 0.05; done");
    signal(c.id(), USR1);
    std::thread::sleep(Duration::from_millis(400));
    assert!(c.try_wait().unwrap().is_none());
    signal(c.id(), TERM);
    assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(0));
}

#[test]
fn what_the_command_leaves_behind_is_ended() {
    // The command ends with a background process still running: init ends it and goes, well before its 30 s.
    let t = Instant::now();
    let o = init("sleep 30 & echo $!; exit 3").output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    let left = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let until = Instant::now() + Duration::from_secs(2);
    while alive(&left) { assert!(Instant::now() < until, "the background sleep {left} still runs"); std::thread::sleep(Duration::from_millis(20)); }
}

/// The processes whose parent is `pid`, and their state letter, from /proc.
#[cfg(target_os = "linux")]
fn children(pid: u32) -> Vec<(u32, char, String)> {
    let mut out = vec![];
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(p) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{p}/stat")) else { continue };
        let (Some(a), Some(b)) = (stat.find('('), stat.rfind(')')) else { continue };
        let f: Vec<&str> = stat[b + 1..].split_whitespace().collect();
        if f.get(1).and_then(|s| s.parse::<u32>().ok()) == Some(pid) { out.push((p, f[0].chars().next().unwrap_or('?'), stat[a + 1..b].to_string())); }
    }
    out
}

#[cfg(target_os = "linux")]
#[test]
fn orphans_are_reaped() {
    // A shell starts `sleep 0.3` in the background and ends at once: the sleep is an orphan, comes to init, ends, and
    // must not stay a zombie.
    let mut c = init("sh -c 'sleep 0.3 & exit 0'; echo ready; sleep 2").stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    // init's children now: its command (sh, in `sleep 2`) and the orphan.
    let kids = children(c.id());
    assert_eq!(kids.len(), 2, "the orphan came to init: {kids:?}");
    let orphan = kids.iter().map(|k| k.0).max().unwrap();
    std::thread::sleep(Duration::from_millis(900));
    let kids = children(c.id());
    assert!(kids.iter().all(|k| k.1 != 'Z'), "a zombie: {kids:?}");
    assert!(kids.iter().all(|k| k.0 != orphan) && kids.len() == 1, "the orphan is gone: {kids:?}");
    // The command ends (exit 0), init stays and keeps reaping (no zombie of it either), until it is stopped.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(c.try_wait().unwrap().is_none(), "init stays after its command exits 0");
    let kids = children(c.id());
    assert!(kids.is_empty(), "nothing left, not even a zombie: {kids:?}");
    signal(c.id(), TERM);
    assert_eq!(wait_for(&mut c, Duration::from_secs(5)).code(), Some(0));
}
