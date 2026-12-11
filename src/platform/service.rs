//! Starting the node by itself, as the person who owns this computer: a LaunchAgent on macOS, a systemd user unit on
//! Linux (Windows has its own, platform/windows.rs). `pavilion-node join` installs it, so a machine comes back after a
//! restart or a power cut without anyone typing `pavilion-node run`. `pavilion-node service uninstall` takes it away;
//! `service start`, `stop` and `restart` start and stop it now (the monitor's Start button runs `service start`).
//!
//! The service only ever runs `<this program> run`: nothing from the pavilion chooses what it starts. Nothing here
//! runs as root or asks for an administrator: launchd's per-user domain (`gui/<uid>`) and `systemctl --user` only.
#![cfg(unix)]

use anyhow::{anyhow, bail, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use super::service_words::{parse, Cmd, NOT_JOINED};

pub const LABEL: &str = "com.cloudpavilion.node";
pub const UNIT: &str = "pavilion-node.service";

/// A node with its own folder (`PAVILION_NODE_HOME`: a test, an end-to-end suite) gets a service of its own, named from
/// that folder, which runs with that folder: installing, starting or stopping it never touches the installed node's.
fn own_home() -> Option<String> { std::env::var("PAVILION_NODE_HOME").ok().filter(|h| !h.is_empty()) }
fn home_tag(home: &str) -> String { crate::signing::sha256(home.as_bytes())[..4].iter().map(|b| format!("{b:02x}")).collect() }
/// `com.cloudpavilion.node`, or `com.cloudpavilion.node.home-<8 hex>` for a node with its own folder.
pub fn label_for(home: Option<&str>) -> String { home.map_or_else(|| LABEL.to_string(), |h| format!("{LABEL}.home-{}", home_tag(h))) }
/// `pavilion-node.service`, or `pavilion-node-home-<8 hex>.service`.
pub fn unit_for(home: Option<&str>) -> String { home.map_or_else(|| UNIT.to_string(), |h| format!("pavilion-node-home-{}.service", home_tag(h))) }
fn label() -> String { label_for(own_home().as_deref()) }
fn unit() -> String { unit_for(own_home().as_deref()) }

fn home() -> Result<PathBuf> { std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| anyhow!("HOME isn't set")) }

/// The program the service starts: this one, with symlinks resolved (`~/.local/bin/pavilion-node` points into the app).
fn exe() -> Result<PathBuf> { Ok(std::fs::canonicalize(std::env::current_exe()?)?) }

/// The PATH the service runs with. launchd starts programs with only /usr/bin:/bin:/usr/sbin:/sbin, where Apple
/// `container` (Homebrew), Podman on some systems, and the CLIs the node drives aren't. So the service gets the PATH of
/// the person installing it, keeping only absolute folders (a relative entry such as `.` would run whatever is in the
/// folder the node happens to be in), without characters systemd or a plist would read differently, then the usual
/// system folders.
pub fn service_path(current: Option<&str>) -> String {
    let mut out: Vec<String> = Vec::new();
    let usual = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"];
    for d in current.unwrap_or("").split(':').chain(usual) {
        let d = d.trim_end_matches('/');
        if !d.starts_with('/') || d.contains(['"', '\\', '\n', '\r', '%', '$', '&', '<', '>']) || out.iter().any(|o| o == d) { continue; }
        out.push(d.to_string());
    }
    out.join(":")
}

fn xml(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

/// The LaunchAgent. `KeepAlive` restarts the node if it stops on an error, but not when it exits cleanly (another
/// `pavilion-node run` already holds this computer's link, state::run_lock), so the two never take turns.
pub fn launch_agent(exe: &Path, logs: &Path, path: &str, home: Option<&str>) -> String {
    let in_app = exe.to_string_lossy().contains(".app/Contents/MacOS/");
    let label = label_for(home);
    let home_env = home.map(|h| format!("<key>PAVILION_NODE_HOME</key><string>{}</string>", xml(h))).unwrap_or_default();
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>run</string></array>{}
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>{}</string>{home_env}</dict>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>{}</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#, xml(&exe.to_string_lossy()),
        if in_app { format!("\n  <key>AssociatedBundleIdentifiers</key><string>{LABEL}</string>") } else { String::new() }, xml(path),
        xml(&logs.join("node.out.log").to_string_lossy()), xml(&logs.join("node.err.log").to_string_lossy()))
}

/// The systemd user unit. systemd splits ExecStart on spaces, so the path is quoted (and refused if it holds a quote,
/// a backslash or a line break, which systemd would read as something else).
pub fn systemd_unit(exe: &Path, path: &str, home: Option<&str>) -> Result<String> {
    let p = exe.to_string_lossy();
    let special = |s: &str| s.contains(['"', '\\', '\n', '\r', '%', '$']);
    if special(&p) { bail!("can't start {p} from systemd: the path has a character systemd treats specially"); }
    if home.is_some_and(special) { bail!("can't start a node with its folder at {} from systemd: the path has a character systemd treats specially", home.unwrap_or_default()); }
    let home_env = home.map(|h| format!("Environment=\"PAVILION_NODE_HOME={h}\"\n")).unwrap_or_default();
    Ok(format!("[Unit]\nDescription=Cloud Pavilion node: this computer in its pavilion\nWants=network-online.target\nAfter=network-online.target\n\n\
[Service]\nEnvironment=\"PATH={path}\"\n{home_env}ExecStart=\"{p}\" run\nRestart=on-failure\nRestartSec=10\n\n[Install]\nWantedBy=default.target\n"))
}

fn plist_path() -> Result<PathBuf> { Ok(home()?.join("Library/LaunchAgents").join(format!("{}.plist", label()))) }
/// The LaunchAgent's file, if it is there (setup.rs reads which copy of the app it runs).
#[cfg(target_os = "macos")]
pub fn agent_file() -> Option<PathBuf> { plist_path().ok().filter(|p| p.is_file()) }
fn unit_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).map_or_else(|| home().map(|h| h.join(".config")), Ok)?;
    Ok(base.join("systemd/user").join(unit()))
}
/// The service's log on a Mac grows for as long as the node runs, and launchd never shortens it: past 20 MB its last
/// megabyte goes to `node.err.log.old` and it starts again (audit of 7 Dec 2026). Only when this process writes to that
/// very file, opened for appending; never a terminal's or another program's output.
pub fn trim_log() {
    if cfg!(target_os = "macos") { if let Ok(d) = logs_dir() { trim_log_at(2, &d.join("node.err.log"), 20 << 20, 1 << 20); } }
}
fn trim_log_at(fd: i32, path: &std::path::Path, max: u64, keep: u64) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::{fs::MetadataExt, io::FromRawFd};
    let Ok(m) = std::fs::symlink_metadata(path) else { return false };
    // SAFETY: the descriptor is only looked at and truncated here, and never closed (ManuallyDrop).
    let mut mine = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let same = mine.metadata().is_ok_and(|x| (x.dev(), x.ino()) == (m.dev(), m.ino()));
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if !m.is_file() || !same || flags < 0 || flags & libc::O_APPEND == 0 || m.len() <= max { return false; }
    let mut last = Vec::new();
    if let Ok(mut f) = std::fs::File::open(path) { let _ = f.seek(SeekFrom::End(-(keep as i64))).and_then(|_| f.take(keep).read_to_end(&mut last)); }
    let _ = crate::state::write_private(&path.with_file_name("node.err.log.old"), &last);
    std::ops::DerefMut::deref_mut(&mut mine).set_len(0).is_ok()
}

/// Where the LaunchAgent writes the node's output: `~/Library/Logs/pavilion-node` (a node with its own folder: a
/// folder of its own beside it, so its words never mix with the installed node's).
fn logs_dir() -> Result<PathBuf> {
    Ok(home()?.join("Library/Logs").join(match own_home() { Some(h) => format!("pavilion-node-home-{}", home_tag(&h)), None => "pavilion-node".into() }))
}
fn uid() -> String { unsafe { libc::getuid() }.to_string() }
fn target() -> String { format!("gui/{}/{}", uid(), label()) }
fn quiet(c: &mut Command) -> bool { c.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map_or(false, |s| s.success()) }
fn installed() -> Result<bool> { Ok(if cfg!(target_os = "macos") { plist_path()?.exists() } else { unit_path()?.exists() }) }

/// Installs and starts the service. Returns what to tell the person.
pub fn install() -> Result<String> {
    let exe = exe()?;
    let home = own_home();
    if cfg!(target_os = "macos") {
        let (plist, logs) = (plist_path()?, logs_dir()?);
        std::fs::create_dir_all(plist.parent().unwrap())?;
        std::fs::create_dir_all(&logs)?;
        std::fs::write(&plist, launch_agent(&exe, &logs, &service_path(std::env::var("PATH").ok().as_deref()), home.as_deref()))?;
        let _ = quiet(Command::new("launchctl").args(["bootout", &target()]));
        let out = Command::new("launchctl").args(["bootstrap", &format!("gui/{}", uid())]).arg(&plist).output()?;
        if !out.status.success() { bail!("launchctl couldn't load {}: {}", plist.display(), String::from_utf8_lossy(&out.stderr).trim()); }
        Ok(format!("It runs in the background now and starts again whenever you log in (logs in {}).", logs.display()))
    } else {
        let (unit_file, unit) = (unit_path()?, unit());
        std::fs::create_dir_all(unit_file.parent().unwrap())?;
        std::fs::write(&unit_file, systemd_unit(&exe, &service_path(std::env::var("PATH").ok().as_deref()), home.as_deref())?)?;
        if !quiet(Command::new("systemctl").args(["--user", "daemon-reload"])) {
            bail!("wrote {} but `systemctl --user` isn't available here; start `pavilion-node run` yourself (or from your init system)", unit_file.display());
        }
        let out = Command::new("systemctl").args(["--user", "enable", "--now", &unit]).output()?;
        if !out.status.success() { bail!("systemctl --user enable --now {unit}: {}", String::from_utf8_lossy(&out.stderr).trim()); }
        let user = std::env::var("USER").unwrap_or_else(|_| "$USER".into());
        let linger = Command::new("loginctl").args(["show-user", &user, "-p", "Linger"]).output().ok()
            .map_or(false, |o| String::from_utf8_lossy(&o.stdout).trim() == "Linger=yes");
        Ok(format!("It runs in the background now (systemd: {unit}, logs with `journalctl --user -u {unit}`).{}",
            if linger { "" } else { "\nIt starts when you log in. To start it at boot without a login, run once: sudo loginctl enable-linger $USER" }))
    }
}

/// What `join` does at its end: installs the service, except for a node with its own folder (a test, an end-to-end
/// suite), which would leave a service behind for a folder that soon goes away. Before 3 Dec 2026 such a join replaced
/// the installed node's own LaunchAgent or unit.
pub fn install_after_join() -> Result<String> {
    if own_home().is_some() { return Ok("A node with its own folder (PAVILION_NODE_HOME) doesn't start by itself; `pavilion-node service start` sets that up.".into()); }
    install()
}

pub fn uninstall() -> Result<String> {
    if cfg!(target_os = "macos") {
        let plist = plist_path()?;
        let _ = quiet(Command::new("launchctl").args(["bootout", &target()]));
        let had = plist.exists();
        if had { std::fs::remove_file(&plist)?; }
        Ok(if had { "Removed: the node no longer starts by itself. `pavilion-node run` still works.".into() } else { "It wasn't installed.".into() })
    } else {
        let unit_file = unit_path()?;
        let _ = quiet(Command::new("systemctl").args(["--user", "disable", "--now", &unit()]));
        let had = unit_file.exists();
        if had { std::fs::remove_file(&unit_file)?; let _ = quiet(Command::new("systemctl").args(["--user", "daemon-reload"])); }
        Ok(if had { "Removed: the node no longer starts by itself. `pavilion-node run` still works.".into() } else { "It wasn't installed.".into() })
    }
}

/// Whether the service manager has the service loaded (macOS) or active (Linux).
fn loaded() -> bool {
    if cfg!(target_os = "macos") { quiet(Command::new("launchctl").args(["print", &target()])) }
    else { quiet(Command::new("systemctl").args(["--user", "is-active", "--quiet", &unit()])) }
}
/// The same, for the monitor: installed (starts by itself), loaded, and the running node's process id.
pub fn state() -> serde_json::Value {
    serde_json::json!({ "installed": installed().unwrap_or(false), "loaded": loaded(), "run_pid": crate::state::run_holder() })
}

/// What decides whether the node is back after this Mac restarts, for the Settings page: the node starts at login (the
/// LaunchAgent), so it needs someone logged in. With automatic login macOS logs in by itself, which it allows only with
/// FileVault off; with FileVault on, someone unlocks the disk after each restart. `autorestart`: whether the Mac starts
/// again by itself after a power failure (`pmset`; null where this Mac doesn't have the setting). Read only, no prompts.
pub fn startup() -> serde_json::Value {
    if !cfg!(target_os = "macos") { return serde_json::Value::Null; }
    let out = |c: &mut Command| c.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).to_string());
    let filevault = out(Command::new("/usr/bin/fdesetup").arg("status")).map(|s| s.contains("FileVault is On"));
    let auto_login = out(Command::new("/usr/bin/defaults").args(["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"]))
        .map(|s| s.trim().chars().filter(|c| !c.is_control()).take(64).collect::<String>()).filter(|s| !s.is_empty());
    let autorestart = out(Command::new("/usr/bin/pmset").arg("-g")).and_then(|s| pmset_value(&s, "autorestart")).map(|v| v != 0);
    let me = std::env::var("USER").unwrap_or_default();
    serde_json::json!({ "filevault": filevault, "auto_login": auto_login.as_deref().map(|u| u == me), "auto_login_other": auto_login.as_deref().is_some_and(|u| u != me),
        "autorestart": autorestart })
}
/// A numeric setting from `pmset -g` (lines like ` autorestart          0`).
pub fn pmset_value(text: &str, key: &str) -> Option<i64> {
    text.lines().find_map(|l| { let mut w = l.split_whitespace(); (w.next() == Some(key)).then(|| w.next()?.parse().ok()).flatten() })
}

pub fn status() -> Result<String> {
    let (installed, running) = (installed()?, loaded());
    let holder = crate::state::run_holder();
    Ok(format!("{} · {}{}",
        if installed { "starts by itself" } else { "doesn't start by itself (pavilion-node service install)" },
        if running { "service loaded" } else { "service not loaded" },
        holder.map(|pid| format!(" · pavilion-node run is running (pid {pid})")).unwrap_or_else(|| " · pavilion-node run isn't running".into())))
}

/// What `service start` does, from what it finds. Never a second node: one already holding this computer's run lock
/// (the service's own, or one started by hand) means there is nothing to start.
#[derive(Debug, PartialEq, Eq)]
pub enum StartPlan { AlreadyRunning(u32), NotJoined, Install, Start }
pub fn start_plan(holder: Option<u32>, joined: bool, installed: bool) -> StartPlan {
    match holder {
        Some(pid) => StartPlan::AlreadyRunning(pid),
        None if !joined => StartPlan::NotJoined,
        None if !installed => StartPlan::Install,
        None => StartPlan::Start,
    }
}

/// Waits up to `secs` for `want(run_holder)`; returns the holder at the end.
fn wait_for(secs: u64, want: impl Fn(Option<u32>) -> bool) -> Option<u32> {
    let end = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let h = crate::state::run_holder();
        if want(h) || std::time::Instant::now() >= end { return h; }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The last thing the node said on its error output since `from` (a byte offset in the LaunchAgent's log, or a time
/// for the journal), as one plain line: why it didn't start.
fn said_since(from: u64) -> Option<String> {
    let text = if cfg!(target_os = "macos") {
        let b = std::fs::read(logs_dir().ok()?.join("node.err.log")).ok()?;
        String::from_utf8_lossy(b.get(from as usize..).unwrap_or_default()).to_string()
    } else {
        let out = Command::new("journalctl").args(["--user", "-u", &unit(), "-o", "cat", "--no-pager", "-n", "40", "--since", &format!("@{from}")]).output().ok()?;
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    last_error(&text)
}
/// The line that says why: the last `error: …` line, else the last line said at all; without the `error:` prefix.
pub fn last_error(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let l = lines.iter().rev().find(|l| l.starts_with("error:")).or(lines.last())?;
    let l = l.strip_prefix("error:").unwrap_or(l).trim();
    let clean: String = l.chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect();
    (!clean.is_empty()).then_some(clean)
}
fn mark() -> u64 {
    if cfg!(target_os = "macos") { logs_dir().ok().and_then(|d| std::fs::metadata(d.join("node.err.log")).ok()).map_or(0, |m| m.len()) }
    else { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }
}

/// `service start`: the installed service, started now as this user; installed first if it isn't (which starts it).
pub fn start() -> Result<String> {
    let plan = start_plan(crate::state::run_holder(), crate::state::load().is_ok(), installed()?);
    let from = mark();
    match plan {
        StartPlan::AlreadyRunning(pid) => return Ok(format!("It's already running (pid {pid}).")),
        StartPlan::NotJoined => bail!(NOT_JOINED),
        StartPlan::Install => { install()?; }
        StartPlan::Start if cfg!(target_os = "macos") => {
            // Loaded: start it now (without -k, which would stop a running one). Not loaded (stopped with `service
            // stop`, or never loaded since login): load it, which starts it (RunAtLoad).
            let out = if loaded() { Command::new("launchctl").args(["kickstart", &target()]).output()? }
                else { Command::new("launchctl").args(["bootstrap", &format!("gui/{}", uid())]).arg(plist_path()?).output()? };
            if !out.status.success() { bail!("launchd didn't start it: {}", String::from_utf8_lossy(&out.stderr).trim()); }
        }
        StartPlan::Start => {
            let out = Command::new("systemctl").args(["--user", "start", &unit()]).output()
                .map_err(|_| anyhow!("`systemctl --user` isn't available here; start `pavilion-node run` yourself"))?;
            if !out.status.success() { bail!("systemd didn't start it: {}", String::from_utf8_lossy(&out.stderr).trim()); }
        }
    }
    match wait_for(15, |h| h.is_some()) {
        Some(pid) => Ok(format!("Started: it runs in the background (pid {pid}) and starts again whenever you log in.")),
        None => match said_since(from) {
            Some(why) => bail!("it didn't start: {why}"),
            None => bail!("it didn't start within 15 seconds; its words are in {}", if cfg!(target_os = "macos") { logs_dir()?.join("node.err.log").display().to_string() } else { format!("journalctl --user -u {}", unit()) }),
        },
    }
}

/// `service stop`: the service stops now (and starts again at the next login). A `pavilion-node run` someone started
/// by hand isn't the service's: it is left alone, and said so.
pub fn stop() -> Result<String> {
    let was = crate::state::run_holder();
    let installed = installed()?;
    if installed {
        if cfg!(target_os = "macos") { let _ = quiet(Command::new("launchctl").args(["bootout", &target()])); }
        else { let _ = quiet(Command::new("systemctl").args(["--user", "stop", &unit()])); }
    }
    match (was, wait_for(15, |h| h.is_none())) {
        (_, Some(pid)) => bail!("pavilion-node run (pid {pid}) wasn't started by the service, so it keeps running: stop it where it runs (Ctrl-C)"),
        (Some(_), None) if installed => Ok("Stopped. It starts again when you log in, or with pavilion-node service start.".into()),
        (Some(_), None) => Ok("Stopped.".into()),
        (None, None) => Ok("It wasn't running.".into()),
    }
}

pub fn cli(args: &[String]) -> Result<()> {
    match parse(args)? {
        Cmd::Install => {
            // An installed service's own run holds the lock: stop it first (it is started again below), then only a
            // run someone started by hand is in the way.
            if cfg!(target_os = "macos") { let _ = quiet(Command::new("launchctl").args(["bootout", &target()])); }
            else { let _ = quiet(Command::new("systemctl").args(["--user", "stop", &unit()])); }
            for _ in 0..20 { if crate::state::run_holder().is_none() { break; } std::thread::sleep(Duration::from_millis(500)); }
            if let Some(pid) = crate::state::run_holder() { bail!("pavilion-node run is already running here (pid {pid}); stop it first, then install the service so it is the one that runs"); }
            println!("{}", install()?);
        }
        Cmd::Uninstall => println!("{}", uninstall()?),
        Cmd::Status => println!("{}", status()?),
        Cmd::Start => println!("{}", start()?),
        Cmd::Stop => println!("{}", stop()?),
        Cmd::Restart => { stop()?; println!("{}", start()?); }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_long_log_starts_again_and_only_our_own() {
        use std::{io::Write, os::unix::io::AsRawFd};
        let d = std::env::temp_dir().join(format!("pav-log-{}-{:x}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("node.err.log");
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap();
        f.write_all(b"0123456789").unwrap();
        let other = std::fs::OpenOptions::new().create(true).append(true).open(d.join("other")).unwrap();
        let plain = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        assert!(!trim_log_at(other.as_raw_fd(), &p, 5, 3), "another file");
        assert!(!trim_log_at(plain.as_raw_fd(), &p, 5, 3), "not for appending");
        assert!(!trim_log_at(f.as_raw_fd(), &p, 10, 3), "not long");
        assert_eq!(std::fs::read(&p).unwrap(), b"0123456789");
        assert!(trim_log_at(f.as_raw_fd(), &p, 5, 3));
        f.write_all(b"next").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"next");
        assert_eq!(std::fs::read(d.join("node.err.log.old")).unwrap(), b"789");
        let _ = std::fs::remove_dir_all(&d);
    }
    use super::*;

    #[test]
    fn the_launch_agent_runs_only_this_program_and_escapes_its_path() {
        let p = launch_agent(Path::new("/Users/a&b/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node"), Path::new("/Users/a&b/Library/Logs/pavilion-node"), "/opt/homebrew/bin:/usr/bin", None);
        assert!(p.contains("<key>Label</key><string>com.cloudpavilion.node</string>"));
        assert!(!p.contains("PAVILION_NODE_HOME"));
        assert!(p.contains("<array><string>/Users/a&amp;b/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node</string><string>run</string></array>"));
        assert!(p.contains("<key>AssociatedBundleIdentifiers</key><string>com.cloudpavilion.node</string>"));
        assert!(p.contains("<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>"));
        let g = "System-wide power settings:\nCurrently in use:\n standby              1\n autorestart          1\n womp                 0\n";
        assert_eq!(pmset_value(g, "autorestart"), Some(1));
        assert_eq!(pmset_value(g, "womp"), Some(0));
        assert_eq!(pmset_value(g, "restart"), None, "whole words only");
        assert!(!p.contains("a&b"));
        assert!(p.contains("<key>PATH</key><string>/opt/homebrew/bin:/usr/bin</string>"));
        let bare = launch_agent(Path::new("/usr/local/bin/pavilion-node"), Path::new("/tmp/l"), "/usr/bin", None);
        assert!(!bare.contains("AssociatedBundleIdentifiers"));
    }

    #[test]
    fn a_node_with_its_own_folder_gets_a_service_of_its_own_that_runs_with_that_folder() {
        let home = "/Volumes/X/test-node&1";
        let (l, u) = (label_for(Some(home)), unit_for(Some(home)));
        assert!(l.starts_with("com.cloudpavilion.node.home-") && l.len() == "com.cloudpavilion.node.home-".len() + 8, "{l}");
        assert!(u.starts_with("pavilion-node-home-") && u.ends_with(".service"), "{u}");
        assert_ne!(l, LABEL);
        assert_ne!(u, UNIT);
        assert_eq!(label_for(Some(home)), l, "the same folder, the same name");
        assert_ne!(label_for(Some("/Volumes/X/other")), l);
        assert_eq!((label_for(None).as_str(), unit_for(None).as_str()), (LABEL, UNIT));
        let p = launch_agent(Path::new("/x/pavilion-node"), Path::new("/tmp/l"), "/usr/bin", Some(home));
        assert!(p.contains(&format!("<key>Label</key><string>{l}</string>")));
        assert!(p.contains("<key>PAVILION_NODE_HOME</key><string>/Volumes/X/test-node&amp;1</string>"));
        let unit = systemd_unit(Path::new("/x/pavilion-node"), "/usr/bin", Some("/home/me/test node")).unwrap();
        assert!(unit.contains("Environment=\"PAVILION_NODE_HOME=/home/me/test node\"\n"));
        assert!(systemd_unit(Path::new("/x/pavilion-node"), "/usr/bin", Some("/home/$USER/x")).is_err());
    }

    #[test]
    fn service_start_never_starts_a_second_node() {
        assert_eq!(start_plan(Some(4242), true, true), StartPlan::AlreadyRunning(4242));
        assert_eq!(start_plan(Some(4242), true, false), StartPlan::AlreadyRunning(4242), "a run started by hand counts too: nothing is installed over it");
        assert_eq!(start_plan(Some(4242), false, false), StartPlan::AlreadyRunning(4242));
        assert_eq!(start_plan(None, false, true), StartPlan::NotJoined);
        assert_eq!(start_plan(None, true, false), StartPlan::Install);
        assert_eq!(start_plan(None, true, true), StartPlan::Start);
    }

    #[test]
    fn a_second_run_holding_the_lock_is_seen_and_refused() {
        // The same check `service start` makes, against a real lock: flock is per open file, so a second open in this
        // process stands in for the running node.
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("pav-svc-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = std::fs::OpenOptions::new().create(true).write(true).open(dir.join("run.lock")).unwrap();
        assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        std::fs::write(dir.join("run.lock"), b"4242").unwrap();
        let g = std::fs::File::open(dir.join("run.lock")).unwrap();
        let held = unsafe { libc::flock(g.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0;
        let holder = held.then(|| std::fs::read_to_string(dir.join("run.lock")).unwrap().trim().parse::<u32>().unwrap());
        assert_eq!(start_plan(holder, true, true), StartPlan::AlreadyRunning(4242));
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_takes_one_known_word() {
        let a = |v: &[&str]| parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]).unwrap(), Cmd::Status);
        assert_eq!(a(&["status"]).unwrap(), Cmd::Status);
        assert_eq!(a(&["install"]).unwrap(), Cmd::Install);
        assert_eq!(a(&["remove"]).unwrap(), Cmd::Uninstall);
        assert_eq!(a(&["start"]).unwrap(), Cmd::Start);
        assert_eq!(a(&["stop"]).unwrap(), Cmd::Stop);
        assert_eq!(a(&["restart"]).unwrap(), Cmd::Restart);
        assert!(a(&["start", "--now"]).is_err(), "nothing after the word");
        assert!(a(&["kickstart"]).unwrap_err().to_string().contains("start | stop | restart"));
        assert!(a(&["START"]).is_err());
    }

    #[test]
    fn why_it_didnt_start_is_one_plain_line() {
        assert_eq!(last_error("starting\nerror: no state at /x/state.json; run `pavilion-node join` first\n\n").as_deref(), Some("no state at /x/state.json; run `pavilion-node join` first"));
        assert_eq!(last_error("error: first\nlink: refused\nerror: Permission denied (os error 13)\nmonitor: x\n").as_deref(), Some("Permission denied (os error 13)"));
        assert_eq!(last_error("only this\n").as_deref(), Some("only this"));
        assert_eq!(last_error("\n \n"), None);
        assert!(!last_error("error: a\x1b[2Jb").unwrap().contains('\x1b'));
    }

    #[test]
    fn the_systemd_unit_quotes_the_path_and_refuses_what_systemd_would_reinterpret() {
        let u = systemd_unit(Path::new("/home/me/my apps/pavilion-node"), "/usr/bin:/bin", None).unwrap();
        assert!(!u.contains("PAVILION_NODE_HOME"));
        assert!(u.contains("Environment=\"PATH=/usr/bin:/bin\"\n"));
        assert!(u.contains("ExecStart=\"/home/me/my apps/pavilion-node\" run\n"));
        assert!(u.contains("Restart=on-failure"));
        for bad in ["/home/me/a\"b", "/home/me/a\\b", "/home/me/a\nExecStartPre=/bin/sh", "/home/%h/x", "/home/$USER/x"] {
            assert!(systemd_unit(Path::new(bad), "/usr/bin", None).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn the_service_path_keeps_absolute_folders_and_adds_the_usual_ones() {
        assert_eq!(service_path(Some("/Users/me/.local/bin:.:bin::/opt/homebrew/bin/:/odd$dir:/usr/bin")),
            "/Users/me/.local/bin:/opt/homebrew/bin:/usr/bin:/usr/local/bin:/bin:/usr/sbin:/sbin");
        assert_eq!(service_path(None), "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    }
}
