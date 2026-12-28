//! What differs between the hosts the node runs on: small hooks the rest of the node calls. macOS and Linux run
//! everything on the host. Windows keeps only the node on Windows; sandboxes, media runners, input re-encoding and
//! model storage live in the pavilion WSL distro (sandbox/wsl.rs), so the Linux code paths run there unchanged.
#[cfg(unix)]
pub mod service;
/// The words of `pavilion-node service …`, the same on every system (service.rs on macOS and Linux, windows.rs).
pub mod service_words {
    use anyhow::{bail, Result};
    pub const NOT_JOINED: &str = "This computer hasn't joined a pavilion yet, so there is nothing to start. Join it first: pavilion-node join";
    /// What `pavilion-node service …` asks for.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Cmd { Install, Uninstall, Status, Start, Stop, Restart }
    pub const USAGE: &str = "service install | uninstall | status | start | stop | restart";
    pub fn parse(args: &[String]) -> Result<Cmd> {
        if args.len() > 1 { bail!("service takes one word: {USAGE}"); }
        Ok(match args.first().map(String::as_str) {
            Some("install") => Cmd::Install,
            Some("uninstall") | Some("remove") => Cmd::Uninstall,
            None | Some("status") => Cmd::Status,
            Some("start") => Cmd::Start,
            Some("stop") => Cmd::Stop,
            Some("restart") => Cmd::Restart,
            Some(x) => bail!("unknown: service {x}. Use: {USAGE}"),
        })
    }
}
pub mod sleep;
pub mod awake;
pub mod gaps;
pub mod windows;

use std::path::{Path, PathBuf};

/// Free and total MiB of the volume holding `p` (0, 0 when it isn't there).
pub fn disk(p: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        let Ok(c) = std::ffi::CString::new(p.as_os_str().to_string_lossy().as_bytes()) else { return (0, 0) };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 { return (0, 0); }
        let f = st.f_frsize as u64;
        ((st.f_bavail as u64 * f) >> 20, (st.f_blocks as u64 * f) >> 20)
    }
    #[cfg(windows)]
    { windows::disk(p) }
}

/// A host program (an install step, a test recording) made ready to start: unchanged on macOS and Linux; on Windows
/// the same program, arguments, environment and folder, run in the WSL distro.
pub fn linux_cmd(cmd: std::process::Command) -> std::process::Command {
    #[cfg(windows)]
    { crate::sandbox::wsl::wrap(&cmd, None) }
    #[cfg(not(windows))]
    { cmd }
}

/// A media runner: in its own process group, so stopping it stops everything it started (`kill_runner`). With it, the
/// number of this run, for `runner_id`.
pub fn runner_cmd(#[allow(unused_mut)] mut cmd: std::process::Command) -> (std::process::Command, i32) {
    #[cfg(unix)]
    { use std::os::unix::process::CommandExt; cmd.process_group(0); (cmd, 0) }
    #[cfg(windows)]
    {
        // From a random start, so a run of an earlier process is never meant.
        static NEXT: std::sync::OnceLock<std::sync::atomic::AtomicU32> = std::sync::OnceLock::new();
        let run = NEXT.get_or_init(|| rand::random::<u32>().into()).fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let run = (run & 0x3fff_ffff) as i32 + 2;
        (crate::sandbox::wsl::wrap(&cmd, Some(run)), run)
    }
}
/// What `kill_runner` stops a started runner by: its process, which leads its group; on Windows the number of its run
/// (the process there is only wsl.exe, and the group is in the distro).
pub fn runner_id(#[allow(unused_variables)] pid: Option<u32>, #[allow(unused_variables)] run: i32) -> i32 {
    if cfg!(windows) { run } else { pid.unwrap_or(0) as i32 }
}

/// Stops the runner `id` (`runner_id`) and its group. Never 0 or 1.
pub fn kill_runner(id: i32, hard: bool) {
    if id <= 1 { return; }
    #[cfg(unix)]
    unsafe { libc::kill(-id, if hard { libc::SIGKILL } else { libc::SIGTERM }); }
    #[cfg(windows)]
    crate::sandbox::wsl::kill_runner(id, hard);
}

/// A host path as the sandbox runtime sees it (a bind mount's source): itself, or on Windows the distro's Linux path.
pub fn runtime_path(p: &Path) -> String {
    #[cfg(windows)]
    { crate::sandbox::wsl::to_linux(&p.to_string_lossy()) }
    #[cfg(not(windows))]
    { p.display().to_string() }
}

/// Where media job folders live: the node's own folder; on Windows the distro's, where runners and re-encoding run.
pub fn media_dir() -> PathBuf {
    #[cfg(windows)]
    { crate::sandbox::wsl::unc(&format!("{}/media", crate::sandbox::wsl::HOME)) }
    #[cfg(not(windows))]
    { crate::state::dir().join("media") }
}

/// When the firewall rule was last put in place or taken away, from a file its installer writes: the node then checks its
/// sandboxes again, so jobs start (or stop starting) without a restart of the node.
pub fn firewall_stamp() -> Option<std::time::SystemTime> { std::fs::metadata(firewall_file()).and_then(|m| m.modified()).ok() }
fn firewall_file() -> PathBuf {
    if cfg!(target_os = "macos") { return "/Library/LaunchDaemons/com.cloudpavilion.pf.plist".into(); }
    if cfg!(windows) { return PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())).join("Cloud Pavilion").join("rules.stamp"); }
    "/etc/pavilion-node/pavilion.nft".into()
}

/// What to run when sandboxes can reach this machine's services: the copy that came with this node (inside Pavilion
/// Node.app on a Mac, beside the binary from install.sh on Linux), else the one in a source checkout.
pub fn firewall_hint() -> String {
    let exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
    if cfg!(windows) { return "in PowerShell as administrator: windows\\install.ps1 (it came with pavilion-node as firewall.ps1)".into(); }
    if cfg!(target_os = "macos") {
        // …/Pavilion Node.app/Contents/MacOS/pavilion-node → …/Contents/Resources/pf/install.sh
        if let Some(s) = exe.as_ref().and_then(|e| e.parent()?.parent().map(|c| c.join("Resources/pf/install.sh"))).filter(|s| s.is_file()) {
            return format!("sudo \"{}\"", s.display());
        }
        return "sudo node/pf/install.sh (in a checkout of github.com/Yumankind/pavilion-node: pf/install.sh)".into();
    }
    let shipped = crate::state::root().join("firewall/firewall.sh");
    if shipped.is_file() { return format!("sudo {}", shipped.display()); }
    "sudo linux/firewall.sh (in a checkout of github.com/Yumankind/pavilion-node)".into()
}
