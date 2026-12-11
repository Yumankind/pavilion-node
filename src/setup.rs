//! Installing and joining a Mac from a window (docs/MAC-INSTALL.md). macOS only.
//!
//! Pavilion Node.app opened from Finder comes here with no arguments. The window itself is `pavilion-setup`, a Swift
//! program beside this one in the app; it draws, and runs these commands of this binary, which print one JSON object a line:
//!
//!   pavilion-node setup                 opens the window
//!   pavilion-node setup status          where this copy is, what is installed, joined or not, the firewall rule
//!   pavilion-node setup install [now]   copies this app where it belongs and puts the node on it; `now`: also while jobs run
//!   pavilion-node setup settle [now]    this copy was dragged into an Applications folder: the node goes on with it
//!   pavilion-node setup join            the code or link on stdin (never an argument), then what join does, as JSON
//!   pavilion-node setup terminal [add] whether Terminal finds `pavilion-node`; `add` makes it so (terminal.rs)
//!   pavilion-node setup eject <volume>  ejects the disk image this app came on, and nothing else
//!
//! What is checked before anything is put in place, in this order: this app's signature (our Developer ID team and this
//! app's identifier); never an older version over a newer one; the copy's own signature and version, once it is in a
//! private folder beside its place; then one atomic swap; then the signature and version again where it now is. The copy
//! that was there is kept until the new one runs, and goes back if it doesn't. Nothing here runs as root.
#![cfg(target_os = "macos")]

use crate::devices::helper::APP_NAME;
use crate::selfupdate::{self, parse_version, version_text, Version};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const BIN: &str = "Contents/MacOS/pavilion-node";
const STAGE: &str = ".pavilion-setup-";
const RULES: &str = include_str!("../pf/pavilion.conf");

/// Test builds only: another value for a folder or the code requirement. A release never reads the environment for these.
fn test_var(name: &str) -> Option<String> { if cfg!(debug_assertions) { std::env::var(name).ok().filter(|v| !v.is_empty()) } else { None } }

/// A test build in an app never works on this Mac's real node or folders: without its own, it stops here.
fn test_fence() -> Result<()> {
    if cfg!(debug_assertions) && selfupdate::app_of(&std::env::current_exe()?).is_some() && ["PAVILION_NODE_HOME", "PAVILION_SETUP_APPS", "PAVILION_SETUP_PF"].iter().any(|k| test_var(k).is_none()) {
        bail!("a test build needs PAVILION_NODE_HOME, PAVILION_SETUP_APPS and PAVILION_SETUP_PF");
    }
    Ok(())
}

fn say(v: Value) {
    use std::io::Write;
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{v}");
    let _ = o.flush();
}

/* ================================================================ how this program was opened */

/// Opened from Finder, the Dock or `open` with no arguments: started by launchd as an application, with no terminal.
/// Typed in a terminal, run by a script or by a LaunchAgent, it isn't, and prints its usage as it always has.
pub fn opened_as_app() -> bool {
    std::env::args_os().len() == 1 && as_app(unsafe { libc::getppid() }, unsafe { libc::isatty(0) } == 1, std::env::var("XPC_SERVICE_NAME").ok().as_deref())
}
fn as_app(parent: i32, terminal: bool, service: Option<&str>) -> bool { parent == 1 && !terminal && service.is_some_and(|s| s.starts_with("application.")) }

/// What opening the app shows: the Monitor when this is the installed copy of a joined computer, else the window.
pub fn opened() -> Result<()> {
    test_fence()?;
    let s = look();
    if s.plan == Plan::Here && joined().is_some() && !behind(&s) {
        if let Some(d) = test_var("PAVILION_SETUP_DRIVE") { return Ok(std::fs::write(Path::new(&d).join("monitor"), s.me.as_os_str().as_bytes())?); }
        return crate::open_monitor();
    }
    become_window(&[])
}

/// This process becomes the window (the same app to macOS: "Pavilion Node", its icon, one window).
fn become_window(args: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let win = exe.with_file_name("pavilion-setup");
    if !win.is_file() { bail!("no window beside {} (it comes with Pavilion Node.app)", exe.display()); }
    Err(anyhow!("couldn't open the window: {}", Command::new(win).args(args).exec()))
}

/* ================================================================ where it belongs */

/// A copy of the app in one of the two Applications folders.
#[derive(Clone, Debug, PartialEq)]
pub struct Copy { pub path: PathBuf, pub version: Option<Version> }

#[derive(Clone, Debug, PartialEq)]
pub enum Plan {
    /// This is the installed copy.
    Here,
    /// This copy is in an Applications folder, and so is an older one: the node goes on with this one, the other goes.
    TakeOver(PathBuf),
    /// Copied to this path (over what is there, if anything is).
    Copy(PathBuf),
    /// The installed one is this version already: it only needs opening (once its signature checks; else it is replaced).
    Same(PathBuf),
    /// The installed one is newer: never replaced by this one.
    Newer(PathBuf, Version),
}

/// Where this app goes: where a copy already is (the one the node's service runs first), else /Applications when this
/// account can write there without a password, else ~/Applications.
pub fn plan(me: &Path, mine: Version, places: &[PathBuf; 2], copies: &[Copy], service: Option<&Path>, writable: bool) -> Plan {
    let in_place = me.file_name() == Some(APP_NAME.as_ref()) && me.parent().is_some_and(|p| places.iter().any(|x| x == p));
    let others: Vec<&Copy> = copies.iter().filter(|c| c.path != me).collect();
    let home = others.iter().find(|c| service == Some(c.path.as_path())).or(others.first());
    if in_place {
        return match home {
            // The service runs this very copy: another one lying around changes nothing.
            _ if service == Some(me) => Plan::Here,
            Some(c) if c.version.is_some_and(|v| v > mine) => Plan::Newer(c.path.clone(), c.version.unwrap_or_default()),
            Some(c) => Plan::TakeOver(c.path.clone()),
            None => Plan::Here,
        };
    }
    match home {
        Some(c) => match c.version {
            Some(v) if v > mine => Plan::Newer(c.path.clone(), v),
            Some(v) if v == mine => Plan::Same(c.path.clone()),
            _ => Plan::Copy(c.path.clone()),
        },
        None => Plan::Copy(places[if writable { 0 } else { 1 }].join(APP_NAME)),
    }
}

fn canon(p: PathBuf) -> PathBuf { std::fs::canonicalize(&p).unwrap_or(p) }
pub fn home() -> PathBuf { PathBuf::from(std::env::var_os("HOME").unwrap_or_default()) }
/// /Applications and ~/Applications.
fn places() -> [PathBuf; 2] {
    [canon(test_var("PAVILION_SETUP_APPS").map_or_else(|| PathBuf::from("/Applications"), PathBuf::from)), canon(home().join("Applications"))]
}
/// An app in one of the two Applications folders, under its own name.
pub fn in_place(app: &Path) -> bool { app.file_name() == Some(APP_NAME.as_ref()) && app.parent().is_some_and(|p| places().iter().any(|x| x == p)) }
fn real_dir(p: &Path) -> bool { std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) }
fn writable(dir: &Path) -> bool { CString::new(dir.as_os_str().as_bytes()).is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } == 0) }
fn version_of(app: &Path) -> Option<Version> { plist(&app.join("Contents/Info.plist"), "CFBundleShortVersionString").as_deref().and_then(parse_version) }
fn plist(file: &Path, key: &str) -> Option<String> {
    let o = Command::new("/usr/bin/plutil").args(["-extract", key, "raw", "-o", "-"]).arg(file).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

/// This app, with App Translocation undone: macOS runs a downloaded app from a random read-only path, and the real one
/// says whether it is on a disk image. The app's own contents are read from `here`, the path it really runs from.
struct Look { here: PathBuf, me: PathBuf, plan: Plan, copies: Vec<Copy>, service: Option<PathBuf> }
fn look() -> Look {
    let exe = std::env::current_exe().map(canon).unwrap_or_default();
    let here = selfupdate::app_of(&exe).unwrap_or_else(|| exe.clone());
    let me = canon(original_path(&here).unwrap_or_else(|| here.clone()));
    let places = places();
    let copies: Vec<Copy> = places.iter().map(|p| p.join(APP_NAME)).filter(|p| real_dir(p)).map(|p| Copy { version: version_of(&p), path: p }).collect();
    let service = crate::platform::service::agent_file().and_then(|f| plist(&f, "ProgramArguments.0")).map(PathBuf::from).and_then(|e| selfupdate::app_of(&e)).map(canon);
    let plan = plan(&me, selfupdate::current(), &places, &copies, service.as_deref(), writable(&places[0]));
    Look { here, me, plan, copies, service }
}

/// This is the installed copy, but the node's service isn't on it yet: Finder replaced the app while an older version
/// runs on, or the service names a program that is gone.
fn behind(l: &Look) -> bool {
    if l.plan != Plan::Here { return false; }
    let Some(program) = crate::platform::service::agent_file().and_then(|f| plist(&f, "ProgramArguments.0")) else { return false };
    let runs = crate::state::run_holder().and_then(|p| crate::monitor::read_live(Some(p))).and_then(|v| v["version"].as_str().and_then(parse_version));
    is_behind(Path::new(&program).exists(), l.service.as_deref() == Some(l.me.as_path()), runs, selfupdate::current())
}
fn is_behind(there: bool, on_me: bool, runs: Option<Version>, mine: Version) -> bool { !there || (on_me && runs.is_some_and(|v| v < mine)) }

/// Where a translocated app really is, from Security.framework (looked up by name: it isn't in the public headers).
fn original_path(app: &Path) -> Option<PathBuf> {
    use std::os::raw::{c_char, c_void};
    type Create = unsafe extern "C" fn(*const c_void, *const u8, isize, u8) -> *const c_void;
    type Orig = unsafe extern "C" fn(*const c_void, *mut *const c_void) -> *const c_void;
    type GetPath = unsafe extern "C" fn(*const c_void, u8, *mut u8, isize) -> u8;
    type Release = unsafe extern "C" fn(*const c_void);
    if !app.to_string_lossy().contains("/AppTranslocation/") { return None; }
    unsafe {
        let f = |lib: &str, name: &str| -> Option<*mut c_void> {
            let (l, n) = (CString::new(lib).ok()?, CString::new(name).ok()?);
            let h = libc::dlopen(l.as_ptr(), libc::RTLD_LAZY);
            if h.is_null() { return None; }
            Some(libc::dlsym(h, n.as_ptr())).filter(|p| !p.is_null())
        };
        let cf = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
        let create: Create = std::mem::transmute(f(cf, "CFURLCreateFromFileSystemRepresentation")?);
        let path_of: GetPath = std::mem::transmute(f(cf, "CFURLGetFileSystemRepresentation")?);
        let release: Release = std::mem::transmute(f(cf, "CFRelease")?);
        let orig: Orig = std::mem::transmute(f("/System/Library/Frameworks/Security.framework/Security", "SecTranslocateCreateOriginalPathForURL")?);
        let b = app.as_os_str().as_bytes();
        let url = create(std::ptr::null(), b.as_ptr(), b.len() as isize, 1);
        if url.is_null() { return None; }
        let real = orig(url, std::ptr::null_mut());
        release(url);
        if real.is_null() { return None; }
        let mut buf = [0u8; 1024];
        let ok = path_of(real, 1, buf.as_mut_ptr(), buf.len() as isize) != 0;
        release(real);
        let s = std::ffi::CStr::from_ptr(buf.as_ptr() as *const c_char);
        ok.then(|| PathBuf::from(std::ffi::OsStr::from_bytes(s.to_bytes())))
    }
}

/* ================================================================ what is true now */

/// The pavilion this computer is in, unless that pavilion removed it.
fn joined() -> Option<crate::state::State> { crate::state::load().ok().filter(|s| !s.pavilion.is_empty() && crate::state::removed().is_none()) }

/// The firewall rule, from the two root-owned files its installer leaves: `ok`, `old` (another version's), or `missing`.
pub fn firewall() -> &'static str {
    let root = PathBuf::from(test_var("PAVILION_SETUP_PF").unwrap_or_else(|| "/".into()));
    firewall_at(&root.join("etc/pf.anchors/cloudpavilion"), &root.join("Library/LaunchDaemons/com.cloudpavilion.pf.plist"))
}
fn firewall_at(anchor: &Path, daemon: &Path) -> &'static str {
    match std::fs::read_to_string(anchor) { Ok(t) if daemon.is_file() => if t == RULES { "ok" } else { "old" }, _ => "missing" }
}

/// Jobs the running node says it runs now (live.json, the Monitor's own source).
fn jobs() -> usize {
    crate::state::run_holder().and_then(|p| crate::monitor::read_live(Some(p))).and_then(|v| v["work"]["running"].as_array().map(|a| a.len())).unwrap_or(0)
}

/// The volume of the disk image this app was opened from, when it is at the top of one that can't be written to.
fn image_of(me: &Path) -> Option<PathBuf> {
    let vol = me.parent()?;
    read_only_volume(vol).then(|| crate::image_backing(vol)).flatten().map(|_| vol.to_path_buf())
}
fn read_only_volume(vol: &Path) -> bool {
    let (Ok(c), Some(up)) = (CString::new(vol.as_os_str().as_bytes()), vol.parent()) else { return false };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let mounted = std::fs::metadata(vol).and_then(|a| std::fs::metadata(up).map(|b| a.dev() != b.dev())).unwrap_or(false);
    mounted && unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0 && st.f_flags & libc::MNT_RDONLY as u32 != 0
}

fn status() -> Value {
    let l = look();
    let (word, at, v) = match &l.plan {
        Plan::Here => (if joined().is_some() && behind(&l) { "behind" } else { "here" }, l.me.clone(), None), Plan::TakeOver(p) => ("take-over", p.clone(), None), Plan::Copy(p) => ("copy", p.clone(), None),
        Plan::Same(p) => ("same", p.clone(), None), Plan::Newer(p, v) => ("newer", p.clone(), Some(version_text(*v))),
    };
    let st = joined();
    let cpu_ok = cfg!(target_arch = "aarch64");
    json!({
        "version": version_text(selfupdate::current()), "plan": word, "at": at, "newer": v,
        "upgrade": l.copies.iter().find(|c| c.path == at).and_then(|c| c.version).map(version_text), "image": image_of(&l.me),
        "joined": st.is_some(), "pavilion": st.as_ref().map(|s| s.pavilion.clone()), "name": st.as_ref().map(|s| s.name.clone()),
        "removed": crate::state::removed().is_some(), "running": crate::state::run_holder().is_some(), "service": l.service.is_some(), "jobs": jobs(),
        "firewall": firewall(), "supervised": crate::ceiling::supervised(),
        "container": !cpu_ok || ["/opt/homebrew/bin/container", "/usr/local/bin/container"].iter().any(|p| Path::new(p).exists()),
    })
}

/* ================================================================ putting it in place */

/// Our team's Developer ID, and this app's own identifier.
fn requirement() -> String { test_var("PAVILION_SETUP_REQUIREMENT").unwrap_or_else(|| format!("identifier \"com.cloudpavilion.node\" and {}", selfupdate::MAC_REQUIREMENT)) }
fn signed(app: &Path) -> Result<(), String> {
    let o = Command::new("/usr/bin/codesign").args(["--verify", "--deep", "--strict"]).arg(format!("-R={}", requirement())).arg(app).output().map_err(|e| e.to_string())?;
    if o.status.success() { Ok(()) } else { Err("This copy of Pavilion Node is damaged or isn't from Cloud Pavilion. Download it again.".into()) }
}
/// Signed by us, and both its Info.plist and its program say `v`.
fn good(app: &Path, v: Version) -> Result<(), String> {
    signed(app)?;
    if version_of(app) != Some(v) { return Err("The copy isn't the version it should be. Download it again.".into()); }
    selfupdate::says_version(&app.join(BIN), v).map_err(|e| format!("It doesn't run on this Mac: {e}"))
}

fn size_of(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else { return 0 };
    if !m.is_dir() { return m.len(); }
    std::fs::read_dir(p).map(|d| d.flatten().map(|e| size_of(&e.path())).sum()).unwrap_or(0)
}

/// A folder only this user can open, with a name nobody can guess, beside the app's place (same disk, so the swap is one
/// step). Removed again whatever happens; one left by a run that was cut short goes the next time.
struct Stage(PathBuf);
impl Stage {
    fn new(parent: &Path) -> Result<Stage, String> {
        for e in std::fs::read_dir(parent).into_iter().flatten().flatten() {
            let old = e.metadata().is_ok_and(|m| m.is_dir() && m.uid() == unsafe { libc::getuid() } && m.modified().is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() > 3600)));
            if old && e.file_name().to_string_lossy().starts_with(STAGE) { let _ = std::fs::remove_dir_all(e.path()); }
        }
        let name: String = rand::random::<[u8; 12]>().iter().map(|b| format!("{b:02x}")).collect();
        let d = parent.join(format!("{STAGE}{name}"));
        std::fs::DirBuilder::new().mode(0o700).create(&d).map_err(|e| format!("This account can't write to {} ({e}).", parent.display()))?;
        Ok(Stage(d))
    }
    fn app(&self) -> PathBuf { self.0.join(APP_NAME) }
}
impl Drop for Stage { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

/// Moves `from` to `to`, where nothing may be: never over something, never through a link.
fn move_new(from: &Path, to: &Path) -> Result<(), String> {
    let (a, b) = (CString::new(from.as_os_str().as_bytes()).map_err(|e| e.to_string())?, CString::new(to.as_os_str().as_bytes()).map_err(|e| e.to_string())?);
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_EXCL) } != 0 { return Err(format!("Couldn't put it in place: {}", std::io::Error::last_os_error())); }
    Ok(())
}

/// Copies `src` to `dest` and checks it there. `starts` runs once the new copy is in place: on its Err, the copy that was
/// there goes back. `step` hears how far it is. Every check is a parameter, so a test can fail each one.
pub fn put(src: &Path, dest: &Path, mine: Version, good: &dyn Fn(&Path) -> Result<(), String>, starts: &dyn Fn(bool) -> Result<(), String>, step: &dyn Fn(Value)) -> Result<(), String> {
    step(json!({ "step": "check" }));
    good(src)?;
    let parent = dest.parent().ok_or("no folder")?;
    if !parent.exists() { std::fs::create_dir_all(parent).map_err(|e| format!("Couldn't make {} ({e}).", parent.display()))?; }
    // One install at a time in this folder (two windows, or the same app opened twice).
    let lock = std::fs::File::open(parent).map_err(|e| e.to_string())?;
    // A program this process starts holds a copy of every open file between its fork and exec, this lock too: wait a
    // moment for that before saying another install has it (11 Dec 2026: two CI runs failed on it, macOS only).
    let (fd, until) = (std::os::unix::io::AsRawFd::as_raw_fd(&lock), std::time::Instant::now() + Duration::from_millis(1500));
    while unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        if std::time::Instant::now() >= until { return Err("Pavilion Node is being installed in another window.".into()); }
        std::thread::sleep(Duration::from_millis(50));
    }
    let total = size_of(src);
    let free = crate::platform::disk(parent).0 << 20;
    if free < total + (50 << 20) { return Err(format!("This disk is too full: it needs {} MB.", (total >> 20) + 50)); }
    let stage = Stage::new(parent)?;
    let app = stage.app();
    let mut c = Command::new("/usr/bin/ditto").args(["--noqtn", "--noacl"]).arg(src).arg(&app).stderr(std::process::Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let st = loop {
        step(json!({ "step": "copy", "done": size_of(&app).min(total), "total": total }));
        if let Some(s) = c.try_wait().map_err(|e| e.to_string())? { break s; }
        std::thread::sleep(Duration::from_millis(80));
    };
    if !st.success() {
        let mut why = String::new();
        if let Some(mut e) = c.stderr.take() { let _ = std::io::Read::read_to_string(&mut e, &mut why); }
        return Err(format!("Couldn't copy it: {}", why.trim().chars().take(200).collect::<String>()));
    }
    step(json!({ "step": "verify" }));
    good(&app)?;
    // Looked at again now, just before the swap: what is there may have changed while this one was copied.
    let had = match std::fs::symlink_metadata(dest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
        Ok(m) if m.is_dir() => true,
        Ok(_) => return Err(format!("{} isn't an app. Move it away, then try again.", dest.display())),
    };
    if had && version_of(dest).is_some_and(|v| v > mine) { return Err("A newer Pavilion Node is installed already.".into()); }
    step(json!({ "step": "place" }));
    if had { selfupdate::swap(&app, dest).map_err(|_| format!("This account can't change {}. Open this with the account that installed it.", dest.display()))?; } else { move_new(&app, dest)?; }
    // `stage` holds the copy that was there, until the new one is known to run.
    if let Err(e) = good(dest).and_then(|()| starts(true)) {
        if had { selfupdate::swap(&app, dest)?; let _ = starts(false); } else { let _ = std::fs::rename(dest, &app); }
        return Err(e);
    }
    Ok(())
}

/// Puts the node's service on `app`, when this computer has one, and waits until it runs.
fn run_service(app: &Path) -> Result<(), String> {
    if joined().is_none() || crate::platform::service::agent_file().is_none() { return Ok(()); }
    let o = Command::new(app.join(BIN)).args(["service", "install"]).stdin(std::process::Stdio::null()).output().map_err(|e| e.to_string())?;
    if !o.status.success() { return Err(format!("The node didn't start again: {}", crate::platform::service::last_error(&String::from_utf8_lossy(&o.stderr)).unwrap_or_default())); }
    // Up, and still up two seconds later.
    let end = Instant::now() + Duration::from_secs(20);
    let mut up: Option<(u32, Instant)> = None;
    while Instant::now() < end {
        match (crate::state::run_holder(), up) {
            (Some(p), Some((q, since))) if p == q => if since.elapsed() >= Duration::from_secs(2) { return Ok(()); },
            (Some(p), _) => up = Some((p, Instant::now())),
            (None, _) => up = None,
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("The new version didn't start, so the one before is back.".into())
}

/// `~/.local/bin/pavilion-node`, as the install line makes it, so the console's commands work after this too. Only a
/// missing link or one that already points into Pavilion Node.app is written.
pub fn link_cli(app: &Path, home: &Path) {
    let dir = home.join(".local/bin");
    let link = dir.join("pavilion-node");
    let ours = match std::fs::symlink_metadata(&link) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(m) => m.file_type().is_symlink() && std::fs::read_link(&link).is_ok_and(|t| t.ends_with(format!("{APP_NAME}/{BIN}"))),
    };
    if !ours || std::fs::create_dir_all(&dir).is_err() { return; }
    let tmp = dir.join(format!(".pavilion-node-{:08x}", rand::random::<u32>()));
    if std::os::unix::fs::symlink(app.join(BIN), &tmp).is_ok() && std::fs::rename(&tmp, &link).is_err() { let _ = std::fs::remove_file(&tmp); }
}

/// Jobs run now, and nobody said to go on: says so, and nothing changes.
fn busy(now: bool) -> bool {
    let n = if now || joined().is_none() || crate::platform::service::agent_file().is_none() { 0 } else { jobs() };
    if n > 0 { say(json!({ "step": "busy", "jobs": n })); }
    n > 0
}

fn install(now: bool) -> Result<(), String> {
    let l = look();
    let mine = selfupdate::current();
    let done = |app: &Path, how: &str| { link_cli(app, &home()); say(json!({ "step": "done", "how": how, "app": app })); };
    let dest = match l.plan {
        Plan::Here | Plan::TakeOver(_) => return Err("It is installed already.".into()),
        Plan::Newer(p, _) => { signed(&p)?; say(json!({ "step": "done", "how": "newer", "app": p })); return Ok(()); }
        Plan::Same(p) if good(&p, mine).is_ok() => { done(&p, "same"); return Ok(()); }
        Plan::Same(p) | Plan::Copy(p) => p,
    };
    if busy(now) { return Ok(()); }
    let upgrade = real_dir(&dest);
    let starts = |_new: bool| { if joined().is_some() { say(json!({ "step": "service" })); } run_service(&dest) };
    put(&l.here, &dest, mine, &|a| good(a, mine), &starts, &say)?;
    done(&dest, if upgrade { "upgrade" } else { "new" });
    Ok(())
}

/// This copy was dragged into an Applications folder and opened there. The node goes on with it; the window then moves
/// the older copy (`old`), if there is another, to the Trash.
fn settle(now: bool) -> Result<(), String> {
    let l = look();
    let late = behind(&l);
    let old = match l.plan { Plan::TakeOver(old) => Some(old), Plan::Here if late => None, _ => { say(json!({ "step": "done", "how": "here", "app": l.me })); return Ok(()) } };
    good(&l.me, selfupdate::current())?;
    if busy(now) { return Ok(()); }
    if joined().is_some() { say(json!({ "step": "service" })); }
    if let Err(e) = run_service(&l.me) {
        let Some(old) = old else { return Err("The node didn't start again. Restart this Mac, then open Pavilion Node.".into()) };
        let _ = run_service(&old);
        return Err(e);
    }
    link_cli(&l.me, &home());
    say(json!({ "step": "done", "how": "upgrade", "app": l.me, "old": old }));
    Ok(())
}

/// Only the read-only disk image that has Pavilion Node.app at its top: never another disk, whatever was asked.
fn eject(vol: &Path) -> Result<(), String> {
    if !real_dir(&vol.join(APP_NAME)) || image_of(&vol.join(APP_NAME)).as_deref() != Some(vol) { return Err("That isn't Pavilion Node's disk image.".into()); }
    for _ in 0..20 {
        if Command::new("/usr/bin/hdiutil").args(["detach", "-quiet"]).arg(vol).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success()) { return Ok(()); }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err("The disk image is still in use.".into())
}

/* ================================================================ joining */

fn line() -> Result<zeroize::Zeroizing<String>> {
    let mut s = zeroize::Zeroizing::new(String::new());
    if std::io::stdin().read_line(&mut s)? == 0 { bail!("cancelled"); }
    Ok(s)
}

/// The same join as `pavilion-node join`, with its words as JSON. A Gate other than cloudpavilion.net is asked about
/// before anything is sent to it.
async fn join() -> Result<()> {
    if let Some(s) = joined() { bail!("This computer is already in {}.", s.pavilion); }
    let raw = line()?;
    let Ok(target) = crate::onboard::join_target(&raw) else { bail!("That isn't a code from Add a machine. It has 8 letters and digits, like K7QM-2XPA.") };
    let gate = match &target { crate::onboard::JoinWith::Link { gate, .. } => gate.clone(), crate::onboard::JoinWith::Code(_) => crate::onboard::gate_for(&[], crate::onboard::unwrap_paste(&raw)) };
    crate::onboard::gate_ok(&gate).map_err(|e| anyhow!(e))?;
    if gate != crate::onboard::DEFAULT_GATE {
        say(json!({ "step": "gate", "gate": gate }));
        if line()?.trim() != "yes" { bail!("Nothing was joined."); }
    }
    // A join left half way (closed, or nobody confirmed it) leaves a key that no pavilion knows; it would stop this one.
    crate::state::forget_unfinished_join()?;
    crate::onboard::join_target_now(target, &gate, &say).await
}

pub async fn cli(args: &[String]) -> Result<()> {
    test_fence()?;
    // The node's service gets the PATH of whoever sets it up (service.rs). A program opened from Finder has a bare one,
    // so the one the service already has is kept, and the folder where command-line tools install themselves is added.
    if matches!(args.first().map(String::as_str), Some("install" | "settle" | "join")) {
        let had = crate::platform::service::agent_file().and_then(|f| plist(&f, "EnvironmentVariables.PATH"));
        let parts = [had.unwrap_or_default(), std::env::var("PATH").unwrap_or_default(), home().join(".local/bin").to_string_lossy().to_string()];
        std::env::set_var("PATH", parts.iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join(":"));
    }
    let now = args.get(1).map(String::as_str) == Some("now");
    let r = match args.first().map(String::as_str) {
        None => {
            let app = selfupdate::app_of(&std::fs::canonicalize(std::env::current_exe()?)?).ok_or_else(|| anyhow!("the window comes with Pavilion Node.app; this program isn't in it"))?;
            if !Command::new("/usr/bin/open").arg("-n").arg(app).args(["--args", "setup", "window"]).status()?.success() { bail!("couldn't open the window"); }
            return Ok(());
        }
        Some("window") => return become_window(&args[1..]),
        Some("status") => { say(status()); Ok(()) }
        Some("found") => { say(json!({ "found": crate::accounts_app::found().await })); Ok(()) }
        Some("install") => install(now),
        Some("settle") => settle(now),
        Some("terminal") => crate::terminal::cli(args.get(1).map(String::as_str) == Some("add")).map(say),
        Some("eject") => eject(Path::new(args.get(1).map(String::as_str).unwrap_or_default())),
        Some("join") => join().await.map_err(|e| format!("{e:#}")),
        Some(x) => bail!("unknown: setup {x}"),
    };
    if let Err(e) = r { let mut c = e.chars(); say(json!({ "error": c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()) })); std::process::exit(1); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;

    const V: fn(&str) -> Version = |s| parse_version(s).unwrap();
    fn folder(name: &str) -> PathBuf {
        let d = canon(std::env::temp_dir()).join(format!("pav-setup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    /// A stand-in app: its version in Info.plist, and one file to tell it by.
    fn app(dir: &Path, v: &str, word: &str) -> PathBuf {
        let a = dir.join(APP_NAME);
        std::fs::create_dir_all(a.join("Contents/MacOS")).unwrap();
        std::fs::write(a.join("Contents/Info.plist"), format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleShortVersionString</key><string>{v}</string></dict></plist>")).unwrap();
        std::fs::write(a.join(BIN), word).unwrap();
        a
    }
    fn word(a: &Path) -> String { std::fs::read_to_string(a.join(BIN)).unwrap() }
    fn left(d: &Path) -> Vec<String> { std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.starts_with(STAGE)).collect() }

    #[test]
    fn only_an_app_opened_by_macos_with_no_terminal_opens_the_window() {
        assert!(as_app(1, false, Some("application.com.cloudpavilion.node.123.456")));
        assert!(!as_app(1, false, Some("com.cloudpavilion.node")), "a LaunchAgent");
        assert!(!as_app(1, false, None) && !as_app(1, false, Some("0")), "left over from a script");
        assert!(!as_app(4242, false, Some("application.com.apple.Terminal.1.2")), "run by a program Terminal started");
        assert!(!as_app(1, true, Some("application.com.cloudpavilion.node.1.2")));
    }

    #[test]
    fn it_goes_where_a_copy_is_then_applications_then_the_persons_own_folder() {
        let p = [PathBuf::from("/Applications"), PathBuf::from("/Users/a/Applications")];
        let (sys, own, dmg) = (p[0].join(APP_NAME), p[1].join(APP_NAME), PathBuf::from("/Volumes/Pavilion Node").join(APP_NAME));
        let at = |path: &Path, v: &str| Copy { path: path.into(), version: parse_version(v) };
        let go = |me: &Path, copies: &[Copy], service: Option<&Path>, w: bool| plan(me, V("0.4.0"), &p, copies, service, w);
        assert_eq!(go(&dmg, &[], None, true), Plan::Copy(sys.clone()));
        assert_eq!(go(&dmg, &[], None, false), Plan::Copy(own.clone()));
        assert_eq!(go(&dmg, &[at(&own, "0.3.2")], None, true), Plan::Copy(own.clone()), "never a second copy");
        assert_eq!(go(&dmg, &[at(&sys, "0.3.0"), at(&own, "0.3.2")], Some(&own), true), Plan::Copy(own.clone()), "the one the service runs");
        assert_eq!(go(&dmg, &[at(&own, "0.4.0")], Some(&own), true), Plan::Same(own.clone()));
        assert_eq!(go(&dmg, &[at(&own, "0.5.0")], Some(&own), true), Plan::Newer(own.clone(), V("0.5.0")));
        assert_eq!(go(&dmg, &[at(&sys, "damaged")], None, true), Plan::Copy(sys.clone()), "a copy that says no version is replaced");
        // Opened where it is installed.
        assert_eq!(go(&sys, &[at(&sys, "0.4.0")], None, true), Plan::Here);
        assert_eq!(go(&own, &[at(&sys, "0.9.0"), at(&own, "0.4.0")], Some(&own), true), Plan::Here, "the service's own copy");
        // Dragged into Applications while the node runs from the other folder.
        assert_eq!(go(&sys, &[at(&sys, "0.4.0"), at(&own, "0.3.2")], Some(&own), true), Plan::TakeOver(own.clone()));
        assert_eq!(go(&sys, &[at(&sys, "0.4.0"), at(&own, "0.5.0")], Some(&own), true), Plan::Newer(own, V("0.5.0")));
        // Another name in Applications isn't the installed copy.
        assert_eq!(go(&p[0].join("Pavilion Node 2.app"), &[], None, true), Plan::Copy(sys));
    }

    #[test]
    fn a_copy_replaced_in_finder_puts_the_node_on_the_new_version() {
        let (old, mine) = (parse_version("0.3.2"), V("0.4.0"));
        assert!(is_behind(true, true, old, mine), "the older one still runs");
        assert!(is_behind(false, false, None, mine), "the service names a program that is gone");
        assert!(!is_behind(true, true, Some(mine), mine) && !is_behind(true, true, None, mine), "up to date, or stopped on purpose");
        assert!(!is_behind(true, false, old, mine), "a service somebody put on another program");
    }

    #[test]
    fn a_new_copy_is_checked_three_times_and_the_old_one_goes_back_when_it_does_not_run() {
        let d = folder("put");
        let (from, apps) = (d.join("image"), d.join("Applications"));
        let src = app(&from, "0.4.0", "new");
        let dest = apps.join(APP_NAME);
        let seen = RefCell::new(Vec::<PathBuf>::new());
        let fine = |a: &Path| { seen.borrow_mut().push(a.to_path_buf()); Ok(()) };
        let runs = |_: bool| Ok(());
        // New: the folder is made too. Checked at the source, in the private folder, and in place.
        put(&src, &dest, V("0.4.0"), &fine, &runs, &|_| {}).unwrap();
        assert_eq!(word(&dest), "new");
        let s = seen.take();
        assert!(s.len() == 3 && s[0] == src && s[1].to_string_lossy().contains(STAGE) && s[2] == dest, "{s:?}");
        assert!(left(&apps).is_empty());
        // Over an older one that keeps running when the new one doesn't start.
        std::fs::remove_dir_all(&dest).unwrap();
        app(&apps, "0.3.2", "old");
        let calls = RefCell::new(vec![]);
        let dies = |new: bool| { calls.borrow_mut().push((new, word(&dest))); if new { Err("it didn't start".to_string()) } else { Ok(()) } };
        assert_eq!(put(&src, &dest, V("0.4.0"), &fine, &dies, &|_| {}).unwrap_err(), "it didn't start");
        assert_eq!(calls.take(), [(true, "new".to_string()), (false, "old".to_string())], "the old one is put back, then started");
        assert_eq!(word(&dest), "old");
        // Each check that fails leaves the old one in place.
        for bad in 0..3 {
            let n = RefCell::new(0);
            let check = |_: &Path| { let i = *n.borrow(); *n.borrow_mut() += 1; if i == bad { Err("bad".to_string()) } else { Ok(()) } };
            assert!(put(&src, &dest, V("0.4.0"), &check, &runs, &|_| {}).is_err());
            assert_eq!(word(&dest), "old", "check {bad}");
            assert!(left(&apps).is_empty());
        }
        put(&src, &dest, V("0.4.0"), &fine, &runs, &|_| {}).unwrap();
        assert_eq!(word(&dest), "new");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn never_over_a_newer_one_a_link_or_a_second_install() {
        let d = folder("never");
        let (from, apps) = (d.join("image"), d.join("Applications"));
        let src = app(&from, "0.4.0", "new");
        let dest = app(&apps, "0.3.0", "old");
        let runs = |_: bool| Ok(());
        // A newer one appears while this one is copied.
        let late = |a: &Path| { if a.to_string_lossy().contains(STAGE) { app(&apps, "0.5.0", "newer"); } Ok(()) };
        assert!(put(&src, &dest, V("0.4.0"), &late, &runs, &|_| {}).unwrap_err().contains("newer"));
        assert_eq!(word(&dest), "newer");
        // A link where the app should be is never followed.
        std::fs::remove_dir_all(&dest).unwrap();
        let other = app(&d.join("other"), "0.1.0", "elsewhere");
        std::os::unix::fs::symlink(&other, &dest).unwrap();
        assert!(put(&src, &dest, V("0.4.0"), &|_| Ok(()), &runs, &|_| {}).is_err());
        assert_eq!(word(&other), "elsewhere");
        // Two at once: the second says so.
        std::fs::remove_file(&dest).unwrap();
        let inner = RefCell::new(None);
        let twice = |a: &Path| { if a.to_string_lossy().contains(STAGE) { *inner.borrow_mut() = Some(put(&src, &dest, V("0.4.0"), &|_| Ok(()), &|_| Ok(()), &|_| {})); } Ok(()) };
        put(&src, &dest, V("0.4.0"), &twice, &runs, &|_| {}).unwrap();
        assert!(inner.take().unwrap().unwrap_err().contains("another window"));
        // The private folder is this user's alone.
        let s = Stage::new(&apps).unwrap();
        assert_eq!(std::fs::metadata(&s.0).unwrap().permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_command_line_link_is_ours_or_left_alone() {
        let h = folder("link");
        let (a, b, link) = (PathBuf::from("/Applications").join(APP_NAME), h.join("Applications").join(APP_NAME), h.join(".local/bin/pavilion-node"));
        link_cli(&a, &h);
        assert_eq!(std::fs::read_link(&link).unwrap(), a.join(BIN));
        link_cli(&b, &h);
        assert_eq!(std::fs::read_link(&link).unwrap(), b.join(BIN));
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "someone's own").unwrap();
        link_cli(&a, &h);
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "someone's own");
        let _ = std::fs::remove_dir_all(&h);
    }

    #[test]
    fn the_firewall_rule_is_there_only_whole_and_only_our_disk_image_is_ejected() {
        let d = folder("pf");
        let (a, p) = (d.join("anchor"), d.join("plist"));
        assert_eq!(firewall_at(&a, &p), "missing");
        std::fs::write(&a, RULES).unwrap();
        assert_eq!(firewall_at(&a, &p), "missing", "loaded once, but not after a restart");
        std::fs::write(&p, "x").unwrap();
        assert_eq!(firewall_at(&a, &p), "ok");
        std::fs::write(&a, "pass all").unwrap();
        assert_eq!(firewall_at(&a, &p), "old");
        app(&d, "0.4.0", "x");
        assert!(eject(&d).is_err() && eject(Path::new("/")).is_err() && eject(Path::new("")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
