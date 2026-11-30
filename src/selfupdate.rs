//! The node updates itself, only with a release our release key signed (docs/MACHINES.md §4b point 4, §9 #13,
//! docs/NODE-RELEASE.md). Off by default: the root-owned ceiling's `updates: node-only` (or higher) turns it on; with
//! `updates: notify`, the default, the node only says a newer one exists.
//!
//! What is checked, on this machine, before anything is replaced:
//! - `release.json` is signed by the minisign release key built into this binary (`release/minisign.pub`);
//! - it is for `pavilion-node`, it hasn't expired (`expires_at`), and it isn't older than release metadata this machine
//!   has already seen (`release-seen.json`): so an old signed release can't be replayed to hold a machine back;
//! - its version is newer than this one: never a downgrade, never the same version again;
//! - the file for this platform has the SHA-256 and size the signed metadata names, and the new binary says it is that
//!   version; on a Mac, Pavilion Node.app's code signature verifies too.
//!
//! Then it is swapped in (one rename on Linux; an atomic swap of the app on a Mac), the old one kept beside it, and the
//! node starts itself again with the same arguments, only once no job, hosted role or media job is running. The Gate
//! only signals "there's one" (`{t: "node.update"}`); the node also looks once a day by itself.
use crate::minisign::{self, PublicKey};
use crate::state;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const DEFAULT_URL: &str = "https://github.com/Yumankind/pavilion-node/releases/latest/download/release.json";
const MAX_META: usize = 64 * 1024;
const MAX_FILE: u64 = 400 * 1024 * 1024;
/// Release metadata may say it lasts at most this long (scripts/release-node.sh signs 30 days).
const MAX_LIFE_S: u64 = 90 * 86_400;
/// The code requirement a new Pavilion Node.app must meet: Apple's Developer ID chain, our team (docs/NODE-RELEASE.md).
pub const MAC_REQUIREMENT: &str = "anchor apple generic and certificate leaf[subject.OU] = \"69255896D3\"";
/// A signal from the Gate starts a look at most this often; the daily look goes on regardless.
const SIGNAL_EVERY_S: u64 = 600;

/* ================================================================ the ceiling's update level */

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level { Notify, NodeOnly, SecurityPackages, All }
impl Level {
    pub fn word(self) -> &'static str { match self { Level::Notify => "notify", Level::NodeOnly => "node-only", Level::SecurityPackages => "security-packages", Level::All => "all" } }
    pub fn parse(s: &str) -> Option<Level> { Some(match s { "notify" => Level::Notify, "node-only" => Level::NodeOnly, "security-packages" => Level::SecurityPackages, "all" => Level::All, _ => return None }) }
}

/// `updates:` at the left edge of the ceiling. It lets more happen, so only a file the node trusts (root's) counts;
/// anything else, or a word it doesn't know, is `notify`, with why.
pub fn level() -> (Level, Option<String>) {
    let p = crate::ceiling::path();
    let Ok(text) = std::fs::read_to_string(&p) else { return (Level::Notify, None) };
    let Some(v) = crate::orders::ceiling_line(&text, "updates") else { return (Level::Notify, None) };
    if let Err(why) = crate::ceiling::trusted(&p) { return (Level::Notify, Some(format!("{why}; updates stay at notify"))); }
    match Level::parse(&v) { Some(l) => (l, None), None => (Level::Notify, Some(format!("updates: {v:?} isn't notify, node-only, security-packages or all; updates stay at notify"))) }
}

/* ================================================================ versions, times, the metadata */

pub type Version = (u64, u64, u64);
pub fn parse_version(s: &str) -> Option<Version> {
    let mut it = s.split('.');
    let mut n = || -> Option<u64> { let p = it.next()?; if p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()) { return None; } p.parse().ok() };
    let v = (n()?, n()?, n()?);
    it.next().is_none().then_some(v)
}
pub fn version_text(v: Version) -> String { format!("{}.{}.{}", v.0, v.1, v.2) }
pub fn current() -> Version { parse_version(env!("CARGO_PKG_VERSION")).unwrap_or((0, 0, 0)) }

/// ISO 8601 in UTC, `2026-11-27T12:00:00Z`, to Unix seconds.
pub fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' { return None; }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { let t = &s[r]; t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok()).flatten() };
    let (y, m, d, hh, mm, ss) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 { return None; }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// Which file of a release this computer runs.
pub fn platform() -> Option<&'static str> {
    if cfg!(target_os = "macos") { Some("macos") }
    else if cfg!(all(target_os = "linux", target_arch = "x86_64")) { Some("linux-x86_64") }
    else if cfg!(all(target_os = "linux", target_arch = "aarch64")) { Some("linux-aarch64") }
    else { None }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release { pub version: Version, pub min_version: Version, pub issued_at: u64, pub expires_at: u64, pub url: String, pub sha256: String, pub size: u64, pub name: String }

/// The newest release metadata this machine has accepted: anything older is a replay.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seen { pub version: Version, pub issued_at: u64 }

/// Checks signed release metadata. Ok: what it offers for this platform (newer or not is the caller's question).
pub fn check_release(meta: &[u8], sig: &str, pk: &PublicKey, seen: Option<Seen>, now_s: u64, platform: &str) -> Result<Release, String> {
    if meta.len() > MAX_META { return Err("the release metadata is too long".into()); }
    minisign::verify(pk, meta, sig).map_err(|e| format!("release metadata refused: {e}"))?;
    let m: Value = serde_json::from_slice(meta).map_err(|_| "the release metadata isn't JSON")?;
    if m["v"] != 1 || m["product"] != "pavilion-node" { return Err("the signed metadata isn't for pavilion-node".into()); }
    let version = m["version"].as_str().and_then(parse_version).ok_or("the release has no version")?;
    let min_version = m["min_version"].as_str().and_then(parse_version).ok_or("the release has no minimum version")?;
    if min_version > version { return Err("the release's minimum version is above the release itself".into()); }
    let issued_at = m["issued_at"].as_str().and_then(parse_time).ok_or("issued_at is an ISO 8601 time in UTC")?;
    let expires_at = m["expires_at"].as_str().and_then(parse_time).ok_or("expires_at is an ISO 8601 time in UTC")?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_LIFE_S { return Err("the release metadata's lifetime is wrong".into()); }
    if now_s >= expires_at { return Err(format!("the release metadata expired on {} (it is signed again every month; an old one isn't trusted)", m["expires_at"].as_str().unwrap_or(""))); }
    if issued_at > now_s + 3600 { return Err("the release metadata was issued in the future (check this computer's clock)".into()); }
    if let Some(s) = seen {
        if issued_at < s.issued_at || version < s.version { return Err(format!("this is older than release metadata this machine has already seen ({}): refused as a replay", version_text(s.version))); }
    }
    let base = m["base_url"].as_str().unwrap_or_default();
    let local = cfg!(debug_assertions) && (base.starts_with("http://127.0.0.1:") || base.starts_with("http://localhost:"));
    if !(base.starts_with("https://") || local) || !base.ends_with('/') || base.len() > 300 { return Err("base_url is an https address ending in /".into()); }
    let f = &m["files"][platform];
    let name = f["name"].as_str().unwrap_or_default();
    if name.is_empty() || name.len() > 120 || name.starts_with('.') || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err(format!("the release has no file for {platform}")); }
    let sha256 = f["sha256"].as_str().unwrap_or_default().to_string();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err("the file's sha256 is 64 lowercase hex characters".into()); }
    let size = f["size"].as_u64().filter(|s| *s > 0 && *s <= MAX_FILE).ok_or("the file's size is missing or too big")?;
    Ok(Release { version, min_version, issued_at, expires_at, url: format!("{base}{name}"), sha256, size, name: name.into() })
}

/* ================================================================ what this machine has seen and said */

fn seen_path() -> PathBuf { state::dir().join("release-seen.json") }
fn load_seen() -> Option<Seen> {
    let v: Value = serde_json::from_slice(&std::fs::read(seen_path()).ok()?).ok()?;
    Some(Seen { version: parse_version(v["version"].as_str()?)?, issued_at: v["issued_at"].as_u64()? })
}
fn save_seen(s: Seen) { let _ = state::write_private(&seen_path(), json!({ "version": version_text(s.version), "issued_at": s.issued_at }).to_string().as_bytes()); }

static STATUS: std::sync::Mutex<Option<Value>> = std::sync::Mutex::new(None);
fn set_status(v: Value) { *STATUS.lock().unwrap_or_else(|p| p.into_inner()) = Some(v); }
/// What the inventory reports as `self_update` (the console's machine page reads it).
pub fn status() -> Value {
    let (l, problem) = level();
    let mut s = STATUS.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_else(|| json!({}));
    s["level"] = json!(l.word());
    s["on"] = json!(l >= Level::NodeOnly && platform().is_some());
    if let Some(p) = problem { s["problem"] = json!(p); }
    s
}

/// How many jobs the link runs now (link.rs sets it every 2 seconds): an update waits for none.
static JOBS: AtomicUsize = AtomicUsize::new(0);
pub fn set_jobs(n: usize) { JOBS.store(n, Ordering::Relaxed); }
fn idle() -> bool { JOBS.load(Ordering::Relaxed) == 0 && crate::roles::memory_mib() == 0 && !crate::media::busy() }

fn release_key() -> PublicKey {
    // Development builds only may check against another key (the e2e test's); a release trusts only ours.
    if cfg!(debug_assertions) {
        if let Ok(p) = std::env::var("PAVILION_RELEASE_KEY") { if let Ok(k) = std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|t| minisign::parse_public_key(&t)) { return k; } }
    }
    minisign::parse_public_key(include_str!("../release/minisign.pub")).expect("the release key built in")
}
fn metadata_url() -> String {
    state::config()["release_url"].as_str().filter(|u| u.starts_with("https://") || (cfg!(debug_assertions) && u.starts_with("http://127.0.0.1:"))).unwrap_or(DEFAULT_URL).to_string()
}
fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(5)).connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(600)).build().map_err(|e| e.to_string())
}
async fn get_small(c: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let r = c.get(url).send().await.map_err(|e| format!("couldn't reach {url}: {e}"))?;
    if !r.status().is_success() { return Err(format!("{url} answered {}", r.status())); }
    if r.content_length().unwrap_or(0) > MAX_META as u64 { return Err(format!("{url} is too long")); }
    let b = r.bytes().await.map_err(|e| e.to_string())?;
    if b.len() > MAX_META { return Err(format!("{url} is too long")); }
    Ok(b.to_vec())
}

/// Fetches and checks the release metadata. Ok(Some) when it offers a newer version than this one.
pub async fn check() -> Result<Option<Release>, String> {
    let platform = platform().ok_or("self-update isn't built for this system yet (re-run the install line)")?;
    let c = http()?;
    let url = metadata_url();
    let meta = get_small(&c, &url).await?;
    let sig = String::from_utf8(get_small(&c, &format!("{url}.minisig")).await?).map_err(|_| "the signature isn't text")?;
    let r = check_release(&meta, &sig, &release_key(), load_seen(), now_s(), platform)?;
    save_seen(Seen { version: r.version, issued_at: r.issued_at });
    let cur = current();
    set_status(json!({ "current": version_text(cur), "latest": version_text(r.version), "min_version": version_text(r.min_version), "below_minimum": cur < r.min_version,
        "checked_at": now_s(), "error": null }));
    Ok((r.version > cur).then_some(r))
}

/* ================================================================ download, check, swap, start again */

async fn download(r: &Release, to: &Path) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    let mut resp = http()?.get(&r.url).send().await.map_err(|e| format!("couldn't download {}: {e}", r.name))?;
    if !resp.status().is_success() { return Err(format!("{} answered {}", r.url, resp.status())); }
    let mut f = tokio::fs::File::create(to).await.map_err(|e| e.to_string())?;
    let (mut h, mut n) = (Sha256::new(), 0u64);
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        n += chunk.len() as u64;
        if n > r.size { return Err(format!("{} is bigger than the signed release says", r.name)); }
        h.update(&chunk);
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
    }
    f.sync_all().await.map_err(|e| e.to_string())?;
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if n != r.size || got != r.sha256 { return Err(format!("{} doesn't match the signed release (SHA-256 {got}); nothing was changed", r.name)); }
    Ok(())
}

fn run(cmd: &str, args: &[&std::ffi::OsStr]) -> Result<String, String> {
    let o = std::process::Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if !o.status.success() { return Err(format!("{cmd} failed: {}", String::from_utf8_lossy(&o.stderr).trim().chars().take(300).collect::<String>())); }
    Ok(String::from_utf8_lossy(&o.stdout).to_string())
}
fn says_version(bin: &Path, v: Version) -> Result<(), String> {
    let out = run(bin.to_str().ok_or("a path that isn't text")?, &["version".as_ref()])?;
    if out.trim() != format!("pavilion-node {}", version_text(v)) { return Err(format!("the new binary says {:?}, not {}", out.trim(), version_text(v))); }
    Ok(())
}

/// The app bundle a binary runs from (`…/Pavilion Node.app/Contents/MacOS/pavilion-node`), if it does.
pub fn app_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents" && app.extension()? == "app").then(|| app.to_path_buf())
}

/// Puts the checked release in place. Returns the binary to start again.
async fn install(r: &Release) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
    let work = state::dir().join("update");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("x")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)); }
    let archive = work.join(&r.name);
    download(r, &archive).await?;
    let x = work.join("x");
    let res = if cfg!(target_os = "macos") { install_app(r, &exe, &archive, &x) } else { install_binary(r, &exe, &archive, &x) };
    let _ = std::fs::remove_dir_all(&work);
    res
}

fn install_app(r: &Release, exe: &Path, archive: &Path, x: &Path) -> Result<PathBuf, String> {
    let app = app_of(exe).ok_or("this node isn't running from Pavilion Node.app, so it can't replace itself; re-run the install line")?;
    run("ditto", &["-x".as_ref(), "-k".as_ref(), archive.as_os_str(), x.as_os_str()])?;
    let new_app = x.join("Pavilion Node.app");
    if !new_app.join("Contents/MacOS/pavilion-node").is_file() { return Err("the release has no Pavilion Node.app".into()); }
    // Next to the running app (same disk, so the swap is one step); the copy there is what is checked and swapped in, so
    // nothing changes between the check and the swap (review of 30 Nov 2026). The old one is kept.
    let parent = app.parent().ok_or("the app has no folder")?;
    let staged = parent.join(".Pavilion Node.app.new");
    let old = parent.join(".Pavilion Node.app.old");
    let _ = std::fs::remove_dir_all(&staged);
    run("ditto", &[new_app.as_os_str(), staged.as_os_str()])?;
    // Signed by our Developer ID (Yumankind OU, team 69255896D3), not merely signed: any valid or ad-hoc signature passes a
    // plain --verify. The SHA-256 in the signed metadata already pins the archive; this is the second lock.
    let checked = run("codesign", &["--verify".as_ref(), "--deep".as_ref(), "--strict".as_ref(), format!("-R={}", MAC_REQUIREMENT).as_ref(), staged.as_os_str()])
        .map_err(|e| format!("Pavilion Node.app isn't signed by Yumankind's Developer ID: {e}"))
        .and_then(|_| says_version(&staged.join("Contents/MacOS/pavilion-node"), r.version));
    if let Err(e) = checked { let _ = std::fs::remove_dir_all(&staged); return Err(e); }
    swap(&staged, &app)?;
    let _ = std::fs::remove_dir_all(&old);
    let _ = std::fs::rename(&staged, &old);
    Ok(app.join("Contents/MacOS/pavilion-node"))
}

#[cfg(target_os = "macos")]
fn swap(a: &Path, b: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let (ca, cb) = (CString::new(a.as_os_str().as_bytes()).map_err(|e| e.to_string())?, CString::new(b.as_os_str().as_bytes()).map_err(|e| e.to_string())?);
    if unsafe { libc::renamex_np(ca.as_ptr(), cb.as_ptr(), libc::RENAME_SWAP) } != 0 { return Err(format!("couldn't swap the app in: {}", std::io::Error::last_os_error())); }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn swap(_a: &Path, _b: &Path) -> Result<(), String> { Err("an app swap is for macOS".into()) }

fn install_binary(r: &Release, exe: &Path, archive: &Path, x: &Path) -> Result<PathBuf, String> {
    run("tar", &["-xzf".as_ref(), archive.as_os_str(), "-C".as_ref(), x.as_os_str()])?;
    let new_bin = x.join("pavilion-node");
    if !new_bin.is_file() { return Err("the release has no pavilion-node".into()); }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&new_bin, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?; }
    says_version(&new_bin, r.version)?;
    let dir = exe.parent().ok_or("the node has no folder")?;
    // Beside the node: the node itself and the screen guest it starts (stream.rs), when the old one had it too.
    let mut pairs = vec![(new_bin, exe.to_path_buf())];
    for e in std::fs::read_dir(x).map_err(|e| e.to_string())?.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("pavilion-screen-linux-") && dir.join(&n).is_file() { pairs.push((e.path(), dir.join(n))); }
    }
    for (from, to) in pairs {
        let name = to.file_name().ok_or("no name")?.to_string_lossy().to_string();
        let staged = dir.join(format!(".{name}.new"));
        let old = dir.join(format!(".{name}.old"));
        // Whatever is at the staged name goes first (a link left there would have the copy written through it).
        let _ = std::fs::remove_file(&staged);
        std::fs::copy(&from, &staged).map_err(|e| format!("can't write {} ({e}); re-run the install line", dir.display()))?;
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?; }
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::hard_link(&to, &old);
        std::fs::rename(&staged, &to).map_err(|e| format!("couldn't put the new {name} in place: {e}"))?; // one atomic step
    }
    Ok(exe.to_path_buf())
}

/// Starts the new binary in this process's place, with the same arguments (and so the same run lock, released by the
/// exec). If that fails, the process ends and its service manager starts it again.
fn restart(bin: &Path) -> ! {
    eprintln!("update: starting {} again", bin.display());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(bin).args(std::env::args_os().skip(1)).exec();
        eprintln!("update: couldn't start the new version ({e}); stopping so the service starts it");
    }
    std::process::exit(75)
}

static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One look, and when allowed, the update. `apply`: whether this machine's level lets it replace itself now.
async fn look(apply: bool) {
    let Ok(_one) = BUSY.try_lock() else { return };
    let r = match check().await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => { eprintln!("update: {e}"); set_status(json!({ "current": version_text(current()), "checked_at": now_s(), "error": e })); return; }
    };
    let (lvl, _) = level();
    if !apply || lvl < Level::NodeOnly {
        eprintln!("update: pavilion-node {} is out (this is {}); this machine's ceiling says updates: {}, so run the install line to update{}", version_text(r.version), version_text(current()), lvl.word(),
            if current() < r.min_version { ". THIS VERSION IS BELOW THE MINIMUM: update soon" } else { "" });
        return;
    }
    // Only when nothing runs here: wait (up to a day, while the metadata is still good) for jobs to finish.
    for _ in 0..288 {
        if idle() || now_s() >= r.expires_at { break; }
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
    if !idle() { eprintln!("update: still busy after a day; trying again later"); return; }
    if now_s() >= r.expires_at { eprintln!("update: the release metadata expired while this machine was busy; looking again later"); return; }
    eprintln!("update: installing pavilion-node {} (signed, SHA-256 checked)", version_text(r.version));
    match install(&r).await {
        Ok(bin) => { crate::media::kill_running(); let _ = crate::sandbox::sweep().await; restart(&bin) }
        Err(e) => { eprintln!("update: {e}"); set_status(json!({ "current": version_text(current()), "latest": version_text(r.version), "checked_at": now_s(), "error": e })); }
    }
}

/// `{t: "node.update", version?, order?}` from the Gate: look now. Under a key list that requires signed updates, only an
/// owner's signed signal counts (orders.rs); the daily look goes on regardless, since the release signature is what
/// protects the update itself.
pub fn signal(v: &Value) -> bool {
    if v["t"] != "node.update" { return false; }
    // At most one look per ten minutes from signals: each fetches the metadata, and a Gate could send them in a loop.
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = now_s();
    if !signal_due(LAST.load(Ordering::Relaxed), now) { eprintln!("update: ignored a signal (one look per {} minutes)", SIGNAL_EVERY_S / 60); return true; }
    LAST.store(now, Ordering::Relaxed);
    let Ok(st) = state::load() else { return true };
    let fields = crate::orders::fields_of("update", &json!({ "version": v["version"].as_str().unwrap_or_default() }));
    match crate::orders::check(&crate::orders::Policy::now(&st), &st, "update", &fields, &v["order"], crate::orders::now_ms(), &mut crate::orders::seen_store()) {
        Ok(_) => { tokio::spawn(look(true)); }
        Err(why) => eprintln!("update: ignored a signal: {why}"),
    }
    true
}

/// Whether a signal may start a look now, `last` being when the previous one did (0: never).
fn signal_due(last: u64, now: u64) -> bool { last == 0 || now >= last + SIGNAL_EVERY_S }

/// The daily look (started with `run`): ten minutes after start, then every 24 hours.
pub async fn run_loop() {
    tokio::time::sleep(Duration::from_secs(600)).await;
    loop { look(true).await; tokio::time::sleep(Duration::from_secs(86_400)).await; }
}

/// `pavilion-node update [--check]`: the person at the machine. Checks, and without --check installs (whatever the
/// ceiling's level: they are here). The running service keeps the old version until it starts again.
pub async fn cli(args: &[String]) -> anyhow::Result<()> {
    let (lvl, problem) = level();
    println!("pavilion-node {} · updates: {}{}", env!("CARGO_PKG_VERSION"), lvl.word(), problem.map(|p| format!(" ({p})")).unwrap_or_default());
    let r = match check().await.map_err(|e| anyhow::anyhow!(e))? {
        None => { println!("Up to date."); return Ok(()); }
        Some(r) => r,
    };
    println!("pavilion-node {} is out (signed by the release key, metadata good until {}).", version_text(r.version), r.expires_at);
    if args.first().map(String::as_str) == Some("--check") { return Ok(()); }
    let bin = install(&r).await.map_err(|e| anyhow::anyhow!(e))?;
    println!("Installed {}. If the node runs as a service, it starts the new version the next time it starts (pavilion-node service install restarts it now).", bin.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minisign::tests::{keypair, sign};

    const NOW: u64 = 1_795_000_000; // 2026-11-18
    fn meta(version: &str, min: &str, issued: &str, expires: &str) -> Vec<u8> {
        json!({ "v": 1, "product": "pavilion-node", "version": version, "min_version": min, "issued_at": issued, "expires_at": expires,
            "base_url": "https://github.com/Yumankind/pavilion-node/releases/download/v0.3.0/",
            "files": { "macos": { "name": "pavilion-node-0.3.0-macos.zip", "sha256": "a".repeat(64), "size": 1000 },
                       "linux-x86_64": { "name": "pavilion-node-0.3.0-linux-x86_64.tar.gz", "sha256": "b".repeat(64), "size": 2000 } } }).to_string().into_bytes()
    }

    #[test]
    fn times_and_versions() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-11-27T12:00:00Z"), Some(1_795_780_800));
        assert_eq!(parse_time("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_time("2026-11-27 12:00:00Z"), None);
        assert_eq!(parse_time("2026-11-27T12:00:00+01:00"), None);
        assert_eq!(parse_version("0.2.10"), Some((0, 2, 10)));
        assert!(parse_version("0.2.10") > parse_version("0.2.9"));
        for bad in ["0.2", "0.2.1.4", "v0.2.1", "0.2.1-rc1", "", "0..1"] { assert_eq!(parse_version(bad), None, "{bad}"); }
        assert_eq!(app_of(Path::new("/Users/a/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node")), Some(PathBuf::from("/Users/a/Applications/Pavilion Node.app")));
        assert_eq!(app_of(Path::new("/Users/a/.local/bin/pavilion-node")), None);
    }

    #[test]
    fn good_metadata_is_read_and_bad_metadata_refused() {
        let (sk, pk, _) = keypair();
        let m = meta("0.3.0", "0.2.0", "2026-11-17T00:00:00Z", "2026-12-17T00:00:00Z");
        let s = sign(&sk, pk.key_id, &m, true, "pavilion-node 0.3.0 release metadata");
        let r = check_release(&m, &s, &pk, None, NOW, "linux-x86_64").unwrap();
        assert_eq!((r.version, r.min_version, r.size), ((0, 3, 0), (0, 2, 0), 2000));
        assert_eq!(r.url, "https://github.com/Yumankind/pavilion-node/releases/download/v0.3.0/pavilion-node-0.3.0-linux-x86_64.tar.gz");
        // Changed after signing (a bigger version, another hash): refused.
        let mut forged = m.clone(); let i = forged.windows(5).position(|w| w == b"0.3.0").unwrap(); forged[i + 2] = b'9';
        assert!(check_release(&forged, &s, &pk, None, NOW, "linux-x86_64").unwrap_err().contains("refused"));
        // Signed by another key.
        let other = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        assert!(check_release(&m, &sign(&other, pk.key_id, &m, true, "x"), &pk, None, NOW, "linux-x86_64").is_err());
        // No file for this platform.
        assert!(check_release(&m, &s, &pk, None, NOW, "linux-aarch64").unwrap_err().contains("no file"));
    }

    #[test]
    fn expiry_and_replay_are_refused() {
        let (sk, pk, _) = keypair();
        let m = meta("0.3.0", "0.2.0", "2026-10-01T00:00:00Z", "2026-10-31T00:00:00Z");
        let s = sign(&sk, pk.key_id, &m, false, "t");
        assert!(check_release(&m, &s, &pk, None, NOW, "macos").unwrap_err().contains("expired"));
        // Valid metadata, but older than what this machine has seen: an old signed release replayed.
        let m = meta("0.3.0", "0.2.0", "2026-11-17T00:00:00Z", "2026-12-17T00:00:00Z");
        let s = sign(&sk, pk.key_id, &m, false, "t");
        assert!(check_release(&m, &s, &pk, Some(Seen { version: (0, 3, 1), issued_at: 1_794_000_000 }), NOW, "macos").unwrap_err().contains("replay"));
        assert!(check_release(&m, &s, &pk, Some(Seen { version: (0, 3, 0), issued_at: NOW }), NOW, "macos").unwrap_err().contains("replay"));
        assert!(check_release(&m, &s, &pk, Some(Seen { version: (0, 3, 0), issued_at: 1_795_000_000 - 86_400 * 2 }), NOW, "macos").is_ok());
        // A lifetime over 90 days, a minimum above the version, or a plain-http base: refused.
        let m = meta("0.3.0", "0.2.0", "2026-11-17T00:00:00Z", "2027-06-17T00:00:00Z");
        assert!(check_release(&m, &sign(&sk, pk.key_id, &m, true, "t"), &pk, None, NOW, "macos").unwrap_err().contains("lifetime"));
        let m = meta("0.3.0", "0.4.0", "2026-11-17T00:00:00Z", "2026-12-17T00:00:00Z");
        assert!(check_release(&m, &sign(&sk, pk.key_id, &m, true, "t"), &pk, None, NOW, "macos").unwrap_err().contains("minimum"));
        let m = String::from_utf8(meta("0.3.0", "0.2.0", "2026-11-17T00:00:00Z", "2026-12-17T00:00:00Z")).unwrap().replace("https://github.com", "http://github.com").into_bytes();
        assert!(check_release(&m, &sign(&sk, pk.key_id, &m, true, "t"), &pk, None, NOW, "macos").unwrap_err().contains("https"));
    }

    #[test]
    fn never_a_downgrade() {
        // check() offers a release only when it is newer than this binary; the same rule, on its own.
        let cur = current();
        assert!(!((0, 0, 1) > cur));
        assert!(!(cur > cur));
        assert!((cur.0, cur.1, cur.2 + 1) > cur);
    }

    #[test]
    fn a_real_minisign_signature_verifies() {
        // Made with the minisign CLI 0.12 (its default, prehashed form) and a throwaway key with no password
        // (`minisign -G -W`, then `minisign -S -m release.json -t …`); its secret half was deleted.
        let pk = minisign::parse_public_key(include_str!("../testdata/release/test.pub")).unwrap();
        let meta = include_bytes!("../testdata/release/release.json");
        let sig = include_str!("../testdata/release/release.json.minisig");
        let r = check_release(meta, sig, &pk, None, 1_795_780_800, "linux-x86_64").unwrap();
        assert_eq!(r.version, (0, 9, 0));
        assert!(check_release(meta, sig, &release_key(), None, 1_795_780_800, "linux-x86_64").is_err(), "the real release key didn't sign the test file");
    }

    #[test]
    fn signals_are_rate_limited_and_the_mac_requirement_names_our_team() {
        assert!(signal_due(0, 1_000));
        assert!(!signal_due(1_000, 1_000 + SIGNAL_EVERY_S - 1));
        assert!(signal_due(1_000, 1_000 + SIGNAL_EVERY_S));
        assert!(MAC_REQUIREMENT.contains("anchor apple generic") && MAC_REQUIREMENT.contains("\"69255896D3\""));
    }

    #[test]
    fn the_level_word() {
        assert_eq!(Level::parse("node-only"), Some(Level::NodeOnly));
        assert!(Level::NodeOnly > Level::Notify && Level::All > Level::SecurityPackages);
        assert_eq!(Level::parse("yes"), None);
    }
}
