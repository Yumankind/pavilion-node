//! Automatic rollback of a bad update (docs/MACHINES.md §10, docs/NODE-RELEASE.md "Rollback").
//!
//! Before the swap (selfupdate.rs), the version running now is kept in the node's own state folder, one copy only:
//! `update-keep/previous.noindex/` holds the binary (and the screen guests beside it) on Linux, the whole Pavilion Node.app on a
//! Mac, with the SHA-256 of each (a tree hash for the app) written into `update-keep/trial.json`.
//!
//! After the swap the new version is **on trial** until it proves itself: it reaches the Gate and completes a heartbeat
//! (the Gate's `ready` after `hello`, and a `pong` to a `ping`; link.rs). It is rolled back when
//! - it keeps stopping: every `pavilion-node run` of the new version counts a start in trial.json; launchd and systemd
//!   start it again after a crash, so a start past [`MAX_STARTS`] means it never got through; or
//! - it never gets healthy: [`TRIAL_S`] seconds of this process's awake time (a Mac asleep doesn't count) without the
//!   heartbeat, while the Gate's address answers on the network. With no network at all the trial waits: that isn't the
//!   new version's fault.
//!
//! Rolling back, once per release (the trial ends at the first decision, whatever it is):
//! - refused when the previous version is older than the signed `min_version` of the release being tried, or that
//!   release was already rolled back here once;
//! - the kept copy must be unchanged (its SHA-256s), and the copy staged beside the installed one must match them too
//!   and pass the same checks as an update (our Developer ID team on a Mac, `version` says the previous version);
//! - then it is swapped back in, the release is marked bad (`bad.json`: not offered again until a newer one appears),
//!   and the node starts the previous version in its place. `rollback.json` records `{from, to, why, at}` (from the
//!   bad version to the one put back) and the inventory reports it as `update_rolled_back` until a later update passes.
use crate::selfupdate::{parse_version, version_text, Version};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Starts of the new version allowed before it has proved itself: the first after the swap, then two restarts by
/// launchd or systemd. The next start rolls it back.
pub const MAX_STARTS: u32 = 3;
/// Seconds of awake time the new version has to reach the Gate and complete a heartbeat.
pub const TRIAL_S: u64 = 180;

fn keep_dir(base: &Path) -> PathBuf { base.join("update-keep") }
fn trial_path(base: &Path) -> PathBuf { keep_dir(base).join("trial.json") }
fn bad_path(base: &Path) -> PathBuf { keep_dir(base).join("bad.json") }
fn record_path(base: &Path) -> PathBuf { keep_dir(base).join("rollback.json") }
/// `.noindex`: Spotlight (and so Launch Services' search for apps) leaves a kept Pavilion Node.app alone, so there is
/// never a second copy of the app offered to open or to run at login.
fn previous_dir(base: &Path) -> PathBuf { keep_dir(base).join("previous.noindex") }

/* ================================================================ what is on trial */

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Linux: the binary, and the screen guests beside it, each a file in `target`.
    Binary,
    /// macOS: Pavilion Node.app, a folder in `target`, swapped in whole.
    App,
}
impl Kind {
    fn word(self) -> &'static str { match self { Kind::Binary => "binary", Kind::App => "app" } }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Trial {
    /// The version kept (it goes back), the version on trial, and the signed minimum of the release on trial.
    pub from: Version, pub to: Version, pub min_version: Version,
    pub kind: Kind,
    /// The folder the kept items go back into.
    pub target: PathBuf,
    /// Each kept item's name in `target` and in previous/, with its SHA-256 (a tree hash for a folder). The node first.
    pub kept: Vec<(String, String)>,
    /// How many times the new version has started.
    pub starts: u32,
    pub installed_at: u64,
}

impl Trial {
    fn to_json(&self) -> Value {
        json!({ "from": version_text(self.from), "to": version_text(self.to), "min_version": version_text(self.min_version), "kind": self.kind.word(),
            "target": self.target.to_string_lossy(), "kept": self.kept.iter().map(|(n, s)| json!({ "name": n, "sha256": s })).collect::<Vec<_>>(),
            "starts": self.starts, "installed_at": iso(self.installed_at) })
    }
    fn from_json(v: &Value) -> Option<Trial> {
        let ver = |k: &str| v[k].as_str().and_then(parse_version);
        let kept: Vec<(String, String)> = v["kept"].as_array()?.iter().map(|e| Some((e["name"].as_str()?.to_string(), e["sha256"].as_str()?.to_string()))).collect::<Option<_>>()?;
        if kept.is_empty() || kept.iter().any(|(n, _)| !safe_name(n)) { return None; }
        Some(Trial { from: ver("from")?, to: ver("to")?, min_version: ver("min_version")?,
            kind: match v["kind"].as_str()? { "binary" => Kind::Binary, "app" => Kind::App, _ => return None },
            target: PathBuf::from(v["target"].as_str().filter(|t| Path::new(t).is_absolute())?), kept, starts: v["starts"].as_u64()? as u32,
            installed_at: v["installed_at"].as_str().and_then(crate::selfupdate::parse_time).unwrap_or(0) })
    }
}

/// A kept item's name: one plain name, no folder, never `.` or `..` (the state folder is ours, but a name from a file
/// is still checked before it is joined to a path).
fn safe_name(n: &str) -> bool { !n.is_empty() && n.len() <= 120 && !n.starts_with('.') && !n.contains(['/', '\\', '\0']) }

fn write(path: &Path, v: &Value) -> Result<(), String> {
    if let Some(d) = path.parent() { std::fs::create_dir_all(d).map_err(|e| e.to_string())?; private_dir(d); }
    crate::state::write_private(&path.to_path_buf(), v.to_string().as_bytes()).map_err(|e| e.to_string())
}
fn read(path: &Path) -> Option<Value> { serde_json::from_slice(&std::fs::read(path).ok()?).ok() }
fn private_dir(d: &Path) {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)); }
    #[cfg(not(unix))]
    let _ = d;
}

pub fn load_trial(base: &Path) -> Option<Trial> { read(&trial_path(base)).as_ref().and_then(Trial::from_json) }
fn save_trial(base: &Path, t: &Trial) -> Result<(), String> { write(&trial_path(base), &t.to_json()) }

/// ISO 8601 in UTC from Unix seconds (the inverse of selfupdate::parse_time).
pub fn iso(s: u64) -> String {
    let (days, rem) = ((s / 86_400) as i64, s % 86_400);
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}
fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

/* ================================================================ SHA-256 of a file or a whole folder */

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// The SHA-256 of a file, or of a folder as a tree: every entry's relative path, kind and permission bits, a file's
/// size and contents, a link's target, in name order. A changed byte, mode, name or link anywhere changes it.
pub fn tree_sha256(p: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    walk(p, "", &mut h).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(hex(&h.finalize()))
}
fn walk(p: &Path, rel: &str, h: &mut sha2::Sha256) -> std::io::Result<()> {
    use sha2::{Digest, Sha256};
    let m = std::fs::symlink_metadata(p)?;
    #[cfg(unix)]
    let mode = { use std::os::unix::fs::PermissionsExt; m.permissions().mode() & 0o7777 };
    #[cfg(not(unix))]
    let mode = u32::from(m.permissions().readonly());
    if m.file_type().is_symlink() {
        h.update(format!("L\0{rel}\0{}\n", std::fs::read_link(p)?.to_string_lossy()).as_bytes());
    } else if m.is_dir() {
        h.update(format!("D\0{rel}\0{mode:o}\n").as_bytes());
        let mut names: Vec<_> = std::fs::read_dir(p)?.map(|e| e.map(|e| e.file_name())).collect::<Result<_, _>>()?;
        names.sort();
        for n in names { let r = if rel.is_empty() { n.to_string_lossy().to_string() } else { format!("{rel}/{}", n.to_string_lossy()) }; walk(&p.join(&n), &r, h)?; }
    } else if m.is_file() {
        let mut f = std::fs::File::open(p)?;
        let mut fh = Sha256::new();
        std::io::copy(&mut f, &mut fh)?;
        h.update(format!("F\0{rel}\0{mode:o}\0{}\0{}\n", m.len(), hex(&fh.finalize())).as_bytes());
    } else {
        return Err(std::io::Error::other(format!("{rel}: neither a file, a folder nor a link")));
    }
    Ok(())
}

/* ================================================================ keeping the version running now */

fn remove_any(p: &Path) {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => { let _ = std::fs::remove_dir_all(p); }
        Ok(_) => { let _ = std::fs::remove_file(p); }
        Err(_) => {}
    }
}

/// Copies a file or a folder, keeping permission bits, links and (as far as this user may) the owner. A folder on a Mac
/// goes through `ditto`, which also keeps what a code signature relies on.
fn copy_item(from: &Path, to: &Path) -> Result<(), String> {
    remove_any(to);
    let m = std::fs::symlink_metadata(from).map_err(|e| format!("{}: {e}", from.display()))?;
    if m.is_dir() {
        if cfg!(target_os = "macos") {
            let o = std::process::Command::new("ditto").arg(from).arg(to).output().map_err(|e| format!("ditto: {e}"))?;
            if !o.status.success() { return Err(format!("ditto failed: {}", String::from_utf8_lossy(&o.stderr).trim())); }
            return Ok(());
        }
        return copy_tree(from, to).map_err(|e| format!("copying {}: {e}", from.display()));
    }
    std::fs::copy(from, to).map_err(|e| format!("copying {} to {}: {e}", from.display(), to.display()))?;
    same_owner(&m, to);
    Ok(())
}
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(from)?;
    if m.file_type().is_symlink() {
        #[cfg(unix)]
        std::os::unix::fs::symlink(std::fs::read_link(from)?, to)?;
        return Ok(());
    }
    if m.is_dir() {
        std::fs::create_dir(to)?;
        for e in std::fs::read_dir(from)? { let e = e?; copy_tree(&e.path(), &to.join(e.file_name()))?; }
        std::fs::set_permissions(to, m.permissions())?;
    } else {
        std::fs::copy(from, to)?;
    }
    same_owner(&m, to);
    Ok(())
}
/// The same owner as the original, when this user may set it (it is the same user almost always). Said, never fatal.
fn same_owner(m: &std::fs::Metadata, to: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(now) = std::fs::symlink_metadata(to) else { return };
        if (now.uid(), now.gid()) != (m.uid(), m.gid()) {
            if let Err(e) = std::os::unix::fs::lchown(to, Some(m.uid()), Some(m.gid())) { eprintln!("update: {} keeps owner {}:{} ({e})", to.display(), now.uid(), now.gid()); }
        }
    }
    #[cfg(not(unix))]
    let _ = (m, to);
}

/// Before the swap: keeps `items` (names in `target`, the node first) as the previous version, replacing any copy kept
/// before (one only), and puts `to` on trial. Ok: the trial written. Nothing is swapped yet; if the swap then fails,
/// [`abandon`] takes the trial back.
pub fn begin(base: &Path, kind: Kind, target: &Path, items: &[String], from: Version, to: Version, min_version: Version) -> Result<Trial, String> {
    if items.is_empty() || items.iter().any(|n| !safe_name(n)) { return Err("nothing to keep, or a name that can't be kept".into()); }
    if !target.is_absolute() { return Err(format!("{} isn't an absolute path", target.display())); }
    let keep = keep_dir(base);
    std::fs::create_dir_all(&keep).map_err(|e| format!("can't keep the previous version in {} ({e})", keep.display()))?;
    private_dir(&keep);
    // A trial from before is over: this install starts the next one.
    let _ = std::fs::remove_file(trial_path(base));
    let fresh = keep.join("previous.new.noindex");
    remove_any(&fresh);
    std::fs::create_dir(&fresh).map_err(|e| e.to_string())?;
    private_dir(&fresh);
    let mut kept = Vec::new();
    for n in items {
        let to_item = fresh.join(n);
        if let Err(e) = copy_item(&target.join(n), &to_item) { remove_any(&fresh); return Err(format!("couldn't keep the previous version: {e}")); }
        // The hash of the original and of the copy must agree: what is kept is what ran.
        let (a, b) = (tree_sha256(&target.join(n)), tree_sha256(&to_item));
        match (a, b) {
            (Ok(a), Ok(b)) if a == b => kept.push((n.clone(), b)),
            (a, b) => { remove_any(&fresh); return Err(format!("the kept copy of {n} isn't the same as the one running ({a:?}, {b:?})")); }
        }
    }
    let prev = previous_dir(base);
    remove_any(&prev);
    std::fs::rename(&fresh, &prev).map_err(|e| format!("couldn't keep the previous version: {e}"))?;
    let t = Trial { from, to, min_version, kind, target: target.to_path_buf(), kept, starts: 0, installed_at: now_s() };
    save_trial(base, &t)?;
    Ok(t)
}

/// The swap failed after [`begin`]: nothing changed, so there is nothing on trial. The kept copy stays (it is still the
/// version that runs).
pub fn abandon(base: &Path) { let _ = std::fs::remove_file(trial_path(base)); }

/* ================================================================ the state machine */

#[derive(Debug, PartialEq)]
pub enum Start {
    /// Nothing on trial (or the version on trial isn't the one starting: installed from the command line, and the
    /// service still runs the one before).
    Normal,
    /// The new version is on trial: this is start number n.
    Trial(u32),
    /// It stopped too often without getting healthy: roll it back now.
    RollBack(String),
}

/// `pavilion-node run` starting as `current`: counts the start of a version on trial.
pub fn on_start(base: &Path, current: Version) -> Start {
    let Some(mut t) = load_trial(base) else { return Start::Normal };
    if t.to != current { return Start::Normal; }
    t.starts += 1;
    let _ = save_trial(base, &t);
    if t.starts > MAX_STARTS { return Start::RollBack(format!("it stopped {} times without reaching the Gate", t.starts - 1)); }
    Start::Trial(t.starts)
}

/// The version on trial reached the Gate and completed a heartbeat (or, on a machine that hasn't joined, ran the trial
/// time without stopping): the update stays. A rollback reported before is now old news and goes.
pub fn pass(base: &Path, current: Version) -> bool {
    match load_trial(base) {
        Some(t) if t.to == current => { let _ = std::fs::remove_file(trial_path(base)); let _ = std::fs::remove_file(record_path(base)); true }
        _ => false,
    }
}

/// Whether the Gate can be reached at all from here, to tell "this version can't" from "nothing can".
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reach { Up, Down, NotJoined }

#[derive(Debug, PartialEq)]
pub enum Watch { Wait, Passed, RollBack(String) }

/// One look by the watch thread, `awake_s` seconds after this process started (time asleep not counted).
pub fn watch_step(awake_s: u64, healthy: bool, reach: Reach) -> Watch {
    if healthy { return Watch::Passed; }
    if awake_s < TRIAL_S { return Watch::Wait; }
    match reach {
        Reach::Up => Watch::RollBack(format!("it ran {} minutes without reaching the Gate and completing a heartbeat", TRIAL_S / 60)),
        // The network is down, not (as far as anyone can tell) this version: wait for it.
        Reach::Down => Watch::Wait,
        // A machine that hasn't joined has no Gate to reach: running the trial time without stopping is the proof.
        Reach::NotJoined => Watch::Passed,
    }
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// Put back: start this binary in place of the bad one.
    RolledBack(PathBuf),
    /// Not put back, with why; the release is still marked bad and the trial is over.
    Refused(String),
}

/// The bad release, if one was rolled back here: offered again only when a newer one appears.
pub fn bad(base: &Path) -> Option<(Version, String)> {
    let v = read(&bad_path(base))?;
    Some((v["version"].as_str().and_then(parse_version)?, v["why"].as_str().unwrap_or_default().to_string()))
}
/// Whether `v` is the bad release (or older than it): not installed again.
pub fn is_bad(base: &Path, v: Version) -> bool { bad(base).is_some_and(|(b, _)| v <= b) }

/// What a check of a staged copy is given: the trial, the item's name, the staged copy's path.
pub type Check<'a> = &'a dyn Fn(&Trial, &str, &Path) -> Result<(), String>;

/// Rolls the version on trial back, once: the trial ends here whatever happens, the release is marked bad, and
/// `rollback.json` says what happened. `check` runs on each staged copy before anything is swapped.
pub fn roll_back(base: &Path, current: Version, why: &str, check: Check) -> Outcome {
    let Some(t) = load_trial(base) else { return Outcome::Refused("nothing is on trial".into()) };
    if t.to != current { return Outcome::Refused(format!("{} is on trial, but {} runs", version_text(t.to), version_text(current))); }
    let already = is_bad(base, t.to);
    // Decided once per release: no second trial, no second rollback.
    let _ = std::fs::remove_file(trial_path(base));
    let _ = write(&bad_path(base), &json!({ "version": version_text(t.to), "why": why, "at": iso(now_s()) }));
    let refused = if already {
        Some(format!("{} was already rolled back here once", version_text(t.to)))
    } else if t.from < t.min_version {
        Some(format!("the previous version {} is older than this release's minimum {}", version_text(t.from), version_text(t.min_version)))
    } else {
        restore(base, &t, check).err()
    };
    let mut rec = json!({ "from": version_text(t.to), "to": version_text(t.from), "why": why, "at": iso(now_s()), "done": refused.is_none() });
    if let Some(r) = &refused { rec["refused"] = json!(r); }
    let _ = write(&record_path(base), &rec);
    match refused {
        Some(r) => Outcome::Refused(r),
        None => Outcome::RolledBack(node_path(&t)),
    }
}

/// The binary of the kept version once it is back in place.
fn node_path(t: &Trial) -> PathBuf {
    let first = t.target.join(&t.kept[0].0);
    match t.kind { Kind::App => first.join("Contents/MacOS/pavilion-node"), Kind::Binary => first }
}

/// Puts the kept copy back: each item unchanged since it was kept, staged beside the installed one, the staged copy
/// matching the same SHA-256 and passing `check`, then swapped in. Nothing is swapped unless every item is ready.
fn restore(base: &Path, t: &Trial, check: Check) -> Result<(), String> {
    let prev = previous_dir(base);
    for (name, sha) in &t.kept {
        if tree_sha256(&prev.join(name)).ok().as_deref() != Some(sha.as_str()) { return Err(format!("the kept copy of {name} changed since it was kept: not put back")); }
    }
    let mut staged = Vec::new();
    let clean = |s: &[(PathBuf, PathBuf)]| for (st, _) in s { remove_any(st); };
    for (name, sha) in &t.kept {
        let st = t.target.join(format!(".{name}.rollback"));
        let res = copy_item(&prev.join(name), &st)
            .and_then(|_| if tree_sha256(&st).ok().as_deref() == Some(sha.as_str()) { Ok(()) } else { Err(format!("the copy of {name} staged in {} doesn't match the kept one", t.target.display())) })
            .and_then(|_| check(t, name, &st));
        staged.push((st, t.target.join(name)));
        if let Err(e) = res { clean(&staged); return Err(e); }
    }
    for (st, dest) in &staged {
        match t.kind {
            Kind::App => {
                crate::selfupdate::swap(st, dest).map_err(|e| { clean(&staged); e })?;
                remove_any(st); // now the bad one
            }
            Kind::Binary => std::fs::rename(st, dest).map_err(|e| { clean(&staged); format!("couldn't put {} back: {e}", dest.display()) })?,
        }
    }
    Ok(())
}

/* ================================================================ in the running node */

/// Whether this process runs a version on trial, and whether it has proved itself.
static ON_TRIAL: AtomicBool = AtomicBool::new(false);
static HEALTHY: AtomicBool = AtomicBool::new(false);
/// One decision at a time: a heartbeat and the watch thread can't both settle the trial.
static DECIDE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The checks a staged copy of the previous version must pass before it goes back: what an update checks.
fn real_check(t: &Trial, name: &str, staged: &Path) -> Result<(), String> {
    match t.kind {
        Kind::App => {
            crate::selfupdate::mac_signed(staged)?;
            crate::selfupdate::says_version(&staged.join("Contents/MacOS/pavilion-node"), t.from)
        }
        Kind::Binary if name == t.kept[0].0 => crate::selfupdate::says_version(staged, t.from),
        Kind::Binary => Ok(()),
    }
}

/// At the start of `pavilion-node run` (after its lock): counts a start of a version on trial, rolls it back when it
/// has stopped too often, and otherwise watches it for [`TRIAL_S`] seconds.
pub fn boot() {
    let base = crate::state::root();
    let cur = crate::selfupdate::current();
    match on_start(&base, cur) {
        Start::Normal => {}
        Start::Trial(n) => {
            eprintln!("update: {} is on trial (start {n} of {MAX_STARTS}): it has {} minutes to reach the Gate, or {} goes back", version_text(cur), TRIAL_S / 60,
                load_trial(&base).map(|t| version_text(t.from)).unwrap_or_default());
            ON_TRIAL.store(true, Ordering::SeqCst);
            std::thread::spawn(watch);
        }
        Start::RollBack(why) => { let _g = DECIDE.lock().unwrap_or_else(|p| p.into_inner()); act(&why); }
    }
}

/// The Gate answered `ready` and a heartbeat on this connection (link.rs).
pub fn healthy() {
    if !ON_TRIAL.load(Ordering::Relaxed) { return; }
    let _g = DECIDE.lock().unwrap_or_else(|p| p.into_inner());
    if !ON_TRIAL.swap(false, Ordering::SeqCst) { return; }
    HEALTHY.store(true, Ordering::SeqCst);
    if pass(&crate::state::root(), crate::selfupdate::current()) { eprintln!("update: {} reached the Gate and completed a heartbeat; the update stays", version_text(crate::selfupdate::current())); }
}

fn watch() {
    let started = std::time::Instant::now(); // monotonic: doesn't run while the computer sleeps
    let mut said_down = false;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        if !ON_TRIAL.load(Ordering::SeqCst) { return; }
        let awake = started.elapsed().as_secs();
        let reach = if awake >= TRIAL_S { gate_reach() } else { Reach::Up };
        let step = watch_step(awake, HEALTHY.load(Ordering::SeqCst), reach);
        if step == Watch::Wait {
            if reach == Reach::Down && !said_down { eprintln!("update: the Gate can't be reached from this machine at all; the trial waits for the network"); said_down = true; }
            continue;
        }
        let _g = DECIDE.lock().unwrap_or_else(|p| p.into_inner());
        if !ON_TRIAL.swap(false, Ordering::SeqCst) { return; }
        match step {
            Watch::Passed => { pass(&crate::state::root(), crate::selfupdate::current()); eprintln!("update: ran {} minutes without stopping (this machine hasn't joined a pavilion); the update stays", TRIAL_S / 60); }
            Watch::RollBack(why) => act(&why),
            Watch::Wait => {}
        }
        return;
    }
}

/// Rolls back and starts the previous version in this process's place, or says why not and stays.
fn act(why: &str) {
    let cur = crate::selfupdate::current();
    eprintln!("update: {} failed its trial ({why}); rolling back", version_text(cur));
    match roll_back(&crate::state::root(), cur, why, &real_check) {
        Outcome::RolledBack(bin) => {
            eprintln!("update: the previous version is back; {} won't be installed again until a newer release appears", version_text(cur));
            crate::media::kill_running(); // sandboxes left behind are swept when the previous version starts
            crate::selfupdate::restart(&bin)
        }
        Outcome::Refused(r) => eprintln!("update: couldn't roll back: {r}. Staying on {}; run the install line to repair this machine", version_text(cur)),
    }
}

/// Whether the Gate can be reached from here, so that a version that doesn't is at fault: a TCP connection to its address
/// and, where this computer has curl, an answer from it. curl, not this node's own code: a version whose own HTTPS is
/// broken must still be caught. A Gate that is down (nobody answers, or 5xx) is nobody's fault here: before 21 Dec 2026
/// such an outage made machines throw a good update away.
fn gate_reach() -> Reach {
    use std::net::ToSocketAddrs;
    let Ok(st) = crate::state::load() else { return Reach::NotJoined };
    let Ok(u) = reqwest::Url::parse(&st.gate) else { return Reach::NotJoined };
    let (Some(host), Some(port)) = (u.host_str(), u.port_or_known_default()) else { return Reach::NotJoined };
    // Behind a company proxy (proxy.rs) the Gate is reached through it: the proxy answering is the network working.
    let c = crate::proxy::conf();
    let through = c.for_target(u.scheme() == "https", host).is_some();
    let (host, port) = match c.for_target(u.scheme() == "https", host) { Some(p) => (p.host.clone(), p.port), None => (host.to_string(), port) };
    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else { return Reach::Down };
    if !addrs.into_iter().any(|a| std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(5)).is_ok()) { return Reach::Down; }
    if through { return Reach::Up; }
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = std::process::Command::new("curl").args(["-q", "-sS", "--noproxy", "*", "--max-time", "20", "-o", null, "-w", "%{http_code}", "--", u.as_str()])
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output();
    match out { Ok(o) => answered(o.status.code(), String::from_utf8_lossy(&o.stdout).trim()), Err(_) => Reach::Up }
}
/// What curl's end says of the Gate, once its address took a connection: Down only for what a Gate in trouble does, and
/// Up for the rest (a certificate refused, an address it doesn't like), as without curl.
fn answered(exit: Option<i32>, http: &str) -> Reach {
    match (exit, http.parse::<u16>().unwrap_or(0)) {
        (Some(0), 500..) => Reach::Down,
        // Couldn't connect, no answer in time, an empty answer, or a connection cut short.
        (Some(7 | 28 | 52 | 56), _) => Reach::Down,
        _ => Reach::Up,
    }
}


/// The inventory's `update_rolled_back`: `{from, to, why, at}` (from the bad version to the one put back) after a
/// rollback, until a later update passes its trial; null otherwise.
pub fn report() -> Value {
    match read(&record_path(&crate::state::root())) {
        Some(r) if r["done"] == true => json!({ "from": r["from"], "to": r["to"], "why": r["why"], "at": r["at"] }),
        _ => Value::Null,
    }
}

/// For selfupdate::status (the inventory's `self_update`): the trial running now, the release held back, and the last
/// rollback, done or refused.
pub fn status_fields(s: &mut Value) {
    let base = crate::state::root();
    if let Some(t) = load_trial(&base) { s["trial"] = json!({ "from": version_text(t.from), "to": version_text(t.to), "starts": t.starts, "max_starts": MAX_STARTS, "seconds": TRIAL_S }); }
    if let Some((v, why)) = bad(&base) { s["held_back"] = json!({ "version": version_text(v), "why": why }); }
    if let Some(r) = read(&record_path(&base)) { s["rollback"] = r; }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Drop for Tmp { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    fn tmp(tag: &str) -> Tmp {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!("pav-rollback-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p.canonicalize().unwrap())
    }

    /// A node binary that says its version (a shell script stands in for it), mode 0755.
    #[cfg(unix)]
    fn fake_node(path: &Path, v: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, format!("#!/bin/sh\necho \"pavilion-node {v}\"\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn says(path: &Path) -> String { String::from_utf8(std::process::Command::new(path).arg("version").output().unwrap().stdout).unwrap().trim().to_string() }

    /// A Linux machine running 0.2.0 that installed 0.3.0 (min 0.2.0): `base` is its state folder, `bin` its binary folder.
    #[cfg(unix)]
    fn installed(t: &Tmp, min: Version) -> (PathBuf, PathBuf) {
        let (base, bin) = (t.0.join("state"), t.0.join("bin"));
        std::fs::create_dir_all(&bin).unwrap();
        fake_node(&bin.join("pavilion-node"), "0.2.0");
        std::fs::write(bin.join("pavilion-screen-linux-x86_64"), b"guest 0.2.0").unwrap();
        let items = vec!["pavilion-node".to_string(), "pavilion-screen-linux-x86_64".to_string()];
        let tr = begin(&base, Kind::Binary, &bin, &items, (0, 2, 0), (0, 3, 0), min).unwrap();
        assert_eq!((tr.starts, tr.kept.len()), (0, 2));
        // The swap (selfupdate.rs install_binary).
        fake_node(&bin.join("pavilion-node"), "0.3.0");
        std::fs::write(bin.join("pavilion-screen-linux-x86_64"), b"guest 0.3.0").unwrap();
        (base, bin)
    }
    fn version_check(t: &Trial, name: &str, staged: &Path) -> Result<(), String> {
        if name == t.kept[0].0 && says(staged) != format!("pavilion-node {}", version_text(t.from)) { return Err("says another version".into()); }
        Ok(())
    }

    #[test]
    fn a_gate_that_is_down_never_costs_a_good_update() {
        let step = |exit, http: &str| watch_step(TRIAL_S, false, answered(Some(exit), http));
        for (exit, http) in [(28, "000"), (52, "000"), (56, "000"), (0, "500"), (0, "503"), (0, "530")] { assert_eq!(step(exit, http), Watch::Wait, "{exit} {http}"); }
        // The Gate answers, or its answer can't be judged: this version is at fault, as before.
        for (exit, http) in [(0, "200"), (0, "404"), (60, "000"), (2, "")] { assert!(matches!(step(exit, http), Watch::RollBack(_)), "{exit} {http}"); }
        assert_eq!(answered(None, ""), Reach::Up);
    }

    #[test]
    fn iso_times_round_trip() {
        for s in [0, 951_868_799, 1_795_780_800, 4_102_444_800] { assert_eq!(crate::selfupdate::parse_time(&iso(s)), Some(s), "{}", iso(s)); }
        assert_eq!(iso(1_795_780_800), "2026-11-27T12:00:00Z");
    }

    #[cfg(unix)]
    #[test]
    fn the_tree_hash_sees_every_byte_mode_name_and_link() {
        use std::os::unix::fs::PermissionsExt;
        let t = tmp("tree");
        let a = t.0.join("A.app");
        std::fs::create_dir_all(a.join("Contents/MacOS")).unwrap();
        fake_node(&a.join("Contents/MacOS/pavilion-node"), "0.2.0");
        std::os::unix::fs::symlink("MacOS/pavilion-node", a.join("Contents/link")).unwrap();
        let h0 = tree_sha256(&a).unwrap();
        assert_eq!(tree_sha256(&a).unwrap(), h0, "the same tree, the same hash");
        copy_item(&a, &t.0.join("B.app")).unwrap();
        assert_eq!(tree_sha256(&t.0.join("B.app")).unwrap(), h0, "a faithful copy has the same hash");
        std::fs::set_permissions(a.join("Contents/MacOS/pavilion-node"), std::fs::Permissions::from_mode(0o775)).unwrap();
        let h1 = tree_sha256(&a).unwrap(); assert_ne!(h1, h0, "mode");
        fake_node(&a.join("Contents/MacOS/pavilion-node"), "0.2.1");
        assert_ne!(tree_sha256(&a).unwrap(), h1, "contents");
        let h2 = tree_sha256(&a).unwrap();
        std::fs::remove_file(a.join("Contents/link")).unwrap(); std::os::unix::fs::symlink("elsewhere", a.join("Contents/link")).unwrap();
        assert_ne!(tree_sha256(&a).unwrap(), h2, "link target");
        let h3 = tree_sha256(&a).unwrap();
        std::fs::write(a.join("Contents/extra"), b"").unwrap();
        assert_ne!(tree_sha256(&a).unwrap(), h3, "a new file");
    }

    #[cfg(unix)]
    #[test]
    fn healthy_the_update_stays() {
        let t = tmp("healthy");
        let (base, bin) = installed(&t, (0, 2, 0));
        // The kept copy is private, beside the trial; the mode of the kept binary is the original's.
        { use std::os::unix::fs::PermissionsExt;
          assert_eq!(std::fs::metadata(keep_dir(&base)).unwrap().permissions().mode() & 0o777, 0o700);
          assert_eq!(std::fs::metadata(previous_dir(&base).join("pavilion-node")).unwrap().permissions().mode() & 0o777, 0o755); }
        assert_eq!(on_start(&base, (0, 3, 0)), Start::Trial(1));
        assert_eq!(watch_step(60, false, Reach::Up), Watch::Wait);
        assert_eq!(watch_step(61, true, Reach::Up), Watch::Passed);
        assert!(pass(&base, (0, 3, 0)));
        assert!(load_trial(&base).is_none() && !is_bad(&base, (0, 3, 0)));
        assert_eq!(on_start(&base, (0, 3, 0)), Start::Normal, "the next start is an ordinary one");
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.3.0");
        // One copy only, kept for the next update to replace.
        assert!(previous_dir(&base).join("pavilion-node").is_file() && !keep_dir(&base).join("previous.new.noindex").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_crash_loop_is_rolled_back_once() {
        let t = tmp("crash");
        let (base, bin) = installed(&t, (0, 2, 0));
        for n in 1..=MAX_STARTS { assert_eq!(on_start(&base, (0, 3, 0)), Start::Trial(n)); }
        let Start::RollBack(why) = on_start(&base, (0, 3, 0)) else { panic!("a fourth start rolls back") };
        assert!(why.contains("stopped 3 times"), "{why}");
        assert_eq!(roll_back(&base, (0, 3, 0), &why, &version_check), Outcome::RolledBack(bin.join("pavilion-node")));
        // The previous version and its screen guest are back, with their mode; nothing staged is left.
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.2.0");
        assert_eq!(std::fs::read(bin.join("pavilion-screen-linux-x86_64")).unwrap(), b"guest 0.2.0");
        assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 2);
        // Marked bad (and anything older), not newer; the report says from the bad one to the one put back.
        assert!(is_bad(&base, (0, 3, 0)) && is_bad(&base, (0, 2, 9)) && !is_bad(&base, (0, 3, 1)));
        let rec = read(&record_path(&base)).unwrap();
        assert_eq!((rec["from"].as_str(), rec["to"].as_str(), rec["done"].as_bool()), (Some("0.3.0"), Some("0.2.0"), Some(true)));
        // Never a loop: the trial is over, so the previous version starts normally, and a second rollback has nothing to do.
        assert_eq!(on_start(&base, (0, 2, 0)), Start::Normal);
        assert!(matches!(roll_back(&base, (0, 3, 0), "again", &version_check), Outcome::Refused(_)));
        // A newer release passing its trial clears the report; the bad mark stays (it only ever holds back older ones).
        begin(&base, Kind::Binary, &bin, &["pavilion-node".into()], (0, 2, 0), (0, 3, 1), (0, 2, 0)).unwrap();
        assert!(pass(&base, (0, 3, 1)) && !record_path(&base).exists());
    }

    #[cfg(unix)]
    #[test]
    fn never_healthy_is_rolled_back_but_not_while_the_network_is_down() {
        let t = tmp("never");
        let (base, bin) = installed(&t, (0, 2, 0));
        assert_eq!(on_start(&base, (0, 3, 0)), Start::Trial(1));
        assert_eq!(watch_step(TRIAL_S - 1, false, Reach::Up), Watch::Wait);
        assert_eq!(watch_step(TRIAL_S * 5, false, Reach::Down), Watch::Wait, "no network: not this version's fault");
        assert_eq!(watch_step(TRIAL_S, false, Reach::NotJoined), Watch::Passed);
        let Watch::RollBack(why) = watch_step(TRIAL_S, false, Reach::Up) else { panic!() };
        assert!(why.contains("heartbeat"));
        assert!(matches!(roll_back(&base, (0, 3, 0), &why, &version_check), Outcome::RolledBack(_)));
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.2.0");
        assert_eq!(bad(&base).unwrap().1, why);
    }

    #[cfg(unix)]
    #[test]
    fn an_already_bad_release_is_not_rolled_back_twice() {
        let t = tmp("already");
        let (base, bin) = installed(&t, (0, 2, 0));
        // Marked bad by an earlier rollback; somehow installed again (by hand) and failing again: no second rollback.
        write(&bad_path(&base), &json!({ "version": "0.3.0", "why": "earlier" })).unwrap();
        let Outcome::Refused(r) = roll_back(&base, (0, 3, 0), "stopped", &version_check) else { panic!() };
        assert!(r.contains("already rolled back"), "{r}");
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.3.0");
        assert!(load_trial(&base).is_none(), "the trial is over either way");
        assert_eq!(read(&record_path(&base)).unwrap()["done"], false);
        assert_eq!(report_of(&base), Value::Null, "a refused rollback isn't reported as done");
    }
    fn report_of(base: &Path) -> Value { match read(&record_path(base)) { Some(r) if r["done"] == true => r, _ => Value::Null } }

    #[cfg(unix)]
    #[test]
    fn never_below_the_signed_minimum() {
        let t = tmp("min");
        // 0.3.0's release says nothing older than 0.2.5 may run: 0.2.0 doesn't go back.
        let (base, bin) = installed(&t, (0, 2, 5));
        let Outcome::Refused(r) = roll_back(&base, (0, 3, 0), "stopped", &version_check) else { panic!() };
        assert!(r.contains("minimum 0.2.5"), "{r}");
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.3.0");
        assert!(is_bad(&base, (0, 3, 0)) && load_trial(&base).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_or_failing_copy_is_not_put_back() {
        // Changed after it was kept.
        let t = tmp("changed");
        let (base, bin) = installed(&t, (0, 2, 0));
        std::fs::write(previous_dir(&base).join("pavilion-screen-linux-x86_64"), b"guest 0.2.0 (changed)").unwrap();
        let Outcome::Refused(r) = roll_back(&base, (0, 3, 0), "stopped", &version_check) else { panic!() };
        assert!(r.contains("changed since it was kept"), "{r}");
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.3.0");
        // Unchanged, but the staged copy fails its check: nothing is swapped, nothing staged is left.
        let t = tmp("check");
        let (base, bin) = installed(&t, (0, 2, 0));
        let Outcome::Refused(r) = roll_back(&base, (0, 3, 0), "stopped", &|_, _, _| Err("not signed by our team".into())) else { panic!() };
        assert!(r.contains("not signed"));
        assert_eq!(says(&bin.join("pavilion-node")), "pavilion-node 0.3.0");
        assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 2);
        // Only the version on trial is judged: another version running refuses, and an unknown trial file is ignored.
        let t = tmp("other");
        let (base, _) = installed(&t, (0, 2, 0));
        assert!(matches!(roll_back(&base, (0, 2, 0), "x", &version_check), Outcome::Refused(_)));
        assert_eq!(on_start(&base, (0, 2, 0)), Start::Normal, "installed from the command line: the old service isn't on trial");
        std::fs::write(trial_path(&base), br#"{"from":"0.2.0","to":"0.3.0","min_version":"0.2.0","kind":"binary","target":"/x","kept":[{"name":"../etc","sha256":"a"}],"starts":0}"#).unwrap();
        assert!(load_trial(&base).is_none(), "a kept name with a folder in it is refused");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_app_is_kept_whole_and_swapped_back() {
        let t = tmp("app");
        let (base, apps) = (t.0.join("state"), t.0.join("Applications"));
        let app = apps.join("Pavilion Node.app");
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fake_node(&app.join("Contents/MacOS/pavilion-node"), "0.2.0");
        std::fs::write(app.join("Contents/Info.plist"), b"0.2.0").unwrap();
        begin(&base, Kind::App, &apps, &["Pavilion Node.app".into()], (0, 2, 0), (0, 3, 0), (0, 2, 0)).unwrap();
        // The swap: a new app in its place.
        std::fs::remove_dir_all(&app).unwrap();
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fake_node(&app.join("Contents/MacOS/pavilion-node"), "0.3.0");
        let check = |t: &Trial, _: &str, st: &Path| if says(&st.join("Contents/MacOS/pavilion-node")) == format!("pavilion-node {}", version_text(t.from)) { Ok(()) } else { Err("no".to_string()) };
        assert_eq!(roll_back(&base, (0, 3, 0), "stopped", &check), Outcome::RolledBack(app.join("Contents/MacOS/pavilion-node")));
        assert_eq!(says(&app.join("Contents/MacOS/pavilion-node")), "pavilion-node 0.2.0");
        assert_eq!(std::fs::read(app.join("Contents/Info.plist")).unwrap(), b"0.2.0");
        assert_eq!(std::fs::read_dir(&apps).unwrap().count(), 1, "the bad app is gone, nothing staged is left");
    }
}
