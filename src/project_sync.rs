//! A machine's folder kept in step with a project's files until it is stopped (docs/FILES.md §7a):
//!
//!   pavilion-node project sync <project> <folder> [--branch b] [--every seconds] [--once]
//!
//! Each round compares three trees, file by file: the folder now, the project's branch now, and the **base** — what
//! both were at the end of the last round, kept in a state file in the node's own folder (never in the synced one).
//!
//! - changed in the folder only: committed;
//! - changed in the project only: written into the folder, its hash checked first;
//! - changed on both sides: the project's stays at the path and the folder's goes beside it as `name.<machine>.ext`
//!   (as the Gate's `both` answer does with `name.agent.ext`), and that copy is committed too — neither side is lost;
//! - deleted on one side and changed on the other: the change stays.
//!
//! A commit names the version it was made on (`parent`): if the branch moved in between, the Gate answers 409, nothing
//! is written, and the round runs again on the new version, so two writers never overwrite each other.
//!
//! The same skip rules as push (.git, node_modules, .env files, .pavilionignore, junk); symlinks are never followed;
//! nothing is written outside the folder or into a .git folder; a file is overwritten or removed only if it is still
//! what the round saw. Between rounds the folder is looked at every few seconds (sizes and times: a file is hashed
//! again only when they change), and one held request of up to 25 s asks the Gate whether the branch moved.
use crate::project::{enc, fetch_to, ignored, local_path, scan_with, upload, Client, Local, Seen, FILE};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// One file as the three-way decision sees it: its content and whether it is executable.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Ent { pub sha256: String, pub mode: u32 }
pub type Tree = BTreeMap<String, Ent>;

/// What a sync keeps between rounds and runs (in the node's folder: sync/<project>-<id>.json).
#[derive(Serialize, Deserialize, Default, Debug)]
pub struct SyncState {
    pub project: String,
    pub branch: String,
    pub folder: String,
    /// The branch's version at the end of the last round (None: it had none yet).
    pub version: Option<u64>,
    /// Whether a round has finished once.
    pub synced: bool,
    /// The base of the three-way decision, per file.
    pub base: Tree,
    /// Files already hashed: path → (size, modification time in ns, sha256).
    pub seen: Seen,
}

pub struct Opts { pub project: String, pub branch: Option<String>, pub every: Duration, pub once: bool, pub copy_tag: String, pub who: String }

/// The word a kept-both copy carries: this machine's name in lowercase letters, digits and dashes (at most 24).
pub fn tag_of(name: &str, machine: &str) -> String {
    let clean = |s: &str| {
        let mut t = String::new();
        for ch in s.chars().flat_map(|c| c.to_lowercase()) {
            if ch.is_ascii_alphanumeric() { t.push(ch); } else if !t.is_empty() && !t.ends_with('-') { t.push('-'); }
        }
        t.chars().take(24).collect::<String>().trim_matches('-').to_string()
    };
    let t = clean(name);
    if !t.is_empty() { return t; }
    let m = clean(machine);
    if m.is_empty() { "machine".into() } else { m }
}

/// Where a kept-both copy goes: beside the file, named after this machine (`logo.png` → `logo.studio-mac.png`), the
/// first such name nothing uses.
pub fn copy_name(path: &str, tag: &str, taken: &dyn Fn(&str) -> bool) -> String {
    let (dir, name) = match path.rfind('/') { Some(i) => (&path[..=i], &path[i + 1..]), None => ("", path) };
    let (stem, ext) = match name.rfind('.').filter(|&i| i > 0) { Some(i) => (&name[..i], &name[i..]), None => (name, "") };
    let mut i = 1u32;
    loop {
        let p = format!("{dir}{stem}.{tag}{}{ext}", if i > 1 { format!("-{i}") } else { String::new() });
        if !taken(&p) { return p; }
        i += 1;
    }
}

/// What one round does for one file.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Step {
    /// Commit the folder's file at this path.
    Up(String),
    /// Commit this path's deletion.
    Gone(String),
    /// Write the project's file into the folder.
    Down(String, Ent),
    /// Remove the folder's file: the project deleted it.
    Remove(String),
    /// Changed on both sides: the folder's file moves to `copy` and is committed there; the project's is written at the path.
    Both { path: String, copy: String, remote: Ent },
}

/// The three-way decision for every path. `skip` says a path can't be synced here (ignored, unsafe, not a file here);
/// it is asked only of paths the folder doesn't have, and such a path is left alone on both sides.
pub fn plan(base: &Tree, local: &Tree, remote: &Tree, skip: &dyn Fn(&str) -> bool, tag: &str) -> Vec<Step> {
    let paths: BTreeSet<&String> = base.keys().chain(local.keys()).chain(remote.keys()).collect();
    let mut out = vec![];
    let mut copies: BTreeSet<String> = BTreeSet::new();
    for p in paths {
        let (b, l, r) = (base.get(p), local.get(p), remote.get(p));
        if l == r { continue; }
        if l.is_none() && skip(p) { continue; }
        if l == b { out.push(match r { Some(e) => Step::Down(p.clone(), e.clone()), None => Step::Remove(p.clone()) }); continue; }
        if r == b { out.push(match l { Some(_) => Step::Up(p.clone()), None => Step::Gone(p.clone()) }); continue; }
        match (l, r) {
            (Some(_), Some(e)) => {
                let copy = copy_name(p, tag, &|q| local.contains_key(q) || remote.contains_key(q) || base.contains_key(q) || copies.contains(q));
                copies.insert(copy.clone());
                out.push(Step::Both { path: p.clone(), copy, remote: e.clone() });
            }
            (None, Some(e)) => out.push(Step::Down(p.clone(), e.clone())), // deleted here, changed there: the change stays
            (Some(_), None) => out.push(Step::Up(p.clone())),              // changed here, deleted there: this stays
            (None, None) => {}
        }
    }
    out
}

#[derive(Default, Debug)]
pub struct Report {
    pub up: usize, pub gone: usize, pub down: usize, pub removed: usize,
    pub both: Vec<(String, String)>, pub failed: Vec<String>, pub skipped: Vec<String>,
    pub version: Option<u64>,
    /// The branch moved while this round ran (409): nothing was committed; run again.
    pub moved: bool,
    /// The folder as this round left it (what it saw, with its own writes): the next look compares against this.
    pub after: Tree,
}
impl Report {
    fn changed(&self) -> bool { self.up + self.gone + self.down + self.removed + self.both.len() > 0 }
}

/// The head route with its query: no bare `?` (a URL library drops it, and the signature covers the path as sent).
fn head_path(c: &Client, o: &Opts, wait_since: Option<&str>) -> String {
    let mut q: Vec<String> = vec![];
    if let Some(b) = &o.branch { q.push(format!("branch={}", enc(b))); }
    if let Some(s) = wait_since { q.push(format!("since={s}")); q.push("wait=25".into()); }
    c.files(&o.project, &if q.is_empty() { "head".to_string() } else { format!("head?{}", q.join("&")) })
}
fn tree_of(v: &Value) -> Tree {
    v["files"].as_array().into_iter().flatten().filter_map(|f| {
        Some((f["path"].as_str()?.to_string(), Ent { sha256: f["sha256"].as_str()?.to_string(), mode: f["mode"].as_u64().unwrap_or(FILE as u64) as u32 }))
    }).collect()
}
/// Whether the file is still exactly what the scan saw (else someone is writing it: leave it for the next round).
fn still(f: &Local) -> bool {
    std::fs::symlink_metadata(&f.full).map(|m| m.file_type().is_file() && m.len() == f.size && crate::project::mtime_ns(&m) == f.mtime_ns).unwrap_or(false)
}
fn note_seen(st: &mut SyncState, rel: &str, dest: &Path, sha: &str) {
    if let Ok(m) = std::fs::symlink_metadata(dest) { st.seen.insert(rel.to_string(), (m.len(), crate::project::mtime_ns(&m), sha.to_string())); }
}

/// Writes the project's file at `rel`, over the folder's only if that is still what the round saw.
async fn down(c: &Client, o: &Opts, root: &Path, rel: &str, e: &Ent, version: Option<u64>, had: Option<&Local>) -> Result<PathBuf> {
    let dest = local_path(root, rel)?;
    match (std::fs::symlink_metadata(&dest).ok(), had) {
        (None, _) => {}
        (Some(_), Some(f)) if still(f) => {}
        (Some(_), Some(_)) => bail!("changed while syncing; next round"),
        (Some(_), None) => bail!("appeared while syncing; next round"),
    }
    fetch_to(c, &o.project, rel, version, &dest, &e.sha256, e.mode).await?;
    Ok(dest)
}
/// Nothing is at this path, for sure: an error that says anything else isn't a deletion.
fn is_gone(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory))
}
/// Removes the folder's file at `rel` if it is still what the round saw, and the folders it leaves empty.
fn remove(root: &Path, rel: &str, had: Option<&Local>) -> Result<()> {
    let dest = local_path(root, rel)?;
    if std::fs::symlink_metadata(&dest).is_err() { return Ok(()); }
    match had { Some(f) if still(f) => {}, _ => bail!("changed while syncing; next round") }
    std::fs::remove_file(&dest)?;
    let mut up = dest.parent();
    while let Some(d) = up { if d == root || std::fs::remove_dir(d).is_err() { break; } up = d.parent(); }
    Ok(())
}

/// Saves the state (owner-only, written beside and moved into place).
fn save(path: Option<&Path>, st: &SyncState) -> Result<()> {
    match path { Some(p) => crate::state::write_private(&p.to_path_buf(), &serde_json::to_vec(st)?), None => Ok(()) }
}

/// One round: look, decide, write here, commit there.
pub async fn round(c: &Client, o: &Opts, root: &Path, st: &mut SyncState, state_path: Option<&Path>) -> Result<Report> {
    let mut rep = Report::default();
    let (files, skipped, rules) = scan_with(root, Some(&st.seen))?;
    rep.skipped = skipped;
    st.seen = files.iter().map(|f| (f.path.clone(), (f.size, f.mtime_ns, f.sha256.clone()))).collect();
    let by_path: HashMap<&str, &Local> = files.iter().map(|f| (f.path.as_str(), f)).collect();
    let local: Tree = files.iter().filter(|f| !local_only(&f.path)).map(|f| (f.path.clone(), Ent { sha256: f.sha256.clone(), mode: f.mode })).collect();
    let head = c.json(reqwest::Method::GET, &head_path(c, o, None), None).await?;
    let v = head["version"].as_u64();
    let mut remote = match v { None => Tree::new(), Some(n) => tree_of(&c.json(reqwest::Method::GET, &c.files(&o.project, &format!("tree?version={n}")), None).await?) };
    remote.retain(|p, _| !local_only(p));
    rep.version = v;

    // Paths that can't be synced here are left alone on both sides: skipped by the rules, through a symlink or into a
    // .git folder, not a plain file here, or differing from another path only in case (one file on most Macs).
    let mut folded: HashMap<String, usize> = HashMap::new();
    for p in local.keys().chain(remote.keys().filter(|p| !local.contains_key(*p))) { *folded.entry(p.to_lowercase()).or_default() += 1; }
    let skip = |p: &str| -> bool {
        if sync_skips(p, &rules) || folded.get(&p.to_lowercase()).copied().unwrap_or(0) > 1 { return true; }
        // Asked only of paths the scan didn't list: something is there all the same (a link, a folder, a file grown over
        // 2 GB), or it can't be looked at, so it isn't deleted (audit of 7 Dec 2026).
        match local_path(root, p) { Err(_) => true, Ok(d) => !is_gone(&d) }
    };
    let steps = plan(&st.base, &local, &remote, &skip, &o.copy_tag);
    // An emptied folder (a drive gone, a folder moved) is not a reason to empty the project.
    let gone = steps.iter().filter(|s| matches!(s, Step::Gone(_))).count();
    if local.is_empty() && gone >= 3 { bail!("{} is empty: not deleting the project's {gone} files. Put the files back, or delete them in the console.", root.display()); }

    // Where both sides already agree, that is the base from now on.
    for (p, e) in &local { if remote.get(p) == Some(e) { st.base.insert(p.clone(), e.clone()); } }
    for p in st.base.keys().cloned().collect::<Vec<_>>() { if !local.contains_key(&p) && !remote.contains_key(&p) { st.base.remove(&p); } }

    let mut after = local.clone();
    let (mut changes, mut send, mut committed): (Vec<Value>, Vec<Local>, Vec<(String, Option<Ent>)>) = (vec![], vec![], vec![]);
    for s in &steps {
        match s {
            Step::Up(p) => {
                let f = by_path[p.as_str()];
                changes.push(json!({ "path": p, "sha256": f.sha256, "mode": f.mode }));
                send.push(f.clone());
                committed.push((p.clone(), Some(local[p].clone())));
                rep.up += 1;
            }
            Step::Gone(p) => { changes.push(json!({ "path": p, "delete": true })); committed.push((p.clone(), None)); rep.gone += 1; }
            Step::Down(p, e) => match down(c, o, root, p, e, v, by_path.get(p.as_str()).copied()).await {
                Ok(dest) => { st.base.insert(p.clone(), e.clone()); note_seen(st, p, &dest, &e.sha256); after.insert(p.clone(), e.clone()); rep.down += 1; }
                Err(err) => rep.failed.push(format!("{p}: {err}")),
            },
            Step::Remove(p) => match remove(root, p, by_path.get(p.as_str()).copied()) {
                Ok(()) => { st.base.remove(p); st.seen.remove(p); after.remove(p); rep.removed += 1; }
                Err(err) => rep.failed.push(format!("{p}: {err}")),
            },
            Step::Both { path, copy, remote: e } => {
                let f = by_path[path.as_str()];
                // This folder's version moves aside first; the project's is then written at the path.
                let moved = (|| -> Result<PathBuf> {
                    if !still(f) { bail!("changed while syncing; next round"); }
                    let to = local_path(root, copy)?;
                    if std::fs::symlink_metadata(&to).is_ok() { bail!("{copy} is there already"); }
                    std::fs::rename(&f.full, &to)?;
                    Ok(to)
                })();
                let to = match moved { Ok(t) => t, Err(err) => { rep.failed.push(format!("{path}: {err}")); continue; } };
                let ent = local[path].clone();
                if let Some(seen) = st.seen.remove(path) { st.seen.insert(copy.clone(), seen); }
                after.remove(path); after.insert(copy.clone(), ent.clone());
                changes.push(json!({ "path": copy, "sha256": ent.sha256, "mode": ent.mode }));
                send.push(Local { path: copy.clone(), full: to, ..f.clone() });
                committed.push((copy.clone(), Some(ent)));
                match down(c, o, root, path, e, v, None).await {
                    Ok(dest) => { st.base.insert(path.clone(), e.clone()); note_seen(st, path, &dest, &e.sha256); after.insert(path.clone(), e.clone()); }
                    Err(err) => rep.failed.push(format!("{path}: {err}")),
                }
                rep.both.push((path.clone(), copy.clone()));
            }
        }
    }
    rep.after = after;
    save(state_path, st)?; // what was written here is the base already, whatever the commit does

    if changes.is_empty() {
        st.version = v;
        st.synced = true;
        save(state_path, st)?;
        return Ok(rep);
    }
    // Only the contents the Gate doesn't have are sent (files over 50 MB in parts).
    let mut uniq: Vec<&Local> = vec![];
    for f in &send { if !uniq.iter().any(|u| u.sha256 == f.sha256) { uniq.push(f); } }
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for chunk in uniq.chunks(2000) {
        let r = c.json(reqwest::Method::POST, &c.files(&o.project, "missing"), Some(&json!({ "hashes": chunk.iter().map(|f| &f.sha256).collect::<Vec<_>>() }))).await?;
        missing.extend(r["missing"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)));
    }
    for f in uniq.iter().filter(|f| missing.contains(&f.sha256)) { upload(c, &o.project, f).await?; }
    let what = [(rep.up + rep.both.len(), "changed"), (rep.gone, "deleted")].iter().filter(|(n, _)| *n > 0).map(|(n, w)| format!("{n} {w}")).collect::<Vec<_>>().join(", ");
    let mut body = json!({ "message": format!("Synced from {}: {what}", o.who), "parent": v, "changes": changes });
    if let Some(b) = &o.branch { body["branch"] = json!(b); }
    let (status, r) = c.json_status(reqwest::Method::POST, &c.files(&o.project, "commit"), Some(&body)).await?;
    if status == 409 { rep.moved = true; return Ok(rep); }
    if !(200..300).contains(&status) || r.get("error").is_some() { bail!("{}", r["error"].as_str().unwrap_or("the commit was refused")); }
    for (p, e) in committed { match e { Some(e) => { st.base.insert(p, e); } None => { st.base.remove(&p); } } }
    st.version = r["version"].as_u64().or(v);
    st.synced = true;
    rep.version = st.version;
    save(state_path, st)?;
    Ok(rep)
}

/// A round, again while the branch keeps moving under it (a few times).
async fn round_settled(c: &Client, o: &Opts, root: &Path, st: &mut SyncState, state_path: Option<&Path>) -> Result<Report> {
    let mut tries = 0;
    loop {
        let r = round(c, o, root, st, state_path).await?;
        tries += 1;
        if !r.moved || tries >= 6 { return Ok(r); }
        tokio::time::sleep(Duration::from_millis(150 * tries)).await;
    }
}

/// Now in ISO 8601, UTC, to the second.
fn iso_now() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn say(r: &Report, project: &str) {
    if r.changed() {
        let mut parts = vec![];
        if r.up > 0 { parts.push(format!("{} up", r.up)); }
        if r.gone > 0 { parts.push(format!("{} deleted there", r.gone)); }
        if r.down > 0 { parts.push(format!("{} down", r.down)); }
        if r.removed > 0 { parts.push(format!("{} removed here", r.removed)); }
        for (p, c) in &r.both { parts.push(format!("kept both: {p} and {c}")); }
        println!("{} {project} version {}: {}", iso_now(), r.version.map(|v| v.to_string()).unwrap_or_else(|| "none".into()), parts.join(", "));
    }
    for f in &r.failed { eprintln!("{} not synced yet: {f}", iso_now()); }
}

/// Whether the folder differs from how the last round left it (sizes and times first; hashes only of what changed).
fn folder_moved(root: &Path, st: &mut SyncState, last: &Tree) -> Result<bool> {
    let (files, _, _) = scan_with(root, Some(&st.seen))?;
    for f in &files { st.seen.insert(f.path.clone(), (f.size, f.mtime_ns, f.sha256.clone())); }
    let now: Tree = files.into_iter().filter(|f| !local_only(&f.path)).map(|f| (f.path, Ent { sha256: f.sha256, mode: f.mode })).collect();
    Ok(&now != last)
}

enum Wake { Remote, Local, Timer, Stop }

/// What one ask for the branch's head said.
#[derive(Debug, PartialEq)]
enum Head { Moved, Same, Busy(Duration), Failed(String) }

/// The Gate holds the ask for 25 s at most. Past this the connection is dead (the computer slept, the network changed),
/// and nothing else would ever say so (audit of 7 Dec 2026).
const HEAD_LIMIT: Duration = Duration::from_secs(60);

async fn ask_head(c: &Client, path: &str, version: Option<u64>) -> (Head, Duration) { ask_head_within(c, path, version, HEAD_LIMIT).await }
async fn ask_head_within(c: &Client, path: &str, version: Option<u64>, limit: Duration) -> (Head, Duration) {
    let t = Instant::now();
    let answer = tokio::time::timeout(limit, c.json_status(reqwest::Method::GET, path, None)).await.unwrap_or_else(|_| Err(anyhow!("no answer in {} s", limit.as_secs())));
    let h = match answer {
        // Too many syncs held on this project: the Gate says when to come back (`retry_after`, also the retry-after header).
        Ok((429, v)) => Head::Busy(Duration::from_secs(v["retry_after"].as_u64().unwrap_or(15).clamp(1, 300))),
        Ok((s, v)) if (200..300).contains(&s) && v.get("error").is_none() => if v["version"].as_u64() != version { Head::Moved } else { Head::Same },
        Ok((s, v)) => Head::Failed(v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("HTTP {s}"))),
        Err(e) => Head::Failed(e.to_string()),
    };
    (h, t.elapsed())
}

/// The pause before asking for the head again after `h`, which took `held`: an answer that says nothing new after being
/// held (the Gate's long poll, up to 25 s) is asked again after 1 s; one that came back quickly (the Gate didn't hold it)
/// waits a second longer each time, up to 5 s; a busy Gate's own time is kept; a failure waits 5 s. Never a tight loop.
fn pause_after(h: &Head, held: Duration, prev: Duration) -> Duration {
    match h {
        Head::Busy(d) => *d,
        Head::Failed(_) => Duration::from_secs(5),
        _ if held >= Duration::from_secs(10) => Duration::from_secs(1),
        _ => (prev + Duration::from_secs(1)).clamp(Duration::from_secs(1), Duration::from_secs(5)),
    }
}

/// Waits for a reason to run a round: the branch moved, the folder changed, a retry is due, or Ctrl-C. While a failed
/// round's `retry_at` is pending, a moved head waits for it too (it is the same round that failed, or a first sync's).
async fn wait(c: &Client, o: &Opts, root: &Path, st: &mut SyncState, last: &Tree, retry_at: Option<Instant>, quiet_until: Option<Instant>) -> Result<Wake> {
    let since = st.version.map(|v| v.to_string()).unwrap_or_else(|| "none".into());
    let path = head_path(c, o, Some(&since));
    let version = st.version;
    let mut pause = Duration::ZERO;
    let mut poll: std::pin::Pin<Box<dyn std::future::Future<Output = (Head, Duration)> + '_>> = Box::pin(ask_head(c, &path, version));
    let mut moved_waits = false;
    loop {
        tokio::select! {
            (h, held) = &mut poll, if !moved_waits => {
                if h == Head::Moved {
                    if retry_at.is_some_and(|t| Instant::now() < t) { moved_waits = true; continue; }
                    return Ok(Wake::Remote);
                }
                if let Head::Failed(e) = &h { eprintln!("{} the Gate didn't answer ({e}); asking again", iso_now()); }
                if let Head::Busy(d) = &h { eprintln!("{} the Gate is busy; asking again in {} s", iso_now(), d.as_secs()); }
                pause = pause_after(&h, held, pause);
                let (p, path) = (pause, path.as_str());
                poll = Box::pin(async move { tokio::time::sleep(p).await; ask_head(c, path, version).await });
            }
            _ = tokio::time::sleep(o.every) => {
                let now = Instant::now();
                if retry_at.is_some_and(|t| now >= t) { return Ok(Wake::Timer); }
                if quiet_until.is_some_and(|t| now < t) { continue; }
                match folder_moved(root, st, last) { Ok(true) => return Ok(Wake::Local), Ok(false) => {}, Err(e) => { eprintln!("{} {e}", iso_now()); return Ok(Wake::Timer); } }
            }
            _ = tokio::signal::ctrl_c() => return Ok(Wake::Stop),
        }
    }
}

/// Only one sync of a folder at a time: a lock file in the node's folder, with the process that holds it.
/// On Windows the file is also kept open so that nobody else may delete it: that is how the next sync tells a running
/// one from a crashed one, which used to block the folder's sync until someone deleted the file (audit of 7 Dec 2026).
struct Lock(PathBuf, Option<std::fs::File>);
impl Lock {
    fn take(path: PathBuf) -> Result<Lock> {
        use std::io::Write;
        for _ in 0..2 {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(windows)]
            { use std::os::windows::fs::OpenOptionsExt; o.share_mode(1); } // others may read it, not write or delete it
            match o.open(&path) {
                Ok(mut f) => { let _ = write!(f, "{}", std::process::id()); let _ = f.flush(); return Ok(Lock(path, Some(f))); }
                Err(_) => {
                    let pid: i32 = std::fs::read_to_string(&path).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                    #[cfg(unix)]
                    let alive = pid > 0 && unsafe { libc::kill(pid, 0) } == 0;
                    #[cfg(not(unix))]
                    let alive = path.exists() && std::fs::remove_file(&path).is_err();
                    if alive { bail!("another sync of this folder is running (process {pid}); stop it first"); }
                    let _ = std::fs::remove_file(&path); // a sync that ended without tidying up
                }
            }
        }
        Err(anyhow!("couldn't take {}", path.display()))
    }
}
impl Drop for Lock { fn drop(&mut self) { drop(self.1.take()); let _ = std::fs::remove_file(&self.0); } }

/// Where this folder's sync of this project and branch keeps its state.
fn state_file(root: &Path, project: &str, branch: &str) -> PathBuf {
    let id = crate::project::hex(&Sha256::digest(format!("{}\n{project}\n{branch}", root.display()).as_bytes()))[..16].to_string();
    crate::state::dir().join("sync").join(format!("{project}-{id}.json"))
}

pub async fn run(c: &Client, folder: &Path, o: &Opts) -> Result<()> {
    std::fs::create_dir_all(folder)?;
    let root = std::fs::canonicalize(folder)?;
    let branch = o.branch.clone().unwrap_or_else(|| "main".into());
    let sp = state_file(&root, &o.project, &branch);
    std::fs::create_dir_all(sp.parent().unwrap())?;
    let _lock = Lock::take(sp.with_extension("lock"))?;
    let mut st: SyncState = std::fs::read(&sp).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if !st.synced { st = SyncState { project: o.project.clone(), branch: branch.clone(), folder: root.display().to_string(), ..Default::default() }; }
    if !o.once { println!("{} syncing {} with {}{} — Ctrl-C stops", iso_now(), root.display(), o.project, if branch == "main" { String::new() } else { format!(" ({branch})") }); }
    let mut last = Tree::new();
    let (mut retry_at, mut quiet_until): (Option<Instant>, Option<Instant>);
    loop {
        match round_settled(c, o, &root, &mut st, Some(&sp)).await {
            Ok(r) => {
                say(&r, &o.project);
                if r.moved { eprintln!("{} {} keeps moving; trying again shortly", iso_now(), o.project); }
                retry_at = if r.failed.is_empty() && !r.moved { None } else { Some(Instant::now() + Duration::from_secs(if r.moved { 5 } else { 60 })) };
                quiet_until = None;
                last = r.after;
                if o.once { if r.failed.is_empty() { return Ok(()); } bail!("{} file{} not synced yet", r.failed.len(), if r.failed.len() == 1 { "" } else { "s" }); }
            }
            Err(e) => {
                if o.once { return Err(e); }
                eprintln!("{} not synced: {e}. Trying again in 30 s", iso_now());
                retry_at = Some(Instant::now() + Duration::from_secs(30));
                quiet_until = retry_at;
            }
        }
        match wait(c, o, &root, &mut st, &last, retry_at, quiet_until).await? {
            Wake::Stop => { let _ = save(Some(&sp), &st); println!("{} stopped", iso_now()); return Ok(()); }
            Wake::Remote | Wake::Local | Wake::Timer => {}
        }
    }
}

/// Paths that are this folder's own and never move either way: `.pavilionignore` (brought down, another machine's `!.env`
/// would decide what this one sends up; sent up, this one's would decide for others) and any secret name
/// (`project::secret_name`: `.env`, `.env.*` but `.env.example`), whatever the rules say. Taken out of the folder's,
/// the project's and the base's trees before the three-way plan, so neither side ever sees them.
pub(crate) fn local_only(p: &str) -> bool { p == ".pavilionignore" || p.split('/').any(crate::project::secret_name) }

/// What sync leaves alone by rule, for the paths the folder doesn't have: local-only paths and the folder's skip rules.
pub(crate) fn sync_skips(p: &str, rules: &[crate::project::Rule]) -> bool { local_only(p) || ignored(p, rules, false) }

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, Request, Response};
    use std::sync::{Arc, Mutex};

    fn e(s: &str) -> Ent { Ent { sha256: s.into(), mode: FILE } }
    fn t(xs: &[(&str, &str)]) -> Tree { xs.iter().map(|(p, s)| (p.to_string(), e(s))).collect() }
    const NO: &dyn Fn(&str) -> bool = &|_| false;

    #[tokio::test]
    async fn a_dead_connection_is_noticed() {
        // Takes the connection and never answers, as one does after the computer slept.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { let mut kept = vec![]; while let Ok((c, _)) = l.accept().await { kept.push(c); } });
        let (h, _) = ask_head_within(&client(&gate), "/p/pv/x", Some(1), Duration::from_millis(200)).await;
        assert!(matches!(h, Head::Failed(_)), "{h:?}");
    }

    #[test]
    fn only_a_path_with_nothing_there_is_a_deletion() {
        let d = std::env::temp_dir().join(format!("pav-gone-{}-{:x}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("big"), b"x").unwrap();
        assert!(is_gone(&d.join("no")) && is_gone(&d.join("no/deeper")));
        assert!(!is_gone(&d.join("big")) && !is_gone(&d.join("sub")));
        #[cfg(unix)]
        if unsafe { libc::getuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("sub"), std::fs::Permissions::from_mode(0o0)).unwrap();
            assert!(!is_gone(&d.join("sub/closed")));
            std::fs::set_permissions(d.join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn three_way_per_file() {
        let base = t(&[("same", "a"), ("here", "a"), ("there", "a"), ("both", "a"), ("del-here", "a"), ("del-there", "a"), ("del-both", "a"), ("del-here-chg-there", "a"), ("chg-here-del-there", "a"), ("same-change", "a")]);
        let local = t(&[("same", "a"), ("here", "B"), ("there", "a"), ("both", "L"), ("del-there", "a"), ("chg-here-del-there", "L"), ("same-change", "S"), ("new-here", "n")]);
        let remote = t(&[("same", "a"), ("here", "a"), ("there", "C"), ("both", "R"), ("del-here", "a"), ("del-here-chg-there", "R"), ("same-change", "S"), ("new-there", "m")]);
        let steps = plan(&base, &local, &remote, NO, "mac");
        let want = vec![
            Step::Both { path: "both".into(), copy: "both.mac".into(), remote: e("R") },
            Step::Up("chg-here-del-there".into()),
            Step::Gone("del-here".into()),
            Step::Down("del-here-chg-there".into(), e("R")),
            Step::Remove("del-there".into()),
            Step::Up("here".into()),
            Step::Up("new-here".into()),
            Step::Down("new-there".into(), e("m")),
            Step::Down("there".into(), e("C")),
        ];
        assert_eq!(steps, want);
    }

    #[test]
    fn first_sync_keeps_both_sides_and_mode_counts() {
        // Nothing synced yet: the same file on both sides is nothing to do; different ones are kept both.
        let steps = plan(&Tree::new(), &t(&[("a.txt", "1"), ("b.txt", "2")]), &t(&[("a.txt", "1"), ("b.txt", "3")]), NO, "box");
        assert_eq!(steps, vec![Step::Both { path: "b.txt".into(), copy: "b.box.txt".into(), remote: e("3") }]);
        let mut x = t(&[("run.sh", "1")]); x.get_mut("run.sh").unwrap().mode = crate::project::EXEC;
        assert_eq!(plan(&t(&[("run.sh", "1")]), &x, &t(&[("run.sh", "1")]), NO, "box"), vec![Step::Up("run.sh".into())]);
    }

    #[test]
    fn skipped_paths_are_left_alone_both_ways() {
        let skip = |p: &str| p.starts_with("node_modules/");
        // In the project but skipped here: not written; in the base but no longer here because skipped: not deleted there.
        let steps = plan(&t(&[("node_modules/x.js", "a")]), &Tree::new(), &t(&[("node_modules/x.js", "a"), ("node_modules/y.js", "b")]), &skip, "m");
        assert!(steps.is_empty(), "{steps:?}");
    }

    #[test]
    fn a_projects_pavilionignore_never_comes_down_and_secrets_never_go_up() {
        // The project carries a .pavilionignore that negates .env, and this folder has a .env: neither moves.
        let rules = crate::project::parse_ignore(&format!("{}!.env\n", crate::project::DEFAULT_IGNORE));
        let skip = |p: &str| sync_skips(p, &rules);
        let own = |mut x: Tree| { x.retain(|p, _| !local_only(p)); x }; // as the round does to each tree
        let steps = plan(&Tree::new(), &own(t(&[(".env", "SECRET=1"), (".pavilionignore", "mine"), ("a.txt", "1")])),
            &own(t(&[(".pavilionignore", "!.env"), ("config/.env.local", "x")])), &skip, "m");
        assert_eq!(steps, vec![Step::Up("a.txt".into())]);
        assert!(local_only(".pavilionignore") && local_only("app/.env.production") && !local_only("docs/.pavilionignore") && !local_only(".env.example"));
        // And a scan never offers a secret even when the folder's own rules negate it.
        let root = std::env::temp_dir().join(format!("cp-sync-secret-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".pavilionignore"), "!.env\n!.env.local\n").unwrap();
        for f in [".env", ".env.local", ".env.example", "a.txt"] { std::fs::write(root.join(f), "x").unwrap(); }
        let (files, _) = crate::project::scan(&root).unwrap();
        let mut got: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect(); got.sort();
        assert_eq!(got, vec![".env.example", ".pavilionignore", "a.txt"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn asking_for_the_head_never_spins() {
        let s = Duration::from_secs;
        // Held by the Gate and nothing new: ask again after a second.
        assert_eq!(pause_after(&Head::Same, s(25), s(3)), s(1));
        // Answered at once (not held): a second longer each time, 1 to 5 s.
        let mut p = Duration::ZERO;
        let seen: Vec<u64> = (0..7).map(|_| { p = pause_after(&Head::Same, Duration::from_millis(3), p); p.as_secs() }).collect();
        assert_eq!(seen, vec![1, 2, 3, 4, 5, 5, 5]);
        // A busy Gate's retry-after is kept; a failure waits 5 s.
        assert_eq!(pause_after(&Head::Busy(s(15)), Duration::ZERO, s(1)), s(15));
        assert_eq!(pause_after(&Head::Failed("x".into()), Duration::ZERO, Duration::ZERO), s(5));
    }

    #[test]
    fn copy_names_and_tags() {
        assert_eq!(copy_name("img/logo.png", "studio", &|_| false), "img/logo.studio.png");
        assert_eq!(copy_name("Makefile", "studio", &|_| false), "Makefile.studio");
        assert_eq!(copy_name(".env.example", "s", &|_| false), ".env.s.example");
        assert_eq!(copy_name("a/.hidden", "s", &|_| false), "a/.hidden.s");
        assert_eq!(copy_name("x.txt", "s", &|p| p == "x.s.txt"), "x.s-2.txt");
        assert_eq!(tag_of("Bruno's MacBook Pro", "mch_1"), "bruno-s-macbook-pro");
        assert_eq!(tag_of("", "mch_ab12"), "mch-ab12");
        assert_eq!(tag_of("../..", ""), "machine");
        assert!(tag_of(&"x".repeat(80), "").len() <= 24);
    }

    #[test]
    fn head_paths_never_end_in_a_bare_question_mark() {
        // reqwest drops a bare `?`, the Gate then sees another path than the one signed: "the signature does not match".
        let c = client("http://127.0.0.1:1");
        let mut o = opts("m");
        assert_eq!(head_path(&c, &o, None), "/p/pv/node/projects/site/files/head");
        assert_eq!(head_path(&c, &o, Some("none")), "/p/pv/node/projects/site/files/head?since=none&wait=25");
        o.branch = Some("machine/a b".into());
        assert_eq!(head_path(&c, &o, Some("7")), "/p/pv/node/projects/site/files/head?branch=machine%2Fa%20b&since=7&wait=25");
    }

    /// A stand-in Gate with versions: head, tree?version, raw, missing, blobs, and commits on a parent (409 when moved).
    #[derive(Default)]
    struct Gate { blobs: HashMap<String, Vec<u8>>, versions: Vec<Tree>, bump_before_commit: usize, commits: usize, refused: usize }
    impl Gate {
        fn tip(&self) -> Option<u64> { if self.versions.is_empty() { None } else { Some(self.versions.len() as u64) } }
        fn tree(&self, v: Option<u64>) -> Tree { v.map(|v| self.versions[v as usize - 1].clone()).unwrap_or_default() }
        fn put(&mut self, path: &str, body: &[u8]) {
            let sha = crate::project::hex(&Sha256::digest(body));
            self.blobs.insert(sha.clone(), body.to_vec());
            let mut t = self.tree(self.tip()); t.insert(path.into(), Ent { sha256: sha, mode: FILE }); self.versions.push(t);
        }
        fn del(&mut self, path: &str) { let mut t = self.tree(self.tip()); t.remove(path); self.versions.push(t); }
        fn read(&self, path: &str) -> Option<Vec<u8>> { self.tree(self.tip()).get(path).map(|e| self.blobs[&e.sha256].clone()) }
    }
    fn q<'a>(uri: &'a hyper::Uri, k: &str) -> Option<String> {
        uri.query().unwrap_or("").split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).map(|v| v.replace("%2F", "/").replace("%2E", "."))
    }
    async fn serve(g: Arc<Mutex<Gate>>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { break };
                let g = g.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let g = g.clone();
                        async move {
                            assert!(req.headers().contains_key("x-pavilion-signature"));
                            let uri = req.uri().clone();
                            let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                            let path = uri.path().to_string();
                            let mut g = g.lock().unwrap();
                            let (status, reply): (u16, Vec<u8>) = if path.ends_with("/head") {
                                (200, json!({ "version": g.tip() }).to_string().into())
                            } else if path.ends_with("/tree") {
                                let v = q(&uri, "version").map(|v| v.parse::<u64>().unwrap());
                                let files: Vec<Value> = g.tree(v).iter().map(|(p, e)| json!({ "path": p, "sha256": e.sha256, "mode": e.mode, "size": 0 })).collect();
                                (200, json!({ "version": v, "files": files }).to_string().into())
                            } else if path.ends_with("/raw") {
                                let (p, v) = (q(&uri, "path").unwrap(), q(&uri, "version").map(|v| v.parse::<u64>().unwrap()));
                                match g.tree(v).get(&p) { Some(e) => (200, g.blobs[&e.sha256].clone()), None => (404, b"{}".to_vec()) }
                            } else if path.ends_with("/missing") {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                (200, json!({ "missing": v["hashes"].as_array().unwrap().iter().filter(|h| !g.blobs.contains_key(h.as_str().unwrap())).collect::<Vec<_>>() }).to_string().into())
                            } else if let Some(sha) = path.split("/blobs/").nth(1) {
                                assert_eq!(crate::project::hex(&Sha256::digest(&body)), sha);
                                g.blobs.insert(sha.to_string(), body); (200, b"{\"ok\":true}".to_vec())
                            } else if path.ends_with("/commit") {
                                if g.bump_before_commit > 0 { g.bump_before_commit -= 1; let n = g.versions.len(); g.put(&format!("elsewhere-{n}.txt"), b"someone else"); }
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                if v["parent"].as_u64() != g.tip() { g.refused += 1; (409, json!({ "error": "main moved" }).to_string().into()) } else {
                                    let mut t = g.tree(g.tip());
                                    for ch in v["changes"].as_array().unwrap() {
                                        let p = ch["path"].as_str().unwrap().to_string();
                                        if ch["delete"] == true { t.remove(&p); } else {
                                            let sha = ch["sha256"].as_str().unwrap().to_string();
                                            assert!(g.blobs.contains_key(&sha), "committed before it was uploaded");
                                            t.insert(p, Ent { sha256: sha, mode: ch["mode"].as_u64().unwrap() as u32 });
                                        }
                                    }
                                    g.versions.push(t); g.commits += 1;
                                    (200, json!({ "version": g.tip() }).to_string().into())
                                }
                            } else { panic!("{path}") };
                            let mut resp = Response::new(Full::new(Bytes::from(reply)));
                            *resp.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
                });
            }
        });
        format!("http://{addr}")
    }
    fn client(gate: &str) -> Client {
        Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate: gate.to_string(), pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]) }
    }
    fn opts(tag: &str) -> Opts { Opts { project: "site".into(), branch: None, every: Duration::from_millis(50), once: true, copy_tag: tag.into(), who: tag.into() } }
    fn rd(p: PathBuf) -> String { std::fs::read_to_string(p).unwrap() }

    #[tokio::test]
    async fn two_folders_stay_in_step_and_nothing_is_lost() {
        let g = Arc::new(Mutex::new(Gate::default()));
        let c = client(&serve(g.clone()).await);
        let d = std::env::temp_dir().join(format!("pv-sync-{}", rand::random::<u32>()));
        let (a, b) = (d.join("a"), d.join("b"));
        for x in [&a, &b] { std::fs::create_dir_all(x).unwrap(); }
        let (oa, ob) = (opts("studio"), opts("laptop"));
        let (mut sa, mut sb) = (SyncState::default(), SyncState::default());
        std::fs::create_dir_all(a.join("docs")).unwrap();
        std::fs::write(a.join("docs/plan.md"), "v1").unwrap();
        std::fs::write(a.join("notes.txt"), "one").unwrap();
        std::fs::create_dir_all(a.join("node_modules/x")).unwrap();
        std::fs::write(a.join("node_modules/x/i.js"), "skip me").unwrap();
        // A up, B down
        let r = round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert_eq!((r.up, r.version), (2, Some(1)));
        let r = round_settled(&c, &ob, &b, &mut sb, None).await.unwrap();
        assert_eq!(r.down, 2);
        assert_eq!(rd(b.join("docs/plan.md")), "v1");
        assert!(!b.join("node_modules").exists());
        // Nothing changed: nothing happens
        let r = round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert!(!r.changed(), "{r:?}");
        // B edits, A gets it; A deletes, B loses it (and its empty folder)
        std::fs::write(b.join("notes.txt"), "two").unwrap();
        round_settled(&c, &ob, &b, &mut sb, None).await.unwrap();
        round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert_eq!(rd(a.join("notes.txt")), "two");
        std::fs::remove_file(a.join("docs/plan.md")).unwrap();
        let r = round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert_eq!(r.gone, 1);
        let r = round_settled(&c, &ob, &b, &mut sb, None).await.unwrap();
        assert_eq!(r.removed, 1);
        assert!(!b.join("docs").exists());
        // Both change the same file: the project's stays at the path, B's goes beside it, and both reach A
        std::fs::write(a.join("notes.txt"), "from a").unwrap();
        std::fs::write(b.join("notes.txt"), "from b").unwrap();
        round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        let r = round_settled(&c, &ob, &b, &mut sb, None).await.unwrap();
        assert_eq!(r.both, vec![("notes.txt".to_string(), "notes.laptop.txt".to_string())]);
        assert_eq!((rd(b.join("notes.txt")), rd(b.join("notes.laptop.txt"))), ("from a".into(), "from b".into()));
        assert_eq!(g.lock().unwrap().read("notes.laptop.txt").unwrap(), b"from b");
        round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert_eq!(rd(a.join("notes.laptop.txt")), "from b");
        // Someone commits between the look and the commit: 409, the round runs again on the new version, and nothing is overwritten
        std::fs::write(a.join("late.txt"), "late").unwrap();
        g.lock().unwrap().bump_before_commit = 1;
        let r = round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert!(!r.moved && g.lock().unwrap().refused == 1);
        {
            let gl = g.lock().unwrap();
            let tip = gl.tree(gl.tip());
            assert!(tip.contains_key("late.txt") && tip.keys().any(|k| k.starts_with("elsewhere-")), "{tip:?}");
        }
        assert!(std::fs::read_dir(&a).unwrap().filter_map(|x| x.ok()).any(|x| x.file_name().to_string_lossy().starts_with("elsewhere-")));
        // The project deletes a file the folder changed meanwhile: the change stays, committed again
        g.lock().unwrap().del("late.txt");
        std::fs::write(a.join("late.txt"), "late, edited").unwrap();
        round_settled(&c, &oa, &a, &mut sa, None).await.unwrap();
        assert_eq!(g.lock().unwrap().read("late.txt").unwrap(), b"late, edited");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[tokio::test]
    async fn never_writes_outside_the_folder_or_through_a_symlink_and_checks_hashes() {
        let g = Arc::new(Mutex::new(Gate::default()));
        let c = client(&serve(g.clone()).await);
        let d = std::env::temp_dir().join(format!("pv-sync-x-{}", rand::random::<u32>()));
        let (root, outside) = (d.join("root"), d.join("outside"));
        for x in [&root, &outside] { std::fs::create_dir_all(x).unwrap(); }
        {
            let mut gl = g.lock().unwrap();
            gl.put("../escape.txt", b"no");
            gl.put(".git/hooks/pre-commit", b"no");
            gl.put("link/inside.txt", b"no");
            gl.put("ok.txt", b"yes");
            gl.put("bad.txt", b"right bytes");
            // A tree that names bytes other than its hash's: the file must not be written.
            let sha = crate::project::hex(&Sha256::digest(b"right bytes"));
            gl.blobs.insert(sha, b"wrong bytes".to_vec());
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let mut st = SyncState::default();
        let r = round(&c, &opts("m"), &root, &mut st, None).await.unwrap();
        assert!(root.join("ok.txt").exists() && !d.join("escape.txt").exists() && !root.join(".git").exists());
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none(), "nothing written through the symlink");
        assert!(!root.join("bad.txt").exists() && r.failed.iter().any(|f| f.starts_with("bad.txt") && f.contains("hash")), "{:?}", r.failed);
        // And none of them was deleted from the project because the folder doesn't have them.
        { let gl = g.lock().unwrap(); assert_eq!(gl.tree(gl.tip()).len(), 5); }
        // An emptied folder doesn't empty the project.
        let mut g2 = Gate::default(); for i in 0..4 { g2.put(&format!("f{i}.txt"), format!("{i}").as_bytes()); }
        let g2 = Arc::new(Mutex::new(g2));
        let c2 = client(&serve(g2.clone()).await);
        let r2 = d.join("r2"); std::fs::create_dir_all(&r2).unwrap();
        let mut s2 = SyncState::default();
        round(&c2, &opts("m"), &r2, &mut s2, None).await.unwrap();
        for i in 0..4 { std::fs::remove_file(r2.join(format!("f{i}.txt"))).unwrap(); }
        assert!(round(&c2, &opts("m"), &r2, &mut s2, None).await.is_err());
        { let gl = g2.lock().unwrap(); assert_eq!(gl.tree(gl.tip()).len(), 4); }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
