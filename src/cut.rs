//! A job cut short (docs/MACHINES.md §5c, "A node that stops in the middle of a job"): the node restarted, was updated,
//! crashed, or the computer lost its power while a job ran. What the job had done is in its sandbox's disk, and only there.
//!
//! So before a job's work starts, a small file says which sandbox holds it and where the work goes (`cut/<job>.json`). It
//! goes when the job's end is written down (outbox.rs). What is left at the next start was cut short:
//!   · its sandbox isn't swept; it is started again if it stopped, and everything in it is ended;
//!   · the same last steps as after any job run in it: an agent's work is committed and pushed (agent.rs `CUT_SCRIPT`), the
//!     files of a job without a repository go to the pavilion (keep.rs). No agent and no command runs again;
//!   · the job ends as `interrupted: …`, and its sandbox goes. Until then the pavilion sees it as running here.
//! What the pavilion no longer takes (it gave the job up meanwhile) is left on this computer, in `kept/`.
//!
//! A node that is told to stop asks each job to save first, for `STOP_S`; what isn't saved by then is cut short as above.
//!
//! The file holds no secret, no prompt and no account. The sandbox that saves gets a broker with no grant, no slot and no
//! package door: SSH to the job's repository and nothing else. A subscription's login VM and its volume
//! (docs/SUBSCRIPTIONS.md) are never part of this: that VM is swept at the start like any other.
use crate::guard::{self, Level};
use crate::{agent, keep, outbox, sandbox, state};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// How long a node that is told to stop waits for its jobs to save. launchd ends it after 20 seconds.
const STOP_S: u64 = 12;
/// How long a job's sandbox is tried for, while the pavilion is reachable, before its end is told without its work.
const TRY_S: u64 = 3600;
/// A sandbox whose work couldn't be saved is tried again at every start for this long, then removed.
const KEEP_MS: u64 = 30 * 86_400_000;
/// A job's commits left on this computer, at most.
const BUNDLE: usize = 256 << 20;
/// What every such end starts with; the Gate reads it (gate/src/machine-saves.ts `INTERRUPTED`).
pub const INTERRUPTED: &str = "interrupted: this machine's node stopped while it ran";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "work", rename_all = "lowercase")]
pub enum Work {
    /// An agent's job on a task branch.
    Repo { branch: String, base: String, rescue: Option<String>, by: String, agent: String,
        /// The first code source's key and the others beside it (job_sources.rs).
        #[serde(default, skip_serializing_if = "Option::is_none")] key: Option<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] sources: Vec<crate::job_sources::Extra> },
    /// A job without a repository, whose files are kept.
    Files,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Cut {
    pub job: String,
    /// The pavilion and machine it ran for: after another join its work is nobody's here.
    pub pavilion: String,
    pub machine: String,
    pub sandbox: String,
    pub memory_mib: u64,
    pub at: u64,
    #[serde(flatten)]
    pub work: Work,
    /// Cut short for certain: a sweep leaves its sandbox alone. Without it the job is one of the running node's.
    #[serde(default)]
    pub cut: bool,
    /// Its end was told without its work.
    #[serde(default)]
    pub told: bool,
}

/* ---------------------------------------------------------------- the files */

fn folder() -> PathBuf { state::dir().join("cut") }
/// Only a sandbox of a job: never a subscription's login VM, a role's or a probe's, whatever the file says.
fn sandbox_ok(n: &str) -> bool { n.starts_with("pav-w") && n.len() <= 80 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') }
fn read(d: &Path) -> Vec<Cut> {
    let mut v: Vec<Cut> = std::fs::read_dir(d).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice::<Cut>(&std::fs::read(e.path()).ok()?).ok().filter(|c| agent::job_id_ok(&c.job) && e.file_name() == *format!("{}.json", c.job) && sandbox_ok(&c.sandbox))).collect();
    v.sort_by_key(|c| c.at);
    v
}
fn write(d: &Path, c: &Cut) {
    if let Err(e) = state::private_dir(d).and_then(|_| state::write_private(&d.join(format!("{}.json", c.job)), &serde_json::to_vec(c)?)) { eprintln!("couldn't note where {}'s work is ({e}): if this computer stops now, it is lost", c.job); }
}
fn forget(d: &Path, job: &str) { if agent::job_id_ok(job) { let _ = std::fs::remove_file(d.join(format!("{job}.json"))); } }
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// Jobs about to run, until they have a sandbox.
static NEXT: Mutex<Option<HashMap<String, Cut>>> = Mutex::new(None);
fn next<R>(f: impl FnOnce(&mut HashMap<String, Cut>) -> R) -> R { f(NEXT.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(HashMap::new)) }
/// This job's work is worth saving: an agent's on a branch (`a`), or a job's whose files are kept.
pub fn expect(st: &state::State, job: &str, a: Option<&agent::AgentJob>, memory_mib: u64) {
    let work = match a.filter(|a| !a.scratch) {
        Some(a) => Work::Repo { branch: a.branch.clone(), base: a.base.clone(), rescue: a.rescue.clone(), by: a.requested_by.0.clone(), agent: agent::agent_name(a.harness).into(), key: a.key.clone(), sources: a.sources.clone() },
        None => Work::Files,
    };
    next(|m| m.insert(job.into(), Cut { job: job.into(), pavilion: st.pavilion.clone(), machine: st.machine.clone(), sandbox: String::new(), memory_mib, at: now_ms(), work, cut: false, told: false }));
}
/// The job has its sandbox (sandbox.rs `run_warm`), before anything runs in it.
pub fn placed(job: &str, sandbox: &str) { if let Some(c) = next(|m| m.remove(job)) { write(&folder(), &Cut { sandbox: sandbox.into(), at: now_ms(), ..c }); } }
/// The job's end is written down (outbox.rs): nothing of it is left to save.
pub fn ended(job: &str) { next(|m| m.remove(job)); forget(&folder(), job); }
/// A job of this node that won't be saved before it stops: cut short.
pub fn leave(job: &str) { let d = folder(); if let Some(c) = read(&d).into_iter().find(|c| c.job == job) { write(&d, &Cut { cut: true, ..c }); } }
/// The pavilion removed this machine: what it ran for it goes, what was cut short too.
pub fn forget_all() { next(|m| m.clear()); let _ = std::fs::remove_dir_all(folder()); SAVING.lock().unwrap_or_else(|p| p.into_inner()).clear(); }
/// The sandboxes a sweep leaves alone. With no node running, every job with a file was cut short.
pub fn sandboxes() -> Vec<String> { let d = read(&folder()); if d.is_empty() { return vec![]; } let idle = state::run_holder().is_none(); d.into_iter().filter(|c| c.cut || idle).map(|c| c.sandbox).collect() }

/* ---------------------------------------------------------------- a node that is told to stop */

static STOPPING: AtomicBool = AtomicBool::new(false);
/// The node is on its way out: it takes no more jobs (the pavilion sends them again at the next start).
pub fn stopping() -> bool { STOPPING.load(Ordering::SeqCst) }

/// Before a stop or an update: every job saves what it has, `STOP_S` at most. What isn't saved keeps its sandbox, stopped.
pub async fn save_before_stop() {
    if STOPPING.swap(true, Ordering::SeqCst) { return; }
    let d = folder();
    let live = || read(&d).into_iter().filter(|c| !c.cut).collect::<Vec<_>>();
    let first = live();
    if !first.is_empty() {
        eprintln!("stopping: {} job(s) save what they have first, {STOP_S} s at most", first.len());
        let t0 = std::time::Instant::now();
        let end = |jobs: Vec<Cut>, hard: bool| futures_util::future::join_all(jobs.into_iter().map(move |c| async move { let _ = tokio::time::timeout(Duration::from_secs(5), sandbox::end_work(&c.job, hard)).await; }));
        end(first, false).await;
        let mut hard = false;
        while t0.elapsed() < Duration::from_secs(STOP_S) && !live().is_empty() {
            if !hard && t0.elapsed() > Duration::from_secs(STOP_S / 3) { hard = true; end(live(), true).await; }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    for c in live() { eprintln!("stopping: {} isn't saved yet; its sandbox stays, and the next start saves it", c.job); write(&d, &Cut { cut: true, ..c }); }
    let left = read(&d);
    futures_util::future::join_all(left.iter().map(|c| sandbox::halt(&c.sandbox))).await;
}

/// While the node stops, how a job ended: one that was done, or that saved, ends as usual (`interrupted` when it was cut off).
/// Err: its work isn't saved, so it has no end yet; the next start gives it one.
pub fn at_stop(mut msg: Value, files: bool, unsaved: bool) -> Result<Value, ()> {
    if msg["exitCode"] == 0 && !unsaved { return Ok(msg); }
    let pushed = agent::parse_pushed(msg["output"].as_str().unwrap_or_default());
    let saved = if files { !unsaved && msg["exitCode"].is_number() } else { pushed.is_some_and(|p| p == "nothing" || !p.starts_with("no")) };
    if !saved { return Err(()); }
    msg["status"] = json!("failed"); msg["note"] = json!(INTERRUPTED);
    Ok(msg)
}

/* ---------------------------------------------------------------- at the next start */

/// Jobs cut short that are being saved now: the pavilion sees them as running here, so it doesn't close them as lost.
static SAVING: Mutex<std::collections::BTreeSet<String>> = Mutex::new(std::collections::BTreeSet::new());
fn saving_with<R>(f: impl FnOnce(&mut std::collections::BTreeSet<String>) -> R) -> R { f(&mut SAVING.lock().unwrap_or_else(|p| p.into_inner())) }
pub fn saving() -> Vec<String> { saving_with(|s| s.iter().cloned().collect()) }
/// The pavilion stopped a job that is being saved: like any stopped job, its sandbox goes.
pub fn stop(job: &str) -> bool { let had = saving_with(|s| s.remove(job)); if had { forget(&folder(), job); } had }

/// At start-up, before the sweep. `ended`: whether the outbox holds this job's end already. Returns what was cut short.
pub fn find(ended: impl Fn(&str) -> bool) -> Vec<Cut> {
    let st = state::load().unwrap_or_default();
    let v = find_in(&folder(), &st, now_ms(), ended);
    saving_with(|s| s.extend(v.iter().filter(|c| !c.told).map(|c| c.job.clone())));
    v
}
fn find_in(d: &Path, st: &state::State, now: u64, ended: impl Fn(&str) -> bool) -> Vec<Cut> {
    read(d).into_iter().filter_map(|c| {
        let mine = c.pavilion == st.pavilion && c.machine == st.machine && now.saturating_sub(c.at) < KEEP_MS;
        if !mine || (ended(&c.job) && !c.told) { forget(d, &c.job); return None; }
        let c = Cut { cut: true, ..c };
        write(d, &c);
        Some(c)
    }).collect()
}

/// Saves each, one at a time, as soon as the pavilion is reached, the firewall check is clean and the guard has room.
pub fn recover(cuts: Vec<Cut>) {
    static ONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    for c in cuts {
        eprintln!("{} was cut short when this node last stopped; saving what it had done from {}", c.job, c.sandbox);
        tokio::spawn(async move {
            crate::monitor::begin("job", &c.job, "saving what it had done");
            let (mut tried, mut spent, mut why) = (0, 0, String::from("its sandbox couldn't be started again"));
            let msg = loop {
                // Stopped by the pavilion meanwhile, or the machine was removed.
                if !read(&folder()).iter().any(|x| x.job == c.job) { sandbox::remove_named(&c.sandbox).await; outbox::end(end_of(&c.job, "", "It was stopped before its work was saved")); crate::monitor::end("job", &c.job, "failed", "stopped"); return; }
                if stopping() { return; }
                let wait = 5 << tried.min(3);
                if outbox::connected() && !state::paused() {
                    match room(&c).await {
                        Ok(()) => {
                            let Ok(_one) = ONE.acquire().await else { return };
                            tried += 1;
                            let t = std::time::Instant::now();
                            let r = tokio::select! { r = save(&c, tried) => r, e = trouble() => Err(e) };
                            match r { Ok(m) => break m, Err(e) => { eprintln!("{}: not saved yet: {e}", c.job); why = e; } }
                            spent += t.elapsed().as_secs();
                            if !stopping() { sandbox::halt(&c.sandbox).await; }
                        }
                        Err(e) => why = e,
                    }
                    spent += wait;
                }
                if spent > TRY_S {
                    // Told without its work; its disk stays, and every start tries again.
                    write(&folder(), &Cut { cut: true, told: true, ..c.clone() });
                    saving_with(|s| s.remove(&c.job));
                    let note = format!("What it had done is still in its sandbox there ({}): {why}", c.sandbox);
                    crate::monitor::end("job", &c.job, "failed", &note);
                    if !c.told { outbox::end_keeping(end_of(&c.job, "", &note)); }
                    return;
                }
                tokio::time::sleep(Duration::from_secs(wait)).await;
            };
            sandbox::remove_named(&c.sandbox).await;
            eprintln!("{}: {}", c.job, msg["note"].as_str().unwrap_or_default());
            crate::monitor::end("job", &c.job, "failed", msg["note"].as_str().unwrap_or_default());
            saving_with(|s| s.remove(&c.job));
            outbox::end(msg);
        });
    }
}
/// Whether a sandbox may start now: as for a job, nothing here may be reachable from it, and the guard has room.
async fn room(c: &Cut) -> Result<(), String> {
    if !sandbox::contained() { return Err("sandboxes here can reach this computer's own services, or that isn't checked yet".into()); }
    let s = guard::sample();
    guard::admit(&s, &guard::Limits::defaults(&s), crate::media::level_now().0, sandbox::others_memory_mib(&c.sandbox).await.max(crate::turns::others_mib()), c.memory_mib, 0)
}
/// Ends a save when the owner pauses the node, the node stops, or memory or disk runs out: it is tried again later.
async fn trouble() -> String {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if state::paused() { return "this computer's owner paused pavilion-node".into(); }
        if stopping() { return "the node is stopping".into(); }
        if crate::media::level_now().0 >= Level::Red { return "this computer is out of memory or disk".into(); }
    }
}
/// `more`: what the pavilion can't tell from the output by itself.
fn end_of(job: &str, output: &str, more: &str) -> Value {
    let note = if more.is_empty() { INTERRUPTED.to_string() } else { format!("{INTERRUPTED}. {more}") };
    json!({ "t": "job", "job": job, "status": "failed", "note": note, "output": output, "recovered": true })
}

/// One try. Ok: the job's end. Err: not saved, with why.
async fn save(c: &Cut, tried: u32) -> Result<Value, String> {
    let st = state::load().map_err(|e| e.to_string())?;
    let key = state::key().map_err(|e| e.to_string())?;
    if !sandbox::wake(&c.sandbox).await.map_err(|e| e.to_string())? {
        return Ok(end_of(&c.job, "", &keep::left_note(&c.job).map_or("Its sandbox is gone, and what it had done with it".to_string(), capital)));
    }
    match &c.work {
        Work::Files => {
            keep::want(&c.job, "", false);
            keep::collect(&c.job, &c.sandbox, Duration::from_secs(30)).await;
            if let Some(e) = keep::unread(&c.job) { keep::clear(&c.job); return if e.contains(keep::NO_FOLDER) { Ok(end_of(&c.job, "", "It hadn't started")) } else { Err(e) }; }
            let r = keep::deliver(&c.job, &st.gate, &st.pavilion, &key).await;
            Ok(end_of(&c.job, "", &r.err().map(capital).unwrap_or_default()))
        }
        Work::Repo { branch, base, rescue, by, agent: name, key: source, sources } => {
            let mut env: Vec<(String, String)> = [("PAVILION_CUT", "1"), ("PAVILION_BRANCH", branch), ("PAVILION_BASE", base), ("PAVILION_REQUESTED_BY", by), ("PAVILION_AGENT_NAME", name)].map(|(k, v)| (k.to_string(), v.to_string())).into();
            if let Some(r) = rescue { env.push(("PAVILION_RESCUE".into(), r.clone())); }
            env.extend(crate::job_sources::env(source.as_deref(), sources));
            let o = sandbox::save_in(&c.sandbox, &c.job, env, agent::CUT_SCRIPT, &st.gate, &st.pavilion, key).await.map_err(|e| e.to_string())?;
            let Some(pushed) = agent::parse_pushed(&o.output) else { return Err(format!("git didn't finish: {} {}", o.note, o.output.lines().last().unwrap_or_default())) };
            // Only our own lines: the pavilion looks for a model's limit in a failed job's output, and file names are in the rest.
            let said: String = o.output.lines().filter(|l| l.starts_with("pavilion: ")).map(|l| format!("{l}\n")).collect();
            let mut more = String::new();
            if pushed != "nothing" && pushed.starts_with("no") {
                if tried < 3 { return Err(pushed); }
                let mut left: Vec<(String, Vec<u8>)> = vec![];
                // Several code sources: each one's commits in a file of its own, the first one's too only if it has some.
                let dirs: Vec<(String, String)> = if sources.is_empty() { vec![(String::new(), "work.bundle".into())] } else { std::iter::once(("repo".to_string(), "work.bundle".to_string())).chain(sources.iter().map(|s| (format!("sources/{}", s.dir), format!("{}.bundle", s.dir)))).collect() };
                for (dir, file) in dirs {
                    let b = sandbox::exec_bytes(&c.sandbox, agent::BUNDLE_SCRIPT, &dir, None, BUNDLE, Duration::from_secs(120)).await.map_err(|e| format!("its commits couldn't be read out: {e}"))?;
                    if sources.is_empty() || !b.is_empty() { left.push((file, b)); }
                }
                more = capital(keep::leave_bundles(&c.job, left)?);
            }
            let mut m = end_of(&c.job, &said, &more);
            m["result"] = agent::parse_result(&o.output).to_json();
            m["result"]["summary"] = json!("");
            Ok(m)
        }
    }
}
fn capital(s: String) -> String { let mut c = s.chars(); c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect()) }

#[cfg(test)]
mod tests {
    use super::*;
    fn cut(job: &str) -> Cut { Cut { job: job.into(), pavilion: "pv".into(), machine: "mch_1".into(), sandbox: format!("pav-w{job}"), memory_mib: 4096, at: 1_000, work: Work::Files, cut: false, told: false } }
    fn dir(tag: &str) -> PathBuf { std::env::temp_dir().join(format!("pav-cut-{tag}-{}-{}", std::process::id(), rand::random::<u32>())) }

    #[test]
    fn what_was_cut_short_is_found_once_and_only_for_this_join() {
        let d = dir("find");
        let st = state::State { pavilion: "pv".into(), machine: "mch_1".into(), ..Default::default() };
        let repo = Cut { work: Work::Repo { branch: "task/a".into(), base: "main".into(), rescue: None, by: "Ana".into(), agent: "Codex".into(), key: None, sources: vec![] }, ..cut("job_repo") };
        for c in [cut("job_a"), repo.clone(), cut("job_ended"), Cut { machine: "mch_old".into(), ..cut("job_other") }, Cut { told: true, ..cut("job_told") }] { write(&d, &c); }
        let found = |now| find_in(&d, &st, now, |j| j == "job_ended" || j == "job_told");
        let f = found(2_000);
        assert_eq!(f.iter().map(|c| c.job.as_str()).collect::<std::collections::BTreeSet<_>>(), ["job_a", "job_repo", "job_told"].into());
        assert!(f.iter().all(|c| c.cut) && f.iter().any(|c| c.work == repo.work));
        assert_eq!(read(&d).len(), 3, "an ended job's and another join's are gone");
        assert!(read(&d).iter().all(|c| c.cut), "written down: a sweep from another process leaves their sandboxes");
        assert!(found(KEEP_MS + 2_000).is_empty() && read(&d).is_empty(), "a month later nothing is kept");
        let _ = std::fs::remove_dir_all(&d);
    }
    /// docs/SUBSCRIPTIONS.md: a login VM or its volume is never started, read or kept by this.
    #[test]
    fn only_a_jobs_own_sandbox_is_ever_opened() {
        let d = dir("plan");
        for s in ["pav-plan-abc", "pav-role-steward", "pav-probe-1", "pav-w1 --volume x", ""] { write(&d, &Cut { sandbox: s.into(), ..cut("job_p") }); assert!(read(&d).is_empty(), "{s}"); }
        write(&d, &cut("job_p")); assert_eq!(read(&d).len(), 1);
        std::fs::rename(d.join("job_p.json"), d.join("job_q.json")).unwrap(); assert!(read(&d).is_empty(), "a file names its own job");
        let t = serde_json::to_string(&cut("job_p")).unwrap();
        assert!(!t.contains("slot") && !t.contains("prompt") && !t.contains("grant"));
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn a_job_that_ends_while_the_node_stops() {
        let m = |code: i64, out: &str| json!({ "t": "job", "job": "job_a", "status": "x", "exitCode": code, "output": out, "note": "sandbox" });
        assert_eq!(at_stop(m(0, "pavilion: pushed: yes"), false, false).unwrap()["status"], "x", "done is done");
        let r = at_stop(m(143, "pavilion: pushed: yes\nbranch: task/a"), false, false).unwrap();
        assert_eq!((r["status"].as_str(), r["note"].as_str()), (Some("failed"), Some(INTERRUPTED)));
        assert!(at_stop(m(143, "pavilion: pushed: kept (x)"), false, false).is_ok() && at_stop(m(143, "pavilion: pushed: nothing"), false, false).is_ok());
        // The sandbox tool was ended with the node, the push was refused, or the run never got there: the next start saves it.
        for out in ["", "pavilion: Claude Code starts (up to 900 s)", "pavilion: pushed: no (the push was refused)"] { assert!(at_stop(m(143, out), false, false).is_err(), "{out}"); }
        assert!(at_stop(json!({ "job": "job_a", "note": "couldn't start" }), false, false).is_err());
        assert!(at_stop(m(137, ""), true, false).is_ok() && at_stop(m(137, ""), true, true).is_err() && at_stop(m(0, ""), true, true).is_err());
    }
}
