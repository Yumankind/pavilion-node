//! The job outbox (docs/WORK-ROUTING.md §4, "a job's end"): how a job ended is kept on disk until the Gate says it has it.
//!
//! A job's end (its result, its exit, a failure, or the guard stopping it) used to go out once, on the socket that was
//! open when the job started. When that socket had dropped, the end went nowhere and the pavilion showed the job running
//! for good (staging, 2 Dec 2026: an Android build read "running" 30 minutes after its container was gone). Now every end
//! is written here first, sent if the link is up, and sent again after every reconnect until the Gate answers
//! `{"t":"job.ack","job":…}`. The message is the same `{"t":"job",…}` as before, with the job id: a repeat is harmless,
//! the Gate keeps the first end it hears of and acknowledges every one.
//!
//! The jobs running now are kept here too. A node that restarts (a crash, a service stop) has removed their sandboxes in
//! its start-up sweep, so each one is reported as failed, in plain words, through the same outbox.
//!
//! A Gate older than this never acknowledges: ends are then re-sent on each reconnect (harmless) and dropped after a week,
//! or when more than `MAX_ENDS` wait.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use tokio::sync::mpsc;

/// The most ends kept waiting for an acknowledgement; the oldest go first.
const MAX_ENDS: usize = 500;
/// How long an end waits for an acknowledgement before it is dropped (a Gate that never answers).
const KEEP_MS: u64 = 7 * 24 * 3600 * 1000;
/// A job's output is kept to its last this-many characters here (the Gate keeps the last 16,000).
const OUTPUT_CHARS: usize = 16_000;
/// What a job cut short by a restart says.
pub const RESTART_NOTE: &str = "the machine's node restarted while this job ran, and its sandbox was removed";

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
struct Book {
    /// Jobs started and not yet ended, with when they started (ms since 1970).
    #[serde(default)]
    running: BTreeMap<String, u64>,
    /// Ends the Gate has not acknowledged yet, by job id.
    #[serde(default)]
    ends: BTreeMap<String, End>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct End { at: u64, msg: Value }

/// One outbox file. The node has one (`outbox.json` in its folder); tests open their own.
pub struct Outbox { path: PathBuf, book: Book }

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// The job's last `n` characters of output, so a long build log doesn't make the file large.
fn trimmed(mut msg: Value) -> Value {
    if let Some(o) = msg["output"].as_str() {
        let n = o.chars().count();
        if n > OUTPUT_CHARS { msg["output"] = Value::String(o.chars().skip(n - OUTPUT_CHARS).collect()); }
    }
    msg
}

impl Outbox {
    /// Reads the file; a missing or damaged one is an empty outbox (said once, so a damaged file isn't silent).
    pub fn open(path: PathBuf) -> Outbox {
        let book = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| { eprintln!("outbox: {} is damaged ({e}); starting empty", path.display()); Book::default() }),
            Err(_) => Book::default(),
        };
        Outbox { path, book }
    }
    fn save(&self) {
        if let Some(d) = self.path.parent() { let _ = std::fs::create_dir_all(d); }
        match serde_json::to_vec(&self.book) {
            Ok(b) => if let Err(e) = crate::state::write_private(&self.path, &b) { eprintln!("outbox: couldn't write {}: {e}", self.path.display()); },
            Err(e) => eprintln!("outbox: {e}"),
        }
    }
    /// A job started here.
    pub fn started(&mut self, job: &str, at: u64) {
        if job.is_empty() { return; }
        self.book.running.insert(job.to_string(), at);
        self.save();
    }
    /// A job ended: kept until acknowledged. The first end of a job wins (the Gate keeps the first one too), so a guard's
    /// "stopped" isn't replaced by the exit that followed it. Returns the message to send now.
    pub fn end(&mut self, msg: Value, at: u64) -> Option<Value> {
        let job = msg["job"].as_str().filter(|j| !j.is_empty())?.to_string();
        self.book.running.remove(&job);
        let msg = trimmed(msg);
        let kept = self.book.ends.entry(job).or_insert(End { at, msg }).msg.clone();
        self.prune(at);
        self.save();
        Some(kept)
    }
    /// The Gate has this job's end: it is not sent again.
    pub fn ack(&mut self, job: &str) -> bool {
        let gone = self.book.ends.remove(job).is_some();
        if gone { self.save(); }
        gone
    }
    /// Every end still waiting, oldest first: what is sent after a reconnect.
    pub fn pending(&mut self, now: u64) -> Vec<Value> {
        if self.prune(now) { self.save(); }
        let mut v: Vec<&End> = self.book.ends.values().collect();
        v.sort_by_key(|e| e.at);
        v.into_iter().map(|e| e.msg.clone()).collect()
    }
    /// At start-up: every job still marked running was cut short by the restart; each becomes a failed end. Returns their ids.
    /// `saving`: those whose work is saved from their sandboxes first (cut.rs); they stay marked running until then.
    pub fn recover(&mut self, now: u64, saving: &[String]) -> Vec<String> {
        let (kept, cut): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut self.book.running).into_iter().partition(|(j, _)| saving.contains(j));
        self.book.running = kept;
        let cut: Vec<String> = cut.into_keys().collect();
        for job in &cut {
            let note = crate::keep::left_note(job).map_or(RESTART_NOTE.to_string(), |l| format!("{RESTART_NOTE}; {l}"));
            self.book.ends.entry(job.clone()).or_insert(End { at: now, msg: json!({ "t": "job", "job": job, "status": "failed", "note": note }) });
        }
        if !cut.is_empty() { self.prune(now); self.save(); }
        cut
    }
    /// Drops ends older than a week, then the oldest past `MAX_ENDS`. True when anything went.
    fn prune(&mut self, now: u64) -> bool {
        let before = self.book.ends.len();
        self.book.ends.retain(|_, e| now.saturating_sub(e.at) < KEEP_MS);
        if self.book.ends.len() > MAX_ENDS {
            let mut ages: Vec<(u64, String)> = self.book.ends.iter().map(|(k, e)| (e.at, k.clone())).collect();
            ages.sort();
            for (_, k) in ages.into_iter().take(self.book.ends.len() - MAX_ENDS) { self.book.ends.remove(&k); }
        }
        self.book.ends.len() != before
    }
    #[cfg(test)]
    fn running(&self) -> Vec<String> { self.book.running.keys().cloned().collect() }
}

/* ---------- the node's own outbox, and the socket it sends on ---------- */

static BOX: Mutex<Option<Outbox>> = Mutex::new(None);
/// The socket's outgoing channel while it is up (set by link.rs).
static SOCKET: Mutex<Option<mpsc::UnboundedSender<Value>>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Outbox) -> T) -> T {
    let mut b = BOX.lock().unwrap_or_else(|p| p.into_inner());
    let o = b.get_or_insert_with(|| Outbox::open(crate::state::dir().join("outbox.json")));
    f(o)
}
fn send(msg: Value) {
    if let Some(tx) = SOCKET.lock().unwrap_or_else(|p| p.into_inner()).as_ref() { let _ = tx.send(msg); }
}

/// A job started on this node.
pub fn started(job: &str) { with(|o| o.started(job, now_ms())); }
/// A job ended (any way it ended): kept, and sent now if the link is up.
pub fn end(msg: Value) { let job = msg["job"].as_str().unwrap_or_default().to_string(); end_keeping(msg); crate::cut::ended(&job); }
/// The same for a job cut short whose work is still only in its sandbox: cut.rs goes on knowing where.
pub fn end_keeping(mut msg: Value) {
    // What it used of a plan or key on this machine, once (spent.rs): an older Gate leaves it unread.
    if msg["usage"].is_null() { if let Some(u) = msg["job"].as_str().and_then(crate::spent::take) { msg["usage"] = u; } }
    let msg = told(msg, &mut STOPPED.lock().unwrap_or_else(|p| p.into_inner())); if let Some(m) = with(|o| o.end(msg, now_ms())) { send(m); } }
/// Whether this job's end waits here for the pavilion.
pub fn has_end(job: &str) -> bool { with(|o| o.book.ends.contains_key(job)) }
pub fn connected() -> bool { SOCKET.lock().unwrap_or_else(|p| p.into_inner()).is_some() }
/// Jobs this node is stopping, and why: whatever the agent answers to being ended, the job failed, in these words. What
/// its script pushed meanwhile stays in the message (`result`, `output`).
static STOPPED: Mutex<std::collections::BTreeMap<String, String>> = Mutex::new(std::collections::BTreeMap::new());
pub fn stopping(job: &str, why: &str) { STOPPED.lock().unwrap_or_else(|p| p.into_inner()).insert(job.into(), why.into()); }
pub fn is_stopping(job: &str) -> bool { STOPPED.lock().unwrap_or_else(|p| p.into_inner()).contains_key(job) }
fn told(mut msg: Value, stopped: &mut std::collections::BTreeMap<String, String>) -> Value {
    if let Some(why) = msg["job"].as_str().and_then(|j| stopped.remove(j)) { msg["status"] = "failed".into(); msg["note"] = why.into(); }
    msg
}
/// The Gate's `job.ack`.
pub fn ack(job: &str) { with(|o| { o.ack(job); }); }
/// At start-up, before the sweep removes this node's sandboxes: the jobs it was running are reported as cut short.
pub fn recover(saving: &[String]) -> Vec<String> { with(|o| o.recover(now_ms(), saving)) }
/// The link is up (after `hello`): everything waiting is sent again.
pub fn socket_up(tx: mpsc::UnboundedSender<Value>) {
    let pending = with(|o| o.pending(now_ms()));
    if !pending.is_empty() { eprintln!("outbox: sending {} job end(s) again", pending.len()); }
    for m in pending { let _ = tx.send(m); }
    *SOCKET.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);
}
pub fn socket_down() { *SOCKET.lock().unwrap_or_else(|p| p.into_inner()) = None; }

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pavilion-outbox-{tag}-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn a_job_being_stopped_failed_whatever_it_says_and_keeps_what_it_pushed() {
        let mut s = std::collections::BTreeMap::from([("job_a".to_string(), "stopped by the guard".to_string())]);
        let m = told(json!({ "t": "job", "job": "job_a", "status": "done", "result": { "pushed": "yes" } }), &mut s);
        assert_eq!((m["status"].as_str(), m["note"].as_str(), m["result"]["pushed"].as_str()), (Some("failed"), Some("stopped by the guard"), Some("yes")));
        assert_eq!(told(done("job_b"), &mut s), done("job_b")); assert!(s.is_empty());
    }
    fn done(job: &str) -> Value { json!({ "t": "job", "job": job, "status": "done", "exitCode": 0, "output": "ok", "note": "" }) }

    #[test]
    fn an_end_survives_a_restart_and_is_sent_again_until_acknowledged() {
        let d = dir("restart");
        let p = d.join("outbox.json");
        let mut o = Outbox::open(p.clone());
        o.started("job_a", 1);
        assert_eq!(o.end(done("job_a"), 10), Some(done("job_a")));
        drop(o);
        // The node restarts: the end is still there, and is what a reconnect sends.
        let mut o = Outbox::open(p.clone());
        assert_eq!(o.pending(20), vec![done("job_a")]);
        assert_eq!(o.pending(30), vec![done("job_a")], "sent again on every reconnect while unacknowledged");
        assert!(o.ack("job_a"));
        assert!(o.pending(40).is_empty());
        drop(o);
        assert!(Outbox::open(p).pending(50).is_empty(), "the acknowledgement is kept on disk too");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_job_running_at_a_restart_is_reported_as_cut_short() {
        let d = dir("recover");
        let p = d.join("outbox.json");
        let mut o = Outbox::open(p.clone());
        o.started("job_b", 1);
        o.started("job_c", 2);
        o.end(done("job_c"), 3);
        drop(o);
        let mut o = Outbox::open(p.clone());
        assert_eq!(o.recover(90, &["job_b".to_string()]), Vec::<String>::new(), "its work is being saved: no end yet");
        assert_eq!(o.running(), vec!["job_b".to_string()]);
        assert_eq!(o.recover(100, &[]), vec!["job_b".to_string()]);
        assert!(o.running().is_empty());
        let p2 = o.pending(101);
        assert_eq!(p2.len(), 2);
        let b = p2.iter().find(|m| m["job"] == "job_b").unwrap();
        assert_eq!((b["t"].as_str(), b["status"].as_str(), b["note"].as_str()), (Some("job"), Some("failed"), Some(RESTART_NOTE)));
        // A second start-up finds nothing more to recover.
        drop(o);
        assert!(Outbox::open(p).recover(200, &[]).is_empty());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn the_first_end_wins_and_a_repeat_after_an_ack_is_sent_once_more() {
        let d = dir("first");
        let mut o = Outbox::open(d.join("outbox.json"));
        let guard = json!({ "t": "job", "job": "job_d", "status": "failed", "note": "stopped by this machine's resource guard" });
        assert_eq!(o.end(guard.clone(), 1), Some(guard.clone()));
        assert_eq!(o.end(done("job_d"), 2), Some(guard.clone()), "the guard's end is kept, not the exit after it");
        o.ack("job_d");
        // The exit that follows an acknowledged end goes out once more; the Gate acknowledges it and keeps the first.
        assert_eq!(o.end(done("job_d"), 3), Some(done("job_d")));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn long_output_is_trimmed_and_old_or_extra_ends_are_dropped() {
        let d = dir("prune");
        let mut o = Outbox::open(d.join("outbox.json"));
        let mut m = done("job_e");
        m["output"] = Value::String("x".repeat(OUTPUT_CHARS + 50));
        assert_eq!(o.end(m, 1).unwrap()["output"].as_str().unwrap().len(), OUTPUT_CHARS);
        assert_eq!(o.pending(KEEP_MS + 2).len(), 0, "a week without an acknowledgement");
        for i in 0..(MAX_ENDS + 3) { o.end(done(&format!("job_{i}")), 1_000 + i as u64); }
        let p = o.pending(2_000);
        assert_eq!(p.len(), MAX_ENDS);
        assert_eq!(p[0]["job"], "job_3", "the oldest went first");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_damaged_file_is_an_empty_outbox() {
        let d = dir("damaged");
        let p = d.join("outbox.json");
        std::fs::write(&p, b"{not json").unwrap();
        let mut o = Outbox::open(p);
        assert!(o.pending(1).is_empty());
        assert!(o.end(json!({ "t": "job", "status": "done" }), 1).is_none(), "an end with no job id is not kept");
        let _ = std::fs::remove_dir_all(d);
    }
}
