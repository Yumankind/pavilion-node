//! How a media job ended, kept on disk until the pavilion has it (docs/MEDIA.md §4c; the twin of outbox.rs, whose ends
//! go over the socket while these are HTTP calls).
//!
//! A media job's end used to be sent once. When that one call failed (the network dropped, the Gate was being updated)
//! the pavilion never heard it, and failed the job ten minutes later although its files had been uploaded. Now every end
//! is written here first and sent again until it is answered. The job running now is kept here too: a node that restarts
//! gives it back to the queue at once, instead of the pavilion waiting for it to be silent long enough.
//!
//! While an end waits, no other media job is asked for (mod.rs `run_loop`): the same job given back, queued, and taken
//! here again could otherwise be ended by the older message.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long an end waits for an answer before it is dropped: by then the pavilion has long closed the job.
const KEEP_MS: u64 = 7 * 24 * 3600 * 1000;
/// A Gate that answers, but keeps failing on one end (a fault there), doesn't hold this machine's media work for ever.
const MAX_REFUSED: u32 = 20;
pub const RESTART_NOTE: &str = "the machine's node restarted while this job ran";

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
struct Book {
    /// The job running now.
    #[serde(default)]
    running: Option<String>,
    /// Ends the pavilion has not answered yet, by job id.
    #[serde(default)]
    ends: BTreeMap<String, End>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct End { at: u64, body: Value, #[serde(default)] refused: u32 }

pub struct Ends { path: PathBuf, book: Book }

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

impl Ends {
    /// Reads the file; a missing or damaged one is empty (said once, so a damaged file isn't silent).
    pub fn open(path: PathBuf) -> Ends {
        let book = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| { eprintln!("media: {} is damaged ({e}); starting empty", path.display()); Book::default() }),
            Err(_) => Book::default(),
        };
        Ends { path, book }
    }
    fn save(&self) {
        if let Some(d) = self.path.parent() { let _ = std::fs::create_dir_all(d); }
        match serde_json::to_vec(&self.book) {
            Ok(b) => if let Err(e) = crate::state::write_private(&self.path, &b) { eprintln!("media: couldn't write {}: {e}", self.path.display()); },
            Err(e) => eprintln!("media: {e}"),
        }
    }
    pub fn started(&mut self, job: &str) { self.book.running = Some(job.to_string()); self.save(); }
    /// The job ended: kept until the pavilion answers.
    pub fn ended(&mut self, job: &str, body: Value, at: u64) {
        if self.book.running.as_deref() == Some(job) { self.book.running = None; }
        self.book.ends.insert(job.to_string(), End { at, body, refused: 0 });
        self.save();
    }
    /// The pavilion has it, or will never take it.
    pub fn gone(&mut self, job: &str) { if self.book.ends.remove(job).is_some() { self.save(); } }
    /// The Gate answered, but couldn't take it now. True when it has done that too often: then it is dropped.
    pub fn refused(&mut self, job: &str) -> bool {
        let Some(e) = self.book.ends.get_mut(job) else { return false };
        e.refused += 1;
        let over = e.refused >= MAX_REFUSED;
        if over { self.book.ends.remove(job); }
        self.save();
        over
    }
    /// The oldest end still waiting; ones older than a week are dropped.
    pub fn next(&mut self, now: u64) -> Option<(String, Value)> {
        let before = self.book.ends.len();
        self.book.ends.retain(|_, e| now.saturating_sub(e.at) < KEEP_MS);
        if self.book.ends.len() != before { self.save(); }
        self.book.ends.iter().min_by_key(|(_, e)| e.at).map(|(k, e)| (k.clone(), e.body.clone()))
    }
    /// At start-up: the job still marked running was cut short by the restart, and goes back to the queue.
    pub fn recover(&mut self, now: u64) -> Option<String> {
        let job = self.book.running.take()?;
        self.book.ends.entry(job.clone()).or_insert(End { at: now, body: json!({ "requeue": true, "why": RESTART_NOTE }), refused: 0 });
        self.save();
        Some(job)
    }
}

/// What became of sending one end.
#[derive(Debug, PartialEq)]
pub enum Sent { Taken, Never(String), Refused(String), Unreachable(String) }
/// The Gate's answer read: taken, never to be taken (the job is closed, or another machine's), or not now.
pub fn answer(status: u16, error: Option<&str>) -> Sent {
    let why = || error.map_or_else(|| format!("HTTP {status}"), |e| e.chars().take(200).collect());
    match status {
        200..=299 if error.is_none() => Sent::Taken,
        // Signed wrongly for now (a clock, a key being replaced), too many calls, or the pavilion paused or moving.
        401 | 403 | 408 | 423 | 425 | 429 | 500..=599 => Sent::Refused(why()),
        _ => Sent::Never(why()),
    }
}
/// How long to wait before try `n` (from 0): short at first, then once a minute.
pub fn pause(n: u32) -> Duration { Duration::from_secs([2, 5, 15, 30].get(n as usize).copied().unwrap_or(60)) }

/* ---------- this node's own ---------- */

static BOX: Mutex<Option<Ends>> = Mutex::new(None);
/// When the next try is due, and how many failed in a row.
static TRY: Mutex<Option<(Instant, u32)>> = Mutex::new(None);
fn with<T>(f: impl FnOnce(&mut Ends) -> T) -> T {
    let mut b = BOX.lock().unwrap_or_else(|p| p.into_inner());
    f(b.get_or_insert_with(|| Ends::open(crate::state::dir().join("media-ends.json"))))
}
pub fn started(job: &str) { with(|e| e.started(job)); }
pub fn ended(job: &str, body: Value) { with(|e| e.ended(job, body, now_ms())); soon(); }
pub fn waiting() -> bool { with(|e| e.next(now_ms()).is_some()) }
pub fn recover() { if let Some(j) = with(|e| e.recover(now_ms())) { eprintln!("media: {j} was cut short by a restart: given back to the queue"); } }
/// The way to the pavilion is open again: what waits is sent now.
pub fn soon() { *TRY.lock().unwrap_or_else(|p| p.into_inner()) = None; }

/// Sends what waits, when a try is due. True when nothing waits any more.
pub(super) async fn deliver(gate: &super::Gate) -> bool {
    loop {
        let Some((job, body)) = with(|e| e.next(now_ms())) else { return true };
        let tried = match *TRY.lock().unwrap_or_else(|p| p.into_inner()) { Some((at, _)) if Instant::now() < at => return false, Some((_, n)) => n, None => 0 };
        let later = |why: String| { if tried == 0 { eprintln!("media: {job}'s end isn't with the pavilion yet ({why}); trying again"); } *TRY.lock().unwrap_or_else(|p| p.into_inner()) = Some((Instant::now() + pause(tried), tried + 1)); };
        match gate.post_end(&job, &body).await {
            Sent::Taken => { with(|e| e.gone(&job)); soon(); }
            Sent::Never(why) => { eprintln!("media: the pavilion won't take {job}'s end: {why}"); with(|e| e.gone(&job)); soon(); }
            Sent::Refused(why) => { if with(|e| e.refused(&job)) { eprintln!("media: {job}'s end was refused {MAX_REFUSED} times ({why}); dropped"); soon(); } else { later(why); return false; } }
            Sent::Unreachable(why) => { later(why); return false; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pavilion-media-ends-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("media-ends.json")
    }

    #[test]
    fn an_end_is_kept_on_disk_until_it_is_answered() {
        let f = file("kept");
        let mut e = Ends::open(f.clone());
        e.started("mj_a");
        e.ended("mj_a", json!({ "ok": true }), 1000);
        // Another start of the node reads it from the disk, and it isn't reported as cut short: it had ended.
        let mut again = Ends::open(f.clone());
        assert_eq!(again.recover(2000), None);
        assert_eq!(again.next(2000), Some(("mj_a".into(), json!({ "ok": true }))));
        again.gone("mj_a");
        assert_eq!(Ends::open(f).next(2000), None);
    }
    #[test]
    fn a_job_cut_short_by_a_restart_is_given_back_once() {
        let f = file("restart");
        Ends::open(f.clone()).started("mj_b");
        let mut e = Ends::open(f.clone());
        assert_eq!(e.recover(5).as_deref(), Some("mj_b"));
        assert_eq!(e.recover(6), None);
        assert_eq!(Ends::open(f).next(7), Some(("mj_b".into(), json!({ "requeue": true, "why": RESTART_NOTE }))));
    }
    #[test]
    fn the_oldest_goes_first_and_a_week_is_the_most() {
        let mut e = Ends::open(file("order"));
        e.ended("mj_new", json!({ "ok": true }), 2_000);
        e.ended("mj_old", json!({ "ok": true }), 1_000);
        assert_eq!(e.next(3_000).unwrap().0, "mj_old");
        assert_eq!(e.next(1_000 + KEEP_MS).unwrap().0, "mj_new");
        assert_eq!(e.next(2_000 + KEEP_MS), None);
    }
    #[test]
    fn a_gate_that_keeps_failing_on_one_end_lets_the_machine_go_on() {
        let mut e = Ends::open(file("refused"));
        e.ended("mj_c", json!({ "ok": true }), 1);
        for _ in 1..MAX_REFUSED { assert!(!e.refused("mj_c")); }
        assert!(e.next(2).is_some());
        assert!(e.refused("mj_c"));
        assert_eq!(e.next(2), None);
        assert!(!e.refused("mj_c"));
    }
    #[test]
    fn a_damaged_file_starts_empty() {
        let f = file("damaged");
        std::fs::write(&f, b"{oh").unwrap();
        assert_eq!(Ends::open(f).next(1), None);
    }
    #[test]
    fn which_answers_are_final() {
        assert_eq!(answer(200, None), Sent::Taken);
        for e in ["not your job", "can't go from failed to succeeded"] { assert_eq!(answer(400, Some(e)), Sent::Never(e.into())); }
        assert!(matches!(answer(404, None), Sent::Never(_)));
        for s in [401, 403, 423, 429, 500, 502, 503] { assert!(matches!(answer(s, None), Sent::Refused(_)), "{s}"); }
    }
    #[test]
    fn tries_slow_down_to_one_a_minute() {
        let s: Vec<u64> = (0..6).map(|n| pause(n).as_secs()).collect();
        assert_eq!(s, [2, 5, 15, 30, 60, 60]);
    }
}
