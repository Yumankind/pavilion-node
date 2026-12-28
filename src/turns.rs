//! The one line for this computer's job places, when it works for several pavilions (docs/MACHINES.md, "One machine,
//! several pavilions"). Each pavilion has a process of its own (pavilions.rs); the guard's memory budget is the
//! computer's, so they write down here what they hold and who waits, and agree whose turn it is.
//!
//!   * One file, `<root>/machine/turns.json`, changed only while `turns.lock` is held. It holds numbers, by the
//!     pavilion's folder name: no pavilion's, project's, job's or person's name is in it, and nothing here is ever sent.
//!   * A job counts against the whole computer's budget, whoever it is for.
//!   * A job that has no room waits here, in this node, until its turn (link.rs `Line`). Of the pavilions that wait, the
//!     one with the fewest jobs running goes first; as many each: the one served longest ago. While one waits, nobody
//!     who comes after it starts, so a busy pavilion can't keep another out: at most until its next job ends.
//!   * A pavilion's process that ended is out of the count at once: its `run.lock` says whether it lives.
//!
//! With one pavilion on the computer none of this is used: no file is made, and a job without room is refused as ever.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What one pavilion holds of this computer, in its process's own words.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    /// Jobs running, and the memory they were given.
    pub jobs: u32,
    pub jobs_mib: u64,
    /// What no job's end gives back: its Steward and orchestrators, live sessions.
    pub fixed_mib: u64,
    /// Warm sandboxes nobody uses now: given back when somebody waits.
    pub warm_mib: u64,
    /// When its newest job started (Unix ms), and whether the guard is stopping one of its jobs now.
    pub newest_ms: u64,
    pub stopping: bool,
    /// Jobs in line, and what the first of them needs.
    pub waiting: u32,
    pub need_mib: u64,
    /// When a job of its last started here (Unix ms): the turn.
    pub served_ms: u64,
}
impl Entry { pub fn held(&self) -> u64 { self.jobs_mib + self.fixed_mib + self.warm_mib } }
pub type Book = BTreeMap<String, Entry>;

/// Whether a job starts now.
#[derive(Clone, Debug, PartialEq)]
pub enum Turn {
    Go,
    /// Not now: it stays in line.
    Wait,
    /// Never as things are, with why.
    No(String),
}

/// The word for the first pavilion, whose folder is the root itself.
pub const FIRST: &str = "first";
pub fn me() -> String { crate::state::chosen().unwrap_or(FIRST).to_string() }

/// Whose turn it is among those who wait (and `me`, who asks): the fewest jobs running, then served longest ago.
pub fn next<'a>(book: &'a Book, me: &'a str) -> &'a str {
    let none = Entry::default();
    let key = |id: &'a str| { let e = book.get(id).unwrap_or(&none); (e.jobs, e.served_ms, id) };
    book.iter().filter(|(_, e)| e.waiting > 0).map(|(id, _)| id.as_str()).chain([me]).map(key).min().map_or(me, |k| k.2)
}

/// Decides for `me`'s next job of `need` MiB. `budget`: what all sandboxes of this computer may have together. `admit`:
/// the guard's own answer, asked with what is in use now. On `Go` the job is written into the book, so nobody else
/// takes the same memory.
pub fn ask(book: &mut Book, me: &str, need: u64, budget: u64, measured: u64, now: u64, admit: impl FnOnce(u64) -> Result<(), String>) -> Turn {
    let fixed: u64 = book.values().map(|e| e.fixed_mib).sum();
    let used = book.values().map(Entry::held).sum::<u64>().max(measured);
    if fixed + need > budget {
        return Turn::No(if fixed == 0 { format!("no memory: {need} MiB asked > {budget} MiB budget") } else { format!("no memory: {need} MiB asked, and {fixed} MiB of {budget} MiB stay in use on this computer") });
    }
    if next(book, me) != me { return Turn::Wait; }
    match admit(used) {
        Ok(()) => {
            let e = book.entry(me.into()).or_default();
            e.jobs += 1; e.jobs_mib += need; e.newest_ms = now; e.served_ms = now;
            e.waiting = e.waiting.saturating_sub(1); // it was the first in its pavilion's line, if there was one
            Turn::Go
        }
        Err(why) if why.starts_with("no memory") => Turn::Wait,
        Err(why) => Turn::No(why),
    }
}

/// Whether asking for the first in this pavilion's line can bring anything now.
pub fn may_try(need: u64, budget: u64) -> bool {
    if !shared() { return true; }
    let id = me();
    with(|b| next(b, &id) == id && b.values().map(|e| e.jobs_mib + e.fixed_mib).sum::<u64>() + need <= budget).unwrap_or(false)
}

/// What the pavilion is told it can place here now (live.rs `line`), when others share the computer. `free`: the memory
/// a job can have now; `most`: what one could have once running jobs end. A pavilion with fewer jobs running than
/// another may always have one job in line here, or its work would never reach the line at all; nobody else is offered
/// what somebody waits for. It says how much, never why: another pavilion's work isn't mentioned.
pub fn offer(mine: &Entry, others: &[&Entry], free: u64, most: u64) -> u64 {
    if mine.waiting > 0 { return 0; }
    let behind = others.iter().any(|o| o.jobs > mine.jobs) || (mine.jobs == 0 && others.iter().any(|o| o.waiting > 0));
    if others.iter().any(|o| o.waiting > 0) || free < 1024 { return if behind { most } else { 0 }; }
    free
}
/// The most a place in line is said to be: what an agent's job has. More would bring several jobs for one place.
const LINE_MIB: u64 = 4096;
/// `offer`, written into the live line.
pub fn shape(line: &mut Value, mine: &Entry, others: &[&Entry], budget: u64) {
    let fixed: u64 = mine.fixed_mib + others.iter().map(|o| o.fixed_mib).sum::<u64>();
    let free = line["vm_free_mib"].as_u64().unwrap_or(0);
    let got = offer(mine, others, free, budget.saturating_sub(fixed).min(LINE_MIB));
    if got == free { return; }
    line["vm_free_mib"] = json!(got);
    // One place in line, whatever its size: not as many as that memory would hold.
    line["small_now"] = json!(u64::from(got >= 1024));
    line["large_now"] = json!(u64::from(got >= 3072));
}

/// Of the pavilions with jobs running, whether `me` has the newest: the guard stops the newest job of the computer first,
/// one at a time (link.rs `shed`).
pub fn stops_first(book: &Book, me: &str) -> bool {
    if book.iter().any(|(id, e)| id != me && e.stopping) { return false; }
    let mine = book.get(me).cloned().unwrap_or_default();
    !book.iter().any(|(id, e)| id != me && e.jobs > 0 && (e.newest_ms, id.as_str()) > (mine.newest_ms, me))
}

/* ---------------------------------------------------------------- the file */

fn folder() -> PathBuf { crate::state::root().join("machine") }
fn read(d: &Path) -> Book { std::fs::read(d.join("turns.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default() }
/// Changes the book in `d`, of which only `alive` pavilions count. Err when its lock can't be had: then nothing is said
/// about turns, and the job waits.
pub fn with_in<T>(d: &Path, alive: impl Fn(&str) -> bool, f: impl FnOnce(&mut Book) -> T) -> Result<T, String> {
    crate::state::private_dir(d).map_err(|e| e.to_string())?;
    let _one = crate::state::file_lock(&d.join("turns.lock")).ok_or("this computer's line for job places couldn't be opened")?;
    let was = read(d);
    let mut b = was.clone();
    b.retain(|id, _| alive(id));
    let r = f(&mut b);
    // Not forced to the disk each time: after a power cut nothing runs, and the book starts again.
    if b != was {
        let tmp = d.join(format!(".turns-{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(&b).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, d.join("turns.json"))).map_err(|e| format!("this computer's line for job places couldn't be written ({e})"))?;
    }
    Ok(r)
}
/// Whether that pavilion's process runs now.
fn alive(id: &str) -> bool { id == me() || crate::pavilions::folder(id).is_some_and(|d| crate::state::run_holder_in(&d).is_some()) }
pub fn with<T>(f: impl FnOnce(&mut Book) -> T) -> Result<T, String> { with_in(&folder(), alive, f) }

/// Held while a sandbox's network is chosen and made: two pavilions' processes would take the same free one.
pub async fn one_network() -> Option<std::fs::File> {
    if !shared() { return None; }
    let d = folder();
    crate::state::private_dir(&d).ok()?;
    for _ in 0..600 {
        if let Some(f) = crate::state::file_lock_within(&d.join("network.lock"), std::time::Duration::ZERO) { return Some(f); }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    None // a minute: its holder hangs, and the runtime refuses a network that is taken anyway
}

/// Whether another pavilion works on this computer now: only then is there a line. Never in a unit test.
pub fn shared() -> bool { !cfg!(test) && crate::pavilions::others_running() }

/// What this pavilion holds, said every two seconds (link.rs), and what the others hold.
pub fn beat(mine: Entry) -> Vec<Entry> {
    if !shared() { return vec![]; }
    let id = me();
    with(|b| {
        let served_ms = b.get(&id).map_or(0, |e| e.served_ms);
        b.insert(id.clone(), Entry { served_ms, ..mine });
        b.iter().filter(|(k, _)| **k != id).map(|(_, e)| e.clone()).collect()
    }).unwrap_or_default()
}
/// The memory the other pavilions hold on this computer now (a role or a live session here asks before it starts).
pub fn others_mib() -> u64 { if !shared() { return 0; } let id = me(); with(|b| b.iter().filter(|(k, _)| **k != id).map(|(_, e)| e.held()).sum()).unwrap_or(0) }
/// Jobs the other pavilions run or have in line: an update of the node waits for them too.
pub fn others_jobs() -> usize { if !shared() { return 0; } let id = me(); with(|b| b.iter().filter(|(k, _)| **k != id).map(|(_, e)| (e.jobs + e.waiting) as usize).sum()).unwrap_or(1) }

#[cfg(test)]
mod tests {
    use super::*;
    const BUDGET: u64 = 4096;
    fn e(jobs: u32, waiting: u32, served_ms: u64) -> Entry { Entry { jobs, jobs_mib: jobs as u64 * 1024, waiting, need_mib: 1024, served_ms, ..Default::default() } }
    fn room(need: u64) -> impl FnOnce(u64) -> Result<(), String> { move |used| if used + need > BUDGET { Err(format!("no memory: {used} MiB running")) } else { Ok(()) } }

    #[test]
    fn a_busy_pavilion_cannot_keep_another_out() {
        // A has many jobs and asks at every chance; B comes with one while A holds every place.
        let mut b = Book::new();
        let mut now = 0;
        let mut a_running = 0;
        for _ in 0..10 { now += 1; if ask(&mut b, "a", 1024, BUDGET, 0, now, room(1024)) == Turn::Go { a_running += 1; } }
        assert_eq!(a_running, 4, "alone, it has them all");
        b.insert("b".into(), e(0, 1, 0));
        assert_eq!(ask(&mut b, "b", 1024, BUDGET, 0, 20, room(1024)), Turn::Wait, "no room yet");
        // One of A's ends. A asks first, and it is still B's turn.
        let a = b.get_mut("a").unwrap(); a.jobs -= 1; a.jobs_mib -= 1024;
        assert_eq!(ask(&mut b, "a", 1024, BUDGET, 0, 21, room(1024)), Turn::Wait);
        assert_eq!(ask(&mut b, "b", 1024, BUDGET, 0, 22, room(1024)), Turn::Go);
    }
    #[test]
    fn both_busy_they_take_turns_until_each_has_half() {
        let mut b = Book::new();
        b.insert("a".into(), e(0, 9, 0)); b.insert("b".into(), e(0, 9, 0));
        let (mut order, mut running) = (String::new(), std::collections::VecDeque::new());
        for now in 1..200 {
            for id in ["a", "b"] { // A always asks first
                b.get_mut(id).unwrap().waiting = 9; // there is always more
                if ask(&mut b, id, 1024, BUDGET, 0, now, room(1024)) == Turn::Go { order.push_str(id); running.push_back(id); }
            }
            if now % 5 == 0 { // the oldest job ends
                let x = b.get_mut(running.pop_front().unwrap()).unwrap(); x.jobs -= 1; x.jobs_mib -= 1024;
            }
        }
        assert!(order.len() > 40, "{order}");
        let (a, bb) = (order.matches('a').count(), order.matches('b').count());
        assert!(a.abs_diff(bb) <= 1, "{order}");
        assert!(!order.contains("aaa") && !order.contains("bbb"), "{order}");
    }
    #[test]
    fn a_job_that_can_never_fit_is_refused_and_blocks_nobody() {
        let mut b = Book::new();
        b.insert("a".into(), Entry { fixed_mib: 2048, ..Default::default() });
        assert!(matches!(ask(&mut b, "b", 3072, BUDGET, 0, 1, room(3072)), Turn::No(w) if w.contains("stay in use") && !w.contains("pavilion")));
        assert_eq!(ask(&mut b, "a", 1024, BUDGET, 0, 1, room(1024)), Turn::Go);
        // Another reason than memory (the guard isn't green, no disk) is a refusal, as with one pavilion.
        assert_eq!(ask(&mut b, "a", 1024, BUDGET, 0, 2, |_| Err("no disk: 1 MiB".into())), Turn::No("no disk: 1 MiB".into()));
        // What really runs counts when it is more than what was written down.
        assert_eq!(ask(&mut b, "a", 1024, BUDGET, 4000, 3, room(1024)), Turn::Wait);
    }
    #[test]
    fn a_pavilion_behind_may_have_one_job_in_line_and_nobody_is_offered_what_is_waited_for() {
        let (none, a3, waits) = (e(0, 0, 0), e(3, 0, 0), e(0, 1, 0));
        assert_eq!(offer(&none, &[&none], 3000, BUDGET), 3000, "nobody else busy: as with one pavilion");
        assert_eq!(offer(&none, &[&a3], 0, BUDGET), BUDGET, "full of another's work: one job may come and wait");
        assert_eq!(offer(&a3, &[&none], 0, BUDGET), 0);
        assert_eq!(offer(&a3, &[&waits], 1024, BUDGET), 0, "a free place is the one's who waits");
        assert_eq!(offer(&waits, &[&a3], 0, BUDGET), 0, "one in line is enough");
        assert_eq!(offer(&e(1, 0, 0), &[&a3], 0, BUDGET), BUDGET, "still behind");
        let mut l = json!({ "vm_free_mib": 0, "small_now": 0, "large_now": 0 });
        shape(&mut l, &none, &[&a3], BUDGET);
        assert_eq!(l, json!({ "vm_free_mib": BUDGET, "small_now": 1, "large_now": 1 }));
        let mut l = json!({ "vm_free_mib": 2048, "small_now": 2, "large_now": 0 });
        shape(&mut l, &none, &[&none], BUDGET);
        assert_eq!(l["small_now"], 2);
    }
    #[test]
    fn the_guard_stops_the_computers_newest_job_first_and_one_at_a_time() {
        let mut b = Book::new();
        b.insert("a".into(), Entry { newest_ms: 5, ..e(2, 0, 0) }); b.insert("b".into(), Entry { newest_ms: 9, ..e(1, 0, 0) });
        assert!(!stops_first(&b, "a") && stops_first(&b, "b"));
        b.get_mut("a").unwrap().stopping = true;
        assert!(!stops_first(&b, "b"));
        assert!(stops_first(&Book::new(), "a"));
    }
    #[test]
    fn the_book_forgets_a_pavilion_whose_process_ended_and_names_nobody() {
        let d = std::env::temp_dir().join(format!("pav-turns-{}-{:x}", std::process::id(), rand::random::<u32>()));
        with_in(&d, |_| true, |b| { b.insert(FIRST.into(), e(1, 0, 3)); b.insert("pv-0123456789ab".into(), e(2, 1, 4)); }).unwrap();
        let text = std::fs::read_to_string(d.join("turns.json")).unwrap();
        assert!(!text.contains("name") && !text.contains("http"), "{text}");
        assert_eq!(with_in(&d, |id| id == FIRST, |b| b.len()).unwrap(), 1);
        assert_eq!(read(&d).len(), 1);
        // Eight at once, each adding one: none is lost.
        let t: Vec<_> = (0..8).map(|_| { let d = d.clone(); std::thread::spawn(move || with_in(&d, |_| true, |b| b.get_mut(FIRST).unwrap().jobs += 1).unwrap()) }).collect();
        for t in t { t.join().unwrap(); }
        assert_eq!(read(&d)[FIRST].jobs, 9);
        // Damaged: it starts over.
        std::fs::write(d.join("turns.json"), "{oops").unwrap();
        assert_eq!(with_in(&d, |_| true, |b| b.len()).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
