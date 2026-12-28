//! The host monitor (docs/MACHINES.md §5d): what this computer does for the pavilion, shown on this computer only.
//!
//! Two halves, and no network in either:
//! - `pavilion-node run` keeps a small record of its work, its link to the Gate, the guard's level, streams and model
//!   calls (`begin`, `end`, `link_up`…), and writes it every 2 s to `live.json` in the node's own folder, readable by
//!   this user only. No port, no socket: nothing here can be reached from a sandbox or from another computer.
//! - `pavilion-node status --json [--follow]`, `pavilion-node top` and the macOS app read that file and add what they
//!   look up themselves: the sandbox runtime's VMs, CPU, memory, each drive the node uses, network, the ceiling.
//!
//! Nothing secret goes in: no keys, tokens, prompts or job output. Work is its kind, id, a short label and a short note.
//! Sizes are MiB (2^20 bytes), rates bytes per second, times ISO 8601 in UTC.
use crate::guard::{self, Level};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The file `run` writes and the readers read.
pub fn live_file() -> std::path::PathBuf { crate::state::dir().join("live.json") }
/// How often `run` writes it, and how old it may be before a reader calls it stale.
const EVERY: Duration = Duration::from_secs(2);
const STALE_MS: u64 = 10_000;
/// Finished work kept for the "recent" list.
const RECENT: usize = 40;
/// Notes are kept short: they are a reason, not a log.
const NOTE_MAX: usize = 160;
/// Work running or waiting at once, at most (far above what the guard admits).
const NOW_MAX: usize = 200;

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// ISO 8601, UTC, to the second: `2026-11-30T11:14:39Z`.
pub fn iso(ms: u64) -> String {
    let s = ms / 1000;
    let (days, rem) = (s / 86_400, s % 86_400);
    // Civil from days (Howard Hinnant's algorithm), no time crate.
    let z = days as i64 + 719_468;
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

/// `2026-11-30T11:14:39Z` (what Apple container reports) back to milliseconds.
pub fn parse_iso(t: &str) -> Option<u64> {
    let b = t.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' { return None; }
    let n = |r: std::ops::Range<usize>| t.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from((days * 86_400 + h * 3600 + mi * 60 + s) * 1000).ok()
}

/* ---------------------------------------------------------------- the record `run` keeps */

/// One piece of work on this machine.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Work {
    /// `agent`, `command`, `cli`, `media`, `turn` (a host role's turn), `model` (a model call for the pavilion).
    pub kind: String,
    pub id: String,
    /// A short label: the media task, the role, the harness.
    pub what: String,
    /// `running`, `waiting`, `done`, `failed`, `refused`, `stopped`, `requeued`.
    pub state: String,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub note: String,
}

#[derive(Default)]
struct Book { now: Vec<Work>, recent: VecDeque<Work> }

impl Book {
    fn begin(&mut self, kind: &str, id: &str, what: &str, state: &str, at: u64) {
        self.now.retain(|w| w.id != id);
        // Work that never ended (a task that panicked) mustn't grow this without end.
        if self.now.len() >= NOW_MAX { self.now.remove(0); }
        self.now.push(Work { kind: short(kind, 16), id: short(id, 64), what: short(what, 80), state: state.into(), started_ms: at, ended_ms: None, note: String::new() });
    }
    fn end(&mut self, kind: &str, id: &str, state: &str, note: &str, at: u64) {
        let w = match self.now.iter().position(|w| w.id == id) {
            Some(i) => self.now.remove(i),
            None => Work { kind: short(kind, 16), id: short(id, 64), what: String::new(), state: String::new(), started_ms: at, ended_ms: None, note: String::new() },
        };
        self.recent.push_front(Work { state: state.into(), ended_ms: Some(at), note: short(note, NOTE_MAX), ..w });
        self.recent.truncate(RECENT);
    }
}

/// One line, at most `n` characters, no control characters: these strings are drawn in a terminal (`top`), and an
/// escape sequence in a note (a runner's error, say) must not reach it as one.
fn short(s: &str, n: usize) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let one_line = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= n { one_line } else { one_line.chars().take(n - 1).collect::<String>() + "…" }
}

static BOOK: Mutex<Option<Book>> = Mutex::new(None);
fn book<T>(f: impl FnOnce(&mut Book) -> T) -> T { f(BOOK.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(Book::default)) }

/// Work started on this machine.
pub fn begin(kind: &str, id: &str, what: &str) { book(|b| b.begin(kind, id, what, "running", now_ms())); }
/// Work this machine holds but hasn't started (waiting for memory, say), with why.
pub fn waiting(kind: &str, id: &str, what: &str, why: &str) {
    book(|b| { b.begin(kind, id, what, "waiting", now_ms()); if let Some(w) = b.now.iter_mut().find(|w| w.id == id) { w.note = short(why, NOTE_MAX); } });
}
/// Work that ended (or was refused before it started), how and why.
pub fn end(kind: &str, id: &str, state: &str, note: &str) { book(|b| b.end(kind, id, state, note, now_ms())); }

#[derive(Default, Clone)]
struct Link { connected: bool, since_ms: u64, error: String }
static LINK: Mutex<Option<Link>> = Mutex::new(None);
/// The link to the Gate came up.
pub fn link_up() { *LINK.lock().unwrap_or_else(|p| p.into_inner()) = Some(Link { connected: true, since_ms: now_ms(), error: String::new() }); }
/// It went down, with why (empty when the Gate closed it).
pub fn link_down(why: &str) {
    let mut l = LINK.lock().unwrap_or_else(|p| p.into_inner());
    let was = l.clone().unwrap_or_default();
    *l = Some(Link { connected: false, since_ms: if was.connected || was.since_ms == 0 { now_ms() } else { was.since_ms }, error: short(why, NOTE_MAX) });
}

static GUARD: Mutex<Option<(Level, String, f64)>> = Mutex::new(None);
/// The guard's level as `run` decided it (with swap growth, which a one-off reader can't know).
pub fn guard_level(l: Level, why: &str, swap_growth: f64) { *GUARD.lock().unwrap_or_else(|p| p.into_inner()) = Some((l, why.to_string(), swap_growth)); }

static STREAMS: AtomicUsize = AtomicUsize::new(0);
/// Streams of a screen sent from here (link.rs counts around `stream::open`, which runs for the stream's life).
pub fn stream_opened() { STREAMS.fetch_add(1, Ordering::SeqCst); }
pub fn stream_closed() { STREAMS.fetch_sub(1, Ordering::SeqCst); }

/// Whose a sandbox is, for people to read: a person's Steward sandbox is named by a hash (roles.rs `box_name`), so
/// `run` notes the name the signed list gave for its last turn ("Ana's Steward"). Kept in memory only.
static BOXES: Mutex<Option<std::collections::BTreeMap<String, String>>> = Mutex::new(None);
const BOXES_MAX: usize = 64;
pub fn name_box(sandbox: &str, label: &str) {
    let mut g = BOXES.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(Default::default);
    if m.len() >= BOXES_MAX && !m.contains_key(sandbox) { if let Some(k) = m.keys().next().cloned() { m.remove(&k); } }
    m.insert(short(sandbox, 64), short(label, 80));
}

/* ---------------------------------------------------------------- the last hour, for graphs */

/// The last hour of this computer's health, sampled by `run` every 10 s, so the monitor, its menu and `top` draw
/// graphs the moment they open. In memory only; each series is one number (or null) per sample, oldest first, the
/// last one taken at `end`.
const HIST_EVERY: Duration = Duration::from_secs(10);
const HIST_KEEP: usize = 360;
pub const SERIES: [&str; 8] = ["cpu_pct", "memory_used_pct", "swap_used_mib", "rx_bytes_per_s", "tx_bytes_per_s", "vms_running", "vm_memory_mib", "vm_disk_free_mib"];

#[derive(Default)]
pub struct History { end_ms: u64, s: Vec<VecDeque<Option<f64>>> }
impl History {
    pub fn push(&mut self, at_ms: u64, vals: [Option<f64>; SERIES.len()]) {
        if self.s.len() != SERIES.len() { self.s = vec![VecDeque::with_capacity(HIST_KEEP); SERIES.len()]; }
        for (q, v) in self.s.iter_mut().zip(vals) {
            q.push_back(v.filter(|x| x.is_finite()).map(|x| (x * 10.0).round() / 10.0));
            while q.len() > HIST_KEEP { q.pop_front(); }
        }
        self.end_ms = at_ms;
    }
    pub fn json(&self) -> Value {
        if self.end_ms == 0 { return Value::Null; }
        let mut m = serde_json::Map::new();
        m.insert("every_s".into(), json!(HIST_EVERY.as_secs()));
        m.insert("end".into(), json!(iso(self.end_ms)));
        for (n, q) in SERIES.iter().zip(&self.s) { m.insert((*n).into(), json!(q)); }
        Value::Object(m)
    }
}
static HIST: Mutex<Option<History>> = Mutex::new(None);

/// One sample: CPU and network as rates since the last one, memory and the VM drive from the guard's sample, the VMs.
async fn sample_history(last: &mut Option<(u64, Option<(u64, u64)>, Option<(u64, u64)>)>) {
    let (cpu, net, now) = (cpu_ticks(), net_bytes(), now_ms());
    let (vms, _) = vms(crate::state::first()).await;
    let s = guard::sample();
    let (cpu_pct, rx, tx) = match last.take() {
        Some((at, pc, pn)) => {
            let ms = now.saturating_sub(at);
            let c = match (cpu, pc) { (Some((b, t)), Some((pb, pt))) if t > pt => Some(b.saturating_sub(pb) as f64 * 100.0 / (t - pt) as f64), _ => None };
            let (r, t) = match (net, pn) { (Some((r, t)), Some((pr, pt))) => (rate(r, pr, ms).map(|x| x as f64), rate(t, pt, ms).map(|x| x as f64)), _ => (None, None) };
            (c, r, t)
        }
        None => (None, None, None),
    };
    *last = Some((now, cpu, net));
    let running: Vec<&Vm> = vms.iter().filter(|v| v.state == "running").collect();
    let vm_mem = running.iter().filter_map(|v| v.memory_used_mib).map(|m| m as f64).reduce(|a, b| a + b);
    let vals = [cpu_pct, Some(100.0 - s.mem_free_pct as f64), Some(s.swap_used_mib as f64), rx, tx, Some(running.len() as f64),
        vm_mem.or(Some(0.0)), (!s.storage_missing).then_some(s.disk_free_mib as f64)];
    HIST.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(History::default).push(now, vals);
    // Keep the computer awake if its person chose so (awake.rs): "working" counts sandboxes, work and model calls.
    let busy = !running.is_empty() || book(|b| b.now.iter().any(|w| w.state == "running")) || crate::relay::global().running() > 0;
    crate::platform::awake::tick(busy);
}

fn when(ms: u64) -> Value { if ms == 0 { Value::Null } else { json!(iso(ms)) } }
fn work_json(w: &Work, now: u64) -> Value {
    json!({ "kind": w.kind, "id": w.id, "what": w.what, "state": w.state, "started": when(w.started_ms), "ended": w.ended_ms.map(when),
        "seconds": (w.ended_ms.unwrap_or(now).saturating_sub(w.started_ms)) / 1000, "note": w.note })
}

/// What `run` writes: its own part of the status.
fn live_now(started_ms: u64) -> Value {
    let now = now_ms();
    let (running, waiting, recent) = book(|b| {
        let pick = |s: &str| b.now.iter().filter(|w| w.state == s).map(|w| work_json(w, now)).collect::<Vec<_>>();
        (pick("running"), pick("waiting"), b.recent.iter().map(|w| work_json(w, now)).collect::<Vec<_>>())
    });
    let link = LINK.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or(Link { connected: false, since_ms: 0, error: "connecting…".into() });
    let guard = GUARD.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let gate_host = crate::state::load().ok().and_then(|s| reqwest::Url::parse(&s.gate).ok()).and_then(|u| u.host_str().map(String::from)).unwrap_or_default();
    json!({
        "pid": std::process::id(), "version": env!("CARGO_PKG_VERSION"), "since": iso(started_ms), "at": iso(now), "at_ms": now,
        "pause_here": true, // this node minds Pause here (access.rs); 0.4.0 was built both without and with it
        "gate": { "host": gate_host, "connected": link.connected, "since": when(link.since_ms), "error": link.error },
        "guard": guard.map(|(l, why, g)| json!({ "level": l, "why": why, "swap_growth_mib_per_min": (g * 10.0).round() / 10.0 })),
        "work": { "running": running, "waiting": waiting, "recent": recent },
        "streams": STREAMS.load(Ordering::SeqCst),
        "model_calls": crate::relay::global().running(),
        "awake": crate::platform::awake::holding(),
        // What this running node last found about updates (its own check, a trial, a release held back).
        "updates": crate::selfupdate::status(),
        "accounts": crate::accounts::current(),
        "history": HIST.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(History::json).unwrap_or(Value::Null),
        "boxes": BOXES.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_default(),
    })
}

/// Writes the owner-only file without forcing it to disk each time (it is rewritten every 2 s and lost on a power cut
/// without harm): a temporary file, then a rename, so a reader never sees half of it.
fn write_live(v: &Value) -> std::io::Result<()> { write_live_to(&live_file(), v) }
fn write_live_to(path: &std::path::Path, v: &Value) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(&bytes)?;
    }
    #[cfg(windows)]
    {
        // The folder is owner-only (state.rs write_private made it so when the node joined); a new file inherits that.
        std::fs::write(&tmp, &bytes)?;
    }
    std::fs::rename(&tmp, path)
}

/// `run`: keep `live.json` current while the node runs; removed when it stops (link.rs's stop handler calls `clear`).
pub fn spawn_writer() {
    let started = now_ms();
    tokio::spawn(async move {
        let mut said = false;
        for turn in 0u64.. {
            #[cfg(unix)]
            if turn % 1800 == 0 { crate::platform::service::trim_log(); } // about once an hour
            #[cfg(not(unix))]
            let _ = turn;
            if let Err(e) = write_live(&live_now(started)) { if !said { eprintln!("monitor: writing {}: {e}", live_file().display()); said = true; } }
            tokio::time::sleep(EVERY).await;
        }
    });
    tokio::spawn(async move {
        let mut last = None;
        loop { sample_history(&mut last).await; tokio::time::sleep(HIST_EVERY).await; }
    });
}
pub fn clear() { let _ = std::fs::remove_file(live_file()); }

/* ---------------------------------------------------------------- what the readers look up themselves */

/// CPU time so far, all cores: (busy, total) in the system's own ticks. The share busy between two readings is the load.
#[cfg(target_os = "macos")]
fn cpu_ticks() -> Option<(u64, u64)> {
    extern "C" { fn mach_host_self() -> u32; fn host_statistics(host: u32, flavor: i32, info: *mut u32, count: *mut u32) -> i32; }
    static HOST: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let host = *HOST.get_or_init(|| unsafe { mach_host_self() });
    // HOST_CPU_LOAD_INFO (3): user, system, idle, nice.
    let (mut info, mut count) = ([0u32; 4], 4u32);
    if unsafe { host_statistics(host, 3, info.as_mut_ptr(), &mut count) } != 0 { return None; }
    let busy = info[0] as u64 + info[1] as u64 + info[3] as u64;
    Some((busy, busy + info[2] as u64))
}
#[cfg(target_os = "linux")]
fn cpu_ticks() -> Option<(u64, u64)> { parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?) }
#[cfg(windows)]
fn cpu_ticks() -> Option<(u64, u64)> {
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetSystemTimes};
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut idle, mut kernel, mut user) = (z(), z(), z());
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 { return None; }
    let v = |f: &FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
    // Kernel time includes idle time.
    let total = v(&kernel) + v(&user);
    Some((total.saturating_sub(v(&idle)), total))
}

/// The first line of /proc/stat: user nice system idle iowait irq softirq steal…; idle and iowait aren't busy.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_proc_stat(t: &str) -> Option<(u64, u64)> {
    let l = t.lines().find(|l| l.starts_with("cpu "))?;
    let n: Vec<u64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
    if n.len() < 4 { return None; }
    let total: u64 = n.iter().sum();
    Some((total - n[3] - n.get(4).copied().unwrap_or(0), total))
}

/// Bytes received and sent so far on this computer's real network interfaces (not loopback, VPN tunnels or the VMs'
/// own bridges, which would count the same bytes twice).
#[cfg(target_os = "macos")]
fn net_bytes() -> Option<(u64, u64)> {
    let out = std::process::Command::new("netstat").args(["-ibn"]).output().ok()?;
    parse_netstat(&String::from_utf8_lossy(&out.stdout))
}
#[cfg(target_os = "linux")]
fn net_bytes() -> Option<(u64, u64)> { parse_proc_net_dev(&std::fs::read_to_string("/proc/net/dev").ok()?) }
/// Windows: not yet (GetIfTable2 needs another windows-sys feature); shown as not known.
#[cfg(windows)]
fn net_bytes() -> Option<(u64, u64)> { None }

/// `netstat -ibn` (macOS): the `<Link#n>` row of each `en` interface carries its byte counts.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_netstat(t: &str) -> Option<(u64, u64)> {
    let mut lines = t.lines();
    let head: Vec<&str> = lines.next()?.split_whitespace().collect();
    let (ib, ob) = (head.iter().position(|h| *h == "Ibytes")?, head.iter().position(|h| *h == "Obytes")?);
    let (mut rx, mut tx, mut any) = (0u64, 0u64, false);
    for l in lines {
        let f: Vec<&str> = l.split_whitespace().collect();
        // A row with no address has one column fewer than the header; the link row always has its MAC address.
        if f.len() != head.len() || !f[0].starts_with("en") || !f[2].starts_with("<Link#") { continue; }
        if let (Ok(r), Ok(t)) = (f[ib].parse::<u64>(), f[ob].parse::<u64>()) { rx += r; tx += t; any = true; }
    }
    any.then_some((rx, tx))
}

/// /proc/net/dev (Linux): every interface but loopback and the bridges and tunnels of containers and VPNs.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_proc_net_dev(t: &str) -> Option<(u64, u64)> {
    let skip = ["lo", "veth", "docker", "podman", "br-", "virbr", "tun", "tap", "cni", "flannel", "wg"];
    let (mut rx, mut tx, mut any) = (0u64, 0u64, false);
    for l in t.lines().skip(2) {
        let Some((name, rest)) = l.split_once(':') else { continue };
        let name = name.trim();
        if skip.iter().any(|s| name.starts_with(s)) { continue; }
        let n: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if n.len() >= 9 { rx += n[0]; tx += n[8]; any = true; }
    }
    any.then_some((rx, tx))
}

/// The node process's own CPU (percent of one core) and memory (resident, MiB).
#[cfg(unix)]
fn proc_usage(pid: u32) -> Option<(f64, u64)> {
    let out = std::process::Command::new("ps").args(["-o", "%cpu=,rss=", "-p", &pid.to_string()]).output().ok()?;
    let t = String::from_utf8_lossy(&out.stdout);
    let mut f = t.split_whitespace();
    let cpu: f64 = f.next()?.replace(',', ".").parse().ok()?;
    let rss_kib: u64 = f.next()?.parse().ok()?;
    Some((cpu, rss_kib / 1024))
}
#[cfg(windows)]
fn proc_usage(_pid: u32) -> Option<(f64, u64)> { None }

/* ---------------------------------------------------------------- VMs and sandboxes, from the runtime */

/// One VM or sandbox the node started.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Vm {
    pub name: String,
    /// `role` (a host role: the Steward, an orchestrator), `job` (agent, command or cli), `warm` (kept between a task's
    /// steps), `media` (re-encoding a media job's files), `talk` (kept warm for a Talk-mode conversation), `probe` (the
    /// exposure check), `other` (named pav-… but none of these).
    pub kind: String,
    /// What it serves: the role, the job id.
    pub serves: String,
    pub state: String,
    pub started_ms: Option<u64>,
    pub cpus: Option<u64>,
    pub memory_limit_mib: Option<u64>,
    pub memory_used_mib: Option<u64>,
    /// Cumulative CPU time (Apple) for the share between two readings; Podman reports a share directly.
    pub cpu_usec: Option<u64>,
    pub cpu_pct: Option<f64>,
}

/// What a sandbox is, from its name and its `pavilion.job` label (sandbox.rs, roles.rs, media/vm.rs, media/warmvm.rs).
pub fn classify(name: &str, job_label: Option<&str>) -> Option<(&'static str, String)> {
    let rest = name.strip_prefix("pav-")?;
    // Another pavilion's box carries its folder's tag (state::box_tag): `pav-x1a2b3c4d-role-…`, `pav-wx1a2b3c4d-…`.
    let label = job_label.unwrap_or("");
    let untagged = tag_of(name).and_then(|t| rest.strip_prefix(&format!("{t}-")));
    let rest = untagged.unwrap_or(rest);
    Some(if let Some(r) = rest.strip_prefix("role-") { ("role", r.to_string()) }
    else if rest.starts_with("media-warm-") { ("talk", "Talk mode".to_string()) }
    else if let Some(j) = label.strip_prefix("media-") { ("media", j.to_string()) }
    else if rest.starts_with("media-") { ("media", rest.trim_start_matches("media-").rsplit_once('-').map_or(rest, |(j, _)| j).to_string()) }
    else if rest.starts_with("plan-") { ("other", "AI subscription".to_string()) }
    else if rest.starts_with("probe-") { ("probe", "exposure check".to_string()) }
    else if let Some(j) = label.strip_prefix("warm-") { ("warm", j.to_string()) }
    else if rest.starts_with('w') && !rest.starts_with("w-") && label.is_empty() { ("warm", String::new()) }
    else if !label.is_empty() { ("job", label.to_string()) }
    else { ("other", rest.to_string()) })
}

/// The tag in a sandbox's name when it is another pavilion's than the first one's.
pub fn tag_of(name: &str) -> Option<&str> {
    let r = name.strip_prefix("pav-")?;
    let r = r.strip_prefix('w').unwrap_or(r);
    let (t, _) = r.split_once('-')?;
    (t.len() == 9 && t.starts_with('x') && t[1..].bytes().all(|b| b.is_ascii_hexdigit())).then_some(t)
}

/// Apple container: `container list --all --format json`.
pub fn parse_apple_list(v: &Value) -> Vec<Vm> {
    v.as_array().into_iter().flatten().filter_map(|c| {
        let name = c["configuration"]["id"].as_str().or(c["id"].as_str())?;
        let (kind, serves) = classify(name, c["configuration"]["labels"]["pavilion.job"].as_str())?;
        let state = c["status"]["state"].as_str().or(c["status"].as_str()).unwrap_or("unknown").to_string();
        Some(Vm { name: name.into(), kind: kind.into(), serves, started_ms: c["status"]["startedDate"].as_str().and_then(parse_iso).filter(|_| state == "running"), state,
            cpus: c["configuration"]["resources"]["cpus"].as_u64(), memory_limit_mib: c["configuration"]["resources"]["memoryInBytes"].as_u64().map(|b| b >> 20), ..Default::default() })
    }).collect()
}

/// Apple container: `container stats --no-stream --format json`, folded into the list.
pub fn apply_apple_stats(vms: &mut [Vm], v: &Value) {
    for s in v.as_array().into_iter().flatten() {
        let Some(vm) = vms.iter_mut().find(|m| s["id"].as_str() == Some(&m.name)) else { continue };
        vm.memory_used_mib = s["memoryUsageBytes"].as_u64().map(|b| b >> 20);
        vm.cpu_usec = s["cpuUsageUsec"].as_u64();
    }
}

/// Podman: `podman ps --all --format json`.
pub fn parse_podman_list(v: &Value) -> Vec<Vm> {
    v.as_array().into_iter().flatten().filter_map(|c| {
        let name = c["Names"][0].as_str()?;
        let (kind, serves) = classify(name, c["Labels"]["pavilion.job"].as_str())?;
        let state = c["State"].as_str().unwrap_or("unknown").to_string();
        Some(Vm { name: name.into(), kind: kind.into(), serves, started_ms: c["StartedAt"].as_u64().filter(|s| *s > 0 && state == "running").map(|s| s * 1000), state, ..Default::default() })
    }).collect()
}

/// A size as Podman prints it: `12.5MB`, `1.2GiB`, `300kB` → MiB.
pub fn parse_size_mib(s: &str) -> Option<u64> {
    let s = s.trim();
    let i = s.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let n: f64 = s[..i].parse().ok()?;
    let mult = match s[i..].trim().to_ascii_lowercase().as_str() {
        "b" => 1.0, "kb" => 1e3, "kib" => 1024.0, "mb" => 1e6, "mib" => 1048576.0, "gb" => 1e9, "gib" => 1073741824.0, "tb" => 1e12, "tib" => 1099511627776.0, _ => return None,
    };
    Some((n * mult / 1048576.0).round() as u64)
}

/// Podman: `podman stats --no-stream --format json` (`cpu_percent: "1.23%"`, `mem_usage: "12MB / 1GB"`).
pub fn apply_podman_stats(vms: &mut [Vm], v: &Value) {
    for s in v.as_array().into_iter().flatten() {
        let name = s["name"].as_str().or(s["Name"].as_str()).unwrap_or_default();
        let Some(vm) = vms.iter_mut().find(|m| m.name == name) else { continue };
        let cpu = s["cpu_percent"].as_str().or(s["CPUPerc"].as_str()).unwrap_or_default().trim_end_matches('%').trim().parse::<f64>().ok();
        let mem = s["mem_usage"].as_str().or(s["MemUsage"].as_str()).unwrap_or_default();
        let mut parts = mem.split('/');
        vm.cpu_pct = cpu;
        vm.memory_used_mib = parts.next().and_then(parse_size_mib);
        if vm.memory_limit_mib.is_none() { vm.memory_limit_mib = parts.next().and_then(parse_size_mib); }
    }
}

/// Another pavilion's sandboxes on this computer are in its own list (pavilions.rs), never in this one's.
fn mine(list: Value) -> Value { without(list, &crate::pavilions::other_nodes()) }
fn without(mut list: Value, others: &[String]) -> Value {
    if let Some(a) = list.as_array_mut().filter(|_| !others.is_empty()) {
        a.retain(|c| { let l = if c["configuration"].is_object() { &c["configuration"]["labels"] } else { &c["Labels"] }; !l["pavilion.node"].as_str().is_some_and(|n| others.iter().any(|o| o == n)) });
    }
    list
}
/// The node's VMs now, from its runtime (read only: `list` and `stats`, never anything that changes one). `all`: every
/// pavilion's, only for the person at this computer.
async fn vms(all: bool) -> (Vec<Vm>, String) {
    let mine = |l: Value| if all { l } else { mine(l) };
    use crate::sandbox::{detect, runtime_command, Runtime};
    let rt = match detect() { Ok(rt) => rt, Err(e) => return (vec![], e.to_string()) };
    let run = |args: &'static [&'static str]| {
        let cli = if rt == Runtime::Apple { "container" } else { "podman" };
        async move {
            let out = tokio::time::timeout(Duration::from_secs(8), runtime_command(cli).args(args).output()).await.ok()?.ok()?;
            if !out.status.success() { return None; }
            serde_json::from_slice::<Value>(&out.stdout).ok()
        }
    };
    match rt {
        Runtime::Apple => {
            let Some(list) = run(&["list", "--all", "--format", "json"]).await else { return (vec![], "Apple container isn't answering (container system start)".into()) };
            let mut v = parse_apple_list(&mine(list));
            if v.iter().any(|m| m.state == "running") { if let Some(s) = run(&["stats", "--no-stream", "--format", "json"]).await { apply_apple_stats(&mut v, &s); } }
            (v, rt.describe())
        }
        Runtime::Podman { .. } => {
            let Some(list) = run(&["ps", "--all", "--format", "json"]).await else { return (vec![], "Podman isn't answering".into()) };
            let mut v = parse_podman_list(&mine(list));
            if v.iter().any(|m| m.state == "running") { if let Some(s) = run(&["stats", "--no-stream", "--format", "json"]).await { apply_podman_stats(&mut v, &s); } }
            (v, rt.describe())
        }
    }
}

/* ---------------------------------------------------------------- the whole status */

/// What a reader keeps between two readings, for rates (CPU, network, each VM's CPU).
#[derive(Default)]
pub struct Prev { at_ms: u64, cpu: Option<(u64, u64)>, net: Option<(u64, u64)>, vm_cpu: std::collections::HashMap<String, u64> }

fn rate(now: u64, then: u64, ms: u64) -> Option<u64> { (ms > 0 && now >= then).then(|| (now - then) * 1000 / ms) }

/// The live part `run` wrote, if it is fresh and written by the run that holds this computer's lock.
pub(crate) fn read_live(holder: Option<u32>) -> Option<Value> { read_live_from(&live_file(), holder) }
/// Another pavilion's on this computer (pavilions.rs).
pub(crate) fn read_live_in(d: &std::path::Path, holder: Option<u32>) -> Option<Value> { read_live_from(&d.join("live.json"), holder) }
fn read_live_from(path: &std::path::Path, holder: Option<u32>) -> Option<Value> {
    let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let fresh = now_ms().saturating_sub(v["at_ms"].as_u64()?) < STALE_MS;
    let ours = cfg!(windows) || holder.is_some_and(|p| v["pid"].as_u64() == Some(p as u64));
    (fresh && ours).then_some(v)
}

/// Whether `pavilion-node run` runs on this computer: it holds the run lock, or (Windows, which has no run lock yet) it
/// wrote live.json in the last few seconds. What the monitor, the accounts window and `service start` go by.
pub fn running() -> bool { crate::state::run_holder().is_some() || (cfg!(windows) && read_live(None).is_some()) }

/// Each drive the node uses, once: VM storage (with the guard's floor), the boot disk (macOS swaps there; media jobs
/// keep 8 GiB free on it), the models' drive when the owner moved them, and the node's own folder.
fn drives(s: &guard::Sample, l: &guard::Limits) -> Vec<Value> {
    let mut uses: Vec<(String, &'static str)> = vec![(s.storage.clone(), "VM storage")];
    if cfg!(target_os = "macos") { uses.push(("/System/Volumes/Data".into(), "boot")); }
    if let Some(m) = crate::state::config()["model_storage"].as_str() { uses.push((m.into(), "models")); }
    uses.push((crate::state::root().to_string_lossy().to_string(), "node data"));
    let mut out: Vec<(String, Vec<&str>, u64, u64)> = vec![];
    for (path, what) in uses {
        let (free, total) = crate::platform::disk(std::path::Path::new(&path));
        // The same drive under two names: one row, both uses.
        if let Some(row) = out.iter_mut().find(|r| same_drive(&r.0, &path, (r.2, r.3), (free, total))) { if !row.1.contains(&what) { row.1.push(what); } continue; }
        out.push((path, vec![what], free, total));
    }
    out.into_iter().map(|(path, uses, free, total)| {
        let vm = uses.contains(&"VM storage");
        let floor = if vm { Some(l.disk_floor_mib) } else if uses.contains(&"boot") { Some(crate::media::store::BOOT_FLOOR_MB) } else { None };
        json!({ "path": path, "uses": uses, "free_mib": free, "total_mib": total, "missing": vm && s.storage_missing,
            "floor_mib": floor, "floor_for": if vm { Some("guard") } else if floor.is_some() { Some("media models") } else { None }, "margin_mib": floor.map(|f| free as i64 - f as i64), "stop_all_below_mib": if vm { Some(3 * 1024) } else { None } })
    }).collect()
}

#[cfg(unix)]
fn same_drive(a: &str, b: &str, _: (u64, u64), _: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) { (Ok(x), Ok(y)) => x.dev() == y.dev(), _ => a == b }
}
#[cfg(windows)]
fn same_drive(a: &str, b: &str, _: (u64, u64), _: (u64, u64)) -> bool { a.get(..2).map(|d| d.to_ascii_lowercase()) == b.get(..2).map(|d| d.to_ascii_lowercase()) }

/// The ceiling's switches, in short.
fn ceiling() -> Value {
    let jobs = match crate::ceiling::load_jobs() { Ok(j) => json!({ "ok": true, "text": j.describe() }), Err(why) => json!({ "ok": false, "text": format!("all refused: {why}") }) };
    let c = crate::ceiling::load();
    let (screen, screen_problem) = crate::ceiling::load_screen();
    json!({ "file": crate::ceiling::path().display().to_string(), "present": crate::ceiling::path().exists(), "jobs": jobs,
        "devices": c.devices.capabilities.iter().collect::<Vec<_>>(), "devices_problem": c.problem,
        "screen": { "watch": screen.watch, "control": screen.control, "without_asking": screen.without_asking, "who": crate::screen_here::who().word(), "problem": screen_problem } })
}

/// One list of work for the person at this computer, each row saying whose it is. `lives` is empty with one pavilion.
fn all_work(lives: &[crate::pavilions::Live]) -> Value {
    let one = |k: &str| {
        let mut rows: Vec<Value> = lives.iter().flat_map(|o| o.live["work"][k].as_array().cloned().unwrap_or_default().into_iter().map(|mut r| { r["pavilion"] = json!(o.label); r })).collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r[if k == "recent" { "ended" } else { "started" }].as_str().unwrap_or_default().to_string()));
        rows
    };
    json!({ "running": one("running"), "waiting": one("waiting"), "recent": one("recent") })
}

/// Everything the monitor shows, now. `prev` carries the last reading, for rates; the first reading waits 0.3 s to
/// have one.
pub async fn collect(prev: &mut Prev) -> Value {
    let t0 = now_ms();
    if prev.at_ms == 0 { prev.cpu = cpu_ticks(); prev.net = net_bytes(); prev.at_ms = t0; tokio::time::sleep(Duration::from_millis(300)).await; }
    let several = if crate::state::first() { crate::pavilions::lives() } else { vec![] };
    let (vms, runtime) = vms(crate::state::first()).await;
    let now = now_ms();
    let mut live_boxes = read_live(crate::state::run_holder()).map(|v| v["boxes"].clone());
    for o in several.iter().filter(|o| !o.tag.is_empty()) {
        if let Some(b) = o.live["boxes"].as_object() { let to = live_boxes.get_or_insert_with(|| json!({})); if let Some(to) = to.as_object_mut() { to.extend(b.clone()); } }
    }
    let ms = now.saturating_sub(prev.at_ms);

    let (cpu, net) = (cpu_ticks(), net_bytes());
    let cpu_pct = match (cpu, prev.cpu) { (Some((b, t)), Some((pb, pt))) if t > pt => Some(((b.saturating_sub(pb)) as f64 * 1000.0 / (t - pt) as f64).round() / 10.0), _ => None };
    let net_json = match (net, prev.net) {
        (Some((r, t)), Some((pr, pt))) => json!({ "rx_bytes": r, "tx_bytes": t, "rx_bytes_per_s": rate(r, pr, ms), "tx_bytes_per_s": rate(t, pt, ms) }),
        (Some((r, t)), None) => json!({ "rx_bytes": r, "tx_bytes": t }),
        _ => Value::Null,
    };
    let vms: Vec<Value> = vms.into_iter().map(|mut v| {
        if let (Some(u), Some(pu)) = (v.cpu_usec, prev.vm_cpu.get(&v.name)) { if ms > 0 && u >= *pu { v.cpu_pct = Some(((u - pu) as f64 / ms as f64).round() / 10.0); } }
        if let Some(u) = v.cpu_usec { prev.vm_cpu.insert(v.name.clone(), u); }
        let who = live_boxes.as_ref().and_then(|b| b[&v.name].as_str().map(String::from));
        let of = tag_of(&v.name).unwrap_or_default();
        json!({ "name": v.name, "kind": v.kind, "serves": v.serves, "who": who, "pavilion": several.iter().find(|o| o.tag == of).map(|o| o.label.clone()), "state": v.state, "started": v.started_ms.map(iso),
            "uptime_s": v.started_ms.map(|s| now.saturating_sub(s) / 1000), "cpus": v.cpus, "cpu_pct": v.cpu_pct,
            "memory_limit_mib": v.memory_limit_mib, "memory_used_mib": v.memory_used_mib })
    }).collect();
    (prev.cpu, prev.net, prev.at_ms) = (cpu, net, now);

    let s = guard::sample();
    let l = guard::Limits::configured(&s);
    let holder = crate::state::run_holder();
    let live = read_live(holder);
    let (level, why) = guard::judge(&s, &l, live.as_ref().and_then(|v| v["guard"]["swap_growth_mib_per_min"].as_f64()).unwrap_or(0.0), false);
    let joined = crate::state::load().ok();
    let node_usage = holder.and_then(proc_usage);
    let state = |k: &str| live.as_ref().map(|v| v[k].clone()).unwrap_or(Value::Null);

    json!({
        "schema": 1,
        "at": iso(now),
        "node": {
            "version": env!("CARGO_PKG_VERSION"),
            "running": holder.is_some() || (cfg!(windows) && live.is_some()),
            "joined": joined.is_some() || crate::pavilions::any_joined(),
            "pid": holder,
            "since": state("since"),
            "live": live.is_some(),
            "live_note": if live.is_some() { Value::Null } else if holder.is_some() { json!("the running node is older and doesn't share its work; update it to see work, streams and the Gate link") } else if joined.is_none() { json!("this computer hasn't joined a pavilion: pavilion-node join") } else { json!("the node isn't running: start it with pavilion-node service start") },
            "run_version": state("version"),
            // The running node is from before this program: what this one writes for it (Pause here) it may not know.
            "run_older": run_older_from(holder.is_some(), live.as_ref()),
            "paused": crate::state::pause_file().exists(), // everything; each pavilion's own is in `pavilions`
            "cpu_pct": node_usage.map(|u| u.0),
            "memory_mib": node_usage.map(|u| u.1),
            "name": joined.as_ref().map(|s| s.name.clone()),
            "machine": joined.as_ref().map(|s| s.machine.clone()),
            "pavilion": joined.as_ref().map(|s| s.pavilion.clone()),
        },
        "gate": state("gate"),
        // Each pavilion this computer works for, for the person at it only: this is never sent anywhere (pavilions.rs).
        "pavilions": if crate::state::first() { json!(crate::pavilions::view()) } else { Value::Null },
        "guard": { "level": live.as_ref().and_then(|v| v["guard"]["level"].as_str().map(String::from)).unwrap_or_else(|| format!("{level:?}").to_lowercase()),
            "why": live.as_ref().and_then(|v| v["guard"]["why"].as_str().map(String::from)).unwrap_or(why) },
        "host": {
            "cpu": { "used_pct": cpu_pct, "cores": std::thread::available_parallelism().map(|n| n.get()).ok(), "load": crate::hardware::load() },
            "memory": { "total_mib": s.mem_total_mib, "free_pct": s.mem_free_pct, "pressure": match s.pressure { 4 => "critical", 2 => "warn", _ => "normal" },
                "swap_total_mib": s.swap_total_mib, "swap_used_mib": s.swap_used_mib, "owner_reserve_mib": l.owner_reserve_mib, "os_reserve_mib": l.os_reserve_mib, "vm_budget_mib": l.vm_budget_mib(&s) },
            "drives": drives(&s, &l),
            "network": net_json,
        },
        "runtime": runtime,
        "vms": vms,
        "work": if several.is_empty() { live.as_ref().map(|v| v["work"].clone()).unwrap_or(json!({ "running": [], "waiting": [], "recent": [] })) } else { all_work(&several) },
        "streams": state("streams"),
        "model_calls": state("model_calls"),
        "accounts": live.as_ref().map(|v| v["accounts"].clone()).unwrap_or_else(crate::accounts::current),
        "ceiling": ceiling(),
        // Who may use this machine, read from its own files (access.rs): the signed list, the pause of the person at
        // it, the last uses. Names and key ids only: no signatures, no public keys.
        "access": crate::access::view_now(),
        // The last hour, sampled by `run` every 10 s (null when the node isn't running or is older).
        "history": state("history"),
        "took_ms": now_ms() - t0,
    })
}

/* ---------------------------------------------------------------- the commands */

/// `pavilion-node status --json [--follow]`: one JSON object, or one per line every 2 s until stopped.
pub async fn status_json(follow: bool) -> anyhow::Result<()> {
    use std::io::Write;
    let mut prev = Prev::default();
    loop {
        let t = std::time::Instant::now();
        let v = collect(&mut prev).await;
        let mut out = std::io::stdout().lock();
        if follow { writeln!(out, "{v}")?; } else { writeln!(out, "{}", serde_json::to_string_pretty(&v)?)?; }
        out.flush()?;
        if !follow { return Ok(()); }
        if let Some(rest) = EVERY.checked_sub(t.elapsed()) { tokio::time::sleep(rest).await; }
    }
}

/// `pavilion-node settings [--json]`: the state of what the person at this computer can change here without an
/// administrator (docs/MACHINES.md §5d), for the monitor's Settings page: whether it starts by itself, the machine-wide
/// pause, updates, VM storage, the models and where they live, H.264, the CLI tools it offers. It only reads; each
/// change is its own command (`service`, `pause`, `update`, `storage`, `models`, `h264`, `cli-tools`).
pub fn settings() -> Value {
    let s = guard::sample();
    let st = crate::media::catalog::storage();
    let models: Vec<Value> = crate::media::catalog::report(&crate::media::catalog::catalog()).as_array().cloned().unwrap_or_default().into_iter()
        .map(|m| json!({ "id": m["id"], "tasks": m["tasks"], "size_gb": m["size_gb"], "available": m["available"], "verified": m["verified"],
            "missing": m["missing"], "license": m["license"], "commercial": m["commercial"], "gated": m["gated"], "platform": m["platform"] }))
        .collect();
    #[cfg(unix)]
    let (service, startup) = (crate::platform::service::state(), crate::platform::service::startup());
    #[cfg(not(unix))]
    let (service, startup) = (Value::Null, Value::Null);
    let live = read_live(crate::state::run_holder()).unwrap_or(Value::Null);
    json!({
        "schema": 1,
        "version": env!("CARGO_PKG_VERSION"),
        "service": service,
        "startup": startup,
        "keep_awake": crate::platform::awake::state(&live),
        "ceiling": crate::ceiling::editor(),
        "paused": crate::state::pause_file().exists(), // everything; each pavilion's own is in `pavilions`
        "updates": updates_now(&live),
        "vm_storage": { "path": s.storage, "free_mib": s.disk_free_mib, "total_mib": s.disk_total_mib, "missing": s.storage_missing },
        "models": { "storage": crate::media::catalog::storage_report(&st), "list": models },
        "h264": crate::openh264::state(),
        "cli_tools": crate::cli::inventory(),
        "lan_discovery": crate::state::config()["lan_discovery"] == "on",
        // What the node doesn't do on this system, in words (platform/gaps.rs); keep-awake says it in its own answer above.
        "not_on_this_system": crate::platform::gaps::as_json(crate::platform::gaps::all(crate::platform::gaps::HERE, false)),
    })
}
/// Updates as the Settings page shows them: the level from the ceiling (read here), what the running node last found
/// (its own check: latest, checked_at, error, a trial, a release held back), and whether it installs by itself.
fn updates_now(live: &Value) -> Value {
    let mut u = crate::selfupdate::status();
    if let Some(run) = live["updates"].as_object() {
        for k in ["current", "latest", "checked_at", "error", "below_minimum", "trial", "held_back", "rollback"] {
            if u.get(k).map_or(true, |v| v.is_null()) { if let Some(v) = run.get(k) { u[k] = v.clone(); } }
        }
    }
    u["auto"] = json!(u["on"].as_bool().unwrap_or(false));
    u
}
pub fn settings_cli(args: &[String]) -> anyhow::Result<()> {
    let v = settings();
    println!("{}", if args.iter().any(|a| a == "--json") { v.to_string() } else { serde_json::to_string_pretty(&v)? });
    Ok(())
}

/// `pavilion-node top`: the same, drawn in the terminal every 2 s. Ctrl-C ends it.
pub async fn top() -> anyhow::Result<()> {
    use std::io::{IsTerminal, Write};
    let tty = std::io::stdout().is_terminal();
    let mut prev = Prev::default();
    // Keys, when both ends are a terminal: p pauses this machine for people's work here, r lifts that pause, q quits.
    // Pausing only narrows (access.rs `HerePause`); nothing typed here can widen who may use the machine.
    let (ktx, mut keys) = tokio::sync::mpsc::unbounded_channel::<u8>();
    let raw = tty && std::io::stdin().is_terminal() && keys::raw_on();
    if tty {
        print!("\x1b[?1049h\x1b[?25l");
        tokio::spawn(async { let _ = tokio::signal::ctrl_c().await; keys::raw_off(); print!("\x1b[?25h\x1b[?1049l"); let _ = std::io::stdout().flush(); std::process::exit(0); });
    }
    if raw {
        std::thread::spawn(move || { use std::io::Read; let mut b = [0u8; 1]; while matches!(std::io::stdin().read(&mut b), Ok(1)) { if ktx.send(b[0]).is_err() { break; } } });
    }
    let mut said = String::new();
    loop {
        let t = std::time::Instant::now();
        let v = collect(&mut prev).await;
        let width = term_width().unwrap_or(100).clamp(60, 160);
        let mut text = render(&v, width, tty);
        if !said.is_empty() { text = format!("{text}\n\x1b[1m{said}\x1b[0m"); }
        let mut out = std::io::stdout().lock();
        if tty { write!(out, "\x1b[H\x1b[2J{text}")?; } else { writeln!(out, "{text}")?; return Ok(()); }
        out.flush()?;
        drop(out);
        let rest = EVERY.checked_sub(t.elapsed()).unwrap_or_default();
        tokio::select! {
            _ = tokio::time::sleep(rest) => { said.clear(); }
            Some(k) = keys.recv() => {
                let r = match k {
                    b'p' | b'P' => Some(crate::access::set_paused_here_at(&crate::state::dir().join("access-pause.json"), true, "paused from pavilion-node top", crate::orders::now_ms())
                        .map(|_| "Paused here: no new Steward turns, agent jobs or host roles. A running turn finishes. r resumes.")),
                    b'r' | b'R' => Some(crate::access::set_paused_here_at(&crate::state::dir().join("access-pause.json"), false, "", 0)
                        .map(|was| if was { "Resumed: who may use it is again what its owner signed." } else { "It wasn't paused here." })),
                    b'q' | b'Q' => { keys::raw_off(); print!("\x1b[?25h\x1b[?1049l"); std::io::stdout().flush()?; return Ok(()); }
                    _ => None,
                };
                if let Some(r) = r { said = match r { Ok(m) => m.to_string(), Err(e) => format!("Couldn't: {e}") }; }
            }
        }
    }
}

/// The terminal's keys one at a time with no echo, for `top`; put back as it was on the way out.
mod keys {
    #[cfg(unix)]
    static WAS: std::sync::Mutex<Option<libc::termios>> = std::sync::Mutex::new(None);
    #[cfg(unix)]
    pub fn raw_on() -> bool {
        // SAFETY: termios calls on stdin's own descriptor with a struct the call fills.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 { return false; }
            let mut q = t;
            q.c_lflag &= !(libc::ICANON | libc::ECHO); // keep ISIG: Ctrl-C still ends it
            q.c_cc[libc::VMIN] = 1;
            q.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(0, libc::TCSANOW, &q) != 0 { return false; }
            *WAS.lock().unwrap_or_else(|p| p.into_inner()) = Some(t);
            true
        }
    }
    #[cfg(unix)]
    pub fn raw_off() { if let Some(t) = WAS.lock().unwrap_or_else(|p| p.into_inner()).take() { unsafe { libc::tcsetattr(0, libc::TCSANOW, &t); } } }
    #[cfg(windows)]
    static WAS: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);
    #[cfg(windows)]
    pub fn raw_on() -> bool {
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, STD_INPUT_HANDLE};
        // SAFETY: the console calls take stdin's own handle and a mode word.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) == 0 { return false; }
            if SetConsoleMode(h, mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT)) == 0 { return false; }
            *WAS.lock().unwrap_or_else(|p| p.into_inner()) = Some(mode);
            true
        }
    }
    #[cfg(windows)]
    pub fn raw_off() {
        use windows_sys::Win32::System::Console::{GetStdHandle, SetConsoleMode, STD_INPUT_HANDLE};
        if let Some(m) = WAS.lock().unwrap_or_else(|p| p.into_inner()).take() { unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), m); } }
    }
}

#[cfg(unix)]
fn term_width() -> Option<usize> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    (unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0).then_some(ws.ws_col as usize)
}
#[cfg(windows)]
fn term_width() -> Option<usize> { std::env::var("COLUMNS").ok()?.parse().ok() }

/* ---------------------------------------------------------------- the terminal view */

fn mib(n: u64) -> String { if n >= 1024 * 100 { format!("{:.0} GiB", n as f64 / 1024.0) } else if n >= 1024 { format!("{:.1} GiB", n as f64 / 1024.0) } else { format!("{n} MiB") } }
fn bytes_rate(b: u64) -> String { if b >= 1 << 20 { format!("{:.1} MiB/s", b as f64 / 1048576.0) } else if b >= 1024 { format!("{:.0} KiB/s", b as f64 / 1024.0) } else { format!("{b} B/s") } }
fn dur(s: u64) -> String { if s >= 86_400 { format!("{}d {}h", s / 86_400, s % 86_400 / 3600) } else if s >= 3600 { format!("{}h {:02}m", s / 3600, s % 3600 / 60) } else if s >= 60 { format!("{}m {:02}s", s / 60, s % 60) } else { format!("{s}s") } }
/// A bar of `w` cells, `pct` full.
fn bar(pct: f64, w: usize) -> String { let n = ((pct.clamp(0.0, 100.0) / 100.0) * w as f64).round() as usize; format!("{}{}", "█".repeat(n), "·".repeat(w - n)) }
/// The last hour as one line of block characters, `w` wide: each character the highest sample in its stretch, scaled to
/// `top` (or the highest value); a gap where nothing was sampled.
pub fn spark(v: &Value, w: usize, top: Option<f64>) -> Option<String> {
    let a: Vec<Option<f64>> = v.as_array()?.iter().map(|x| x.as_f64()).collect();
    if a.len() < 2 || w == 0 { return None; }
    let hi = top.unwrap_or_else(|| a.iter().flatten().cloned().fold(0.0, f64::max)).max(1e-9);
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let n = w.min(a.len());
    Some((0..n).map(|i| {
        let (from, to) = (i * a.len() / n, ((i + 1) * a.len() / n).max(i * a.len() / n + 1));
        match a[from..to].iter().flatten().cloned().reduce(f64::max) {
            Some(x) => BLOCKS[((x / hi).clamp(0.0, 1.0) * 7.0).round() as usize],
            None => ' ',
        }
    }).collect())
}
fn clip(s: &str, n: usize) -> String { if s.chars().count() <= n { s.to_string() } else { s.chars().take(n.saturating_sub(1)).collect::<String>() + "…" } }

fn strip_controls(v: &mut Value) {
    match v {
        Value::String(s) if s.chars().any(char::is_control) => *s = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect(),
        Value::Array(a) => a.iter_mut().for_each(strip_controls),
        Value::Object(o) => o.values_mut().for_each(strip_controls),
        _ => {}
    }
}

/// The terminal view of a status, `width` columns wide; `color` adds ANSI colours for the level and states.
pub fn render(v: &Value, width: usize, color: bool) -> String {
    // Every string comes from somewhere else (the runtime, the ceiling, the node's record): none may carry its own
    // escape sequences into the terminal; only this function's colours do.
    let mut v = v.clone();
    strip_controls(&mut v);
    let v = &v;
    let c = |code: &str, s: &str| if color { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() };
    let dim = |s: &str| c("2", s);
    let lvl = v["guard"]["level"].as_str().unwrap_or("?");
    let dot = c(match lvl { "green" => "32", "amber" => "33", _ => "31" }, "●");
    let rule = dim(&"─".repeat(width));
    let mut o: Vec<String> = vec![];
    let node = &v["node"];
    let name = node["name"].as_str().unwrap_or("this computer");
    let run = if node["paused"] == true { c("33", "paused") } else if node["running"] == true { format!("running{}", node["since"].as_str().map(|s| format!(" since {s}")).unwrap_or_default()) } else { c("31", "not running") };
    o.push(format!("{} {}  {}", c("1", "Pavilion node"), name, dim(&format!("{run} · {}", v["at"].as_str().unwrap_or("")))));
    let gate = &v["gate"];
    let gate_s = if gate.is_null() { dim("Gate: —") } else if gate["connected"] == true { format!("Gate {} {}", c("32", "connected"), dim(&format!("{} since {}", gate["host"].as_str().unwrap_or(""), gate["since"].as_str().unwrap_or("")))) }
        else { format!("Gate {} {}", c("31", "offline"), dim(&clip(gate["error"].as_str().unwrap_or(""), 60))) };
    o.push(format!("{dot} Guard {lvl}  {}", dim(&clip(v["guard"]["why"].as_str().unwrap_or(""), width.saturating_sub(16)))));
    o.push(gate_s);
    if let Some(n) = node["live_note"].as_str() { o.push(c("33", &clip(n, width))); }
    if node["paused"] == true { o.push(c("33", "paused: it takes no pavilion work until you run pavilion-node resume")); }
    o.push(rule.clone());

    // Health
    let h = &v["host"];
    let bw = 20;
    let cpu = h["cpu"]["used_pct"].as_f64();
    o.push(format!("{:<9}{}  {}", "CPU", bar(cpu.unwrap_or(0.0), bw), cpu.map(|p| format!("{p:.0}% of {} cores", h["cpu"]["cores"])).unwrap_or_else(|| "—".into())));
    let m = &h["memory"];
    let used_pct = 100.0 - m["free_pct"].as_f64().unwrap_or(0.0);
    o.push(format!("{:<9}{}  {:.0}% used of {} · pressure {} · swap {} of {}", "Memory", bar(used_pct, bw), used_pct, mib(m["total_mib"].as_u64().unwrap_or(0)), m["pressure"].as_str().unwrap_or("?"),
        mib(m["swap_used_mib"].as_u64().unwrap_or(0)), mib(m["swap_total_mib"].as_u64().unwrap_or(0))));
    for d in h["drives"].as_array().into_iter().flatten() {
        let (free, total) = (d["free_mib"].as_u64().unwrap_or(0), d["total_mib"].as_u64().unwrap_or(0));
        let used = if total > 0 { 100.0 - free as f64 * 100.0 / total as f64 } else { 0.0 };
        let uses = d["uses"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let floor = match (d["floor_mib"].as_u64(), d["margin_mib"].as_i64()) {
            (Some(f), Some(mg)) => { let t = format!(" · floor {} · margin {}{}", mib(f), if mg < 0 { "−" } else { "" }, mib(mg.unsigned_abs())); if mg < 0 { c("31", &t) } else { dim(&t) } }
            _ => String::new(),
        };
        let missing = if d["missing"] == true { c("31", " NOT MOUNTED") } else { String::new() };
        o.push(format!("{:<9}{}  {} free of {}{floor}{missing}  {}", "Disk", bar(used, bw), mib(free), mib(total), dim(&clip(&format!("{uses} · {}", d["path"].as_str().unwrap_or("")), 50))));
    }
    // The last hour, when the running node keeps it (every 10 s).
    let hist = &v["history"];
    let sw = width.saturating_sub(24).min(60);
    let mins = hist["cpu_pct"].as_array().map(|a| a.len() as u64 * hist["every_s"].as_u64().unwrap_or(10) / 60).unwrap_or(0);
    for (label, key, top) in [("CPU", "cpu_pct", Some(100.0)), ("Memory", "memory_used_pct", Some(100.0)), ("Net in", "rx_bytes_per_s", None), ("Net out", "tx_bytes_per_s", None)] {
        if let Some(line) = spark(&hist[key], sw, top) { o.push(format!("{:<9}{}  {}", label, c("36", &line), dim(&format!("last {mins} min")))); }
    }
    let n = &h["network"];
    o.push(format!("{:<9}{}", "Network", if n.is_null() { dim("—") } else { format!("↓ {}  ↑ {}", n["rx_bytes_per_s"].as_u64().map(bytes_rate).unwrap_or("—".into()), n["tx_bytes_per_s"].as_u64().map(bytes_rate).unwrap_or("—".into())) }));
    o.push(format!("{:<9}{}", "Node", match (node["cpu_pct"].as_f64(), node["memory_mib"].as_u64()) { (Some(cp), Some(mm)) => format!("{cp:.1}% CPU · {}", mib(mm)), _ => dim("—") }));
    o.push(rule.clone());

    // VMs
    let vms = v["vms"].as_array().cloned().unwrap_or_default();
    let running = vms.iter().filter(|m| m["state"] == "running").count();
    o.push(format!("{}  {}", c("1", &format!("VMs {running} running")), dim(&format!("{} · budget {}", v["runtime"].as_str().unwrap_or(""), mib(m["vm_budget_mib"].as_u64().unwrap_or(0))))));
    if vms.is_empty() { o.push(dim("  none")); }
    for vm in &vms {
        let what = match vm["kind"].as_str().unwrap_or("") { "role" => format!("role {}", vm["serves"].as_str().unwrap_or("")), "job" => format!("job {}", vm["serves"].as_str().unwrap_or("")),
            "warm" => format!("warm {}", vm["serves"].as_str().unwrap_or("")), "media" => format!("media {}", vm["serves"].as_str().unwrap_or("")), "talk" => "Talk mode".into(), "probe" => "exposure check".into(), k => k.into() };
        let mem = match (vm["memory_used_mib"].as_u64(), vm["memory_limit_mib"].as_u64()) { (Some(u), Some(l)) => format!("{} / {}", mib(u), mib(l)), (None, Some(l)) => format!("— / {}", mib(l)), _ => "—".into() };
        let st = vm["state"].as_str().unwrap_or("?");
        o.push(format!("  {} {:<28} {:<9} {:>8}  {:>6}  {}", if st == "running" { c("32", "●") } else { dim("○") }, clip(&what, 28), st,
            vm["uptime_s"].as_u64().map(dur).unwrap_or("—".into()), vm["cpu_pct"].as_f64().map(|p| format!("{p:.0}%")).unwrap_or("—".into()), mem));
    }
    o.push(rule.clone());

    // Work
    let w = &v["work"];
    let count = |k: &str| w[k].as_array().map_or(0, |a| a.len());
    o.push(format!("{}  {}", c("1", &format!("Work {} running · {} waiting", count("running"), count("waiting"))),
        dim(&format!("streams {} · model calls {}", v["streams"].as_u64().map(|n| n.to_string()).unwrap_or("—".into()), v["model_calls"].as_u64().map(|n| n.to_string()).unwrap_or("—".into())))));
    let line = |x: &Value| {
        let st = x["state"].as_str().unwrap_or("");
        let mark = match st { "running" => c("32", "▶"), "waiting" => c("33", "…"), "done" => c("32", "✓"), "failed" | "refused" => c("31", "✕"), _ => dim("■") };
        let t = if st == "running" || st == "waiting" { format!("{} for {}", x["started"].as_str().unwrap_or("").get(11..19).unwrap_or(""), dur(x["seconds"].as_u64().unwrap_or(0))) }
            else { format!("{} took {}", x["ended"].as_str().unwrap_or("").get(11..19).unwrap_or(""), dur(x["seconds"].as_u64().unwrap_or(0))) };
        let rest = format!("{} {}", x["what"].as_str().unwrap_or(""), x["note"].as_str().unwrap_or(""));
        format!("  {mark} {:<7} {:<24} {:<8} {}  {}", x["kind"].as_str().unwrap_or(""), clip(x["id"].as_str().unwrap_or(""), 24), st, dim(&t), dim(&clip(rest.trim(), width.saturating_sub(70))))
    };
    for k in ["running", "waiting"] { for x in w[k].as_array().into_iter().flatten() { o.push(line(x)); } }
    let recent = w["recent"].as_array().cloned().unwrap_or_default();
    if !recent.is_empty() { o.push(dim("  recent")); }
    for x in recent.iter().take(8) { o.push(line(x)); }
    if count("running") + count("waiting") + recent.len() == 0 { o.push(dim(if node["live"] == true { "  nothing yet" } else { "  —" })); }
    o.push(rule.clone());

    // Accounts and ceiling
    let acc: Vec<String> = v["accounts"].as_array().into_iter().flatten().map(|a| {
        let st = a["state"].as_str().unwrap_or("");
        format!("{} {}", a["label"].as_str().unwrap_or(""), c(match st { "ready" => "32", "in-use" => "36", "limited" => "33", _ => "2" }, st))
    }).collect();
    o.push(format!("{:<9}{}", "Accounts", if acc.is_empty() { dim("none") } else { acc.join(" · ") }));
    let ce = &v["ceiling"];
    let sc = &ce["screen"];
    let screen = if sc["watch"] == true && sc["who"] == "nobody" { "closed here" } else if sc["control"] == true { "watch + control" } else if sc["watch"] == true { "watch" } else { "off" };
    let devices = ce["devices"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).filter(|s| !s.is_empty()).unwrap_or("none".into());
    o.push(format!("{:<9}{} · devices {devices} · screen {screen}{}", "Ceiling", clip(ce["jobs"]["text"].as_str().unwrap_or(""), 60), if ce["present"] == true { String::new() } else { dim(" · no ceiling file") }));
    o.push(rule.clone());
    access_lines(&v["access"], width, &c, &mut o);
    o.push(dim(if color { "p pause here · r resume · q quit" } else { "pavilion-node access pause | resume" }));
    o.join("\n")
}

/// Who may use this machine (access.rs `view`): the signed list, the pause here, the last uses.
fn access_lines(a: &Value, width: usize, c: &dyn Fn(&str, &str) -> String, o: &mut Vec<String>) {
    let dim = |s: &str| c("2", s);
    let name = |k: &Value| k["name"].as_str().map(String::from).unwrap_or_else(|| format!("key {}", clip(k["id"].as_str().unwrap_or("?"), 8)));
    let rule = |r: &Value| match r["who"].as_str() {
        Some("me") => "only its owner".to_string(),
        Some("people") => r["people"].as_array().map(|p| p.iter().map(name).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
        Some("role") => format!("{}s and up", r["role"].as_str().unwrap_or("?")),
        _ => "—".into(),
    };
    let l = &a["list"];
    let head = if a.is_null() { dim("—") } else if let Some(d) = a["damaged"].as_str() { c("31", &clip(&format!("list can't be read: {d} · nothing runs"), width.saturating_sub(16))) }
        else if l.is_null() { dim("no signed list yet: Steward turns only from the owner who confirmed it") }
        else { format!("{} · list v{} · signed {}{}", if l["kind"] == "personal" { "Personal" } else { "Team" }, l["version"], l["issued"].as_str().unwrap_or("?").get(..10).unwrap_or("?"),
            if l["paused"] == true { c("33", " · PAUSED by its owner") } else { String::new() }) };
    o.push(format!("{}  {head}", c("1", "Who may use it")));
    if let Some(h) = a["paused_here"].as_object() {
        let since = h.get("since").and_then(Value::as_str).and_then(|s| s.get(11..19)).unwrap_or("?");
        let why = h.get("why").and_then(Value::as_str).map(|w| format!(" · {w}")).unwrap_or_default();
        o.push(format!("  {} {}", c("33", "■ PAUSED here"), dim(&clip(&format!("since {since}{why} · no new Steward turns, agent jobs or host roles"), width.saturating_sub(16)))));
    }
    if l.is_object() {
        let owners = if l["owners"] == "pavilion" { "the pavilion's owners".to_string() } else { l["owners"].as_array().map(|x| x.iter().map(name).collect::<Vec<_>>().join(", ")).unwrap_or_default() };
        o.push(format!("  {:<14}{}", "Owners", clip(&owners, width.saturating_sub(16))));
        o.push(format!("  {:<14}{}", "Stewards", clip(&rule(&l["steward"]), width.saturating_sub(16))));
        o.push(format!("  {:<14}{}{}", "Agent jobs", clip(&rule(&l["agent"]), width.saturating_sub(40)), if l["agent"]["gate_word"] == true { dim(" · and on the pavilion's word") } else { String::new() }));
        o.push(format!("  {:<14}{}", "Orchestrators", if l["orchestrators"] == true { "yes" } else { "no" }));
    }
    let uses = a["uses"].as_array().cloned().unwrap_or_default();
    if !uses.is_empty() { o.push(dim("  used by")); }
    for u in uses.iter().take(5) {
        let ok = u["ok"] == true;
        let who = u["who"].as_str().map(String::from).or_else(|| u["key"].as_str().map(|k| format!("key {}", clip(k, 8)))).unwrap_or_else(|| "unsigned".into());
        o.push(format!("  {} {} {:<7} {}{}", if ok { c("32", "✓") } else { c("31", "✕") }, dim(u["at"].as_str().and_then(|s| s.get(11..19)).unwrap_or("")), u["use"].as_str().unwrap_or(""), clip(&who, 30),
            u["why"].as_str().map(|w| dim(&clip(&format!(" · {w}"), width.saturating_sub(50)))).unwrap_or_default()));
    }
}

/// Whether the node running now may not mind Pause here: it doesn't say it does, or its version is before this program's.
pub fn run_older() -> bool { let h = crate::state::run_holder(); run_older_from(h.is_some(), read_live(h).as_ref()) }
fn run_older_from(held: bool, live: Option<&Value>) -> bool {
    let n = |v: &str| v.split(['-', '+']).next().unwrap_or("").split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    match live { None => held, Some(l) => l["pause_here"] != true || l["version"].as_str().map_or(true, |v| n(v) < n(env!("CARGO_PKG_VERSION"))) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn another_pavilions_boxes_are_known_by_their_tag_and_left_out_of_a_pavilions_own_list() {
        assert_eq!(classify("pav-x1a2b3c4d-role-steward", None), Some(("role", "steward".into())));
        assert_eq!(classify("pav-x1a2b3c4d-job_abc", Some("job_abc")), Some(("job", "job_abc".into())));
        assert_eq!(tag_of("pav-x1a2b3c4d-role-steward"), Some("x1a2b3c4d"));
        assert_eq!(tag_of("pav-wx1a2b3c4d-abc"), Some("x1a2b3c4d"));
        for own in ["pav-role-steward", "pav-wabc", "pav-job_abc", "pav-xylophone-1", "x1a2b3c4d-role"] { assert_eq!(tag_of(own), None, "{own}"); }
        let apple = |n: &str| json!({ "configuration": { "id": n, "labels": { "pavilion.node": n } } });
        let podman = |n: &str| json!({ "Names": [n], "Labels": { "pavilion.node": n } });
        let old = json!({ "Names": ["pav-old"], "Labels": null }); // made before the label: this one's
        let l = without(json!([apple("a"), apple("b"), podman("a"), podman("b"), old.clone()]), &["b".into()]);
        assert_eq!(l, json!([apple("a"), podman("a"), old]));
        assert_eq!(without(json!([apple("b")]), &[]), json!([apple("b")]));
    }
    #[test]
    fn an_older_running_node_is_told_apart() {
        let me = env!("CARGO_PKG_VERSION");
        for (held, live, yes) in [(false, None, false), (true, None, true), (true, Some(json!({ "version": me })), true), (true, Some(json!({ "version": me, "pause_here": true })), false),
            (true, Some(json!({ "version": "0.3.9", "pause_here": true })), true), (true, Some(json!({ "version": "99.0.0", "pause_here": true })), false)] { assert_eq!(run_older_from(held, live.as_ref()), yes, "{live:?}"); }
    }
    #[test]
    fn the_settings_page_reads_what_it_needs_and_nothing_secret() {
        let v = settings();
        for k in ["service", "paused", "updates", "vm_storage", "models", "h264", "cli_tools", "lan_discovery", "version"] { assert!(v.get(k).is_some(), "{k}"); }
        assert!(v["models"]["list"].is_array() && v["models"]["storage"]["path"].is_string());
        let t = v.to_string();
        for secret in ["token", "private", "secret", "password"] { assert!(!t.to_lowercase().contains(secret), "{secret}"); }
    }

    #[test]
    fn the_last_hour_draws_as_one_line_in_the_terminal() {
        let v = json!([0.0, 50.0, null, 100.0]);
        assert_eq!(spark(&v, 4, Some(100.0)).unwrap(), "▁▅ █");
        assert_eq!(spark(&v, 2, Some(100.0)).unwrap(), "▅█", "the highest of each stretch");
        assert!(spark(&json!([1.0]), 10, None).is_none() && spark(&Value::Null, 10, None).is_none());
        assert_eq!(spark(&json!([5.0, 10.0]), 2, None).unwrap(), "▅█", "scaled to the highest when no top");
    }

    #[test]
    fn the_last_hour_keeps_its_length_and_its_order() {
        let mut h = History::default();
        assert!(h.json().is_null(), "nothing sampled yet");
        for i in 0..(HIST_KEEP + 5) {
            let x = i as f64;
            h.push(1_000 + i as u64 * 10_000, [Some(x), Some(50.04), None, Some(f64::NAN), Some(1.0), Some(2.0), Some(0.0), Some(9000.0)]);
        }
        let j = h.json();
        assert_eq!(j["every_s"], 10);
        for n in SERIES { assert_eq!(j[n].as_array().unwrap().len(), HIST_KEEP, "{n}"); }
        assert_eq!(j["cpu_pct"][0], 5.0, "the oldest are dropped first");
        assert_eq!(j["cpu_pct"][HIST_KEEP - 1], (HIST_KEEP + 4) as f64);
        assert_eq!(j["memory_used_pct"][0], 50.0, "one decimal");
        assert!(j["swap_used_mib"][0].is_null() && j["rx_bytes_per_s"][0].is_null(), "unknown and not-a-number are null");
        assert_eq!(j["end"], iso(1_000 + (HIST_KEEP as u64 + 4) * 10_000));
    }

    #[test]
    fn a_sandbox_is_named_for_whose_it_is_and_the_names_stay_few() {
        for i in 0..(BOXES_MAX + 10) { name_box(&format!("pav-role-steward-{i:016x}"), &format!("P{i}'s Steward")); }
        name_box("pav-role-steward-x", &"A".repeat(500));
        let m = BOXES.lock().unwrap().clone().unwrap();
        assert!(m.len() <= BOXES_MAX);
        assert!(m["pav-role-steward-x"].chars().count() <= 80);
    }

    use super::*;

    #[test]
    fn times_are_iso_8601_utc_and_read_back() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_796_037_204_000), "2026-11-30T11:13:24Z");
        assert_eq!(parse_iso("2026-11-30T11:14:39Z"), Some(1_796_037_279_000));
        assert_eq!(parse_iso(&iso(1_709_164_800_000)), Some(1_709_164_800_000), "29 Feb 2024");
        assert_eq!(parse_iso("yesterday"), None);
    }

    #[test]
    fn every_sandbox_the_node_starts_is_named_for_what_it_serves() {
        assert_eq!(classify("pav-role-steward", Some("role-steward")), Some(("role", "steward".into())));
        assert_eq!(classify("pav-role-orch-site", None), Some(("role", "orch-site".into())));
        assert_eq!(classify("pav-media-warm-123-ab12cd34", None), Some(("talk", "Talk mode".into())));
        assert_eq!(classify("pav-media-abc-0", Some("media-mj_abc")), Some(("media", "mj_abc".into())));
        assert_eq!(classify("pav-media-abc-2", None), Some(("media", "abc".into())));
        assert_eq!(classify("pav-probe-42", None), Some(("probe", "exposure check".into())));
        assert_eq!(classify("pav-wabc", Some("warm-job_abc")), Some(("warm", "job_abc".into())));
        assert_eq!(classify("pav-job_abc", Some("job_abc")), Some(("job", "job_abc".into())));
        assert_eq!(classify("hm-probe-1", None), None, "not the node's: not shown");
        assert_eq!(classify("buildkit", Some("x")), None);
    }

    #[test]
    fn apple_container_lists_and_stats_become_vms() {
        let list = json!([
            { "configuration": { "id": "pav-role-steward", "labels": { "pavilion.job": "role-steward" }, "resources": { "cpus": 2, "memoryInBytes": 2147483648u64 } },
              "status": { "state": "running", "startedDate": "2026-11-30T11:14:39Z" } },
            { "configuration": { "id": "pav-job_x", "labels": { "pavilion.job": "job_x" }, "resources": { "cpus": 1, "memoryInBytes": 1073741824u64 } },
              "status": { "state": "stopped", "startedDate": "2026-11-30T10:00:00Z" } },
            { "configuration": { "id": "someone-else", "labels": {} }, "status": { "state": "running" } }
        ]);
        let mut v = parse_apple_list(&list);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].kind.as_str(), v[0].serves.as_str(), v[0].cpus, v[0].memory_limit_mib, v[0].started_ms), ("role", "steward", Some(2), Some(2048), Some(1_796_037_279_000)));
        assert_eq!(v[1].started_ms, None, "a stopped VM has no uptime");
        apply_apple_stats(&mut v, &json!([{ "id": "pav-role-steward", "memoryUsageBytes": 314572800u64, "cpuUsageUsec": 1957 }]));
        assert_eq!((v[0].memory_used_mib, v[0].cpu_usec), (Some(300), Some(1957)));
    }

    #[test]
    fn podman_lists_and_stats_become_vms() {
        let list = json!([{ "Names": ["pav-role-steward"], "Labels": { "pavilion.job": "role-steward" }, "State": "running", "StartedAt": 1_796_037_279u64 },
            { "Names": ["other"], "State": "running" }]);
        let mut v = parse_podman_list(&list);
        assert_eq!(v.len(), 1);
        apply_podman_stats(&mut v, &json!([{ "name": "pav-role-steward", "cpu_percent": "12.50%", "mem_usage": "300MB / 2.147GB" }]));
        assert_eq!((v[0].cpu_pct, v[0].memory_used_mib, v[0].memory_limit_mib, v[0].started_ms), (Some(12.5), Some(286), Some(2048), Some(1_796_037_279_000)));
        assert_eq!(parse_size_mib("1.5GiB"), Some(1536));
        assert_eq!(parse_size_mib("12 apples"), None);
    }

    #[test]
    fn cpu_and_network_counters_parse() {
        assert_eq!(parse_proc_stat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n"), Some((150, 1000)));
        let dev = "Inter-|   Receive |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\nveth1: 9 9 0 0 0 0 0 0 9 9 0 0 0 0 0 0\n";
        assert_eq!(parse_proc_net_dev(dev), Some((1000, 2000)));
        let ns = "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n\
lo0        16384 <Link#1>                          10     0       1000       10     0       1000     0\n\
en0        1500  <Link#11>   aa:bb:cc:dd:ee:ff    100     0     123456       90     0      65432     0\n\
en0        1500  192.168.1     192.168.1.5        100     -     123456       90     -      65432     -\n\
bridge100  1500  <Link#20>   aa:bb:cc:dd:ee:00      5     0        500        5     0        500     0\n";
        assert_eq!(parse_netstat(ns), Some((123456, 65432)), "only en interfaces, their link row once");
    }

    #[test]
    fn the_book_keeps_running_work_and_the_recent_past() {
        let mut b = Book::default();
        b.begin("agent", "job_a", "claude-code", "running", 1_000);
        b.begin("media", "mj_b", "image.generate", "waiting", 2_000);
        b.end("agent", "job_a", "done", "  ok\n", 5_000);
        b.end("cli", "job_c", "refused", &"x".repeat(500), 6_000);
        assert_eq!(b.now.len(), 1);
        assert_eq!(b.recent[0].id, "job_c");
        assert_eq!(b.recent[0].note.chars().count(), NOTE_MAX);
        assert_eq!((b.recent[1].started_ms, b.recent[1].ended_ms, b.recent[1].note.as_str(), b.recent[1].what.as_str()), (1_000, Some(5_000), "ok", "claude-code"));
        for i in 0..100 { b.end("command", &format!("job_{i}"), "done", "", 7_000); }
        assert_eq!(b.recent.len(), RECENT);
        b.end("media", "mj_\x1b]0;owned\x07x", "failed", "bad \x1b[2J\x1b]8;;http://x\x07link\r\n", 8_000);
        assert!(!format!("{:?}", b.recent[0]).contains('\u{1b}') && !b.recent[0].note.contains('\x07'), "no escape reaches the terminal: {:?}", b.recent[0]);
        for i in 0..(NOW_MAX + 50) { b.begin("turn", &format!("turn_{i}"), "", "running", 9_000); }
        assert_eq!(b.now.len(), NOW_MAX);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn what_run_writes_only_its_owner_reads_and_only_while_it_is_fresh_and_ours() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pav-monitor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("live.json");
        begin("agent", "job_roundtrip", "claude-code");
        link_down("connecting: refused");
        let v = live_now(now_ms() - 5_000);
        write_live_to(&f, &v).unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600, "owner-only");
        let me = std::process::id();
        let got = read_live_from(&f, Some(me)).expect("fresh and ours");
        assert!(got["work"]["running"].as_array().unwrap().iter().any(|w| w["id"] == "job_roundtrip" && w["what"] == "claude-code"));
        assert_eq!((got["gate"]["connected"].as_bool(), got["gate"]["error"].as_str()), (Some(false), Some("connecting: refused")));
        let text = got.to_string();
        for secret in ["token", "node.key", "prompt", "output"] { assert!(!text.contains(secret), "{secret} in {text}"); }
        assert!(read_live_from(&f, Some(me + 1)).is_none(), "written by another process than the one holding the lock");
        assert!(read_live_from(&f, None).is_none(), "no node running");
        let mut old = v.clone();
        old["at_ms"] = json!(now_ms() - STALE_MS - 1);
        write_live_to(&f, &old).unwrap();
        assert!(read_live_from(&f, Some(me)).is_none(), "stale");
        end("agent", "job_roundtrip", "done", "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_terminal_view_draws_any_status_even_an_empty_one() {
        let t = render(&json!({}), 80, false);
        assert!(t.contains("Pavilion node") && t.contains("not running"), "{t}");
        let stopped = render(&json!({ "node": { "running": false, "joined": true, "live_note": "the node isn't running: start it with pavilion-node service start" } }), 100, false);
        assert!(stopped.contains("pavilion-node service start"), "{stopped}");
        let paused = render(&json!({ "node": { "running": true, "paused": true } }), 100, false);
        assert!(paused.contains("pavilion-node resume") && paused.contains("paused"), "{paused}");
        assert!(!render(&json!({ "node": { "running": true } }), 100, false).contains("pavilion-node resume"));
        let v = json!({ "at": "2026-11-30T11:00:00Z", "node": { "running": true, "live": true, "name": "studio", "since": "2026-11-30T09:00:00Z" },
            "gate": { "connected": true, "host": "cloudpavilion.net", "since": "2026-11-30T09:00:01Z" }, "guard": { "level": "amber", "why": "swap 80% full" },
            "host": { "cpu": { "used_pct": 12.0, "cores": 10 }, "memory": { "total_mib": 32768, "free_pct": 40, "pressure": "normal", "vm_budget_mib": 22528 },
                "drives": [{ "path": "/Volumes/X", "uses": ["VM storage"], "free_mib": 6000, "total_mib": 230000, "floor_mib": 11500, "margin_mib": -5500 }] },
            "vms": [{ "name": "pav-role-steward", "kind": "role", "serves": "steward", "state": "running", "uptime_s": 3700, "cpu_pct": 3.0, "memory_used_mib": 300, "memory_limit_mib": 2048 }],
            "work": { "running": [{ "kind": "agent", "id": "job_a", "what": "claude-code", "state": "running", "started": "2026-11-30T10:59:00Z", "seconds": 60 }], "waiting": [], "recent": [] },
            "streams": 1, "model_calls": 0, "accounts": [{ "label": "work", "state": "in-use" }], "ceiling": { "present": false } });
        let t = render(&v, 100, false);
        for want in ["Guard amber", "Gate connected", "role steward", "1h 01m", "300 MiB / 2.0 GiB", "margin −5.4 GiB", "job_a", "streams 1", "work in-use"] { assert!(t.contains(want), "{want} missing in\n{t}"); }
        assert!(!t.contains('\x1b'), "no colour codes when not asked");
        let evil = json!({ "node": { "name": "a\x1b]0;x\x07b" }, "guard": { "level": "green", "why": "\x1b[2J" } });
        assert!(!render(&evil, 80, false).contains('\x1b'));
        assert_eq!(render(&evil, 80, true).matches('\x1b').count(), render(&json!({ "node": { "name": "a b" }, "guard": { "level": "green", "why": " " } }), 80, true).matches('\x1b').count(), "only our own colours");
        // Who may use it: the list read out, the pause here, the uses; a name from the list can't carry an escape.
        let a = json!({ "list": { "version": 3, "issued": "2026-12-02T10:00:00Z", "kind": "personal", "owners": [{ "id": "4YQH0RjxMbVmnTFPwvUlD6", "name": "Bruno’s laptop" }],
            "steward": { "who": "people", "people": [{ "id": "H8C3Gy98B6QnrGgfP81ui1", "name": "Ana\x1b[31m" }] }, "agent": { "who": "role", "role": "operator", "gate_word": true }, "orchestrators": false, "paused": false },
            "paused_here": { "since": "2026-12-02T12:01:00Z", "why": "lunch" }, "pinned": [],
            "uses": [{ "at": "2026-12-02T11:59:00Z", "use": "steward", "who": "Ana", "ok": true }, { "at": "2026-12-02T12:02:00Z", "use": "agent", "who": null, "key": "H8C3Gy98B6Qn", "ok": false, "why": "paused at the machine by the person there" }] });
        let t = render(&json!({ "access": a }), 120, false);
        for want in ["Who may use it  Personal · list v3 · signed 2026-12-02", "PAUSED here", "since 12:01:00 · lunch", "Bruno’s laptop", "Stewards      Ana", "operators and up", "pavilion's word", "Orchestrators no", "11:59:00 steward Ana", "key H8C3Gy9…", "paused at the machine"] {
            assert!(t.contains(want), "{want} missing in\n{t}");
        }
        assert!(!t.contains('\x1b'));
        assert!(render(&json!({ "access": { "list": null, "damaged": null, "uses": [] } }), 100, false).contains("no signed list yet"));
        assert!(render(&json!({ "access": { "damaged": "access.json isn't JSON" } }), 100, false).contains("nothing runs"));
    }
}
