//! The media runner (docs/MEDIA.md, step 2): takes media jobs from the pavilion, one at a time (one GPU), and runs them
//! on this machine's own models.
//!
//!   1. Ask: signed `POST /node/media/next` while idle and the guard is below red: when the pavilion says there is work
//!      (`media.wake` on the link) and once a minute besides; every few seconds with a pavilion that doesn't say.
//!   2. Check: the model is in the catalog and available here, the task is one of its tasks, the inputs fit its schema,
//!      its references, its sizes; the boot disk has room and memory has headroom.
//!   3. Inputs: each file the job names is fetched into the job's own folder and re-encoded in a VM (vm.rs); without a
//!      VM, jobs with files are refused.
//!   4. Run: the runner's argv (adapters.rs) in its own process group, in the job folder, with a short environment that
//!      can't download anything; progress goes to `/progress`, whose answer says whether to stop.
//!   5. Outputs: typed from their bytes, a provenance note added, uploaded with a JSON sidecar, then `/done`, sent again until it is
//!      answered (ends.rs).
pub mod adapters;
pub mod catalog;
pub mod ends;
pub mod library;
pub mod provenance;
pub mod quiet;
pub mod resident;
pub mod warm;
pub mod warmvm;
pub mod schema;
pub mod store;
pub mod vm;

use crate::guard::{self, Level};
use crate::signing::signed_headers;
use adapters::{Adapter, Input, Plan};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use vm::Kind;

/// The tasks the Gate knows (gate/src/media.ts TASKS).
#[cfg(test)]
pub const TASKS: &[&str] = &["image.generate", "image.edit", "video.generate", "video.from_image", "music.generate", "audio.generate", "speech", "speech.clone", "speech.transcribe", "upscale"];
const POLL: Duration = Duration::from_secs(3);
const POLL_WARM: Duration = Duration::from_secs(1);
/// Between asks while the pavilion says when there is work: only what it might not have said (a budget raised, a pause
/// ended). Shorter while a voice model is warm, as somebody is talking.
const ASK: Duration = Duration::from_secs(60);
const ASK_WARM: Duration = Duration::from_secs(5);

/* ---------- when to ask (docs/MEDIA.md §4c) ---------- */

/// There may be work: asked for at the next moment this machine can take it.
static WAKE: AtomicBool = AtomicBool::new(true);
static NUDGE: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// The link is up and its pavilion says when there is media work.
static TOLD: AtomicBool = AtomicBool::new(false);
/// `media.wake` from the pavilion (link.rs), or a reason of this machine's own.
pub fn wake() { WAKE.store(true, Ordering::SeqCst); NUDGE.notify_one(); }
/// The link's `ready`: whether this pavilion wakes its machines. Whatever was missed meanwhile is asked for now.
pub fn link_up(ready: &Value) { TOLD.store(ready["media_wake"] == true, Ordering::SeqCst); ends::soon(); wake(); }
pub fn link_down() { TOLD.store(false, Ordering::SeqCst); }
/// The most time between two asks.
fn every(told: bool, warm: bool) -> Duration { match (told, warm) { (false, false) => POLL, (false, true) => POLL_WARM, (true, false) => ASK, (true, true) => ASK_WARM } }
const MAX_OUTPUTS: usize = 16;
/// Tries after the first for one upload: 2, 5, 15, 30 and 60 seconds apart.
const UPLOAD_TRIES: u32 = 5;
const MAX_OUTPUT_BYTES: u64 = 50 * 1024 * 1024;
/// How long a job waits for memory to free up before it fails.
const MEMORY_WAIT: Duration = Duration::from_secs(300);

/// What kind of file a reference role is.
pub fn role_kind(role: &str) -> Option<Kind> {
    match role {
        "subject" | "style" | "mask" | "first_frame" | "last_frame" | "keyframe" => Some(Kind::Image),
        "voice" | "melody" | "source_audio" => Some(Kind::Audio),
        "source_video" => Some(Kind::Video),
        _ => None,
    }
}

/* ---------- shared with the link: the guard's level, the running process ---------- */

static LEVEL: AtomicU8 = AtomicU8::new(0);
static PGID: AtomicI32 = AtomicI32::new(0);
/// The model of the last job (MLX runners exit after each job; the OS keeps its files warm).
static LOADED: Mutex<Option<String>> = Mutex::new(None);
pub fn loaded_model() -> Option<String> { LOADED.lock().unwrap().clone() }
fn level_of(n: u8) -> Level { match n { 0 => Level::Green, 1 => Level::Amber, 2 => Level::Red, _ => Level::Critical } }
/// The link's guard tells the runner its level (it has the swap history).
pub fn set_level(l: Level) {
    *LEVEL_AT.lock().unwrap_or_else(|p| p.into_inner()) = Some(std::time::Instant::now());
    let was = level_of(LEVEL.swap(l as u8, Ordering::Relaxed));
    if was >= Level::Red && l < Level::Red { wake(); } // what was said meanwhile, or to another machine
}
static LEVEL_AT: Mutex<Option<std::time::Instant>> = Mutex::new(None);
/// The worse of the link's level and a fresh sample (the runner keeps going while the link reconnects). Whether danger from
/// swap lasted (guard.rs `Watch`) only the link's guard knows; while it isn't watching, one sample is enough, as ever.
pub(crate) fn level_now() -> (Level, String) {
    let s = guard::sample();
    let watched = LEVEL_AT.lock().unwrap_or_else(|p| p.into_inner()).is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(10));
    let (own, why) = guard::judge(&s, &guard::Limits::defaults(&s), 0.0, !watched);
    let shared = level_of(LEVEL.load(Ordering::Relaxed));
    if shared > own { (shared, "the guard's last reading".into()) } else { (own, why) }
}
/// Stops the running media job's processes (the node is stopping).
/// (Warm re-encoding VMs go with every pavilion VM in the sweep that follows; their folders go here.)
pub fn kill_running() { kill_group_hard(PGID.load(Ordering::Relaxed)); resident::kill_now(); warm::kill_now(); warmvm::clear_leftovers(); }
/// A live session on the local pipeline starts (live_agent.rs, LIVE.md §6 "a reservation"): the models media keeps warm
/// give their memory back, and no media job is asked for until it ends (`run_loop`). A job already running finishes.
pub async fn make_room_for_live() { resident::evict().await; warm::evict_all().await; warmvm::evict_all("a live session holds this machine's models").await; }

/// Whether what the inventory says about media changed since the last call (availability, verification, the loaded
/// model): the link sends the inventory again when it did.
pub fn inventory_changed() -> bool {
    use std::hash::{Hash, Hasher};
    static LAST: Mutex<Option<u64>> = Mutex::new(None);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    catalog::report(&catalog::catalog()).to_string().hash(&mut h);
    loaded_model().hash(&mut h);
    let fp = h.finish();
    let mut last = LAST.lock().unwrap();
    let changed = last.map_or(false, |l| l != fp);
    *last = Some(fp);
    changed
}

fn busy_file() -> PathBuf { crate::state::dir().join("media").join("busy") }
/// Whether a media job is running (in this or another node process on this machine): someone holds the file's lock. A
/// lock ends with its process, so a crash leaves nothing: the old way, a pid in the file, was taken for another program's
/// after a restart, and that machine never updated again (audit of 21 Dec 2026).
pub fn busy() -> bool { busy_at(&busy_file()) }
fn busy_at(f: &Path) -> bool { f.exists() && matches!(crate::state::try_lock(f), Ok(None)) }
struct BusyGuard(#[allow(dead_code)] Option<std::fs::File>);
impl BusyGuard {
    fn take() -> BusyGuard { BusyGuard::at(&busy_file()) }
    fn at(f: &Path) -> BusyGuard {
        let _ = std::fs::create_dir_all(f.parent().unwrap());
        // A look by `busy` may hold it for a moment.
        for _ in 0..50 { match crate::state::try_lock(f) { Ok(None) => std::thread::sleep(Duration::from_millis(10)), l => return BusyGuard(l.ok().flatten()) } }
        BusyGuard(None)
    }
}

/// Error text for the pavilion: no home folder (and so no user name) in it.
fn clean(s: &str) -> String { let h = catalog::home().to_string_lossy().to_string(); let s = if h.len() > 1 { s.replace(&h, "~") } else { s.to_string() }; s.chars().take(480).collect() }

/* ---------- talking to the Gate (signed like every machine request) ---------- */

struct Gate { http: reqwest::Client, base: String, host: String, pav: String, key: ed25519_dalek::SigningKey }

impl Gate {
    fn new() -> anyhow::Result<Gate> {
        let st = crate::state::load()?;
        let url = reqwest::Url::parse(&st.gate)?;
        let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(Gate { http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(120)).build()?,
            base: st.gate.trim_end_matches('/').to_string(), host, pav: st.pavilion, key: crate::state::key()? })
    }
    fn path(&self, p: &str) -> String { format!("/p/{}/node/media{p}", self.pav) }
    async fn send(&self, method: &str, path: &str, ctype: &str, body: Vec<u8>) -> Result<reqwest::Response, String> { Ok(self.send_as(method, path, ctype, body).await?.0) }
    /// The answer, and the nonce this call was signed with (the pavilion's signature on its answer names it, link_sign.rs).
    async fn send_as(&self, method: &str, path: &str, ctype: &str, body: Vec<u8>) -> Result<(reqwest::Response, String), String> {
        let mut rb = self.http.request(method.parse().unwrap(), format!("{}{path}", self.base));
        let headers = signed_headers(&self.key, &self.host, method, path, &body);
        let nonce = crate::link_sign::nonce_of(&headers);
        for (k, v) in headers { rb = rb.header(k, v); }
        if !body.is_empty() { rb = rb.header("content-type", ctype).body(body); }
        Ok((rb.send().await.map_err(|e| format!("the Gate: {e}"))?, nonce))
    }
    /// An answer the pavilion signs when it `matters` (a job given, a job stopped). The second half is why
    /// such an answer wasn't believed, with what it said outside its signature.
    async fn post_signed(&self, p: &str, body: &Value, kind: &str, matters: impl Fn(&Value) -> bool) -> Result<Result<Value, (Value, String)>, String> {
        let (r, nonce) = self.send_as("POST", &self.path(p), "application/json", serde_json::to_vec(body).unwrap()).await?;
        let status = r.status();
        let raw: Value = r.json().await.unwrap_or(json!({}));
        let v = if matters(&raw) || !raw["signed"].is_null() {
            let st = crate::state::load().map_err(|e| e.to_string())?;
            match crate::link_sign::answer(raw.clone(), kind, &st, &nonce) { Ok(v) => v, Err(why) => return Ok(Err((raw, why))) }
        } else { raw };
        if !status.is_success() || v.get("error").is_some() { return Err(v["error"].as_str().unwrap_or(status.as_str()).to_string()); }
        Ok(Ok(v))
    }
    /// How a job ended, and what the pavilion said to it (ends.rs sends it again when it must).
    async fn post_end(&self, job: &str, body: &Value) -> ends::Sent {
        match self.send("POST", &self.path(&format!("/jobs/{job}/done")), "application/json", serde_json::to_vec(body).unwrap()).await {
            Ok(r) => { let status = r.status().as_u16(); let v: Value = r.json().await.unwrap_or(json!({})); ends::answer(status, v["error"].as_str()) }
            Err(e) => ends::Sent::Unreachable(e),
        }
    }
    /// Fetches one input into `dest`, at most `cap` bytes. `sha`: the hash the signed job gives for it. Returns its media type.
    async fn fetch(&self, job: &str, asset: &str, sha: Option<&str>, dest: &Path, cap: u64) -> Result<String, String> {
        use futures_util::StreamExt;
        let r = self.send("GET", &self.path(&format!("/jobs/{job}/inputs/{asset}")), "", vec![]).await?;
        if !r.status().is_success() { return Err(format!("the Gate didn't give {asset}: {}", r.status())); }
        let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_lowercase();
        if r.content_length().map_or(false, |l| l > cap) { return Err(format!("{asset} is over {} MB", cap >> 20)); }
        let mut f = std::fs::File::create(dest).map_err(|e| e.to_string())?;
        let (mut n, mut s, mut h) = (0u64, r.bytes_stream(), <sha2::Sha256 as sha2::Digest>::new());
        while let Some(chunk) = s.next().await {
            let c = chunk.map_err(|e| format!("reading {asset}: {e}"))?;
            n += c.len() as u64;
            if n > cap { return Err(format!("{asset} is over {} MB", cap >> 20)); }
            sha2::Digest::update(&mut h, &c);
            std::io::Write::write_all(&mut f, &c).map_err(|e| e.to_string())?;
        }
        same_file(asset, sha, &sha2::Digest::finalize(h))?;
        Ok(ctype)
    }
    /// Sends one finished file. The work is done by now, so a network that drops or a Gate being updated is waited for
    /// (about two minutes), not a failed job. The same file twice is one file there.
    async fn upload(&self, job: &str, name: &str, ctype: &str, bytes: Vec<u8>, ctl: &Ctl) -> Result<String, String> {
        for n in 0.. {
            let (why, again) = match self.send("PUT", &format!("{}?name={name}", self.path(&format!("/jobs/{job}/outputs"))), ctype, bytes.clone()).await {
                Ok(r) => {
                    let status = r.status();
                    let v: Value = r.json().await.unwrap_or(json!({}));
                    if status.is_success() && v.get("error").is_none() { return Ok(v["asset"].as_str().unwrap_or("").to_string()); }
                    (v["error"].as_str().unwrap_or(status.as_str()).to_string(), status.as_u16() == 429 || status.is_server_error())
                }
                Err(e) => (e, true),
            };
            if !again || n >= UPLOAD_TRIES || ctl.stopped() { return Err(format!("uploading {name}: {why}")); }
            eprintln!("media: {job}: uploading {name}: {why}; trying again");
            tokio::time::sleep(ends::pause(n)).await;
            if ctl.stopped() { return Err(format!("uploading {name}: {why}")); }
        }
        unreachable!()
    }
}

/// The file fetched is the one the job names (its SHA-256 in hex). An older Gate gives none.
fn same_file(asset: &str, want: Option<&str>, got: &[u8]) -> Result<(), String> {
    let got: String = got.iter().map(|b| format!("{b:02x}")).collect();
    match want { Some(w) if !w.eq_ignore_ascii_case(&got) => Err(format!("{asset} isn't the file this job was signed for: refused")), _ => Ok(()) }
}

/* ---------- progress and stopping, shared by the runner and the reporter ---------- */

#[derive(Default)]
pub struct Ctl {
    cancel: AtomicBool,
    /// Why it was stopped, when not by a person (the guard, the drive, the clock).
    why: Mutex<Option<String>>,
    prog: Mutex<(u64, u64, String)>,
    /// Stop the run when the guard reaches critical (always, except in tests).
    guard: bool,
    /// Stopped for a passing reason (the guard): the job goes back to the queue rather than failing.
    requeue: AtomicBool,
    /// The most memory the runner's processes used together (MiB), sampled while it runs.
    peak_mib: std::sync::atomic::AtomicU64,
}
impl Ctl {
    fn guarded() -> Ctl { Ctl { guard: true, ..Default::default() } }
    fn stage(&self, s: &str) { let mut p = self.prog.lock().unwrap(); *p = (0, 0, s.to_string()); }
    fn stop(&self, why: Option<String>) { if let Some(w) = why { self.why.lock().unwrap().get_or_insert(w); } self.cancel.store(true, Ordering::Relaxed); }
    fn stopped(&self) -> bool { self.cancel.load(Ordering::Relaxed) }
    fn give_back(&self, why: String) { self.requeue.store(true, Ordering::Relaxed); self.stop(Some(why)); }
}

pub enum Stop { Canceled, Failed(String), Requeue(String) }
impl Stop {
    fn from(ctl: &Ctl) -> Stop {
        match ctl.why.lock().unwrap().clone() {
            Some(w) if ctl.requeue.load(Ordering::Relaxed) => Stop::Requeue(w),
            Some(w) => Stop::Failed(w),
            None => Stop::Canceled,
        }
    }
}

/// Checks, while a runner works, whether it must stop: the guard at critical (the job goes back to the queue), its
/// time is up, or the drive with its weights went away. True when it must stop now.
fn watch(ctl: &Ctl, p: &Plan, deadline: Instant) -> bool {
    if ctl.stopped() { return true; }
    if ctl.guard { let (lvl, why) = level_now(); if lvl == Level::Critical { ctl.give_back(format!("stopped by the resource guard on its machine ({why})")); } }
    if Instant::now() > deadline { ctl.stop(Some("stopped at its time limit".into())); }
    if p.weights.as_ref().map_or(false, |w| !w.exists()) { ctl.stop(Some("the drive with the model's weights went away".into())); }
    ctl.stopped()
}

/// Reports progress every 2 s (and at once when the stage changes); the answer may say stop.
/// A progress answer that stops the job: cancelled, or no longer open there.
fn stops(v: &Value) -> bool { v["cancel"] == true || v["error"].as_str().is_some_and(closed) }
fn closed(e: &str) -> bool { e.starts_with("the job is") || e == "not your job" }
async fn reporter(gate: Arc<Gate>, job: String, ctl: Arc<Ctl>) {
    let mut last: Option<(u64, u64, String)> = None;
    let mut sent_at = Instant::now().checked_sub(Duration::from_secs(60)).unwrap_or_else(Instant::now);
    loop {
        let p = ctl.prog.lock().unwrap().clone();
        if last.as_ref() != Some(&p) || sent_at.elapsed() > Duration::from_secs(10) {
            let mut body = json!({ "stage": p.2 });
            if p.1 > 0 { body["step"] = json!(p.0); body["total"] = json!(p.1); }
            match gate.post_signed(&format!("/jobs/{job}/progress"), &json!({ "progress": body }), "media.stop", stops).await {
                Ok(Ok(v)) if v["cancel"] == true => { eprintln!("media: {job} cancelled"); ctl.stop(None); }
                Ok(Err((_, why))) => eprintln!("media: {job}: a stop was {why}"),
                Err(e) if closed(&e) => { ctl.stop(Some(format!("the pavilion closed the job ({e})"))); }
                _ => {}
            }
            last = Some(p); sent_at = Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/* ---------- machine checks before a model run ---------- */

/// (available GB, total GB, swap used GB, under pressure now) from vm_stat and sysctl.
#[cfg(target_os = "macos")]
fn memory() -> Option<(f64, f64, f64, bool)> {
    let out = String::from_utf8_lossy(&std::process::Command::new("vm_stat").output().ok()?.stdout).to_string();
    let page = out.lines().next().and_then(|l| l.split("page size of ").nth(1)).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<f64>().ok()).unwrap_or(16384.0);
    let pages = |k: &str| out.lines().find(|l| l.starts_with(k)).and_then(|l| l.split(':').nth(1)).and_then(|v| v.trim().trim_end_matches('.').parse::<f64>().ok()).unwrap_or(0.0);
    let counted = (pages("Pages free") + pages("Pages inactive") + pages("Pages speculative")) * page / (1u64 << 30) as f64;
    let s = guard::sample();
    let total = s.mem_total_mib as f64 / 1024.0;
    // free + inactive + speculative misses file cache macOS gives back at once (measured here: 4.8 GB by vm_stat while the
    // kernel said 61% free), so the kernel's own free level counts too.
    let kernel = total * s.mem_free_pct as f64 / 100.0;
    Some((counted.max(kernel), total, s.swap_used_mib as f64 / 1024.0, s.pressure >= 2))
}
/// The same on Linux, from /proc/meminfo (guard.rs): what the kernel says can be had without swapping.
#[cfg(target_os = "linux")]
fn memory() -> Option<(f64, f64, f64, bool)> {
    let s = guard::sample();
    if s.mem_total_mib == 0 { return None; }
    let total = s.mem_total_mib as f64 / 1024.0;
    Some((total * s.mem_free_pct as f64 / 100.0, total, s.swap_used_mib as f64 / 1024.0, s.pressure >= 2))
}
/// Windows: models run in the WSL distro, whose VM has a limit of its own and grows into Windows' free memory.
#[cfg(windows)]
fn memory() -> Option<(f64, f64, f64, bool)> {
    let mut c = std::process::Command::new("/bin/cat");
    c.arg("/proc/meminfo");
    let o = crate::platform::linux_cmd(c).output().ok().filter(|o| o.status.success())?;
    let s = guard::sample();
    let (avail, total) = wsl_room(&String::from_utf8_lossy(&o.stdout), s.mem_total_mib as f64 * s.mem_free_pct as f64 / 100.0 / 1024.0)?;
    Some((avail, total, s.swap_used_mib as f64 / 1024.0, s.pressure >= 2))
}
/// What a model in the distro can have (GB), and the distro's limit: what its kernel can give, but no more than the cache
/// it can drop plus what Windows still has free for the VM to grow into.
#[cfg(any(windows, test))]
fn wsl_room(meminfo: &str, windows_free_gb: f64) -> Option<(f64, f64)> {
    let gb = |k: &str| meminfo.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<f64>().ok()).map(|kb| kb / (1u64 << 20) as f64);
    let (total, free, avail) = (gb("MemTotal:")?, gb("MemFree:")?, gb("MemAvailable:")?);
    Some((avail.min(windows_free_gb + (avail - free).max(0.0)), total))
}
/// What the system keeps for itself: 4 GB for macOS and its desktop, 2 GB elsewhere (in the WSL distro nothing else runs;
/// a Linux machine is often a server).
const OS_RESERVE_GB: f64 = if cfg!(target_os = "macos") { 4.0 } else { 2.0 };
const OS_NAME: &str = if cfg!(target_os = "macos") { "macOS" } else if cfg!(windows) { "the WSL distro" } else { "Linux" };
/// Room for a model of `need_gb`: headroom after the OS reserve covers it, and three times over when the machine has
/// swapped heavily and is under memory pressure now. (macOS never gives swap back, so swap alone, with the kernel
/// reporting plenty free, would refuse mid-size models until a reboot.)
pub fn headroom_ok(avail_gb: f64, total_gb: f64, swap_gb: f64, pressure: bool, need_gb: f64) -> Result<(), String> {
    let headroom = avail_gb - OS_RESERVE_GB;
    let swap_heavy = swap_gb > total_gb / 8.0 && pressure;
    if headroom < need_gb || (swap_heavy && headroom < need_gb * 3.0) {
        return Err(format!("not enough free memory: {avail_gb:.1} GB of {total_gb:.0} GB is available{}, and this model needs about {need_gb:.1} GB plus {OS_RESERVE_GB:.0} GB for {OS_NAME}",
            if swap_gb >= 0.1 { format!(" and {swap_gb:.1} GB is already swapped to disk") } else { String::new() }));
    }
    Ok(())
}
/// The boot disk needs 8 GB free for macOS to swap while a model is in memory.
pub fn boot_disk_ok(free_mb: u64) -> Result<(), String> {
    if free_mb < store::BOOT_FLOOR_MB {
        let need = (store::BOOT_FLOOR_MB - free_mb) as f64 / 1024.0;
        return Err(format!("the boot disk has {:.1} GB free; running a model needs at least 8 GB free there so macOS can swap while the model is in memory. \
            Free {:.1} GB more on the boot disk. Keeping models on another drive doesn't change this: swap always lives on the boot disk", free_mb as f64 / 1024.0, need.max(0.1)));
    }
    Ok(())
}
fn boot_free_mb() -> u64 { let d = catalog::disk(Path::new("/System/Volumes/Data")); if d.1 > 0 { d.0 } else { catalog::disk(Path::new("/")).0 } }

/// Models held by Ollama give their memory back first (one generation on the machine at a time).
async fn evict_resident() {
    let c = crate::tls::builder().timeout(Duration::from_secs(3)).build().unwrap();
    let Ok(r) = c.get("http://127.0.0.1:11434/api/ps").send().await else { return };
    let Ok(v) = r.json::<Value>().await else { return };
    for m in v["models"].as_array().cloned().unwrap_or_default() {
        if let Some(name) = m["name"].as_str() {
            eprintln!("media: asking Ollama to unload {name}");
            let _ = c.post("http://127.0.0.1:11434/api/generate").json(&json!({ "model": name, "keep_alive": 0 })).send().await;
        }
    }
}

/* ---------- running a plan ---------- */

/// The runner's environment: nothing inherited but the basics, and Hugging Face told never to go online.
fn runner_env(p: &Plan, hub: Option<&Path>) -> Vec<(String, String)> {
    let mut dirs: Vec<String> = p.bins.values().filter_map(|b| b.parent().map(|d| d.to_string_lossy().to_string())).collect();
    dirs.sort(); dirs.dedup();
    dirs.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].iter().map(|s| s.to_string()));
    let tmp = p.work.join("tmp");
    let _ = std::fs::create_dir_all(&tmp);
    let mut env = vec![("PATH".into(), dirs.join(":")), ("HOME".into(), catalog::home().to_string_lossy().to_string()), ("TMPDIR".into(), tmp.to_string_lossy().to_string()),
        ("LANG".into(), "en_US.UTF-8".into()), ("HF_HUB_OFFLINE".into(), "1".into()), ("TRANSFORMERS_OFFLINE".into(), "1".into()), ("HF_DATASETS_OFFLINE".into(), "1".into()),
        ("HF_HUB_DISABLE_TELEMETRY".into(), "1".into()), ("DO_NOT_TRACK".into(), "1".into()), ("PYTHONNOUSERSITE".into(), "1".into()), ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
        ("TQDM_MININTERVAL".into(), "0.5".into())];
    // uv projects (LTX, ACE-Step) run from their own environment and cache, offline.
    if let Some(root) = catalog::storage().chosen { let c = root.join("uv-cache"); if c.is_dir() { env.push(("UV_CACHE_DIR".into(), c.to_string_lossy().to_string())); } }
    env.push(("UV_OFFLINE".into(), "1".into()));
    if let Some(h) = hub {
        env.push(("HF_HUB_CACHE".into(), h.to_string_lossy().to_string()));
        if let Some(home) = h.parent() { env.push(("HF_HOME".into(), home.to_string_lossy().to_string())); }
    }
    env
}

/// Memory a process group uses now (MiB): the sum of its processes' footprints, which counts what MLX keeps on the GPU.
#[cfg(target_os = "macos")]
pub fn group_footprint_mib(pgid: i32) -> u64 {
    if pgid <= 1 { return 0; }
    let mut pids = vec![0i32; 256];
    let n = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr() as *mut libc::c_void, (pids.len() * 4) as libc::c_int) };
    if n <= 0 { return 0; }
    // The buffer starts zeroed; what the call filled in are the non-zero entries (it returns a count, not bytes).
    pids.iter().filter(|p| **p > 0).map(|&pid| {
        let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, &mut ri as *mut _ as *mut libc::rusage_info_t) } == 0;
        if ok { ri.ri_phys_footprint >> 20 } else { 0 }
    }).sum()
}
#[cfg(not(target_os = "macos"))]
pub fn group_footprint_mib(_pgid: i32) -> u64 { 0 }
fn note_peak(ctl: &Ctl, pgid: i32) { ctl.peak_mib.fetch_max(group_footprint_mib(pgid), Ordering::Relaxed); }

// Never with 0 or 1: kill(-0) would hit the node's own group. (On Windows: the runner's group in the WSL distro.)
fn kill_group(pid: i32) { crate::platform::kill_runner(pid, false) }
fn kill_group_hard(pid: i32) { crate::platform::kill_runner(pid, true) }

/// Lines of a child's output, split on newlines and carriage returns (tqdm redraws with \r).
fn lines_of(mut r: impl tokio::io::AsyncRead + Unpin + Send + 'static, tx: tokio::sync::mpsc::UnboundedSender<String>) {
    tokio::spawn(async move {
        let (mut buf, mut cur) = (vec![0u8; 8192], Vec::new());
        loop {
            let n = match r.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => n };
            for &b in &buf[..n] {
                if b == b'\n' || b == b'\r' { if !cur.is_empty() { let _ = tx.send(String::from_utf8_lossy(&cur).to_string()); cur.clear(); } }
                else if cur.len() < 4096 { cur.push(b); }
            }
        }
        if !cur.is_empty() { let _ = tx.send(String::from_utf8_lossy(&cur).to_string()); }
    });
}

/// Runs a plan's steps one after another. Stops when told (cancel, the guard at critical, the model's drive gone, time).
pub async fn run_plan(a: &dyn Adapter, p: &Plan, hub: Option<&Path>, timeout: Duration, ctl: &Ctl) -> Result<Option<Value>, Stop> {
    let deadline = Instant::now() + timeout;
    if let Some(run) = a.custom(p, ctl, deadline) { return run.await; }
    let steps = a.steps(p).map_err(Stop::Failed)?;
    let env = runner_env(p, hub);
    let n = steps.len() as u64;
    let mut last_err = String::new();
    for (i, argv) in steps.iter().enumerate() {
        let argv = &quiet::argv(argv, &p.work, i).map_err(Stop::Failed)?;
        let mut c = std::process::Command::new(&argv[0]);
        c.args(&argv[1..]).current_dir(&p.work).env_clear().envs(env.iter().cloned());
        // Its own process group; on Windows, the same in the WSL distro (platform/mod.rs).
        let (c, run) = crate::platform::runner_cmd(c);
        let mut cmd = tokio::process::Command::from(c);
        cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| Stop::Failed(format!("couldn't start {}: {e}", Path::new(&argv[0]).file_name().unwrap_or_default().to_string_lossy())))?;
        let pid = crate::platform::runner_id(child.id(), run);
        PGID.store(pid, Ordering::Relaxed);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        lines_of(child.stdout.take().unwrap(), tx.clone());
        lines_of(child.stderr.take().unwrap(), tx);
        let mut tail: std::collections::VecDeque<String> = Default::default();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut why_stop: Option<String> = None;
        let status = loop {
            tokio::select! {
                Some(line) = rx.recv() => {
                    if let Some((d, t)) = a.progress(&line, p) { *ctl.prog.lock().unwrap() = (i as u64 * t + d, n * t, if n > 1 { format!("running {}/{}", i + 1, n) } else { "running".into() }); }
                    else if !line.trim().is_empty() { tail.push_back(line); if tail.len() > 20 { tail.pop_front(); } }
                }
                s = child.wait() => break s.ok(),
                _ = tick.tick() => {
                    note_peak(ctl, pid);
                    if why_stop.is_none() {
                        if Instant::now() > deadline { ctl.stop(Some(format!("stopped after the {} s time limit", timeout.as_secs()))); }
                        if watch(ctl, p, deadline) { why_stop = Some(String::new()); kill_group(pid); tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(3)).await; kill_group_hard(pid); }); }
                    }
                }
            }
        };
        PGID.store(0, Ordering::Relaxed);
        kill_group_hard(pid); // anything it left behind in its group
        if why_stop.is_some() { return Err(Stop::from(ctl)); }
        let code = status.and_then(|s| s.code()).unwrap_or(-1);
        let last = tail.iter().rev().find(|l| l.to_lowercase().contains("error")).or(tail.back()).cloned().unwrap_or_default();
        last_err = tail.iter().rev().find(|l| l.to_lowercase().contains("error")).cloned().unwrap_or_default();
        if code != 0 {
            return Err(Stop::Failed(clean(&format!("the runner stopped with code {code}{}", if last.is_empty() { String::new() } else { format!(": {}", last.trim()) }))));
        }
    }
    // Some runners exit 0 after an error: what they said goes with the failure.
    a.finish(p).map_err(|e| Stop::Failed(clean(&if last_err.is_empty() { e } else { format!("{e} ({})", last_err.trim()) })))
}

/* ---------- one job ---------- */

fn explain_missing(e: &catalog::Entry, ram: u64) -> String {
    let id = &e.m.id;
    match e.missing {
        Some("platform") => { let p = catalog::platform(); format!("{id} has no version for this kind of machine ({} {} {})", p.os, p.arch, p.accel) }
        Some("runner") => format!("{id} can't run on this machine: its runner ({}) isn't installed. The owner can add it: pavilion-node models add {id}", e.m.runner),
        Some("weights") => format!("{id} isn't installed on this machine (its weights aren't on disk). The owner can add it: pavilion-node models add {id}"),
        Some("storage") => format!("{id} is on a drive that isn't connected to this machine"),
        Some("memory") => format!("{id} needs a machine with {} GB of memory; this one has {ram} GB", e.m.min_ram_gb),
        Some("unverified") => format!("{id} hasn't been checked on this machine yet. The owner can: pavilion-node models verify {id}"),
        _ => format!("{id} isn't available here"),
    }
}

/// Everything about a job that can be checked before touching a file: model, task, inputs, references, size.
pub fn check_job(e: &catalog::Entry, task: &str, inputs: &Value, ram: u64) -> Result<Option<catalog::WxH>, String> {
    if !e.available() { return Err(explain_missing(e, ram)); }
    if !e.m.tasks.iter().any(|t| t == task) { return Err(format!("{} does {}, not {task}", e.m.id, e.m.tasks.join(", "))); }
    // As the Gate does: the schema is for everything but `references`, which the manifest's own limits check.
    let mut rest = inputs.clone();
    if let Some(o) = rest.as_object_mut() { o.remove("references"); }
    schema::check(&e.m.input_schema, &rest, "inputs")?;
    let refs = inputs["references"].as_array().cloned().unwrap_or_default();
    for (role, lim) in &e.m.references {
        let n = refs.iter().filter(|r| r["role"] == role.as_str()).count();
        if n > lim.max as usize { return Err(format!("{} takes at most {} {role} reference(s); this job has {n}", e.m.id, lim.max)); }
    }
    for r in &refs {
        let role = r["role"].as_str().unwrap_or("");
        if !e.m.references.contains_key(role) { return Err(format!("{} takes no {role} reference", e.m.id)); }
        if !r["asset"].as_str().map_or(false, |a| a.starts_with("ast_") && a.len() == 28 && a[4..].chars().all(|c| c.is_ascii_hexdigit())) { return Err("a reference names an asset (ast_…)".into()); }
    }
    match &e.m.sizes { Some(s) => s.pick(inputs["size"].as_str()).map(Some), None => Ok(None) }
}

/// A member's agent's media work (MACHINES.md §5e, review M-C): it runs a model on this computer's host, so it needs this
/// computer's own consent (`remote: media_on_host: on` in its ceiling) beside its owner's in the console; a job that names
/// a member's work must say it is one; an auto-approval holds only by this machine's own time since it heard of it.
/// Paused at the machine by the person there (access.rs): a member's agent's media job isn't started, also one this
/// machine was already given. It goes back to the queue.
pub fn held_here(job: &Value, here: Option<&crate::access::HerePause>) -> Option<String> {
    (here.is_some() && (job["origin"] == "member-agent" || !job["remote_work"].is_null())).then(|| crate::access::HERE_WORDS.to_string())
}

pub fn member_agent_media_ok(job: &Value, cfg: &crate::ceiling::Remote, now_ms: u64, first_seen: impl Fn(&str) -> Option<u64>) -> Result<(), String> {
    let work = job["remote_work"].as_str();
    let member = job["origin"] == "member-agent";
    if work.is_some() && !member { return Err("a job that names a member's work must say it is one".into()); }
    if !member { return Ok(()); }
    let work = work.filter(|w| crate::remote::work_id_ok(w)).ok_or("a member's agent's media job names its work")?;
    if !cfg.media_on_host { return Err("this computer doesn't allow members' agents' media work on its host (its ceiling: remote: media_on_host: on)".into()); }
    if !job["remote_approval"].is_null() { crate::remote::auto_ok(&job["remote_approval"], true, cfg, now_ms, first_seen(work))?; }
    Ok(())
}

async fn run_job(gate: &Arc<Gate>, job: &Value, ctl: &Arc<Ctl>, dir: &Path) -> Result<(Option<Value>, Vec<String>), Stop> {
    let (id, model, task) = (job["id"].as_str().unwrap_or(""), job["model"].as_str().unwrap_or(""), job["task"].as_str().unwrap_or(""));
    let inputs = job["inputs"].clone();
    // A member's agent's media work its machine approved by itself: only if this computer's own ceiling allows that for
    // media on the host, and its time has passed (MACHINES.md §5e). Never the Gate's word alone.
    member_agent_media_ok(job, &crate::ceiling::load_remote().0, now_ms(), crate::remote::first_seen).map_err(Stop::Failed)?;
    let held = || held_here(job, crate::access::paused_here().as_ref()).map_or(Ok(()), |why| Err(Stop::Requeue(why)));
    held()?;
    let ram = catalog::ram_gb();
    let e = catalog::catalog().into_iter().find(|e| e.m.id == model).ok_or_else(|| Stop::Failed(format!("this machine has no model called {model}")))?;
    let size = check_job(&e, task, &inputs, ram).map_err(Stop::Failed)?;
    let adapter = adapters::get(&e.m.runner).ok_or_else(|| Stop::Failed("no runner".into()))?;

    // A real model: room on the boot disk to swap, memory to load it, nothing else holding the GPU.
    if e.m.runtime != "ffmpeg" {
        // Not the job's fault: it goes back to the queue (at most twice) until the owner frees space.
        boot_disk_ok(boot_free_mb()).map_err(Stop::Requeue)?;
        // One generation at a time: a server kept for another model gives its memory back first.
        if resident::current().await.is_some() && resident::current().await != adapter.resident() { resident::evict().await; }
        // Voice models kept loaded for a conversation stay for each other; any other model unloads them first.
        if adapter.warm().is_none() { warm::evict_all().await; warmvm::evict_all("another model is about to run").await; }
        evict_resident().await;
        // A voice model already loaded holds its memory: counting it as used and asking for as much again would wait
        // for room it doesn't need.
        let held = match adapter.warm() { Some(k) => warm::has(k).await, None => false };
        let since = Instant::now();
        if !held { loop {
            match memory().map(|(a, t, s, p)| headroom_ok(a, t, s, p, e.m.memory_gb)) {
                None | Some(Ok(())) => break,
                Some(Err(why)) if since.elapsed() > MEMORY_WAIT => return Err(Stop::Requeue(why)),
                Some(Err(why)) => { ctl.stage("waiting for memory"); crate::monitor::waiting("media", id, &format!("{task} · {model}"), &why); tokio::time::sleep(Duration::from_secs(5)).await; if ctl.stopped() { return Err(Stop::from(ctl)); } }
            }
        } }
        if since.elapsed() > Duration::from_secs(1) { crate::monitor::begin("media", id, &format!("{task} · {model}")); }
    }

    // Inputs: fetched into this job's folder, re-encoded in a VM; only the re-encoded files go further. A Talk-mode
    // recording uses the VM kept for its person's conversation (warmvm.rs); everything else a throwaway one.
    let refs = inputs["references"].as_array().cloned().unwrap_or_default();
    let talk = warmvm::Key::of_job(&gate.pav, job);
    let mut ready_refs = vec![];
    if !refs.is_empty() {
        ctl.stage("re-encoding inputs");
        vm::ready().await.map_err(|e| Stop::Failed(format!("this machine can't re-encode input files in a VM ({e}), so it takes no jobs with files")))?;
        let (raw, clean_dir) = (dir.join("in"), dir.join("refs"));
        for d in [&raw, &clean_dir] { std::fs::create_dir_all(d).map_err(|e| Stop::Failed(e.to_string()))?; }
        for (i, r) in refs.iter().enumerate() {
            if ctl.stopped() { return Err(Stop::from(ctl)); }
            let (asset, role) = (r["asset"].as_str().unwrap_or(""), r["role"].as_str().unwrap_or(""));
            let ctype = gate.fetch(id, asset, job["files"][asset].as_str(), &raw.join(i.to_string()), vm::MAX_INPUT_BYTES).await.map_err(Stop::Failed)?;
            let want = role_kind(role).ok_or_else(|| Stop::Failed(format!("unknown role {role}")))?;
            if Kind::of_media_type(&ctype) != Some(want) { return Err(Stop::Failed(format!("the {role} reference must be {}; {asset} is {ctype}", match want { Kind::Image => "an image", Kind::Audio => "audio", Kind::Video => "a video" }))); }
            let (path, seconds) = match &talk {
                Some(k) if want == Kind::Audio && role == "source_audio" => warmvm::reencode(k, id, &raw, &clean_dir, i, ctl).await?,
                _ => vm::reencode(id, &raw, &clean_dir, i, want, role == "mask").await.map_err(Stop::Failed)?,
            };
            ready_refs.push(Input { role: role.into(), path, seconds, transcript: r["transcript"].as_str().map(|t| t.chars().take(4000).collect()) });
        }
        let _ = std::fs::remove_dir_all(&raw); // the raw files are never read on the host
    }

    let out = dir.join("out");
    std::fs::create_dir_all(&out).map_err(|e| Stop::Failed(e.to_string()))?;
    let mut plan = plan_for(&e, task, inputs.clone(), ready_refs, dir, &out, size);
    adapter.prepare(&mut plan).map_err(Stop::Failed)?;
    let left = job["expires_at"].as_u64().map(|x| x.saturating_sub(now_ms()) / 1000).unwrap_or(u64::MAX);
    let timeout = Duration::from_secs(adapter.timeout_s(&plan, e.m.timeout_s).min(left).max(10));
    held()?; // paused while it waited for memory or its files
    ctl.stage(if e.m.runtime == "ffmpeg" { "running" } else { "loading the model" });
    let result = run_plan(adapter, &plan, e.hub.as_deref(), timeout, ctl).await?;

    // Outputs: typed by their bytes, noted, uploaded with a sidecar.
    ctl.stage("uploading");
    let mut files = adapters::files(&out);
    files.sort();
    if files.is_empty() { return Err(Stop::Failed("the runner made no files".into())); }
    if files.len() > MAX_OUTPUTS { return Err(Stop::Failed(format!("the runner made {} files; at most {MAX_OUTPUTS}", files.len()))); }
    let at = provenance::now_iso();
    let note = provenance::note(model, id, &gate.pav, &at);
    let mut assets = vec![];
    for f in files {
        if ctl.stopped() { return Err(Stop::from(ctl)); }
        if std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0) > MAX_OUTPUT_BYTES { return Err(Stop::Failed("an output is over 50 MB".into())); }
        let bytes = std::fs::read(&f).map_err(|e| Stop::Failed(e.to_string()))?;
        let Some((ext, ctype)) = provenance::sniff(&bytes) else { return Err(Stop::Failed("the runner made a file of an unknown type".into())) };
        let stem: String = f.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(60).collect();
        let stem = if stem.is_empty() { "output".to_string() } else { stem };
        let bytes = if ext == "json" {
            // Our own JSON (a transcript) carries the note as a field.
            let mut v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
            if let Some(o) = v.as_object_mut() { o.insert("provenance".into(), note.clone()); }
            serde_json::to_vec_pretty(&v).unwrap()
        } else { provenance::embed(bytes, ext, &note) };
        assets.push(gate.upload(id, &format!("{stem}.{ext}"), ctype, bytes, ctl).await.map_err(|e| if ctl.stopped() { Stop::from(ctl) } else { Stop::Failed(e) })?);
        let kind = ctype.split('/').next().unwrap_or("file");
        let side = provenance::sidecar(kind, model, task, &inputs, &at, &gate.pav, id, ctype);
        gate.upload(id, &format!("{stem}.{ext}.provenance.json"), "application/json", serde_json::to_vec_pretty(&side).unwrap(), ctl).await.map_err(|e| if ctl.stopped() { Stop::from(ctl) } else { Stop::Failed(e) })?;
    }
    Ok((result, assets))
}

/// A plan for an entry of the catalog: its programs, weights and the repos it loads.
fn plan_for(e: &catalog::Entry, task: &str, inputs: Value, refs: Vec<Input>, work: &Path, out: &Path, size: Option<catalog::WxH>) -> Plan {
    let w = e.m.weights.as_ref();
    Plan { task: task.into(), inputs, refs, work: work.to_path_buf(), out: out.to_path_buf(), bins: e.bins.clone(), weights: e.weights.clone(),
        repo: w.map(|w| w.hf.clone()), also: w.map(|w| w.also.clone()).unwrap_or_default(), weights_file: w.and_then(|w| w.file.as_ref()).and_then(|f| e.weights.as_ref().map(|s| s.join(f))),
        base_model: w.and_then(|w| w.base_model.clone()), size, chunks: vec![] }
}

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }

fn job_dir(id: &str) -> PathBuf { crate::platform::media_dir().join("jobs").join(id) }

fn job_id(id: &str) -> bool { id.starts_with("mj_") && id.len() <= 27 && id[3..].chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) }

/// Runs one job to its end and reports it. True when another may be asked for at once (not when this one was given back).
async fn handle(gate: Arc<Gate>, job: Value) -> bool {
    let id = job["id"].as_str().unwrap_or("").to_string();
    if !job_id(&id) { eprintln!("media: a job with a bad id; ignored"); return false; }
    ends::started(&id);
    eprintln!("media: {id} · {} · {}", job["task"].as_str().unwrap_or(""), job["model"].as_str().unwrap_or(""));
    let _busy = BusyGuard::take();
    crate::monitor::begin("media", &id, &format!("{} · {}", job["task"].as_str().unwrap_or(""), job["model"].as_str().unwrap_or("")));
    let dir = job_dir(&id);
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) { ends::ended(&id, json!({ "ok": false, "error": format!("making the job folder: {e}") })); ends::deliver(&gate).await; return false; }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)); }
    let ctl = Arc::new(Ctl::guarded());
    ctl.stage("preparing");
    let rep = tokio::spawn(reporter(gate.clone(), id.clone(), ctl.clone()));
    let started = Instant::now();
    let r = run_job(&gate, &job, &ctl, &dir).await;
    rep.abort();
    // A stopped Talk-mode job takes its conversation's re-encoding VM with it (the next turn starts one again).
    if ctl.stopped() { if let Some(k) = warmvm::Key::of_job(&gate.pav, &job) { warmvm::evict(&k, "its job was stopped").await; } }
    let peak = ctl.peak_mib.load(Ordering::Relaxed);
    let body = match &r {
        Ok((result, assets)) => {
            let secs = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            eprintln!("media: {id} succeeded in {secs} s, {} file(s), {}", assets.len(), crate::platform::gaps::peak(crate::platform::gaps::HERE, peak));
            let mut res = result.clone().filter(|r| r.is_object()).unwrap_or(json!({}));
            res["seconds"] = json!(secs);
            if peak > 0 { res["peak_memory_mib"] = json!(peak); }
            json!({ "ok": true, "result": res })
        }
        Err(Stop::Canceled) => { eprintln!("media: {id} stopped (cancelled)"); json!({ "canceled": true }) }
        Err(Stop::Failed(e)) => { eprintln!("media: {id} failed: {e}"); json!({ "ok": false, "error": clean(e) }) }
        Err(Stop::Requeue(why)) => { eprintln!("media: {id} given back to the queue: {why}"); json!({ "requeue": true, "why": clean(why) }) }
    };
    let (state, note) = match &r { Ok(_) => ("done", String::new()), Err(Stop::Canceled) => ("stopped", String::new()), Err(Stop::Failed(e)) => ("failed", clean(e)), Err(Stop::Requeue(why)) => ("requeued", clean(why)) };
    crate::monitor::end("media", &id, state, &note);
    ends::ended(&id, body);
    let _ = std::fs::remove_dir_all(&dir); // its files are with the pavilion, or given up
    ends::deliver(&gate).await && !matches!(r, Err(Stop::Requeue(_)))
}

/// Takes media jobs while the node runs, one at a time.
pub async fn run_loop() {
    // Job folders left by a node that stopped mid-job.
    let _ = std::fs::remove_dir_all(crate::platform::media_dir().join("jobs"));
    warmvm::clear_leftovers();
    ends::recover();
    let mut asked: Option<Instant> = None;
    let mut quiet_until = Instant::now();
    let mut refused: Option<String> = None; // why the ceiling refuses media jobs, said once each time it changes
    loop {
        // This look around is the machine's own; what it asks the pavilion is further down. While a voice model is loaded
        // (a conversation in Talk mode) it is every second, so a turn's next job starts sooner.
        let pause = if warm::any().await { POLL_WARM } else { POLL };
        tokio::select! { _ = tokio::time::sleep(pause) => {}, _ = NUDGE.notified() => {} }
        resident::reap_idle(catalog::ram_gb()).await;
        warm::reap_idle().await;
        warmvm::reap_idle().await;
        // An end the pavilion doesn't have yet comes before any new work, also while memory is short (ends.rs).
        if ends::waiting() { match Gate::new() { Ok(g) if ends::deliver(&g).await => {} _ => continue } }
        let red = level_now().0 >= Level::Red;
        // Memory short: voice models and re-encoding VMs kept for a conversation give theirs back (the next turn starts
        // them again).
        if red && warm::any().await { warm::evict_all().await; }
        if red && warmvm::any().await { warmvm::evict_all("the guard is red").await; }
        if red || Instant::now() < quiet_until { continue; }
        // A live session on the local pipeline holds the machine's models (LIVE.md §6): media work waits until it ends.
        if crate::live_agent::pipeline_reserved() || crate::packages::busy() { continue; }
        // The local ceiling's `jobs:` section (ceiling.rs): no asking for media work while it refuses media jobs.
        let why = crate::ceiling::load_jobs().and_then(|j| j.allows_kind("media")).err();
        if why != refused { if let Some(w) = &why { eprintln!("media: not asking for work: {w}"); } else { eprintln!("media: the ceiling allows media jobs again"); } refused = why; }
        if refused.is_some() { continue; }
        let most = every(TOLD.load(Ordering::SeqCst), warm::any().await);
        if !WAKE.load(Ordering::SeqCst) && asked.is_some_and(|t| t.elapsed() < most) { continue; }
        let Ok(gate) = Gate::new() else { continue };
        WAKE.store(false, Ordering::SeqCst); // before the ask: what is said during it counts for the next
        asked = Some(Instant::now());
        let _ = store::ensure_attached();
        let job = match gate.post_signed("/next", &json!({ "loaded_model": loaded_model() }), "media.next", |v| v["job"].is_object()).await {
            Ok(Ok(v)) => v["job"].clone(),
            // Not the pavilion's own job, as far as this machine can tell (link_sign.rs): said on the job, and no more asked
            // for ten minutes, so a Gate put back to an older version doesn't fail its whole queue here.
            Ok(Err((v, why))) => {
                eprintln!("media: a job was {why}");
                if let Some(id) = v["job"]["id"].as_str().filter(|i| job_id(i)) { ends::ended(id, json!({ "ok": false, "error": why })); ends::deliver(&gate).await; }
                quiet_until = Instant::now() + Duration::from_secs(600);
                continue;
            }
            Err(e) => { eprintln!("media: asking for work: {e}"); quiet_until = Instant::now() + Duration::from_secs(30); WAKE.store(true, Ordering::SeqCst); continue; }
        };
        if !job.is_object() { continue; }
        *LOADED.lock().unwrap() = job["model"].as_str().map(String::from);
        // Straight to the next one; a job given back is left a moment, so this machine doesn't take it again at once.
        if handle(Arc::new(gate), job).await { wake(); } else { WAKE.store(true, Ordering::SeqCst); }
    }
}

/* ---------- `pavilion-node models verify <id>` ---------- */

/// A tiny real generation on this machine; when it works, the model is marked verified (and so available to jobs).
pub async fn verify(id: &str) -> anyhow::Result<()> {
    let _ = store::ensure_attached();
    let st = catalog::storage();
    let ram = catalog::ram_gb();
    let m = catalog::manifests().into_iter().find(|m| m.id == id).ok_or_else(|| anyhow::anyhow!("no model {id} in the catalog"))?;
    let e = catalog::entry(m, &st, ram, false);
    if !e.available() { anyhow::bail!("{}", explain_missing(&e, ram)); }
    let a = adapters::get(&e.m.runner).unwrap();
    if e.m.runtime != "ffmpeg" {
        boot_disk_ok(boot_free_mb()).map_err(|e| anyhow::anyhow!(e))?;
        if let Some((av, t, s, p)) = memory() { headroom_ok(av, t, s, p, e.m.memory_gb).map_err(|e| anyhow::anyhow!(e))?; }
        evict_resident().await;
    }
    let dir = crate::platform::media_dir().join(format!("verify-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("out"))?;
    let _busy = BusyGuard::take();
    let task = e.m.tasks[0].clone();
    let phrase = "Hello from the pavilion.";
    let mut inputs = match task.as_str() {
        "image.generate" | "image.edit" => json!({ "prompt": "a red apple on a wooden table", "size": "256x256", "seed": 1 }),
        "speech" | "audio.generate" => json!({ "prompt": phrase, "duration_s": 1 }),
        "music.generate" => json!({ "prompt": "calm solo piano, slow", "duration_s": 10, "seed": 1 }),
        "video.generate" | "video.from_image" => json!({ "prompt": "waves rolling onto a beach at sunset", "duration_s": 1, "seed": 1 }),
        "speech.clone" => json!({ "prompt": "This is a short test of a cloned voice." }),
        _ => json!({}),
    };
    if task.starts_with("image") && e.m.sizes.as_ref().map_or(false, |s| s.min_side > 256) { inputs["size"] = json!(null); }
    let mut refs = vec![];
    let mut expect_words = false;
    // Only tasks that need a recording get one: a transcription its source, a clone its voice.
    let audio_role = match task.as_str() { "speech.transcribe" => Some("source_audio"), "speech.clone" => Some("voice"), _ => None };
    if let Some(role) = audio_role {
        // A recording: the phrase spoken by Kokoro when it's here, else a tone. Whisper should hear the phrase back.
        let src = dir.join("refs");
        std::fs::create_dir_all(&src)?;
        let speech = catalog::entry(catalog::manifests().into_iter().find(|m| m.id == "kokoro-82m").unwrap(), &st, ram, false);
        let raw = dir.join("speech-raw");
        std::fs::create_dir_all(&raw)?;
        let made = if speech.available() {
            let p = plan_for(&speech, "speech", json!({ "prompt": phrase }), vec![], &dir, &raw, None);
            run_plan(adapters::get(&speech.m.runner).unwrap(), &p, speech.hub.as_deref(), Duration::from_secs(300), &Ctl::guarded()).await.is_ok()
        } else { false };
        if role == "voice" && !made { anyhow::bail!("checking a voice clone needs Kokoro on this machine (for the sample voice)"); }
        let ff = catalog::program("ffmpeg").ok_or_else(|| anyhow::anyhow!("ffmpeg isn't installed"))?;
        let mut cmd = std::process::Command::new(ff);
        cmd.args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"]);
        if made { cmd.arg("-i").arg(raw.join("speech.wav")); expect_words = role == "source_audio"; } else { cmd.args(["-f", "lavfi", "-i", "sine=frequency=440:duration=2"]); }
        cmd.args(["-ar", "24000", "-ac", "1", "-c:a", "pcm_s16le"]).arg(src.join("0.wav"));
        if !crate::platform::linux_cmd(cmd).status()?.success() { anyhow::bail!("couldn't make the test recording"); }
        refs.push(Input { role: role.into(), path: src.join("0.wav"), transcript: (role == "voice").then(|| phrase.to_string()), seconds: vm::check_wav(&src.join("0.wav"), 60.0).ok().map(|w| w.seconds) });
        inputs["references"] = json!([{ "asset": "ast_000000000000000000000000", "role": role }]);
    }
    if e.m.references.contains_key("subject") && task == "upscale" {
        // Something to upscale: a 256x256 test pattern.
        let src = dir.join("refs");
        std::fs::create_dir_all(&src)?;
        let ff = catalog::program("ffmpeg").ok_or_else(|| anyhow::anyhow!("ffmpeg isn't installed"))?;
        let mut cmd = std::process::Command::new(ff);
        cmd.args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y", "-f", "lavfi", "-i", "testsrc2=size=256x256", "-frames:v", "1"]).arg(src.join("0.png"));
        if !crate::platform::linux_cmd(cmd).status()?.success() { anyhow::bail!("couldn't make the test image"); }
        refs.push(Input { role: "subject".into(), path: src.join("0.png"), transcript: None, seconds: None });
        inputs["params"] = json!({ "shortest_side": 512 });
    }
    let size = e.m.sizes.as_ref().map(|s| s.pick(inputs["size"].as_str())).transpose().map_err(|e| anyhow::anyhow!(e))?;
    let mut p = plan_for(&e, &task, inputs, refs, &dir, &dir.join("out"), size);
    a.prepare(&mut p).map_err(|e| anyhow::anyhow!(e))?;
    eprintln!("verifying {id}: {task}…");
    let t0 = Instant::now();
    let ctl = Ctl::guarded();
    let r = run_plan(a, &p, e.hub.as_deref(), Duration::from_secs(a.timeout_s(&p, e.m.timeout_s).min(1200)), &ctl).await;
    let secs = t0.elapsed().as_secs_f64();
    if a.resident().is_some() { resident::evict().await; }
    warm::evict_all().await;
    let result = match r { Ok(r) => r, Err(Stop::Canceled) => anyhow::bail!("stopped"), Err(Stop::Failed(e)) | Err(Stop::Requeue(e)) => anyhow::bail!("{id} didn't work here: {e}") };
    let files = adapters::files(&p.out);
    if files.is_empty() { anyhow::bail!("{id} made nothing"); }
    for f in &files { if provenance::sniff(&std::fs::read(f)?).is_none() { anyhow::bail!("{id} made a file of an unknown type"); } }
    if expect_words {
        let text = result.as_ref().and_then(|r| r["text"].as_str()).unwrap_or("").to_lowercase();
        if !text.contains("hello") { anyhow::bail!("{id} transcribed the test phrase as {text:?}"); }
    }
    if e.m.runtime != "ffmpeg" {
        let marker = catalog::verified_marker(id);
        std::fs::create_dir_all(marker.parent().unwrap())?;
        let rev = e.weights.as_ref().and_then(|s| s.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "none".into());
        std::fs::write(&marker, serde_json::to_vec_pretty(&json!({ "revision": rev, "at": provenance::now_iso(), "seconds": (secs * 10.0).round() / 10.0, "task": task }))?)?;
    }
    println!("{id} works on this machine: {} file(s) in {secs:.1} s, {}{}", files.len(), crate::platform::gaps::peak(crate::platform::gaps::HERE, ctl.peak_mib.load(Ordering::Relaxed)), result.and_then(|r| r["text"].as_str().map(|t| format!(" · heard: {t}"))).unwrap_or_default());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crash_never_leaves_this_computer_busy_for_ever() {
        let f = std::env::temp_dir().join(format!("pav-busy-{}/busy", rand::random::<u32>()));
        assert!(!busy_at(&f));
        let b = BusyGuard::at(&f);
        assert!(busy_at(&f));
        drop(b);
        // What a crash left, with a number that is in use again (this process's own): nobody holds the lock, so not busy.
        std::fs::write(&f, std::process::id().to_string()).unwrap();
        assert!(!busy_at(&f));
        let _ = std::fs::remove_dir_all(f.parent().unwrap());
    }

    #[test]
    fn a_members_agents_media_needs_this_computers_own_consent() {
        use crate::ceiling::Remote;
        let t = 1_800_000_000_000u64;
        let job = |extra: Value| { let mut j = json!({ "id": "mj_1", "task": "speech.transcribe", "model": "whisper" }); if let (Some(o), Some(e)) = (j.as_object_mut(), extra.as_object()) { o.extend(e.clone()); } j };
        let on = Remote { media_on_host: true, ..Remote::default() };
        let never = |_: &str| None;
        // Not a member's agent's: as before.
        assert!(member_agent_media_ok(&job(json!({})), &Remote::default(), t, never).is_ok());
        // Paused at the machine: a member's agent's job waits, however it says it is one; other media isn't the pause's.
        let here = crate::access::HerePause { since_ms: 1, why: String::new() };
        for (j, held) in [(json!({}), false), (json!({ "origin": "member-agent", "remote_work": "wrk_0123456789abcdef" }), true), (json!({ "origin": "member-agent" }), true), (json!({ "remote_work": "wrk_0123456789abcdef" }), true)] {
            assert_eq!((held_here(&job(j.clone()), Some(&here)).is_some(), held_here(&job(j), None)), (held, None));
        }
        // A member's agent's: refused unless this computer's own ceiling allows media on its host.
        let m = json!({ "origin": "member-agent", "remote_work": "wrk_0123456789abcdef" });
        assert!(member_agent_media_ok(&job(m.clone()), &Remote::default(), t, never).unwrap_err().contains("media_on_host: on"));
        assert!(member_agent_media_ok(&job(m.clone()), &on, t, never).is_ok());
        // A work id with no origin (or another): refused.
        assert!(member_agent_media_ok(&job(json!({ "remote_work": "wrk_0123456789abcdef" })), &on, t, never).is_err());
        assert!(member_agent_media_ok(&job(json!({ "origin": "member-agent" })), &on, t, never).is_err());
        // Auto-approved: only by its own ceiling and its own first sight of the request.
        let auto = json!({ "origin": "member-agent", "remote_work": "wrk_0123456789abcdef", "remote_approval": { "auto": true, "asked_at": t - 7_200_000, "kind": "media" } });
        assert!(member_agent_media_ok(&job(auto.clone()), &on, t, |_| Some(t - 7_200_000)).unwrap_err().contains("doesn't let"));
        let unattended = Remote { unattended: true, media_after_s: Some(3600), media_on_host: true, work_after_s: None };
        assert!(member_agent_media_ok(&job(auto.clone()), &unattended, t, |_| Some(t - 7_200_000)).is_ok());
        assert!(member_agent_media_ok(&job(auto.clone()), &unattended, t, |_| Some(t - 60_000)).unwrap_err().contains("too soon"));
        assert!(member_agent_media_ok(&job(auto), &unattended, t, never).unwrap_err().contains("never heard"));
    }
    #[test]
    fn a_model_in_the_wsl_distro_gets_what_both_sides_have() {
        let mi = |total: u64, free: u64, avail: u64| format!("MemTotal: {} kB\nMemFree: {} kB\nMemAvailable: {} kB\n", total << 20, free << 20, avail << 20);
        // Windows has plenty: the distro's own limit decides.
        assert_eq!(wsl_room(&mi(16, 14, 15), 40.0), Some((15.0, 16.0)));
        // Windows is nearly full: the distro thinks it has 15 GB, but it can only grow by 3 and drop 1 of cache.
        assert_eq!(wsl_room(&mi(16, 14, 15), 3.0), Some((4.0, 16.0)));
        assert_eq!(wsl_room("", 3.0), None);
    }
    #[test]
    fn memory_headroom() {
        let os = OS_RESERVE_GB; // 4 on a Mac, 2 elsewhere
        assert!(headroom_ok(os + 8.0, 16.0, 0.0, false, 6.0).is_ok());
        assert!(headroom_ok(os + 5.0, 16.0, 0.0, false, 6.0).unwrap_err().starts_with(&format!("not enough free memory: {:.1} GB of 16 GB", os + 5.0)));
        // Swap left over from earlier, no pressure now: the plain check.
        assert!(headroom_ok(os + 9.0, 16.0, 3.2, false, 3.0).is_ok());
        // Swapped heavily already (over an eighth of RAM): needs three times the headroom.
        assert!(headroom_ok(os + 8.0, 16.0, 3.0, true, 6.0).unwrap_err().contains("3.0 GB is already swapped"));
        assert!(headroom_ok(os + 8.0, 16.0, 3.0, true, 2.0).is_ok());
        assert!(boot_disk_ok(13 * 1024).is_ok());
        let e = boot_disk_ok(7_680).unwrap_err();
        assert!(e.contains("7.5 GB free") && e.contains("Free 0.5 GB more") && e.contains("swap always lives on the boot disk"), "{e}");
    }

    fn entry(id: &str) -> catalog::Entry {
        let m = catalog::manifests().into_iter().find(|m| m.id == id).unwrap();
        catalog::Entry { m, missing: None, bins: Default::default(), weights: None, hub: None }
    }

    #[test]
    fn jobs_are_checked_against_the_manifest() {
        let e = entry("test-pattern");
        assert_eq!(check_job(&e, "image.generate", &json!({ "prompt": "x", "size": "256x256" }), 16).unwrap(), Some(catalog::WxH { width: 256, height: 256 }));
        assert!(check_job(&e, "speech", &json!({}), 16).unwrap_err().contains("not speech"));
        assert!(check_job(&e, "image.generate", &json!({ "size": "1000x1000" }), 16).unwrap_err().contains("nearest is 1008x1008"));
        assert!(check_job(&e, "image.generate", &json!({ "fps": 3 }), 16).unwrap_err().contains("doesn't take it"));
        let two = json!({ "references": [{ "asset": "ast_aaaaaaaaaaaaaaaaaaaaaaaa", "role": "subject" }, { "asset": "ast_bbbbbbbbbbbbbbbbbbbbbbbb", "role": "subject" }] });
        assert!(check_job(&e, "image.edit", &two, 16).unwrap_err().contains("at most 1 subject"));
        let style = json!({ "references": [{ "asset": "ast_aaaaaaaaaaaaaaaaaaaaaaaa", "role": "style" }] });
        assert!(check_job(&e, "image.edit", &style, 16).unwrap_err().contains("no style reference"));
        let mut gone = entry("flux2-klein-4b");
        gone.missing = Some("weights");
        assert!(check_job(&gone, "image.generate", &json!({ "prompt": "x" }), 16).unwrap_err().contains("pavilion-node models add flux2-klein-4b"));
        gone.missing = Some("unverified");
        assert!(check_job(&gone, "image.generate", &json!({ "prompt": "x" }), 16).unwrap_err().contains("models verify"));
        let k = entry("flux2-klein-4b");
        assert!(check_job(&k, "image.generate", &json!({}), 16).unwrap_err().contains("prompt: required"));
        assert!(check_job(&k, "image.generate", &json!({ "prompt": "x", "negative_prompt": "y" }), 16).unwrap_err().contains("doesn't take it"));
    }

    #[test]
    fn roles_have_kinds() {
        assert_eq!(role_kind("subject"), Some(Kind::Image));
        assert_eq!(role_kind("source_audio"), Some(Kind::Audio));
        assert_eq!(role_kind("source_video"), Some(Kind::Video));
        assert_eq!(role_kind("../x"), None);
    }

    #[test]
    fn errors_carry_no_home_folder() {
        let h = catalog::home().to_string_lossy().to_string();
        assert!(!clean(&format!("{h}/Library/x failed")).contains(&h));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_process_groups_memory_is_measured() {
        use std::os::unix::process::CommandExt;
        // A child that holds 64 MiB in its own group.
        let mut c = std::process::Command::new("/usr/bin/python3").args(["-c", "b = bytearray(64 << 20); import time; time.sleep(30)"]).process_group(0).spawn().unwrap();
        // python3 can take seconds to start on a busy machine (a CI runner): look again until it holds the memory.
        let mut mib = 0;
        for _ in 0..40 { std::thread::sleep(Duration::from_millis(250)); mib = group_footprint_mib(c.id() as i32); if mib >= 60 { break; } }
        let _ = c.kill(); let _ = c.wait();
        assert!(mib >= 60, "{mib} MiB");
    }

    #[tokio::test]
    async fn a_runner_is_stopped_with_its_whole_process_group() {
        // A "runner" that starts a child and sleeps: cancelling must stop both.
        struct Sleeper;
        impl Adapter for Sleeper {
            fn programs(&self) -> &'static [&'static str] { &[] }
            fn steps(&self, p: &Plan) -> Result<Vec<Vec<String>>, String> {
                Ok(vec![vec!["/bin/sh".into(), "-c".into(), format!("sleep 30 & echo $! > {}/child; echo ' 50%|##   | 1/2 [00:01<00:01]'; wait", p.work.display())]])
            }
        }
        let work = std::env::temp_dir().join(format!("pavilion-run-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&work).unwrap();
        let p = Plan { task: "t".into(), inputs: json!({}), refs: vec![], work: work.clone(), out: work.clone(), bins: Default::default(),
            weights: None, repo: None, also: vec![], weights_file: None, base_model: None, size: None, chunks: vec![] };
        let ctl = Arc::new(Ctl::default());
        let c2 = ctl.clone();
        tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(800)).await; c2.stop(None); });
        let t0 = Instant::now();
        let r = run_plan(&Sleeper, &p, None, Duration::from_secs(20), &ctl).await;
        assert!(matches!(r, Err(Stop::Canceled)));
        assert!(t0.elapsed() < Duration::from_secs(5));
        assert_eq!(ctl.prog.lock().unwrap().0, 1, "progress was read");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let child: i32 = std::fs::read_to_string(work.join("child")).unwrap().trim().parse().unwrap();
        assert_ne!(unsafe { libc::kill(child, 0) }, 0, "the runner's child is gone too");
        // And the time limit stops it the same way, as a failure.
        let ctl = Ctl::default();
        match run_plan(&Sleeper, &p, None, Duration::from_millis(600), &ctl).await { Err(Stop::Failed(e)) => assert!(e.contains("time limit"), "{e}"), _ => panic!("expected a failure") }
    }

    #[test]
    fn how_often_it_asks() {
        assert_eq!(every(false, false), POLL); // a pavilion that doesn't say when there is work: as before
        assert_eq!(every(false, true), POLL_WARM);
        assert_eq!(every(true, false), Duration::from_secs(60));
        assert_eq!(every(true, true), Duration::from_secs(5));
    }
    #[test]
    fn the_link_says_whether_the_pavilion_wakes_this_machine() {
        link_down();
        WAKE.store(false, Ordering::SeqCst);
        link_up(&json!({ "t": "ready", "media_wake": true }));
        assert!(TOLD.load(Ordering::SeqCst) && WAKE.load(Ordering::SeqCst), "what was missed while it was down is asked for");
        link_up(&json!({ "t": "ready" }));
        assert!(!TOLD.load(Ordering::SeqCst), "an older pavilion says nothing: it is asked every few seconds");
        link_up(&json!({ "t": "ready", "media_wake": true }));
        link_down();
        assert!(!TOLD.load(Ordering::SeqCst));
        WAKE.store(false, Ordering::SeqCst);
        wake();
        assert!(WAKE.load(Ordering::SeqCst));
    }

    /// A Gate that gives the answers it is told to, one for each call, and counts them.
    async fn fake_gate(answers: Vec<(u16, &'static str)>) -> (Gate, Arc<std::sync::atomic::AtomicU32>) {
        use tokio::io::AsyncWriteExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap().to_string();
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let n = calls.clone();
        tokio::spawn(async move {
            for (status, body) in answers {
                let Ok((mut s, _)) = l.accept().await else { return };
                let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                // The whole request: its head, then as many bytes as it says.
                loop {
                    let k = s.read(&mut buf).await.unwrap_or(0);
                    if k == 0 { break; }
                    got.extend_from_slice(&buf[..k]);
                    if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..i]).to_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                        if got.len() >= i + 4 + len { break; }
                    }
                }
                n.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        (Gate { http: crate::tls::builder().build().unwrap(), base: format!("http://{at}"), host: at, pav: "acme".into(), key: ed25519_dalek::SigningKey::from_bytes(&[7; 32]) }, calls)
    }
    #[tokio::test]
    async fn an_upload_waits_for_a_gate_being_updated() {
        let (g, calls) = fake_gate(vec![(503, "{}"), (200, r#"{"ok":true,"asset":"ast_1"}"#)]).await;
        assert_eq!(g.upload("mj_aaaaaaaaaaaa", "a.png", "image/png", vec![1, 2, 3], &Ctl::default()).await, Ok("ast_1".into()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
    #[tokio::test]
    async fn an_upload_the_pavilion_refuses_is_not_sent_again() {
        let (g, calls) = fake_gate(vec![(403, r#"{"error":"not an open job of this machine"}"#), (200, "{}")]).await;
        let e = g.upload("mj_aaaaaaaaaaaa", "a.png", "image/png", vec![1], &Ctl::default()).await.unwrap_err();
        assert!(e.contains("not an open job"), "{e}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // One stopped meanwhile isn't waited for either.
        let (g, calls) = fake_gate(vec![(503, "{}"), (200, "{}")]).await;
        let ctl = Ctl::default();
        ctl.stop(None);
        assert!(g.upload("mj_aaaaaaaaaaaa", "a.png", "image/png", vec![1], &ctl).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn an_end_is_taken_refused_for_now_or_final() {
        let (g, _) = fake_gate(vec![(200, r#"{"ok":true,"status":"succeeded"}"#), (503, "{}"), (400, r#"{"error":"not your job"}"#)]).await;
        let b = json!({ "ok": true });
        assert_eq!(g.post_end("mj_aaaaaaaaaaaa", &b).await, ends::Sent::Taken);
        assert!(matches!(g.post_end("mj_aaaaaaaaaaaa", &b).await, ends::Sent::Refused(_)));
        assert_eq!(g.post_end("mj_aaaaaaaaaaaa", &b).await, ends::Sent::Never("not your job".into()));
        drop(g);
        let dead = Gate { http: crate::tls::builder().build().unwrap(), base: "http://127.0.0.1:9".into(), host: "127.0.0.1:9".into(), pav: "acme".into(), key: ed25519_dalek::SigningKey::from_bytes(&[7; 32]) };
        assert!(matches!(dead.post_end("mj_aaaaaaaaaaaa", &b).await, ends::Sent::Unreachable(_)));
    }
}
