//! One re-encoding VM kept warm per conversation (Talk mode; docs/STREAMS.md §4f item 7, the owner 30 Nov 2026: "yes,
//! for one person's own recordings only"). With Whisper kept loaded (warm.rs), starting a fresh VM for each recording
//! (vm.rs) was the slow part of a spoken turn: about 2.5 s on an M4, against 0.1 s for ffmpeg in a VM already running.
//!
//! What it trades, and its limits:
//! - Reused only for recordings of the same person in the same conversation of the same pavilion (`Key`), and only when
//!   the Gate marks the job as one (`talk`, a `speech.transcribe` job's `source_audio`). Never across people. Images,
//!   video and every other job keep the throwaway VM.
//! - The same VM as vm.rs: no network, root file system read-only, no capabilities, the same memory, CPUs and time per
//!   recording. Its input folder is read-only to it. Each recording goes in a fresh folder of its own, and both folders
//!   are emptied after it, so one job never sees another's files. What comes out is copied into the job's folder without
//!   following links and checked on the host as before.
//! - Stopped after `IDLE` without a recording (as the voice models), when another model is about to run, when the guard
//!   is red, when a job is stopped, and when the node stops (sandbox::sweep removes it with every pavilion VM, by its
//!   label). Its own ffmpeg ends by itself after `LIFE`, so a VM the node lost track of doesn't stay.
//! - Any trouble with it (it won't start, ffmpeg fails, it's slow, what it wrote is wrong) stops it, and that recording
//!   goes to a throwaway VM, whose answer counts. So does writing anything between recordings.
//! - Apple `container` only (Talk mode's voice models are Mac-only); elsewhere the throwaway VM as before.
use super::vm::{self, Kind};
use super::{Ctl, Stop};
use crate::sandbox::Runtime;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, Instant};

/// How long a VM stays without a recording: as long as the voice models.
pub const IDLE: Duration = super::warm::IDLE;
/// The VM's own process ends by itself after this.
const LIFE: Duration = Duration::from_secs(1800);
/// A VM this old is replaced before its next recording, so a recording never meets the end of its life.
const RENEW_AFTER: Duration = Duration::from_secs(1500);
/// How many conversations keep a VM at once (a few people talking on one machine); the least recently used goes first.
const MAX_WARM: usize = 2;
/// How long a VM may take to start.
const START_WITHIN: Duration = Duration::from_secs(60);

/// Who a warm VM is for. Two recordings share a VM only when all three match.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key { pav: String, person: String, conversation: String }

impl Key {
    /// From a job the Gate marked as Talk mode: `"talk": { "person": "…", "conversation": "…" }` on a `speech.transcribe`
    /// job. Both are opaque to the node (only compared). No mark, no warm VM.
    pub fn of_job(pav: &str, job: &Value) -> Option<Key> {
        if job["task"] != "speech.transcribe" || pav.is_empty() { return None; }
        let ok = |s: &str| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic());
        let (p, c) = (job["talk"]["person"].as_str()?, job["talk"]["conversation"].as_str()?);
        (ok(p) && ok(c)).then(|| Key { pav: pav.into(), person: p.into(), conversation: c.into() })
    }
}

#[derive(Debug)]
pub struct Vm { name: String, dir: PathBuf, started: Instant, last: Instant }

/// The VMs kept, by conversation. A VM is taken out while it works and put back only after a recording that went well.
#[derive(Default)]
pub struct Pool { vms: HashMap<Key, Vm> }

impl Pool {
    /// The VM kept for `key`, if any and not too old; what's too old comes back to be stopped.
    fn take(&mut self, key: &Key, now: Instant) -> (Option<Vm>, Vec<Vm>) {
        match self.vms.remove(key) {
            Some(v) if now.duration_since(v.started) > RENEW_AFTER => (None, vec![v]),
            v => (v, vec![]),
        }
    }
    /// Keeps `vm` for `key`; the least recently used past `MAX_WARM` come back to be stopped.
    fn put(&mut self, key: Key, vm: Vm) -> Vec<Vm> {
        if let Some(old) = self.vms.insert(key, vm) { return vec![old]; } // never happens: taken out while it works
        let mut out = vec![];
        while self.vms.len() > MAX_WARM {
            let k = self.vms.iter().min_by_key(|(_, v)| v.last).map(|(k, _)| k.clone()).unwrap();
            out.extend(self.vms.remove(&k));
        }
        out
    }
    fn idle(&mut self, now: Instant) -> Vec<Vm> {
        let ks: Vec<Key> = self.vms.iter().filter(|(_, v)| now.duration_since(v.last) > IDLE).map(|(k, _)| k.clone()).collect();
        ks.iter().filter_map(|k| self.vms.remove(k)).collect()
    }
    /// VMs that wrote something while no recording ran (a VM at rest writes nothing): they misbehave.
    fn wrote_at_rest(&mut self) -> Vec<Vm> {
        let ks: Vec<Key> = self.vms.iter().filter(|(_, v)| std::fs::read_dir(v.dir.join("out")).map_or(true, |mut d| d.next().is_some())).map(|(k, _)| k.clone()).collect();
        ks.iter().filter_map(|k| self.vms.remove(k)).collect()
    }
    fn drain(&mut self) -> Vec<Vm> { self.vms.drain().map(|(_, v)| v).collect() }
}

type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What runs the VMs (Apple `container`; a stand-in in tests).
pub trait Vms: Send + Sync {
    /// Starts VM `name`: `dir/in` read-only at /in, `dir/out` at /out, and ffmpeg waiting.
    fn start<'a>(&'a self, name: &'a str, dir: &'a Path) -> Fut<'a, Result<(), String>>;
    /// Runs ffmpeg with `args` in VM `name`, within `within`.
    fn exec<'a>(&'a self, name: &'a str, args: Vec<String>, within: Duration) -> Fut<'a, Result<(), String>>;
    fn stop<'a>(&'a self, name: &'a str) -> Fut<'a, ()>;
}

/// ffmpeg's arguments for the process that keeps the VM up: silence into nothing, at real time, ending after `LIFE`.
pub fn keeper_args() -> Vec<String> {
    ["-nostdin", "-hide_banner", "-loglevel", "error", "-re", "-f", "lavfi", "-i", "anullsrc=r=8000:cl=mono", "-t", &LIFE.as_secs().to_string(), "-f", "null", "-"]
        .iter().map(|s| s.to_string()).collect()
}

/// The VM command: vm.rs's own (no network, read-only, no capabilities, the input folder read-only, audio's memory and
/// CPUs), detached, with the keeper instead of a job.
pub fn start_args(name: &str, dir: &Path) -> Vec<String> {
    let mut a = vm::vm_args(&Runtime::Apple, name, "warm", &dir.join("in"), &dir.join("out"), Kind::Audio);
    a.insert(1, "--detach".into());
    a.extend(keeper_args());
    a
}

struct Apple;

fn last_line(b: &[u8]) -> String { String::from_utf8_lossy(b).lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("").chars().take(200).collect() }

impl Vms for Apple {
    fn start<'a>(&'a self, name: &'a str, dir: &'a Path) -> Fut<'a, Result<(), String>> {
        Box::pin(async move {
            let run = tokio::process::Command::new("container").args(start_args(name, dir)).stdin(std::process::Stdio::null()).kill_on_drop(true).output();
            match tokio::time::timeout(START_WITHIN, run).await {
                Ok(Ok(o)) if o.status.success() => Ok(()),
                Ok(Ok(o)) => Err(format!("it didn't start ({})", last_line(&o.stderr))),
                Ok(Err(e)) => Err(format!("it didn't start ({e})")),
                Err(_) => Err(format!("it didn't start within {} s", START_WITHIN.as_secs())),
            }
        })
    }
    fn exec<'a>(&'a self, name: &'a str, args: Vec<String>, within: Duration) -> Fut<'a, Result<(), String>> {
        Box::pin(async move {
            let run = tokio::process::Command::new("container").arg("exec").arg(name).arg("/ffmpeg").args(&args).stdin(std::process::Stdio::null()).kill_on_drop(true).output();
            match tokio::time::timeout(within, run).await {
                Ok(Ok(o)) if o.status.success() => Ok(()),
                Ok(Ok(o)) => Err(format!("ffmpeg failed ({})", last_line(&o.stderr))),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err(format!("it took longer than {} s", within.as_secs())),
            }
        })
    }
    fn stop<'a>(&'a self, name: &'a str) -> Fut<'a, ()> {
        Box::pin(async move {
            // Killed at once (its ffmpeg holds nothing worth a clean stop), then removed.
            let _ = tokio::process::Command::new("container").args(["kill", name]).output().await;
            let _ = tokio::process::Command::new("container").args(["delete", "--force", name]).output().await;
        })
    }
}

/// Where the VMs' folders live: one each, named as the VM.
fn root() -> PathBuf { crate::platform::media_dir().join("warm-vm") }

fn pool() -> &'static tokio::sync::Mutex<Pool> {
    static P: std::sync::OnceLock<tokio::sync::Mutex<Pool>> = std::sync::OnceLock::new();
    P.get_or_init(Default::default)
}

async fn retire(vms: &dyn Vms, v: Vm, why: &str) {
    eprintln!("media: stopping the warm re-encoding VM ({why})");
    vms.stop(&v.name).await;
    let _ = std::fs::remove_dir_all(&v.dir);
}

/// Removes everything in `dir` (links themselves, never what they point to).
fn empty(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if std::fs::symlink_metadata(&p).map_or(false, |m| m.is_dir()) { let _ = std::fs::remove_dir_all(&p); } else { let _ = std::fs::remove_file(&p); }
    }
}

/// Copies what the VM wrote into the job's own folder: a plain file (never through a link, a pipe or a device), at most
/// `max` bytes.
fn take_out(from: &Path, to: &Path, max: u64) -> Result<(), String> {
    use std::io::Read;
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK); }
    let f = o.open(from).map_err(|_| "the re-encoded file is missing".to_string())?;
    let md = f.metadata().map_err(|e| e.to_string())?;
    if !md.is_file() { return Err("the re-encoded file isn't a plain file".into()); }
    if md.len() > max { return Err(format!("the re-encoded file is too big ({} MB)", md.len() >> 20)); }
    let mut b = Vec::with_capacity(md.len() as usize);
    f.take(max + 1).read_to_end(&mut b).map_err(|e| e.to_string())?;
    if b.len() as u64 > max { return Err("the re-encoded file grew while it was read".into()); }
    std::fs::write(to, b).map_err(|e| e.to_string())
}

enum Trouble { Stopped, Failed(String) }

/// Re-encodes the recording `raw` (input `i`) into `clean_dir/i.wav` on the VM kept for `key`, starting one if there's
/// none. On any trouble the VM is stopped and not kept.
async fn on_warm(vms: &dyn Vms, pool: &tokio::sync::Mutex<Pool>, root: &Path, key: &Key, raw: &Path, clean_dir: &Path, i: usize, stopped: &(dyn Fn() -> bool + Sync)) -> Result<(PathBuf, f64), Trouble> {
    let mut g = pool.lock().await;
    let (kept, old) = g.take(key, Instant::now());
    for v in old { retire(vms, v, "renewed after 25 min").await; }
    let v = match kept {
        Some(v) => v,
        None => {
            let name = format!("pav-media-warm-{}-{:08x}", std::process::id(), rand::random::<u32>());
            let dir = root.join(&name);
            let made = std::fs::create_dir_all(dir.join("in")).and(std::fs::create_dir_all(dir.join("out")));
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)); let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)); }
            let v = Vm { name, dir, started: Instant::now(), last: Instant::now() };
            if let Err(e) = made { let _ = std::fs::remove_dir_all(&v.dir); return Err(Trouble::Failed(e.to_string())); }
            eprintln!("media: starting a re-encoding VM kept for this conversation ({} min without a recording)", IDLE.as_secs() / 60);
            if let Err(e) = vms.start(&v.name, &v.dir).await { retire(vms, v, "it didn't start").await; return Err(Trouble::Failed(e)); }
            v
        }
    };
    // This recording's own folders, fresh; nothing else is there.
    let (inn, out) = (v.dir.join("in"), v.dir.join("out"));
    empty(&inn); empty(&out);
    let tok = format!("{:016x}", rand::random::<u64>());
    let staged = std::fs::create_dir_all(inn.join(&tok)).and(std::fs::create_dir_all(out.join(&tok))).and_then(|_| std::fs::copy(raw, inn.join(&tok).join(i.to_string())));
    let args = vm::ffmpeg_args_at(Kind::Audio, &format!("/in/{tok}/{i}"), &format!("/out/{tok}/{i}.wav"), false);
    let ran = match staged {
        Err(e) => Err(Trouble::Failed(e.to_string())),
        Ok(_) => tokio::select! {
            r = vms.exec(&v.name, args, Kind::Audio.timeout()) => r.map_err(Trouble::Failed),
            _ = async { while !stopped() { tokio::time::sleep(Duration::from_millis(250)).await; } } => Err(Trouble::Stopped),
        },
    };
    let dest = clean_dir.join(format!("{i}.wav"));
    let r = ran.and_then(|_| take_out(&out.join(&tok).join(format!("{i}.wav")), &dest, 400 << 20).and_then(|_| vm::check_wav(&dest, vm::MAX_AUDIO_S + 1.0)).map_err(Trouble::Failed));
    empty(&inn); empty(&out);
    match r {
        Ok(w) => {
            let mut v = v;
            v.last = Instant::now();
            for old in g.put(key.clone(), v) { retire(vms, old, "kept for too many conversations").await; }
            Ok((dest, w.seconds))
        }
        Err(t) => {
            let _ = std::fs::remove_file(&dest);
            retire(vms, v, match &t { Trouble::Stopped => "the job was stopped", Trouble::Failed(_) => "it failed" }).await;
            Err(t)
        }
    }
}

/// Re-encodes input `i` of a Talk-mode job (a recording, `raw_dir/i`) on the VM kept for its conversation, or in a
/// throwaway VM when that doesn't work. Returns the file and its length in seconds, as vm::reencode does.
pub async fn reencode(key: &Key, job: &str, raw_dir: &Path, clean_dir: &Path, i: usize, ctl: &Ctl) -> Result<(PathBuf, Option<f64>), Stop> {
    if crate::sandbox::detect().ok() == Some(Runtime::Apple) {
        match on_warm(&Apple, pool(), &root(), key, &raw_dir.join(i.to_string()), clean_dir, i, &|| ctl.stopped()).await {
            Ok((f, s)) => return Ok((f, Some(s))),
            Err(Trouble::Stopped) => return Err(Stop::from(ctl)),
            Err(Trouble::Failed(e)) => eprintln!("media: the warm re-encoding VM failed ({e}); this recording goes to a fresh VM"),
        }
    }
    vm::reencode(job, raw_dir, clean_dir, i, Kind::Audio, false).await.map_err(Stop::Failed)
}

/// Stops VMs that had no recording for `IDLE`, and any that wrote files between recordings (checked every few seconds,
/// so one can't fill the disk while it waits).
pub async fn reap_idle() {
    let (idle, bad) = { let mut g = pool().lock().await; (g.idle(Instant::now()), g.wrote_at_rest()) };
    for v in idle { retire(&Apple, v, "no recording for 5 min").await; }
    for v in bad { retire(&Apple, v, "it wrote files between recordings").await; }
}

/// Stops every warm VM (memory is short, another model is about to run, or a job was stopped).
pub async fn evict_all(why: &str) {
    let all = pool().lock().await.drain();
    for v in all { retire(&Apple, v, why).await; }
}

/// Stops the VM kept for `key`, if any (its conversation's job was stopped).
pub async fn evict(key: &Key, why: &str) {
    let v = pool().lock().await.vms.remove(key);
    if let Some(v) = v { retire(&Apple, v, why).await; }
}

/// Whether any VM is kept.
pub async fn any() -> bool { !pool().lock().await.vms.is_empty() }

/// The folders of VMs a node that stopped left behind (their VMs are removed by sandbox::sweep, by label).
pub fn clear_leftovers() { let _ = std::fs::remove_dir_all(root()); }

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    /// A stand-in for the VM runtime: "ffmpeg" copies /in to /out on the host, and every call is noted.
    #[derive(Default)]
    struct Fake { calls: Mutex<Vec<String>>, dirs: Mutex<HashMap<String, PathBuf>>, fail_exec: std::sync::atomic::AtomicBool, slow: std::sync::atomic::AtomicBool }
    impl Fake {
        fn calls(&self) -> Vec<String> { self.calls.lock().unwrap().clone() }
        fn count(&self, what: &str) -> usize { self.calls().iter().filter(|c| c.starts_with(what)).count() }
    }
    impl Vms for Fake {
        fn start<'a>(&'a self, name: &'a str, dir: &'a Path) -> Fut<'a, Result<(), String>> {
            self.calls.lock().unwrap().push(format!("start {name}"));
            self.dirs.lock().unwrap().insert(name.into(), dir.into());
            Box::pin(async { Ok(()) })
        }
        fn exec<'a>(&'a self, name: &'a str, args: Vec<String>, _within: Duration) -> Fut<'a, Result<(), String>> {
            self.calls.lock().unwrap().push(format!("exec {name}"));
            let dir = self.dirs.lock().unwrap()[name].clone();
            let fail = self.fail_exec.load(std::sync::atomic::Ordering::Relaxed);
            let slow = self.slow.load(std::sync::atomic::Ordering::Relaxed);
            Box::pin(async move {
                if slow { tokio::time::sleep(Duration::from_secs(30)).await; }
                if fail { return Err("ffmpeg failed".into()); }
                let at = |flag: &str| args.iter().position(|a| a == flag).map(|p| args[p + 1].clone());
                let input = at("-i").unwrap();
                let output = args.last().unwrap().clone();
                // What the VM sees: only this recording's folder.
                let seen: Vec<_> = std::fs::read_dir(dir.join("in")).unwrap().flatten().collect();
                assert_eq!(seen.len(), 1, "one recording's folder at a time");
                assert!(std::fs::read_dir(dir.join("out")).unwrap().flatten().all(|e| output.contains(&*e.file_name().to_string_lossy())));
                std::fs::copy(dir.join(input.trim_start_matches('/')), dir.join(output.trim_start_matches('/'))).map_err(|e| e.to_string())?;
                Ok(())
            })
        }
        fn stop<'a>(&'a self, name: &'a str) -> Fut<'a, ()> { self.calls.lock().unwrap().push(format!("stop {name}")); Box::pin(async {}) }
    }

    fn tmp() -> PathBuf { let d = std::env::temp_dir().join(format!("pavilion-warmvm-{}", rand::random::<u32>())); std::fs::create_dir_all(&d).unwrap(); d }
    fn key(person: &str, conv: &str) -> Key { Key { pav: "pav_x".into(), person: person.into(), conversation: conv.into() } }
    fn recording(d: &Path) -> PathBuf {
        let p = d.join("raw-0");
        let mut b = vm::wav_header(16000, 1, 32000); b.extend(vec![0u8; 32000]);
        std::fs::write(&p, b).unwrap();
        p
    }

    #[test]
    fn only_marked_transcriptions_get_a_key() {
        let job = json!({ "task": "speech.transcribe", "talk": { "person": "key_abc", "conversation": "agent:steward" } });
        assert_eq!(Key::of_job("pav_x", &job), Some(key("key_abc", "agent:steward")));
        assert_eq!(Key::of_job("", &job), None);
        assert_eq!(Key::of_job("pav_x", &json!({ "task": "speech.transcribe" })), None, "no mark, no warm VM");
        assert_eq!(Key::of_job("pav_x", &json!({ "task": "speech.clone", "talk": job["talk"] })), None, "a voice to clone isn't a Talk recording");
        assert_eq!(Key::of_job("pav_x", &json!({ "task": "speech.transcribe", "talk": { "person": "", "conversation": "c" } })), None);
        assert_eq!(Key::of_job("pav_x", &json!({ "task": "speech.transcribe", "talk": { "person": "a b", "conversation": "c" } })), None);
        assert_eq!(Key::of_job("pav_x", &json!({ "task": "speech.transcribe", "talk": { "person": "a".repeat(129), "conversation": "c" } })), None);
    }

    #[test]
    fn the_warm_vm_is_the_throwaway_vms_command() {
        let a = start_args("pav-media-warm-1-ab", Path::new("/w/v")).join(" ");
        assert!(a.starts_with("run --detach --rm") && a.contains("--network none --no-dns --read-only --cap-drop ALL") && a.contains("-m 1024M -c 2"), "{a}");
        assert!(a.contains("source=/w/v/in,target=/in,readonly") && a.contains("source=/w/v/out,target=/out") && a.contains("pavilion.job=media-warm"), "{a}");
        assert!(a.contains(vm::FFMPEG_IMAGE) && a.ends_with("-t 1800 -f null -"), "{a}");
        // One recording: the same ffmpeg arguments as the throwaway VM's, in its own folder.
        let w = vm::ffmpeg_args_at(Kind::Audio, "/in/t/0", "/out/t/0.wav", false);
        let mut cold = vm::ffmpeg_args(Kind::Audio, 0, false);
        for s in cold.iter_mut() { *s = s.replace("/in/0", "/in/t/0").replace("/out/0.wav", "/out/t/0.wav"); }
        assert_eq!(w, cold);
    }

    #[tokio::test]
    async fn the_same_person_reuses_it_and_another_never_does() {
        let (d, f, p) = (tmp(), Fake::default(), tokio::sync::Mutex::new(Pool::default()));
        let (raw, clean) = (recording(&d), d.join("refs"));
        std::fs::create_dir_all(&clean).unwrap();
        let no = || false;
        let a = key("alice", "agent:steward");
        let (out, secs) = on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &no).await.ok().unwrap();
        assert!((secs - 1.0).abs() < 1e-6 && out == clean.join("0.wav"));
        on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 1, &no).await.ok().unwrap();
        assert_eq!((f.count("start"), f.count("exec")), (1, 2), "the second recording used the same VM");
        // Another person, even in the same conversation: a VM of their own.
        on_warm(&f, &p, &d.join("vms"), &key("bob", "agent:steward"), &raw, &clean, 0, &no).await.ok().unwrap();
        // The same person in another conversation, or another pavilion: also their own.
        on_warm(&f, &p, &d.join("vms"), &key("alice", "orchestrator:p1"), &raw, &clean, 0, &no).await.ok().unwrap();
        on_warm(&f, &p, &d.join("vms"), &Key { pav: "pav_y".into(), ..a.clone() }, &raw, &clean, 0, &no).await.ok().unwrap();
        assert_eq!(f.count("start"), 4);
        let names: Vec<String> = f.calls().iter().filter_map(|c| c.strip_prefix("start ").map(String::from)).collect();
        assert_eq!(names.iter().collect::<std::collections::HashSet<_>>().len(), 4, "four different VMs");
        // At most MAX_WARM kept: the least recently used were stopped.
        assert_eq!(p.lock().await.vms.len(), MAX_WARM);
        assert_eq!(f.count("stop"), 4 - MAX_WARM);
        // After each recording, the VM's folders are empty: nothing for the next job to see.
        for v in p.lock().await.vms.values() {
            assert_eq!(std::fs::read_dir(v.dir.join("in")).unwrap().count() + std::fs::read_dir(v.dir.join("out")).unwrap().count(), 0);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn idle_and_old_vms_go() {
        let (d, f, p) = (tmp(), Fake::default(), tokio::sync::Mutex::new(Pool::default()));
        let (raw, clean) = (recording(&d), d.join("refs"));
        std::fs::create_dir_all(&clean).unwrap();
        let a = key("alice", "agent:steward");
        on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| false).await.ok().unwrap();
        // At rest it writes nothing; one that does is taken out to be stopped.
        assert!(p.lock().await.wrote_at_rest().is_empty());
        let out = p.lock().await.vms[&a].dir.join("out");
        std::fs::write(out.join("junk"), b"x").unwrap();
        let bad = p.lock().await.wrote_at_rest();
        assert_eq!(bad.len(), 1);
        let v = bad.into_iter().next().unwrap();
        std::fs::remove_file(out.join("junk")).unwrap();
        p.lock().await.put(a.clone(), v);
        let now = Instant::now();
        assert!(p.lock().await.idle(now + IDLE - Duration::from_secs(5)).is_empty());
        let gone = p.lock().await.idle(now + IDLE + Duration::from_secs(1));
        assert_eq!(gone.len(), 1);
        assert!(p.lock().await.vms.is_empty());
        // One too old for its next recording is replaced.
        let mut pool = Pool::default();
        pool.vms.insert(a.clone(), Vm { name: "x".into(), dir: d.clone(), started: now, last: now });
        let (kept, old) = pool.take(&a, now + RENEW_AFTER + Duration::from_secs(1));
        assert!(kept.is_none() && old.len() == 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn trouble_stops_the_vm_and_the_next_recording_starts_afresh() {
        let (d, f, p) = (tmp(), Fake::default(), tokio::sync::Mutex::new(Pool::default()));
        let (raw, clean) = (recording(&d), d.join("refs"));
        std::fs::create_dir_all(&clean).unwrap();
        let a = key("alice", "agent:steward");
        on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| false).await.ok().unwrap();
        f.fail_exec.store(true, std::sync::atomic::Ordering::Relaxed);
        match on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| false).await { Err(Trouble::Failed(e)) => assert!(e.contains("ffmpeg failed")), _ => panic!("expected a failure") }
        assert_eq!(f.count("stop"), 1, "the VM that failed is stopped");
        assert!(p.lock().await.vms.is_empty() && !clean.join("0.wav").exists());
        assert_eq!(std::fs::read_dir(d.join("vms")).unwrap().count(), 0, "and its folder removed");
        f.fail_exec.store(false, std::sync::atomic::Ordering::Relaxed);
        on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| false).await.ok().unwrap();
        assert_eq!(f.count("start"), 2);
        // What ffmpeg left isn't a WAV: the host's check refuses it, and the VM goes too.
        std::fs::write(&raw, b"not a wav").unwrap();
        assert!(matches!(on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| false).await, Err(Trouble::Failed(_))));
        assert_eq!(f.count("stop"), 2);
        // A job stopped while its recording is re-encoded takes the VM with it, and isn't retried.
        let raw = recording(&d);
        f.slow.store(true, std::sync::atomic::Ordering::Relaxed);
        let t0 = Instant::now();
        assert!(matches!(on_warm(&f, &p, &d.join("vms"), &a, &raw, &clean, 0, &|| true).await, Err(Trouble::Stopped)));
        assert!(t0.elapsed() < Duration::from_secs(5) && f.count("stop") == 3 && p.lock().await.vms.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// On a Mac with Apple `container` running: a cold and a warm re-encode of a short recording, timed.
    /// `cargo test --locked real_vm -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn real_vm_cold_and_warm() {
        assert_eq!(crate::sandbox::detect().ok(), Some(Runtime::Apple));
        vm::ready().await.unwrap();
        let d = tmp();
        let (raw, clean) = (d.join("in"), d.join("refs"));
        for x in [&raw, &clean] { std::fs::create_dir_all(x).unwrap(); }
        // 3 s of a 440 Hz tone, 44.1 kHz mono.
        let n = 44100 * 3;
        let mut b = vm::wav_header(44100, 1, n * 2);
        for k in 0..n { b.extend((((k as f64 * 440.0 * std::f64::consts::TAU / 44100.0).sin() * 8000.0) as i16).to_le_bytes()); }
        std::fs::write(raw.join("0"), b).unwrap();
        let t = Instant::now();
        let (f, s) = vm::reencode("mj_warmvmtest", &raw, &clean, 0, Kind::Audio, false).await.unwrap();
        let cold = t.elapsed();
        assert!((s.unwrap() - 3.0).abs() < 0.05, "{s:?}");
        std::fs::remove_file(f).unwrap();
        let p = tokio::sync::Mutex::new(Pool::default());
        let a = key("alice", "agent:steward");
        let mut warm = vec![];
        for _ in 0..4 {
            let t = Instant::now();
            let (f, s) = on_warm(&Apple, &p, &d.join("vms"), &a, &raw.join("0"), &clean, 0, &|| false).await.ok().expect("warm re-encode");
            warm.push(t.elapsed());
            assert!((s - 3.0).abs() < 0.05 && f.exists());
        }
        // A VM gone from under the node: that recording fails on it (the caller then uses a throwaway VM), and the next
        // starts a new one.
        let name = p.lock().await.vms[&a].name.clone();
        Apple.stop(&name).await;
        assert!(matches!(on_warm(&Apple, &p, &d.join("vms"), &a, &raw.join("0"), &clean, 0, &|| false).await, Err(Trouble::Failed(_))));
        assert!(p.lock().await.vms.is_empty());
        on_warm(&Apple, &p, &d.join("vms"), &a, &raw.join("0"), &clean, 0, &|| false).await.ok().expect("a new warm VM");
        let t = Instant::now();
        let all = p.lock().await.drain();
        for v in all { retire(&Apple, v, "test over").await; }
        let stop = t.elapsed();
        eprintln!("cold (throwaway VM): {cold:.2?}; warm: first {:.2?} (starts the VM), then {:.2?}; stopping it: {stop:.2?}", warm[0], &warm[1..]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn only_a_plain_file_comes_out() {
        let d = tmp();
        std::fs::write(d.join("ok.wav"), b"RIFF").unwrap();
        assert!(take_out(&d.join("ok.wav"), &d.join("copy.wav"), 100).is_ok());
        assert!(take_out(&d.join("ok.wav"), &d.join("copy2.wav"), 2).unwrap_err().contains("too big"));
        std::os::unix::fs::symlink("/etc/hosts", d.join("link.wav")).unwrap();
        assert!(take_out(&d.join("link.wav"), &d.join("copy3.wav"), 1 << 20).is_err());
        let fifo = std::ffi::CString::new(d.join("pipe.wav").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(take_out(&d.join("pipe.wav"), &d.join("copy4.wav"), 1 << 20).unwrap_err().contains("plain file"), "a pipe never blocks the node");
        std::fs::create_dir_all(d.join("dir/sub")).unwrap();
        std::os::unix::fs::symlink(d.join("dir"), d.join("dir/link")).unwrap();
        empty(&d.join("dir"));
        assert_eq!(std::fs::read_dir(d.join("dir")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
