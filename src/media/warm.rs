//! Voice models kept loaded between jobs (the owner, 26 Nov 2026: Talk mode, "the first time is a bit slower, then
//! faster; no voice activity, unload"). Kokoro (speech) and Whisper (writing speech down) each run in a worker of their
//! own (voice_worker.py, in the model's tool environment) that loads the model once and takes jobs over its standard
//! input and output: no port, nothing on the network. A worker is started by the first job that needs it, kept while
//! jobs keep coming, and stopped after `IDLE` without one, when any other model is about to run (one generation on the
//! machine at a time), when the guard says memory is short (red), when a job is stopped while it runs, and when the node
//! stops.
//!
//! A cold Kokoro run took 6.5 s on an M4 for one sentence; a warm one 0.4 s.
use super::{Ctl, Stop};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// How long a voice model stays loaded without a job.
pub const IDLE: Duration = Duration::from_secs(300);
/// How long loading may take (the first job of a conversation waits for it).
const LOAD_WITHIN: Duration = Duration::from_secs(120);
const SCRIPT: &str = include_str!("voice_worker.py");

#[derive(Clone)]
pub struct Spec { pub kind: &'static str, pub python: PathBuf, pub model: String, pub env: Vec<(String, String)> }

struct Worker { model: String, pgid: i32, last: Instant, child: tokio::process::Child, stdin: tokio::process::ChildStdin, out: tokio::io::Lines<BufReader<tokio::process::ChildStdout>> }

fn slot() -> &'static tokio::sync::Mutex<HashMap<&'static str, Worker>> {
    static S: std::sync::OnceLock<tokio::sync::Mutex<HashMap<&'static str, Worker>>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}
/// The workers' process groups, for stopping them when the node stops (no lock needed then).
static PGIDS: [AtomicI32; 2] = [AtomicI32::new(0), AtomicI32::new(0)];
fn pgid_slot(kind: &str) -> &'static AtomicI32 { &PGIDS[if kind == "kokoro" { 0 } else { 1 }] }

fn kill(pgid: i32, hard: bool) { crate::platform::kill_runner(pgid, hard) }

/// Stops every worker now (the node is stopping).
pub fn kill_now() { for p in &PGIDS { kill(p.swap(0, Ordering::Relaxed), true); } }

/// The python of a uv tool's environment, from one of its programs (`~/.local/bin/x` → `…/tools/<tool>/bin/python`).
pub fn tool_python(program: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(program).ok()?;
    let py = real.parent()?.join("python");
    py.is_file().then_some(py)
}

async fn stop_one(kind: &'static str, mut w: Worker) {
    eprintln!("media: unloading {kind} (voice)");
    drop(w.stdin); // its input ends: it leaves by itself
    if tokio::time::timeout(Duration::from_secs(3), w.child.wait()).await.is_err() { kill(w.pgid, false); if tokio::time::timeout(Duration::from_secs(5), w.child.wait()).await.is_err() { kill(w.pgid, true); let _ = w.child.wait().await; } }
    kill(w.pgid, true);
    pgid_slot(kind).store(0, Ordering::Relaxed);
}

/// Unloads every voice model (another model is about to run, or the node verifies one).
pub async fn evict_all() {
    let all: Vec<_> = slot().lock().await.drain().collect();
    for (k, w) in all { stop_one(k, w).await; }
}

/// Unloads voice models that had no job for `IDLE`.
pub async fn reap_idle() {
    let idle: Vec<_> = { let mut g = slot().lock().await; let ks: Vec<_> = g.iter().filter(|(_, w)| w.last.elapsed() > IDLE).map(|(k, _)| *k).collect(); ks.into_iter().filter_map(|k| g.remove(k).map(|w| (k, w))).collect() };
    for (k, w) in idle { stop_one(k, w).await; }
}

/// Whether this voice model's worker is loaded and running.
pub async fn has(kind: &str) -> bool { slot().lock().await.get_mut(kind).map_or(false, |w| matches!(w.child.try_wait(), Ok(None))) }

/// Whether any voice model is loaded (the node then asks for work more often, so a conversation's turns come quickly).
pub async fn any() -> bool { !slot().lock().await.is_empty() }

async fn start(spec: &Spec, ctl: &Ctl) -> Result<Worker, Stop> {
    let dir = crate::platform::media_dir().join("warm");
    let tmp = dir.join(format!("{}-tmp", spec.kind));
    std::fs::create_dir_all(&tmp).map_err(|e| Stop::Failed(e.to_string()))?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)); }
    let script = dir.join("voice_worker.py");
    std::fs::write(&script, SCRIPT).map_err(|e| Stop::Failed(format!("writing the voice worker: {e}")))?;
    // Started afresh each time: warnings and errors only (the worker never writes what was said).
    let log = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(dir.join(format!("{}.log", spec.kind))).map_err(|e| Stop::Failed(e.to_string()))?;
    let mut env = spec.env.clone();
    env.retain(|(k, _)| k != "TMPDIR");
    env.push(("TMPDIR".into(), tmp.to_string_lossy().to_string()));
    let mut sc = std::process::Command::new(&spec.python);
    // -I: only the tool environment's own packages; nothing from the current folder or the user's site.
    sc.arg("-I").arg(&script).arg(spec.kind).arg(&spec.model).current_dir(&dir).env_clear().envs(env)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(log);
    let (sc, run) = crate::platform::runner_cmd(sc);
    let mut cmd = tokio::process::Command::from(sc);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| Stop::Failed(format!("couldn't start the {} voice worker: {e}", spec.kind)))?;
    let pgid = crate::platform::runner_id(child.id(), run);
    pgid_slot(spec.kind).store(pgid, Ordering::Relaxed);
    eprintln!("media: loading {} (voice), kept for {} min between jobs", spec.kind, IDLE.as_secs() / 60);
    let stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let until = Instant::now() + LOAD_WITHIN;
    loop {
        tokio::select! {
            l = out.next_line() => match l {
                Ok(Some(l)) if serde_json::from_str::<Value>(&l).map_or(false, |v| v["ready"] == true) => break,
                Ok(Some(_)) => continue,
                _ => { kill(pgid, true); pgid_slot(spec.kind).store(0, Ordering::Relaxed); return Err(Stop::Failed(format!("the {} voice worker stopped while loading (its log: media/warm/{}.log in the node's folder)", spec.kind, spec.kind))); }
            },
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                if ctl.stopped() || Instant::now() > until {
                    kill(pgid, true); pgid_slot(spec.kind).store(0, Ordering::Relaxed);
                    return Err(if ctl.stopped() { Stop::from(ctl) } else { Stop::Failed(format!("the {} model didn't load within {} s", spec.kind, LOAD_WITHIN.as_secs())) });
                }
            }
        }
    }
    Ok(Worker { model: spec.model.clone(), pgid, last: Instant::now(), child, stdin, out })
}

/// Runs one job on the worker `spec` names, loading it first if it isn't. Stoppable: a job stopped while it runs takes
/// its worker with it (the next job loads it again).
pub async fn call(spec: Spec, job: &Value, ctl: &Ctl, deadline: Instant) -> Result<(), Stop> {
    let mut g = slot().lock().await;
    let fresh = match g.get_mut(spec.kind) { Some(w) => w.model != spec.model || !matches!(w.child.try_wait(), Ok(None)), None => true };
    if fresh {
        if let Some(old) = g.remove(spec.kind) { stop_one(spec.kind, old).await; }
        ctl.stage("loading the model");
        let w = start(&spec, ctl).await?;
        g.insert(spec.kind, w);
    }
    ctl.stage("running");
    let w = g.get_mut(spec.kind).unwrap();
    let pgid = w.pgid;
    super::note_peak(ctl, pgid); // a loaded model's memory, even when the job is over before the first tick
    let line = format!("{}\n", serde_json::to_string(job).map_err(|e| Stop::Failed(e.to_string()))?);
    let sent = w.stdin.write_all(line.as_bytes()).await.and(w.stdin.flush().await);
    let answer = if sent.is_err() { None } else {
        loop {
            tokio::select! {
                l = w.out.next_line() => match l { Ok(Some(l)) => match serde_json::from_str::<Value>(&l) { Ok(v) if v.get("ok").is_some() => break Some(v), _ => continue }, _ => break None },
                _ = tokio::time::sleep(Duration::from_millis(250)) => {
                    super::note_peak(ctl, pgid);
                    // As any runner: the guard at critical gives the job back to the queue.
                    if ctl.guard { let (lvl, why) = super::level_now(); if lvl == crate::guard::Level::Critical { ctl.give_back(format!("stopped by the resource guard on its machine ({why})")); } }
                    if ctl.stopped() || Instant::now() > deadline {
                        if !ctl.stopped() { ctl.stop(Some("stopped at its time limit".into())); }
                        if let Some(w) = g.remove(spec.kind) { stop_one(spec.kind, w).await; }
                        return Err(Stop::from(ctl));
                    }
                }
            }
        }
    };
    match answer {
        Some(v) if v["ok"] == true => { if let Some(w) = g.get_mut(spec.kind) { w.last = Instant::now(); } Ok(()) }
        Some(v) => { if let Some(w) = g.get_mut(spec.kind) { w.last = Instant::now(); } Err(Stop::Failed(format!("{}: {}", spec.kind, v["error"].as_str().unwrap_or("failed")))) }
        None => {
            let how = g.get_mut(spec.kind).and_then(|w| w.child.try_wait().ok().flatten()).map(|s| format!(" ({s})")).unwrap_or_default();
            if let Some(w) = g.remove(spec.kind) { stop_one(spec.kind, w).await; }
            Err(Stop::Failed(format!("the {} voice worker stopped{how}", spec.kind)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_never_logs_what_was_said() {
        // Library output (mlx-audio prints the text it speaks) goes nowhere; the log is standard error only.
        assert!(SCRIPT.contains("os.dup2(_null, 1)"));
        assert!(SCRIPT.contains("sys.stdout = open(os.devnull"));
    }
    #[test]
    fn tool_python_needs_a_real_environment() {
        assert!(tool_python(Path::new("/nonexistent/bin/mlx_whisper")).is_none());
        let d = std::env::temp_dir().join(format!("warm-test-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("bin/mlx_whisper"), "").unwrap();
        assert!(tool_python(&d.join("bin/mlx_whisper")).is_none());
        std::fs::write(d.join("bin/python"), "").unwrap();
        assert_eq!(tool_python(&d.join("bin/mlx_whisper")).unwrap(), std::fs::canonicalize(d.join("bin/python")).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}
