//! One job, one fresh sandbox (docs/MACHINES.md §5), on a host-only network made for that job, so the sandbox reaches
//! this machine's broker and nothing beyond it. Every sandbox is labelled `pavilion.job`, and `pavilion.node` with this
//! node's id, so a node that restarts finds and stops the ones it started, and only those: a second node on the same
//! computer (a test, an end-to-end suite, with its own PAVILION_NODE_HOME) keeps its own.
//!   macOS: Apple `container` (a small Linux VM per job).
//!   Linux: Podman with krun (a VM per job, needs /dev/kvm) or gVisor `runsc` (a user-space kernel). Plain runc/crun is
//!          refused for jobs from the pavilion.
//!   Windows: the Linux path, run inside the node's WSL distro as rootless Podman (sandbox/wsl.rs; marked "Windows" below).
pub mod wsl;
/// macOS VMs for Xcode and the iOS Simulator (docs/MACHINES.md §13c).
#[cfg(unix)]
pub mod macos_vm;
/// `pavilion-node macos-image`: making and keeping the Xcode images (docs/MACHINES.md §14b).
#[cfg(unix)]
pub mod macos_image;
/// An iOS build's simulator, watched live (docs/STREAMS.md).
#[cfg(unix)]
pub mod macos_screen;

use crate::broker::{parse_subnet, with_ssh_setup, Broker, Grant};
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::Command;

pub struct JobSpec {
    pub job: String,
    pub project: String,
    pub image: String,
    pub cmd: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub timeout_s: u64,
    pub grants: HashMap<String, Grant>,
    /// More environment for the job (agent jobs, agent.rs). A value starting with `{broker}` gets this job's broker
    /// address in its place.
    pub env: Vec<(String, String)>,
    /// Keep the sandbox for this key's next job (the same task's steps on this machine): docs/DESIGN.md, "Warm sandboxes".
    pub warm: Option<Warm>,
    /// An agent job on one of this machine's account slots (accounts.rs): its broker adds that slot's token.
    pub slot: Option<String>,
    /// The package door's registries (docs/MACHINES.md §5f): the broker answers `/pkg/<id>/…` for these only.
    pub packages: Vec<String>,
    /// Apple `container` only: Rosetta in the VM, so x86-64 Linux programs in the image (Android's aapt2) run translated
    /// (docs/MACHINES.md §5c, "Rosetta for x86-64 tools"). It adds no file, folder or network to the sandbox. Off unless
    /// the image is listed in config.json's `rosetta_images` (agent.rs `rosetta_for`).
    pub rosetta: bool,
}

pub struct Warm { pub key: String, pub keep_s: u64 }

/// The job's extra environment with the broker's address filled in (`{broker}` at the start of a value).
pub fn with_broker(env: &[(String, String)], broker: &str) -> Vec<(String, String)> {
    env.iter().map(|(k, v)| (k.clone(), match v.strip_prefix("{broker}") { Some(rest) => format!("{broker}{rest}"), None => v.clone() })).collect()
}
/// `-e K=V` for each, as the runtime CLI takes them: arguments, never a shell.
pub(crate) fn env_args(env: &[(String, String)], broker: &str) -> Vec<String> {
    with_broker(env, broker).into_iter().flat_map(|(k, v)| ["-e".to_string(), format!("{k}={v}")]).collect()
}

/// Whether an image is already on this machine (the node never pulls one for an agent job).
pub async fn image_present(rt: &Runtime, image: &str) -> bool {
    match rt {
        Runtime::Apple => cli(rt, &["image", "inspect", image]).await.is_ok(),
        Runtime::Podman { .. } => cli(rt, &["image", "exists", image]).await.is_ok(),
    }
}

/// A sandbox kept running between the steps of one task. Never shared across projects: the key and the project must match.
struct WarmBox { name: String, project: String, image: String, gw: String, sub: (u32, u32), memory_mib: u64, last: std::time::Instant, keep: Duration, busy: bool, job: String }
fn warm_boxes() -> &'static tokio::sync::Mutex<HashMap<String, WarmBox>> {
    static W: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, WarmBox>>> = std::sync::OnceLock::new();
    W.get_or_init(Default::default)
}
/// Memory held by warm sandboxes that aren't running a job right now (counted by the guard's admission).
/// The warm sandboxes' keys (`project/tsk_…`), for the live line: the router prefers the machine that has one (WORK-ROUTING §6).
pub async fn warm_keys() -> Vec<String> { let mut k: Vec<String> = warm_boxes().lock().await.keys().cloned().collect(); k.sort(); k.truncate(20); k }
pub async fn warm_idle_memory_mib() -> u64 { warm_boxes().lock().await.values().filter(|b| !b.busy).map(|b| b.memory_mib).sum() }
/// Removes warm sandboxes idle past their time, or every idle one when `all` (the guard needs memory back).
pub async fn reap_warm(all: bool) -> usize {
    let Ok(rt) = detect() else { return 0 };
    let gone: Vec<String> = {
        let mut m = warm_boxes().lock().await;
        let keys: Vec<String> = m.iter().filter(|(_, b)| !b.busy && (all || b.last.elapsed() > b.keep)).map(|(k, _)| k.clone()).collect();
        keys.iter().filter_map(|k| m.remove(k).map(|b| b.name)).collect()
    };
    for n in &gone { remove(&rt, n).await; }
    gone.len()
}

pub struct Outcome { pub exit_code: i32, pub output: String, pub note: String }

#[derive(Clone, Debug, PartialEq)]
pub enum Runtime { Apple, Podman { oci: &'static str } }

impl Runtime {
    pub(crate) fn cli(&self) -> &'static str { match self { Runtime::Apple => "container", Runtime::Podman { .. } => "podman" } }
    pub fn describe(&self) -> String { match self { Runtime::Apple => "apple-container (VM)".into(), Runtime::Podman { oci } => format!("podman + {oci}{}", if cfg!(windows) { " in WSL distro pavilion" } else { "" }) } }
}

fn on_path(bin: &str) -> bool {
    std::env::var("PATH").unwrap_or_default().split(':').any(|d| std::path::Path::new(d).join(bin).exists())
        || ["/usr/bin", "/usr/local/bin", "/usr/libexec/podman"].iter().any(|d| std::path::Path::new(d).join(bin).exists())
}

/// The strongest sandbox this machine has, or why there's none. Never falls back to running on the host.
#[cfg_attr(windows, allow(unreachable_code))]
pub fn detect() -> Result<Runtime> {
    #[cfg(windows)]
    return wsl::detect();
    if cfg!(target_os = "macos") { return if on_path("container") { Ok(Runtime::Apple) } else { Err(anyhow!("Apple container isn't installed (brew install container)")) }; }
    if !on_path("podman") { return Err(anyhow!("Podman isn't installed")); }
    if std::path::Path::new("/dev/kvm").exists() && on_path("krun") { return Ok(Runtime::Podman { oci: "krun" }); }
    if on_path("runsc") { return Ok(Runtime::Podman { oci: "runsc" }); }
    Err(anyhow!("no strong sandbox here: install krun (with /dev/kvm) or gVisor's runsc. Plain containers are refused for pavilion jobs."))
}

/// The runtime's CLI; on Windows, Podman inside the WSL distro (the arguments are the same).
pub fn runtime_command(cli: &str) -> Command {
    #[cfg(windows)]
    if cli == "podman" { return wsl::podman(); }
    Command::new(cli)
}

async fn cli(rt: &Runtime, args: &[&str]) -> Result<String> {
    let out = runtime_command(rt.cli()).args(args).output().await.with_context(|| format!("running `{}`", rt.cli()))?;
    if !out.status.success() { return Err(anyhow!("{} {}: {}", rt.cli(), args.join(" "), String::from_utf8_lossy(&out.stderr).trim())); }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn json(rt: &Runtime, args: &[&str]) -> Vec<Value> {
    cli(rt, args).await.ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).and_then(|v| v.as_array().cloned()).unwrap_or_default()
}

async fn remove(rt: &Runtime, name: &str) {
    match rt {
        Runtime::Apple => { let _ = cli(rt, &["stop", name]).await; let _ = cli(rt, &["delete", "--force", name]).await; let _ = cli(rt, &["network", "delete", name]).await; }
        Runtime::Podman { .. } => { let _ = cli(rt, &["rm", "--force", "--time", "2", name]).await; let _ = cli(rt, &["network", "rm", "--force", name]).await; }
    }
}

/// This node's id on its sandboxes: a hash of its folder, so it stays the same across restarts and differs for every
/// node home on the computer (the installed node, a test's PAVILION_NODE_HOME).
pub fn node_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| crate::signing::sha256(crate::state::dir().to_string_lossy().as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect())
}
/// The label every sandbox this node starts carries beside `pavilion.job`.
pub fn node_label() -> String { format!("pavilion.node={}", node_id()) }

/// Whether `sweep` may remove a sandbox with these labels: one of ours (`pavilion.node` is this node), or one from a
/// node older than that label when `legacy` (the installed node, cleaning up after its own earlier version). Another
/// node's sandboxes are never touched (30 Nov 2026: a test node's sweep removed an end-to-end suite's sandboxes).
pub fn sweepable(labels: &Value, me: &str, legacy: bool) -> bool {
    if labels.get("pavilion.job").is_none() { return false; }
    match labels.get("pavilion.node") { Some(n) => n.as_str() == Some(me), None => legacy }
}
/// Only the installed node (no PAVILION_NODE_HOME) removes sandboxes that carry no node label.
fn sweeps_unlabelled() -> bool { std::env::var_os("PAVILION_NODE_HOME").is_none() }

/// Sandboxes this node started earlier and no longer knows about (it crashed or restarted): stop them.
pub async fn sweep() -> Vec<String> {
    #[cfg(unix)]
    let Ok(rt) = detect() else { return macos_vm::sweep() };
    #[cfg(not(unix))]
    let Ok(rt) = detect() else { return vec![] };
    let (me, legacy) = (node_id(), sweeps_unlabelled());
    let mut names = vec![];
    match rt {
        Runtime::Apple => for c in json(&rt, &["list", "--all", "--format", "json"]).await {
            if sweepable(&c["configuration"]["labels"], me, legacy) { if let Some(id) = c["configuration"]["id"].as_str() { names.push(id.to_string()); } }
        },
        Runtime::Podman { .. } => for c in json(&rt, &["ps", "--all", "--filter", "label=pavilion.job", "--format", "json"]).await {
            if sweepable(&c["Labels"], me, legacy) { if let Some(n) = c["Names"][0].as_str() { names.push(n.to_string()); } }
        },
    }
    for n in &names { remove(&rt, n).await; }
    #[cfg(windows)]
    wsl::sweep_relays().await;
    #[cfg(unix)]
    names.extend(macos_vm::sweep());
    names
}

pub async fn running_memory_mib() -> u64 {
    let Ok(rt) = detect() else { return 0 };
    if rt != Runtime::Apple { return 0; } // Podman: the node's own record of running jobs is used instead.
    json(&rt, &["list", "--format", "json"]).await.iter()
        .filter(|c| c["configuration"]["labels"].get("pavilion.job").is_some())
        .map(|c| c["configuration"]["resources"]["memoryInBytes"].as_u64().unwrap_or(0) >> 20).sum()
}

pub async fn stop(job: &str) {
    #[cfg(unix)]
    if macos_vm::stop_job(job) { return; }
    let Ok(rt) = detect() else { return };
    // A job running in a task's warm sandbox (agent jobs always do): that sandbox goes, and isn't reused.
    let warm = { let mut m = warm_boxes().lock().await; let k = m.iter().find(|(_, b)| b.busy && b.job == job).map(|(k, _)| k.clone()); k.and_then(|k| m.remove(&k)) };
    if let Some(b) = warm { remove(&rt, &b.name).await; return; }
    let name = format!("pav-{job}");
    match rt { Runtime::Apple => { let _ = cli(&rt, &["stop", &name]).await; } Runtime::Podman { .. } => { let _ = cli(&rt, &["stop", "--time", "2", &name]).await; } }
}

/// The job network's gateway (where the broker answers) and subnet.
fn gateway_and_subnet(rt: &Runtime, inspect: &Value) -> (String, String) {
    match rt {
        Runtime::Apple => (inspect[0]["status"]["ipv4Gateway"].as_str().unwrap_or_default().into(), inspect[0]["status"]["ipv4Subnet"].as_str().unwrap_or_default().into()),
        Runtime::Podman { .. } => (inspect[0]["subnets"][0]["gateway"].as_str().unwrap_or_default().into(), inspect[0]["subnets"][0]["subnet"].as_str().unwrap_or_default().into()),
    }
}

/// The runtime's CLI with these arguments, for a CLI connector's job (cli.rs): an array, never a shell.
pub(crate) async fn cli_run(rt: &Runtime, args: &[String]) -> Result<String> { cli(rt, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>()).await }

/// A host-only network for one sandbox, in 10.89.0.0/16, so the host's packet filter can let sandboxes reach the brokers
/// and nothing else (pf/pavilion.conf on macOS). Returns its gateway (where the broker answers) and subnet.
pub(crate) async fn make_network(rt: &Runtime, name: &str, label: &str) -> Result<(String, (u32, u32))> {
    let used: Vec<String> = match rt {
        Runtime::Apple => json(&rt, &["network", "list", "--format", "json"]).await.iter().filter_map(|n| n["status"]["ipv4Subnet"].as_str().map(String::from)).collect(),
        Runtime::Podman { .. } => json(&rt, &["network", "ls", "--format", "json"]).await.iter().filter_map(|n| n["subnets"][0]["subnet"].as_str().map(String::from)).collect(),
    };
    let subnet_arg = (0..50).map(|_| format!("10.89.{}.0/24", 1 + rand::random::<u8>() % 250)).find(|c| !used.contains(c))
        .ok_or_else(|| anyhow!("no free job subnet in 10.89.0.0/16"))?;
    cli(rt, &["network", "create", "--internal", "--subnet", &subnet_arg, "--label", label, name]).await?;
    let inspect: Value = serde_json::from_str(&cli(rt, &["network", "inspect", name]).await?)?;
    let (gw, subnet) = gateway_and_subnet(rt, &inspect);
    let Some(sub) = parse_subnet(&subnet) else { remove(rt, name).await; return Err(anyhow!("the job network has no IPv4 subnet")); };
    if gw.is_empty() { remove(rt, name).await; return Err(anyhow!("the job network has no gateway for the broker")); }
    Ok((gw, sub))
}

/// The flags every sandbox gets: fixed memory and CPUs, no host folders, no DNS; on Linux no capabilities either.
pub(crate) fn sandbox_flags(rt: &Runtime, name: &str, spec: &JobSpec) -> Vec<String> {
    let cpus = spec.cpus.to_string();
    let rest: Vec<String> = match rt {
        Runtime::Apple => {
            let mut a: Vec<String> = ["--name", name, "--network", name, "--no-dns", "--arch", "arm64", "-m", &format!("{}M", spec.memory_mib), "-c", &cpus].iter().map(|s| s.to_string()).collect();
            if spec.rosetta { a.push("--rosetta".into()); }
            a
        }
        Runtime::Podman { oci } => ["--name", name, "--network", name, "--dns", "none", "--runtime", oci, "--memory", &format!("{}m", spec.memory_mib), "--cpus", &cpus,
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512"].iter().map(|s| s.to_string()).collect(),
    };
    let mut f: Vec<String> = vec!["--label".into(), node_label()];
    f.extend(rest);
    f
}

pub(crate) async fn finish(child: impl std::future::Future<Output = std::io::Result<std::process::Output>>, timeout_s: u64, note: String) -> (i32, String, String) {
    match tokio::time::timeout(Duration::from_secs(timeout_s), child).await {
        Ok(Ok(out)) => {
            let mut s = String::from_utf8_lossy(&out.stdout).to_string();
            let e = String::from_utf8_lossy(&out.stderr);
            if !e.trim().is_empty() { s.push_str("\n[stderr]\n"); s.push_str(&e); }
            (out.status.code().unwrap_or(-1), s, note)
        }
        Ok(Err(e)) => (-1, String::new(), format!("couldn't start the sandbox: {e}")),
        Err(_) => (-1, String::new(), format!("stopped after the {timeout_s} s time limit")),
    }
}
pub(crate) fn tail(s: String) -> String { s.chars().rev().take(16_000).collect::<String>().chars().rev().collect() }

pub async fn run(spec: JobSpec, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Outcome> { run_hooked(spec, gate, pavilion, key, None).await }

/// What a live session's sandbox adds around an ordinary job's run (live_agent.rs): once its host-only network exists,
/// `up` opens the one packet-filter rule it needs (its gateway's LiveKit media ports, for this network only); `down`
/// closes it when the sandbox is gone. Nothing else differs.
pub struct NetHook {
    pub up: Box<dyn Fn(&str, (u32, u32)) -> Result<()> + Send + Sync>,
    pub down: Box<dyn Fn() + Send + Sync>,
}
/// Runs the hook's `down` when the run is over however it ends: returned, failed, or cut short (its future dropped
/// mid-run, a panic). `down` is idempotent on the live side (live_agent.rs `NetDown`).
struct HookDown<'a>(&'a NetHook);
impl Drop for HookDown<'_> { fn drop(&mut self) { (self.0.down)(); } }
/// The broker stops with its sandbox's run, a cut-short run included (it would otherwise answer for a sandbox gone).
pub(crate) struct AbortOnDrop(pub tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop { fn drop(&mut self) { self.0.abort(); } }

pub async fn run_hooked(spec: JobSpec, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey, hook: Option<NetHook>) -> Result<Outcome> {
    if spec.warm.is_some() { if hook.is_some() { return Err(anyhow!("a hooked sandbox is never warm")); } return run_warm(spec, gate, pavilion, key).await; }
    let rt = detect()?;
    #[cfg(windows)]
    let net = wsl::ensure_ready().await?;
    let name = format!("pav-{}", spec.job);
    // 1. A host-only network for this job alone.
    let label = format!("pavilion.job={}", spec.job);
    let (gw, sub) = make_network(&rt, &name, &label).await?;
    if let Some(h) = &hook { if let Err(e) = (h.up)(&gw, sub) { remove(&rt, &name).await; return Err(e); } }
    // From here the hook's rule is open: it closes when this function is left, however it is left (review finding 3).
    let _down = hook.as_ref().map(HookDown);
    // Windows: the broker sees the job's relay in WSL, so it answers WSL's subnet; the relay answers only the job's.
    #[cfg(windows)]
    let (job_sub, sub) = (sub, net.subnet);

    // 2. The broker, answering only this subnet.
    let broker = Arc::new(Broker { gate: gate.into(), pavilion: pavilion.into(), job: spec.job.clone(), key, grants: spec.grants.clone(), subnet: sub,
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None, slot: spec.slot.as_deref().and_then(|s| crate::accounts::door_for(s, &spec.job)).map(Arc::new), packages: spec.packages.clone() });
    let (port, broker_task) = match broker.serve().await { Ok(x) => x, Err(e) => { remove(&rt, &name).await; return Err(e); } };
    let broker_task = AbortOnDrop(broker_task);
    #[cfg(windows)]
    let _relay = match wsl::relay(&net, port, job_sub).await { Ok(r) => r, Err(e) => { drop(broker_task); remove(&rt, &name).await; return Err(e); } };

    // 3. The sandbox, with only the broker's address (and SSH through it, when the image has ssh).
    let broker_url = format!("PAVILION_BROKER=http://{gw}:{port}");
    let cmd = with_ssh_setup(&spec.cmd);
    let (proj_l, job_env) = (format!("pavilion.project={}", spec.project), format!("PAVILION_JOB={}", spec.job));
    let mut args: Vec<String> = vec!["run".into()];
    if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
    args.extend(sandbox_flags(&rt, &name, &spec));
    args.extend(env_args(&spec.env, &format!("http://{gw}:{port}")));
    for a in ["--label", &label, "--label", &proj_l, "-e", &broker_url, "-e", &job_env, &spec.image, "sh", "-c", &cmd] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(runtime_command(rt.cli()).args(&args).output(), spec.timeout_s, format!("sandbox: {}", rt.describe())).await;
    // 4. Nothing is kept: sandbox, disk and network go; the next job (or project) starts from scratch. The hook's rule
    // closes after the network goes (`_down`, when this returns).
    drop(broker_task);
    remove(&rt, &name).await;
    Ok(Outcome { exit_code, output: tail(output), note })
}

/// The same task's steps on this machine run in one sandbox kept warm between them (caches and build output stay).
/// Each job still gets its own broker with only its own grants; the sandbox goes after `keep_s` idle seconds.
async fn run_warm(spec: JobSpec, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Outcome> {
    let rt = detect()?;
    #[cfg(windows)]
    let net = wsl::ensure_ready().await?;
    let w = spec.warm.as_ref().unwrap();
    let (name, gw, sub, reused) = {
        let mut m = warm_boxes().lock().await;
        match m.get_mut(&w.key) {
            Some(b) if b.project == spec.project && b.image == spec.image && !b.busy => { b.busy = true; b.job = spec.job.clone(); (b.name.clone(), b.gw.clone(), b.sub, true) }
            Some(_) => return Err(anyhow!("the warm sandbox for this task is busy or belongs to something else")),
            None => {
                let name = format!("pav-w{}", &spec.job.trim_start_matches("job_"));
                let label = format!("pavilion.job=warm-{}", spec.job);
                let (gw, sub) = make_network(&rt, &name, &label).await?;
                let mut args: Vec<String> = vec!["run".into(), "-d".into()];
                if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
                args.extend(sandbox_flags(&rt, &name, &spec));
                for a in ["--label", &label, "--label", &format!("pavilion.project={}", spec.project), &spec.image, "sleep", "86400"] { args.push(a.to_string()); }
                if let Err(e) = cli(&rt, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>()).await { remove(&rt, &name).await; return Err(e); }
                m.insert(w.key.clone(), WarmBox { name: name.clone(), project: spec.project.clone(), image: spec.image.clone(), gw: gw.clone(), sub,
                    memory_mib: spec.memory_mib, last: std::time::Instant::now(), keep: Duration::from_secs(w.keep_s.clamp(30, 3600)), busy: true, job: spec.job.clone() });
                (name, gw, sub, false)
            }
        }
    };
    #[cfg(windows)]
    let (job_sub, sub) = (sub, net.subnet);
    let broker = Arc::new(Broker { gate: gate.into(), pavilion: pavilion.into(), job: spec.job.clone(), key, grants: spec.grants.clone(), subnet: sub,
        http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None, slot: spec.slot.as_deref().and_then(|s| crate::accounts::door_for(s, &spec.job)).map(Arc::new), packages: spec.packages.clone() });
    let (port, broker_task) = broker.serve().await?;
    #[cfg(windows)]
    let _relay = match wsl::relay(&net, port, job_sub).await { Ok(r) => r, Err(e) => {
        broker_task.abort(); if let Some(b) = warm_boxes().lock().await.get_mut(&w.key) { b.busy = false; } return Err(e); } };
    let (broker_url, job_env) = (format!("PAVILION_BROKER=http://{gw}:{port}"), format!("PAVILION_JOB={}", spec.job));
    let cmd = with_ssh_setup(&spec.cmd);
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env_args(&spec.env, &format!("http://{gw}:{port}")));
    for a in ["-e", &broker_url, "-e", &job_env, &name, "sh", "-c", &cmd] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(runtime_command(rt.cli()).args(&args).output(), spec.timeout_s,
        format!("sandbox: {} · warm, {}", rt.describe(), if reused { "reused from this task's last step" } else { "new" })).await;
    broker_task.abort();
    {
        let mut m = warm_boxes().lock().await;
        // A step that ran out of time may have left the sandbox in a bad state: don't reuse it.
        if note.starts_with("stopped after") { if let Some(b) = m.remove(&w.key) { remove(&rt, &b.name).await; } }
        else if let Some(b) = m.get_mut(&w.key) { b.busy = false; b.last = std::time::Instant::now(); }
    }
    Ok(Outcome { exit_code, output: tail(output), note })
}

/* ---------- long-lived sandboxes for hosted roles (roles.rs) ---------- */

/// Starts a sandbox that stays up between turns, on a host-only network of its own, with the same flags as a job's.
/// Returns where its broker answers (the network's gateway) and its subnet.
#[cfg_attr(windows, allow(unreachable_code, unused_variables))]
pub async fn start_long(name: &str, label: &str, image: &str, memory_mib: u64, cpus: u32) -> Result<(String, (u32, u32))> {
    #[cfg(windows)]
    return Err(anyhow!("hosted roles run on macOS and Linux for now"));
    let rt = detect()?;
    let (gw, sub) = make_network(&rt, name, label).await?;
    let spec = JobSpec { job: String::new(), project: String::new(), image: image.into(), cmd: String::new(), cpus, memory_mib, timeout_s: 0, grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false };
    let mut args: Vec<String> = vec!["run".into(), "-d".into()];
    if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
    args.extend(sandbox_flags(&rt, name, &spec));
    for a in ["--label", label, image, "tail", "-f", "/dev/null"] { args.push(a.into()); }
    if let Err(e) = cli(&rt, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>()).await { remove(&rt, name).await; return Err(e); }
    Ok((gw, sub))
}

/// Whether an Apple `container list --format json` row is running. Container 1.5 made `status` an object
/// (`{"state": "running", "networks": …}`); earlier versions gave the bare word. Reading only the word made every host
/// role's sandbox look dead, so roles.rs restarted it on every renewal (found 25 Nov 2026 by streams-e2e).
pub fn apple_running(c: &Value) -> bool { c["status"] == "running" || c["status"]["state"] == "running" }

/// Whether a sandbox the node started is still running.
pub async fn alive(name: &str) -> bool {
    let Ok(rt) = detect() else { return false };
    match rt {
        Runtime::Apple => json(&rt, &["list", "--all", "--format", "json"]).await.iter().any(|c| c["configuration"]["id"] == name && apple_running(c)),
        Runtime::Podman { .. } => cli(&rt, &["inspect", "--format", "{{.State.Running}}", name]).await.map_or(false, |s| s.trim() == "true"),
    }
}

/// Runs a script in a long-lived sandbox with these environment variables; (exit code, output, note).
pub async fn exec_in(name: &str, env: &[(String, String)], script: &str, timeout_s: u64) -> (i32, String, String) {
    let rt = match detect() { Ok(rt) => rt, Err(e) => return (-1, String::new(), e.to_string()) };
    let mut args: Vec<String> = vec!["exec".into()];
    for (k, v) in env { args.push("-e".into()); args.push(format!("{k}={v}")); }
    for a in [name, "sh", "-c", script] { args.push(a.into()); }
    let (code, out, note) = finish(runtime_command(rt.cli()).args(&args).kill_on_drop(true).output(), timeout_s, format!("sandbox: {}", rt.describe())).await;
    (code, tail(out), note)
}

/// A file's bytes from inside a long-lived sandbox, through the runtime's `exec` (`head -c`, so never more than `max`
/// bytes cross; a file that fills `max` is refused as too big). The path is the node's own, never the Gate's or the agent's.
pub async fn read_bytes(name: &str, path: &str, max: usize) -> Result<Vec<u8>> {
    let rt = detect()?;
    let cap = (max + 1).to_string();
    let child = runtime_command(rt.cli()).args(["exec", name, "head", "-c", &cap, path]).kill_on_drop(true).output();
    let out = tokio::time::timeout(Duration::from_secs(10), child).await.map_err(|_| anyhow!("reading {path} took over 10 s"))?.context("running the sandbox's exec")?;
    if !out.status.success() { return Err(anyhow!("{}", String::from_utf8_lossy(&out.stderr).trim().chars().take(160).collect::<String>())); }
    if out.stdout.len() > max { return Err(anyhow!("{path} is over {} MB", max / 1_000_000)); }
    Ok(out.stdout)
}

/// A long-running command in a sandbox, with its output to read as it comes (a live stream's screen, screen.rs). The
/// script is the node's own. The process ends when the returned child is dropped.
pub fn exec_stream(name: &str, script: &str, input: bool) -> Result<tokio::process::Child> {
    let rt = detect()?;
    let mut c = runtime_command(rt.cli());
    if input { c.args(["exec", "-i", name, "sh", "-c", script]).stdin(std::process::Stdio::piped()); } else { c.args(["exec", name, "sh", "-c", script]).stdin(std::process::Stdio::null()); }
    c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true).spawn().context("running the sandbox's exec")
}

/// Writes an executable file into a long-lived sandbox through the runtime's `exec -i` (the guest program, stream.rs).
/// The path is the node's own; the file is written beside it and moved into place, so a half-written one never runs.
pub async fn write_file(name: &str, path: &str, bytes: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let rt = detect()?;
    let script = format!("mkdir -p \"$(dirname '{path}')\" && cat > '{path}.new' && chmod 755 '{path}.new' && mv '{path}.new' '{path}'");
    let mut child = runtime_command(rt.cli()).args(["exec", "-i", name, "sh", "-c", &script]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped())
        .kill_on_drop(true).spawn().context("running the sandbox's exec")?;
    let mut input = child.stdin.take().ok_or_else(|| anyhow!("no input to the sandbox"))?;
    input.write_all(bytes).await?;
    drop(input);
    let out = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await.map_err(|_| anyhow!("writing {path} took over 20 s"))??;
    if !out.status.success() { return Err(anyhow!("{}", String::from_utf8_lossy(&out.stderr).trim().chars().take(160).collect::<String>())); }
    Ok(())
}

/// Removes a sandbox and its network.
pub async fn remove_named(name: &str) { if let Ok(rt) = detect() { remove(&rt, name).await; } }

/* ---------- can a sandbox reach this machine's own services? (docs/MACHINES.md §12, finding 3) ---------- */

/// Ports often open on a Mac or a Linux box (SSH, Kerberos, file sharing, Screen Sharing, AirPlay, dev servers, databases,
/// Ollama, rapportd), tried by the probe as well as whatever netstat shows.
const COMMON_PORTS: &[u16] = &[22, 80, 88, 443, 445, 548, 3000, 3306, 5000, 5173, 5432, 5900, 6379, 7000, 8000, 8080, 8443, 8812, 8820, 11434, 49152];

/// TCP ports this machine listens on beyond loopback (any user's; netstat/ss need no root).
#[cfg_attr(windows, allow(unreachable_code))]
pub fn exposed_ports() -> Vec<u16> {
    #[cfg(windows)]
    return crate::platform::windows::exposed_ports();
    let mut ports = std::collections::BTreeSet::new();
    let out = if cfg!(target_os = "macos") { // netstat prints nothing when this process's open-file limit is very high (seen here: 1048576), so lower it for netstat.
        std::process::Command::new("/bin/sh").args(["-c", "ulimit -n 10240; /usr/sbin/netstat -an"]).stdin(std::process::Stdio::null()).output() }
              else { std::process::Command::new("ss").args(["-ltnH"]).output() };
    let Ok(out) = out else { return vec![] };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let local = if cfg!(target_os = "macos") { if !line.contains("LISTEN") || !line.starts_with("tcp") { continue } f.get(3).copied() } else { f.get(3).copied() };
        let Some(local) = local else { continue };
        let (addr, port) = match local.rsplit_once(if cfg!(target_os = "macos") { '.' } else { ':' }) { Some(x) => x, None => continue };
        if addr.starts_with("127.") || addr == "::1" || addr.starts_with("[::1]") || addr.starts_with("fe80") { continue; }
        if (47100..=47199).contains(&port.parse::<u16>().unwrap_or(0)) { continue; } // our own brokers
        if let Ok(p) = port.parse::<u16>() { ports.insert(p); }
    }
    ports.into_iter().collect()
}

/// Every address this computer holds now, IPv4 and IPv6 (getifaddrs; on Windows its IPv4 ones). A LAN device's address
/// is checked against these (devices/caps.rs `device_ip_ok`), so an adopted "device" is never this computer itself.
#[cfg_attr(windows, allow(unreachable_code))]
pub fn own_ips() -> Vec<std::net::IpAddr> {
    #[cfg(windows)]
    return crate::platform::windows::host_ipv4s().iter().filter_map(|s| s.parse().ok()).collect();
    #[cfg(unix)]
    {
        let mut out = vec![];
        // SAFETY: getifaddrs gives a list we only read and then free; every pointer is checked before use.
        unsafe {
            let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut ifap) != 0 { return out; }
            let mut p = ifap;
            while !p.is_null() {
                let a = &*p;
                if !a.ifa_addr.is_null() {
                    match (*a.ifa_addr).sa_family as i32 {
                        libc::AF_INET => { let sin = &*(a.ifa_addr as *const libc::sockaddr_in); out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))); }
                        libc::AF_INET6 => {
                            let mut b = (*(a.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr;
                            if b[0] == 0xfe && b[1] & 0xc0 == 0x80 { b[2] = 0; b[3] = 0; } // macOS keeps the scope in bytes 2–3
                            out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(b)));
                        }
                        _ => {}
                    }
                }
                p = a.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
        out
    }
}

/// This machine's own addresses beyond loopback (the LAN address, say), IPv4.
#[cfg_attr(windows, allow(unreachable_code))]
fn host_ipv4s() -> Vec<String> {
    #[cfg(windows)]
    return crate::platform::windows::host_ipv4s();
    let Ok(out) = std::process::Command::new("ifconfig").output() else { return vec![] };
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| {
        let l = l.trim(); let ip = l.strip_prefix("inet ")?.split_whitespace().next()?;
        if ip.starts_with("127.") || ip.starts_with("10.89.") { None } else { Some(ip.to_string()) }
    }).collect()
}

/// This computer's IPv6 addresses on the interface that holds `gw` (a job network's gateway), written as a VM on that
/// network dials them: link-local ones with the VM's own interface (`%eth0`). A job VM always has a link-local address
/// and can reach these, which IPv4 rules don't cover (security audit 23 Nov 2026 #5).
#[cfg(unix)]
pub fn host_ipv6_beside(gw: &str) -> Vec<String> {
    use std::ffi::CStr;
    let Ok(gw4) = gw.parse::<std::net::Ipv4Addr>() else { return vec![] };
    let mut out = vec![];
    // SAFETY: getifaddrs gives a list we only read and then free; every pointer is checked before use.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 { return out; }
        let mut iface: Option<String> = None;
        let mut p = ifap;
        while !p.is_null() {
            let a = &*p;
            if !a.ifa_addr.is_null() && (*a.ifa_addr).sa_family as i32 == libc::AF_INET {
                let sin = &*(a.ifa_addr as *const libc::sockaddr_in);
                if u32::from_be(sin.sin_addr.s_addr) == u32::from(gw4) { iface = Some(CStr::from_ptr(a.ifa_name).to_string_lossy().into_owned()); }
            }
            p = a.ifa_next;
        }
        if let Some(name) = iface {
            p = ifap;
            while !p.is_null() {
                let a = &*p;
                if !a.ifa_addr.is_null() && (*a.ifa_addr).sa_family as i32 == libc::AF_INET6 && CStr::from_ptr(a.ifa_name).to_string_lossy() == name {
                    let sin6 = &*(a.ifa_addr as *const libc::sockaddr_in6);
                    let mut b = sin6.sin6_addr.s6_addr;
                    if b[0] == 0xfe && b[1] & 0xc0 == 0x80 { b[2] = 0; b[3] = 0; out.push(format!("{}%eth0", std::net::Ipv6Addr::from(b))); } // macOS keeps the scope in bytes 2–3
                    else { out.push(std::net::Ipv6Addr::from(b).to_string()); }
                }
                p = a.ifa_next;
            }
        }
        libc::freeifaddrs(ifap);
    }
    out
}

static CONTAINED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Whether the last exposure check ran and found nothing a sandbox could reach (link.rs sets it). Hosted roles wait for
/// it as jobs do (security audit 23 Nov 2026 #8).
pub fn contained() -> bool { CONTAINED.load(std::sync::atomic::Ordering::SeqCst) }
pub fn set_contained(v: bool) { CONTAINED.store(v, std::sync::atomic::Ordering::SeqCst) }

/// Starts a throwaway sandbox on a job network and tries every exposed port, on the job gateway and on this machine's
/// other addresses. Returns what it could reach (empty is the only safe answer).
pub async fn probe_exposure() -> Result<Vec<String>> {
    let rt = detect()?;
    #[cfg(windows)]
    wsl::ensure_ready().await?;
    // A canary: a port this node opens on all addresses, outside the broker range. If a sandbox can reach it, the
    // firewall rule isn't in place, whatever else is listening. (Listing other programs' sockets isn't reliable:
    // some processes see none of them.)
    let canary = std::net::TcpListener::bind(("0.0.0.0", 0))?;
    let canary_port = canary.local_addr()?.port();
    // And one on IPv6, for the job bridge's link-local and unique-local addresses.
    let canary6 = std::net::TcpListener::bind(("::", 0)).ok();
    let canary6_port = canary6.as_ref().and_then(|c| c.local_addr().ok()).map(|a| a.port());
    let mut ports: Vec<u16> = exposed_ports();
    for p in COMMON_PORTS { if !ports.contains(p) { ports.push(*p); } }
    ports.push(canary_port);
    if let Some(p) = canary6_port { ports.push(p); }
    let name = format!("pav-probe-{}", rand::random::<u32>());
    let subnet = format!("10.89.{}.0/24", 251 + rand::random::<u8>() % 4);
    cli(&rt, &["network", "create", "--internal", "--subnet", &subnet, "--label", "pavilion.job=probe", &name]).await?;
    let inspect: Value = serde_json::from_str(&cli(&rt, &["network", "inspect", &name]).await?)?;
    let (gw, _) = gateway_and_subnet(&rt, &inspect);
    let mut targets = vec![gw.clone()]; targets.extend(host_ipv4s());
    #[cfg(unix)]
    targets.extend(host_ipv6_beside(&gw));
    // All at once: with the firewall in place every attempt waits out its timeout, so one by one would take minutes.
    // IPv6 too: once its addresses settle, the VM asks who is on its link (this computer answers on its bridge) and tries
    // them as well. Seen on 23 Nov 2026: Screen Sharing, Kerberos and DNS on this Mac answered a VM over link-local IPv6.
    let script = format!("sleep 3; ping -6 -c 2 -W 1 ff02::1%eth0 >/dev/null 2>&1; me=$(ip -6 addr show dev eth0 2>/dev/null | awk '/inet6/{{print $2}}' | cut -d/ -f1); \
        v6=$(ip -6 neigh show dev eth0 2>/dev/null | awk '{{print $1}}' | while read a; do case \" $me \" in *\" $a \"*) ;; *) echo \"$a%eth0\";; esac; done); \
        for h in {} $v6; do for p in {}; do (timeout 2 nc -w 1 $h $p </dev/null >/dev/null 2>&1 && echo OPEN $h:$p) & done; done; wait; true",
        targets.join(" "), ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "));
    let mut args: Vec<String> = match rt {
        Runtime::Apple => ["run", "--progress", "none", "--name", &name, "--network", &name, "--no-dns", "--arch", "arm64", "-m", "256M", "-c", "1"].iter().map(|s| s.to_string()).collect(),
        // NET_RAW only for this probe's own fixed script: its IPv6 neighbour ping.
        Runtime::Podman { oci } => ["run", "--name", &name, "--network", &name, "--dns", "none", "--runtime", oci, "--memory", "256m", "--cap-drop", "ALL", "--cap-add", "NET_RAW"].iter().map(|s| s.to_string()).collect(),
    };
    for a in ["--label", "pavilion.job=probe", "--label", &node_label(), "docker.io/library/alpine:3.22", "sh", "-c", &script] { args.push(a.into()); }
    let out = tokio::time::timeout(Duration::from_secs(120), runtime_command(rt.cli()).args(&args).output()).await;
    remove(&rt, &name).await;
    let out = out.map_err(|_| anyhow!("the exposure probe timed out"))??;
    #[allow(unused_mut)]
    let mut open: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.strip_prefix("OPEN ")).map(String::from).collect();
    // Windows: also from the distro itself, as its user (what a sandbox escape gets; the distro's egress table) and as
    // root (all of WSL; the Windows firewall rules).
    #[cfg(windows)]
    {
        let hosts: Vec<std::net::Ipv4Addr> = targets[1..].iter().filter_map(|t| t.parse().ok()).collect();
        for (who, layer) in [(wsl::USER, "the distro's egress rules"), ("root", "the Windows firewall rules")] {
            open.extend(wsl::probe(who, &hosts, &ports).await?.into_iter().map(|hp| format!("{hp} from WSL as {who} ({layer} aren't in place)")));
        }
    }
    drop(canary); drop(canary6);
    Ok(open.into_iter().map(|hp| {
        let at = |port: u16| hp.split_whitespace().next().map_or(false, |a| a.ends_with(&format!(":{port}")));
        if at(canary_port) || canary6_port.map_or(false, at) { format!("{hp} (the node's canary: the firewall rule isn't loaded)") } else { hp }
    }).collect())
}

#[cfg(test)]
mod sweep_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_node_sweeps_only_its_own_sandboxes() {
        let me = "a1b2c3d4e5f60718";
        assert!(sweepable(&json!({ "pavilion.job": "job_x", "pavilion.node": me }), me, false), "ours");
        assert!(!sweepable(&json!({ "pavilion.job": "job_x", "pavilion.node": "ffffffffffffffff" }), me, true), "another node's, even for the installed node");
        assert!(sweepable(&json!({ "pavilion.job": "job_x" }), me, true), "an older node's leftover: the installed node cleans it");
        assert!(!sweepable(&json!({ "pavilion.job": "job_x" }), me, false), "but a test node (its own PAVILION_NODE_HOME) doesn't");
        assert!(!sweepable(&json!({ "pavilion.node": me }), me, true), "no pavilion.job: not a node's sandbox");
        assert!(!sweepable(&Value::Null, me, true));
        assert_eq!(node_id().len(), 16);
        assert!(node_label().starts_with("pavilion.node=") && node_id().bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn every_kind_of_sandbox_carries_the_node_label() {
        let spec = JobSpec { job: "job_x".into(), project: "p".into(), image: "alpine:3.22".into(), cmd: String::new(), cpus: 1, memory_mib: 512, timeout_s: 1,
            grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false };
        for rt in [Runtime::Apple, Runtime::Podman { oci: "krun" }] {
            let f = sandbox_flags(&rt, "pav-job_x", &spec);
            assert!(f.windows(2).any(|w| w[0] == "--label" && w[1] == node_label()), "{f:?}");
        }
        let m = crate::media::vm::vm_args(&Runtime::Apple, "pav-media-x-0", "mj_x", std::path::Path::new("/j/in"), std::path::Path::new("/j/out"), crate::media::vm::Kind::Audio);
        let img = m.iter().position(|a| a == crate::media::vm::FFMPEG_IMAGE).unwrap();
        assert!(m[..img].windows(2).any(|w| w[0] == "--label" && w[1] == node_label()), "before the image: {m:?}");
    }

    #[test]
    fn rosetta_only_when_asked_and_only_on_apple_container() {
        let mut spec = JobSpec { job: "job_x".into(), project: "p".into(), image: "pavilion-android:1".into(), cmd: String::new(), cpus: 2, memory_mib: 4096, timeout_s: 1,
            grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false };
        for rt in [Runtime::Apple, Runtime::Podman { oci: "krun" }] { assert!(!sandbox_flags(&rt, "pav-job_x", &spec).contains(&"--rosetta".to_string())); }
        spec.rosetta = true;
        let apple = sandbox_flags(&Runtime::Apple, "pav-job_x", &spec);
        assert!(apple.contains(&"--rosetta".to_string()));
        // Everything else is as it was: the job's own network, no DNS, arm64, fixed memory and CPUs.
        for w in [["--network", "pav-job_x"], ["--arch", "arm64"], ["-m", "4096M"], ["-c", "2"]] { assert!(apple.windows(2).any(|x| x[0] == w[0] && x[1] == w[1]), "{w:?} {apple:?}"); }
        assert!(apple.contains(&"--no-dns".to_string()));
        assert!(!sandbox_flags(&Runtime::Podman { oci: "krun" }, "pav-job_x", &spec).contains(&"--rosetta".to_string()), "Podman has no Rosetta");
    }
}

#[cfg(test)]
mod running_tests {
    #[test]
    fn a_running_container_in_either_shape() {
        assert!(super::apple_running(&serde_json::json!({ "status": "running" })));
        assert!(super::apple_running(&serde_json::json!({ "status": { "state": "running", "networks": [] } })));
        assert!(!super::apple_running(&serde_json::json!({ "status": { "state": "stopped" } })));
        assert!(!super::apple_running(&serde_json::json!({ "status": "stopped" })));
    }
}
