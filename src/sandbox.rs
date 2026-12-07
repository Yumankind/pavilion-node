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
    /// The private destinations granted to this job (docs/PRIVATE-NETWORKS.md): its broker reaches these, from this
    /// computer, while the ceiling lists them. The sandbox learns them as `PAVILION_PRIVATE`.
    pub private: Vec<crate::private_net::Dest>,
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

/// `-e PAVILION_PRIVATE=a:443,b:5432` when the job has private destinations: what the sandbox may reach through its
/// broker (names only; the route and the checks are the broker's).
pub(crate) fn private_env_args(private: &[crate::private_net::Dest]) -> Vec<String> {
    if private.is_empty() { return vec![]; }
    vec!["-e".into(), format!("PAVILION_PRIVATE={}", private.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(","))]
}

/// Whether an image is already on this machine (the node never pulls one for an agent job).
pub async fn image_present(rt: &Runtime, image: &str) -> bool {
    match rt {
        Runtime::Apple => cli(rt, &["image", "inspect", image]).await.is_ok(),
        Runtime::Podman { .. } => cli(rt, &["image", "exists", image]).await.is_ok(),
    }
}

/// A sandbox kept running between the steps of one task. Never shared across projects: the key and the project must match.
struct WarmBox { name: String, project: String, image: String, gw: String, sub: (u32, u32), memory_mib: u64, last: std::time::Instant, keep: Duration, busy: bool, job: String,
    /// False while its sandbox is still being made (the lock isn't held meanwhile: the link and the guard ask here every 2 s).
    ready: bool }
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

/// Whether this user can use /dev/kvm: there but closed to them (not in the `kvm` group), every krun job would fail while
/// gVisor beside it works.
fn kvm() -> bool {
    #[cfg(unix)]
    return unsafe { libc::access(c"/dev/kvm".as_ptr(), libc::R_OK | libc::W_OK) } == 0;
    #[cfg(not(unix))]
    false
}

/// The strongest sandbox this machine has, or why there's none. Never falls back to running on the host.
#[cfg_attr(windows, allow(unreachable_code))]
pub fn detect() -> Result<Runtime> {
    #[cfg(windows)]
    return wsl::detect();
    if cfg!(target_os = "macos") { return if on_path("container") { Ok(Runtime::Apple) } else { Err(anyhow!("Apple container isn't installed (brew install container)")) }; }
    if !on_path("podman") { return Err(anyhow!("Podman isn't installed")); }
    if kvm() && on_path("krun") { return Ok(Runtime::Podman { oci: "krun" }); }
    if on_path("runsc") { return Ok(Runtime::Podman { oci: "runsc" }); }
    Err(anyhow!("no strong sandbox here: install krun (with /dev/kvm, open to this user) or gVisor's runsc. Plain containers are refused for pavilion jobs."))
}

/// The runtime's CLI; on Windows, Podman inside the WSL distro (the arguments are the same).
pub fn runtime_command(cli: &str) -> Command {
    #[cfg(windows)]
    if cli == "podman" { return wsl::podman(); }
    Command::new(cli)
}

/// How long one call of the runtime's tool may take. `run` may download its image first.
fn cli_limit(args: &[&str]) -> Duration { if args.first() == Some(&"run") { Duration::from_secs(30 * 60) } else { Duration::from_secs(120) } }

/// A program's output with at most `keep` bytes of each stream held: the last ones. A job that prints without end would
/// otherwise fill this computer's memory (audit of 7 Dec 2026, finding 3). Past `most` the program is ended.
pub(crate) async fn output_tail(mut c: Command, keep: usize, most: Option<Duration>) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    async fn last(mut r: impl tokio::io::AsyncRead + Unpin, keep: usize) -> std::io::Result<Vec<u8>> {
        let (mut kept, mut buf) = (Vec::new(), vec![0u8; 16 * 1024]);
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 { break; }
            kept.extend_from_slice(&buf[..n]);
            if kept.len() > keep * 2 { kept.drain(..kept.len() - keep); }
        }
        if kept.len() > keep { kept.drain(..kept.len() - keep); }
        Ok(kept)
    }
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let (out, err) = (child.stdout.take().expect("piped"), child.stderr.take().expect("piped"));
    let work = async { let (o, e, s) = tokio::join!(last(out, keep), last(err, keep), child.wait()); Ok(std::process::Output { status: s?, stdout: o?, stderr: e? }) };
    let Some(most) = most else { return work.await };
    match tokio::time::timeout(most, work).await {
        Ok(r) => r,
        Err(_) => { let _ = child.start_kill(); Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer in {} s", most.as_secs()))) }
    }
}
/// What a job's output is cut to before it is sent (`tail`: 16,000 characters, 4 bytes each at most).
const JOB_OUTPUT: usize = 64_000;

async fn cli(rt: &Runtime, args: &[&str]) -> Result<String> {
    let mut c = runtime_command(rt.cli()); c.args(args);
    let out = output_tail(c, 16 << 20, Some(cli_limit(args))).await.map_err(|e| anyhow!("running `{} {}`: {e}", rt.cli(), args.first().unwrap_or(&"")))?;
    if !out.status.success() { return Err(anyhow!("{} {}: {}", rt.cli(), args.join(" "), String::from_utf8_lossy(&out.stderr).trim())); }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn json(rt: &Runtime, args: &[&str]) -> Vec<Value> {
    cli(rt, args).await.ok().and_then(|s| serde_json::from_str::<Value>(&s).ok()).and_then(|v| v.as_array().cloned()).unwrap_or_default()
}

/// Deletes a network on Apple `container`. Right after its VM went the tool may still call it in use: tried once more.
/// (7 Dec 2026: three probe networks were left on a Mac, of the four subnets probes chose from then.)
async fn drop_network(rt: &Runtime, name: &str) {
    for wait in [2, 0] {
        match cli(rt, &["network", "delete", name]).await {
            Err(e) if wait > 0 && !e.to_string().to_lowercase().replace(' ', "").contains("notfound") => tokio::time::sleep(Duration::from_secs(wait)).await,
            _ => return,
        }
    }
}

async fn remove(rt: &Runtime, name: &str) {
    match rt {
        Runtime::Apple => { let _ = cli(rt, &["stop", name]).await; let _ = cli(rt, &["delete", "--force", name]).await; drop_network(rt, name).await; }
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
    sweep_networks(&rt, legacy, None).await;
    #[cfg(windows)]
    wsl::sweep_relays().await;
    #[cfg(unix)]
    names.extend(macos_vm::sweep());
    names
}

async fn networks(rt: &Runtime) -> Vec<Value> {
    match rt { Runtime::Apple => json(rt, &["network", "list", "--format", "json"]).await, Runtime::Podman { .. } => json(rt, &["network", "ls", "--format", "json"]).await }
}
/// The networks in a runtime's list that this node made and may delete (`sweepable`, as for sandboxes); with `before`
/// (`2026-12-07T01:32`), only those of its probes made earlier than that.
fn stale_networks(list: &[Value], me: &str, legacy: bool, before: Option<&str>) -> Vec<String> {
    list.iter().filter_map(|n| {
        let (name, labels) = if n["configuration"].is_object() { (&n["configuration"]["name"], &n["configuration"]["labels"]) } else { (&n["name"], &n["labels"]) };
        let name = name.as_str().filter(|n| n.starts_with("pav-"))?;
        let old = before.map_or(true, |b| labels["pavilion.job"] == "probe" && n["configuration"]["creationDate"].as_str().is_some_and(|c| c < b));
        (old && sweepable(labels, me, legacy)).then(|| name.to_string())
    }).collect()
}
/// Removes networks left without their sandbox (the node ended between making the two). One in use is refused by the tool.
async fn sweep_networks(rt: &Runtime, legacy: bool, before: Option<&str>) {
    for n in stale_networks(&networks(rt).await, node_id(), legacy, before) {
        let _ = match rt { Runtime::Apple => cli(rt, &["network", "delete", &n]).await, Runtime::Podman { .. } => cli(rt, &["network", "rm", &n]).await };
    }
}
/// A free /24 for a job's network (1–250) or a probe's (251–254 first, then any).
fn free_subnet(list: &[Value], probe: bool) -> Result<String> {
    use rand::seq::SliceRandom;
    let used: Vec<&str> = list.iter().flat_map(|n| [&n["status"]["ipv4Subnet"], &n["configuration"]["ipv4Subnet"], &n["subnets"][0]["subnet"]]).filter_map(Value::as_str).collect();
    let (mut jobs, mut probes): (Vec<u8>, Vec<u8>) = ((1..=250).collect(), (251..=254).collect());
    jobs.shuffle(&mut rand::thread_rng()); probes.shuffle(&mut rand::thread_rng());
    if probe { probes.extend(jobs); } else { probes = jobs; }
    probes.into_iter().map(|n| format!("10.89.{n}.0/24")).find(|c| !used.contains(&c.as_str())).ok_or_else(|| anyhow!("no free job subnet in 10.89.0.0/16"))
}

pub async fn running_memory_mib() -> u64 {
    let Ok(rt) = detect() else { return 0 };
    if rt != Runtime::Apple { return 0; } // Podman: the node's own record of running jobs is used instead.
    json(&rt, &["list", "--format", "json"]).await.iter()
        .filter(|c| c["configuration"]["labels"].get("pavilion.job").is_some())
        .map(|c| c["configuration"]["resources"]["memoryInBytes"].as_u64().unwrap_or(0) >> 20).sum()
}

pub async fn stop(job: &str) { stop_within(job, Duration::from_secs(20)).await }
/// `most`: how long reading out the files of a job without a repository may take first (keep.rs).
pub async fn stop_within(job: &str, most: Duration) {
    #[cfg(unix)]
    if macos_vm::stop_job(job) { return; }
    if let Some(stopped) = warm_waiting().lock().unwrap().get_mut(job) { *stopped = true; } // it waits for another step: it never starts
    let Ok(rt) = detect() else { return };
    let in_box = if crate::keep::wanted(job) { warm_boxes().lock().await.values().find(|b| b.busy && b.ready && b.job == job).map(|b| b.name.clone()) } else { None };
    if let Some(name) = in_box { crate::keep::collect(job, &name, most).await; }
    // A job running in a task's warm sandbox (agent jobs always do): that sandbox goes, and isn't reused.
    let warm = { let mut m = warm_boxes().lock().await; let k = m.iter().find(|(_, b)| b.busy && b.job == job).map(|(k, _)| k.clone()); k.and_then(|k| m.remove(&k)) };
    if let Some(b) = warm { remove(&rt, &b.name).await; return; }
    let name = format!("pav-{job}");
    match rt { Runtime::Apple => { let _ = cli(&rt, &["stop", &name]).await; } Runtime::Podman { .. } => { let _ = cli(&rt, &["stop", "--time", "2", &name]).await; } }
}

/// Ends the agent in a task's sandbox (the Gate's STOP_SCRIPT, gate/src/turn-stop.ts, with Gemini's): the job's script then
/// goes on to its last steps, which commit what is there and push it.
pub const END_AGENT: &str = r#"for d in /proc/[0-9]*; do
  set -f; set -- $(tr '\000' '\n' < "$d/cmdline" 2>/dev/null | head -n 3); set +f
  a=${1##*/}; b=${2##*/}
  case "$a:$b:${3:-}" in timeout:*:claude|timeout:*:codex|timeout:*:gemini|claude:*|codex:*|gemini:*|*:claude:*|*:codex:*|*:gemini:*) kill "-$SIG" "${d#/proc/}" 2>/dev/null;; esac
done; :"#;

/// Stops a job and lets it save first, `wait` at most: an agent job's agent is ended, and its sandbox goes when its script
/// has pushed, or when the time is up, whatever runs in it. Any other job has nothing to push and stops now.
pub async fn stop_saved(job: &str, wait: Duration) {
    let until = std::time::Instant::now() + wait;
    let busy = || async { warm_boxes().lock().await.iter().find(|(k, b)| k.starts_with("agent|") && b.busy && b.ready && b.job == job).map(|(_, b)| b.name.clone()) };
    let Some(name) = busy().await else { return stop_within(job, wait).await };
    let end = |sig: &'static str| { let name = name.clone(); async move { exec_in(&name, &[("SIG".into(), sig.into())], END_AGENT, 5).await } };
    let _ = tokio::time::timeout(Duration::from_secs(6).min(wait), end("TERM")).await;
    let hard = std::time::Instant::now() + wait / 4;
    let mut killed = false;
    while busy().await.is_some() && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !killed && std::time::Instant::now() > hard { killed = true; let _ = tokio::time::timeout(until.saturating_duration_since(std::time::Instant::now()).min(Duration::from_secs(6)), end("KILL")).await; }
    }
    if busy().await.is_some() { stop_within(job, Duration::from_secs(5)).await; }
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
    make_network_in(rt, name, label, &free_subnet(&networks(rt).await, false)?).await
}
async fn make_network_in(rt: &Runtime, name: &str, label: &str, subnet_arg: &str) -> Result<(String, (u32, u32))> {
    cli(rt, &["network", "create", "--internal", "--subnet", subnet_arg, "--label", label, "--label", &node_label(), name]).await?;
    let inspect = match cli(rt, &["network", "inspect", name]).await.and_then(|s| Ok(serde_json::from_str::<Value>(&s)?)) { Ok(v) => v, Err(e) => { remove(rt, name).await; return Err(e); } };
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
/// The runtime's tool with a job's own command in it: the end of what it prints (`JOB_OUTPUT`).
fn job_output(rt: &Runtime, args: &[String], end_with_us: bool) -> impl std::future::Future<Output = std::io::Result<std::process::Output>> {
    let mut c = runtime_command(rt.cli());
    c.args(args).kill_on_drop(end_with_us);
    output_tail(c, JOB_OUTPUT, None)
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
        http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None, slot: spec.slot.as_deref().and_then(|s| crate::accounts::door_for(s, &spec.job)).map(Arc::new), packages: spec.packages.clone(), private: spec.private.clone() });
    let (port, broker_task) = match broker.serve().await { Ok(x) => x, Err(e) => { remove(&rt, &name).await; return Err(e); } };
    let broker_task = AbortOnDrop(broker_task);
    #[cfg(windows)]
    let _relay = match wsl::relay(&net, port, job_sub).await { Ok(r) => r, Err(e) => { drop(broker_task); remove(&rt, &name).await; return Err(e); } };

    // 3. The sandbox, with only the broker's address (and SSH through it, when the image has ssh).
    let broker_url = format!("PAVILION_BROKER=http://{gw}:{port}");
    let cmd = crate::broker::with_private_setup(&with_ssh_setup(&spec.cmd));
    let (proj_l, job_env) = (format!("pavilion.project={}", spec.project), format!("PAVILION_JOB={}", spec.job));
    let mut args: Vec<String> = vec!["run".into()];
    if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
    args.extend(sandbox_flags(&rt, &name, &spec));
    args.extend(env_args(&spec.env, &format!("http://{gw}:{port}")));
    args.extend(private_env_args(&spec.private));
    for a in ["--label", &label, "--label", &proj_l, "-e", &broker_url, "-e", &job_env, &spec.image, "sh", "-c", &cmd] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(job_output(&rt, &args, false), spec.timeout_s, format!("sandbox: {}", rt.describe())).await;
    // 4. Nothing is kept: sandbox, disk and network go; the next job (or project) starts from scratch. The hook's rule
    // closes after the network goes (`_down`, when this returns).
    drop(broker_task);
    remove(&rt, &name).await;
    Ok(Outcome { exit_code, output: tail(output), note })
}

/// How long a job waits for its task's warm sandbox while another step is in it (or one of another image isn't gone yet).
const WARM_WAIT: Duration = Duration::from_secs(3600);
/// Jobs waiting for their sandbox, and whether the pavilion stopped them meanwhile.
fn warm_waiting() -> &'static std::sync::Mutex<HashMap<String, bool>> {
    static W: std::sync::OnceLock<std::sync::Mutex<HashMap<String, bool>>> = std::sync::OnceLock::new();
    W.get_or_init(Default::default)
}
/// Returns when the key's sandbox is free for this job, or there is none yet. Another project's is never waited for. The
/// caller still takes it under the lock: of two that wait, the second fails there, and the Gate puts it back in line.
async fn wait_turn(key: &str, project: &str, image: &str, job: &str, most: Duration, every: Duration) -> Result<()> {
    struct Done<'a>(&'a str);
    impl Drop for Done<'_> { fn drop(&mut self) { warm_waiting().lock().unwrap().remove(self.0); } }
    warm_waiting().lock().unwrap().insert(job.into(), false);
    let _done = Done(job);
    let until = std::time::Instant::now() + most;
    loop {
        match warm_boxes().lock().await.get(key) {
            None => return Ok(()),
            Some(b) if b.project != project => return Err(anyhow!("the warm sandbox for this task belongs to another project")),
            Some(b) if !b.busy && b.image == image => return Ok(()),
            Some(_) => {}
        }
        if warm_waiting().lock().unwrap().get(job) == Some(&true) { return Err(anyhow!("stopped while it waited for another step of this task")); }
        if std::time::Instant::now() >= until { return Err(anyhow!("the warm sandbox for this task is busy: another step of it was still running after {} minutes", most.as_secs() / 60)); }
        tokio::time::sleep(every).await;
    }
}

/// The same task's steps on this machine run in one sandbox kept warm between them (caches and build output stay).
/// Each job still gets its own broker with only its own grants; the sandbox goes after `keep_s` idle seconds.
async fn run_warm(spec: JobSpec, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Outcome> {
    let rt = detect()?;
    #[cfg(windows)]
    let net = wsl::ensure_ready().await?;
    let w = spec.warm.as_ref().unwrap();
    wait_turn(&w.key, &spec.project, &spec.image, &spec.job, WARM_WAIT, Duration::from_secs(2)).await?;
    // One whose sandbox ended by itself (the VM ran out of memory, the runtime restarted) would fail every later step.
    let idle = warm_boxes().lock().await.get(&w.key).filter(|b| !b.busy).map(|b| b.name.clone());
    if let Some(n) = idle { if ended(&rt, &n).await { if take_if(&w.key, |b| !b.busy && b.name == n).await { remove(&rt, &n).await; } } }
    let new = format!("pav-w{}", &spec.job.trim_start_matches("job_"));
    let (name, at) = {
        let mut m = warm_boxes().lock().await;
        match m.get_mut(&w.key) {
            Some(b) if b.project == spec.project && b.image == spec.image && !b.busy => { b.busy = true; b.job = spec.job.clone(); (b.name.clone(), Some((b.gw.clone(), b.sub))) }
            Some(_) => return Err(anyhow!("the warm sandbox for this task is busy or belongs to something else")),
            None => {
                m.insert(w.key.clone(), WarmBox { name: new.clone(), project: spec.project.clone(), image: spec.image.clone(), gw: String::new(), sub: (0, 0),
                    memory_mib: spec.memory_mib, last: std::time::Instant::now(), keep: Duration::from_secs(w.keep_s.clamp(30, 3600)), busy: true, job: spec.job.clone(), ready: false });
                (new, None)
            }
        }
    };
    // However this is left from here (an error, the job's task cut short), the sandbox doesn't stay "busy" for good.
    let mut held = Held { key: w.key.clone(), name: name.clone(), job: spec.job.clone(), done: false };
    let reused = at.is_some();
    let (gw, sub) = match at {
        Some(x) => x,
        None => {
            let label = format!("pavilion.job=warm-{}", spec.job);
            let (gw, sub) = make_network(&rt, &name, &label).await?;
            let mut args: Vec<String> = vec!["run".into(), "-d".into()];
            if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
            args.extend(sandbox_flags(&rt, &name, &spec));
            for a in ["--label", &label, "--label", &format!("pavilion.project={}", spec.project), &spec.image, "sleep", "86400"] { args.push(a.to_string()); }
            cli(&rt, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>()).await?;
            let mut m = warm_boxes().lock().await;
            match m.get_mut(&w.key).filter(|b| b.name == name && b.job == spec.job) {
                Some(b) => { b.gw = gw.clone(); b.sub = sub; b.ready = true; }
                None => return Err(anyhow!("stopped while its sandbox was starting")),
            }
            (gw, sub)
        }
    };
    #[cfg(windows)]
    let (job_sub, sub) = (sub, net.subnet);
    let keep_key = key.clone();
    let broker = Arc::new(Broker { gate: gate.into(), pavilion: pavilion.into(), job: spec.job.clone(), key, grants: spec.grants.clone(), subnet: sub,
        http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None, slot: spec.slot.as_deref().and_then(|s| crate::accounts::door_for(s, &spec.job)).map(Arc::new), packages: spec.packages.clone(), private: spec.private.clone() });
    // No broker: the sandbox is free again for the task's next step.
    let (port, broker_task) = match broker.serve().await { Ok(x) => x, Err(e) => { held.free().await; return Err(e); } };
    let broker_task = AbortOnDrop(broker_task);
    #[cfg(windows)]
    let _relay = match wsl::relay(&net, port, job_sub).await { Ok(r) => r, Err(e) => {
        drop(broker_task); held.free().await; return Err(e); } };
    // A job without a repository: its work folder, and the files kept from its task's last run (keep.rs).
    if let Err(e) = crate::keep::before(&spec.job, &name, reused, gate, pavilion, &keep_key).await {
        drop(broker_task);
        held.remove(&rt).await; // half set up: the next step starts a new one
        return Err(anyhow!(e));
    }
    let (broker_url, job_env) = (format!("PAVILION_BROKER=http://{gw}:{port}"), format!("PAVILION_JOB={}", spec.job));
    let cmd = crate::broker::with_private_setup(&with_ssh_setup(&spec.cmd));
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env_args(&spec.env, &format!("http://{gw}:{port}")));
    args.extend(private_env_args(&spec.private));
    for a in ["-e", &broker_url, "-e", &job_env, &name, "sh", "-c", &cmd] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(job_output(&rt, &args, false), spec.timeout_s,
        format!("sandbox: {} · warm, {}", rt.describe(), if reused { "reused from this task's last step" } else { "new" })).await;
    drop(broker_task);
    crate::keep::collect(&spec.job, &name, Duration::from_secs(30)).await; // however it ended, and before anything else uses the sandbox
    // A step that ran out of time may have left the sandbox in a bad state: don't reuse it.
    if note.starts_with("stopped after") { held.remove(&rt).await; } else { held.free().await; }
    Ok(Outcome { exit_code, output: tail(output), note })
}

/// Takes a warm sandbox off the list when it is the one meant. The caller then removes it, outside the lock.
async fn take_if(key: &str, which: impl Fn(&WarmBox) -> bool) -> bool {
    let mut m = warm_boxes().lock().await;
    let hit = m.get(key).is_some_and(which);
    if hit { m.remove(key); }
    hit
}
/// A job's hold on its task's warm sandbox: by the sandbox's name and the job, since after a stop the same key may
/// already be another job's. Dropped without `free` or `remove`, it removes the sandbox.
struct Held { key: String, name: String, job: String, done: bool }
impl Held {
    async fn free(&mut self) {
        if let Some(b) = warm_boxes().lock().await.get_mut(&self.key).filter(|b| b.name == self.name && b.job == self.job) { b.busy = false; b.last = std::time::Instant::now(); }
        self.done = true;
    }
    async fn remove(&mut self, rt: &Runtime) {
        take_if(&self.key, |b| b.name == self.name && b.job == self.job).await;
        self.done = true;
        remove(rt, &self.name).await;
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        if self.done { return; }
        let (key, name, job) = (self.key.clone(), self.name.clone(), self.job.clone());
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move { take_if(&key, |b| b.name == name && b.job == job).await; if let Ok(rt) = detect() { remove(&rt, &name).await; } });
        }
    }
}
/// Whether the runtime says this sandbox isn't running any more. No answer is no reason to throw one away.
async fn ended(rt: &Runtime, name: &str) -> bool {
    match rt {
        Runtime::Apple => cli(rt, &["list", "--all", "--format", "json"]).await.ok().and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
            .is_some_and(|l| !l.iter().any(|c| c["configuration"]["id"] == name && apple_running(c))),
        Runtime::Podman { .. } => match cli(rt, &["inspect", "--format", "{{.State.Running}}", name]).await { Ok(s) => s.trim() == "false", Err(e) => e.to_string().to_lowercase().contains("no such") },
    }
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
    let spec = JobSpec { job: String::new(), project: String::new(), image: image.into(), cmd: String::new(), cpus, memory_mib, timeout_s: 0, grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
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
    let (code, out, note) = finish(job_output(&rt, &args, true), timeout_s, format!("sandbox: {}", rt.describe())).await;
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

/// Runs one of the node's own scripts in a sandbox, with one argument and maybe some input; its output, never over `max`.
pub async fn exec_bytes(name: &str, script: &str, arg: &str, input: Option<Vec<u8>>, max: usize, most: Duration) -> Result<Vec<u8>> {
    let mut c = runtime_command(detect()?.cli());
    c.arg("exec"); if input.is_some() { c.arg("-i"); }
    c.args([name, "sh", "-c", script, "sh", arg]);
    bytes_of(c, input, max, most).await
}
pub(crate) async fn bytes_of(mut c: tokio::process::Command, input: Option<Vec<u8>>, max: usize, most: Duration) -> Result<Vec<u8>> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut child = c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn().context("running the sandbox's exec")?;
    let (stdin, out, err) = (child.stdin.take(), child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let work = async {
        let feed = async { if let (Some(mut i), Some(b)) = (stdin, input) { let _ = i.write_all(&b).await; } };
        // The rest of a long stderr is read and dropped, so it can't block the script.
        let errs = async { let (mut e, mut s) = (vec![], err); let _ = (&mut s).take(4096).read_to_end(&mut e).await; let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await; e };
        let read = async move { let mut b = vec![]; let r = out.take(max as u64 + 1).read_to_end(&mut b).await; (r, b) }; // closed once it said too much
        let ((r, b), _, e) = tokio::join!(read, feed, errs);
        r?;
        if b.len() > max { return Err(anyhow!("it says too much")); }
        if !child.wait().await?.success() { return Err(anyhow!("{}", String::from_utf8_lossy(&e).trim().chars().take(160).collect::<String>())); }
        Ok(b)
    };
    tokio::time::timeout(most, work).await.map_err(|_| anyhow!("it took over {} s", most.as_secs()))?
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
    // Asked of the system itself: many Linux computers have no `ifconfig`, and the probe then tried the gateway only.
    let mut v: Vec<String> = own_ips().into_iter().filter(|ip| ip.is_ipv4() && !ip.is_loopback()).map(|ip| ip.to_string()).filter(|ip| !ip.starts_with("10.89.")).collect();
    v.sort(); v.dedup();
    v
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

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

/// The last line a probe prints, once every attempt was made.
pub(crate) const PROBE_DONE: &str = "PROBE DONE";
/// What a probe found. One that didn't get to its end (no image, the runtime failed, no `nc` in it, out of processes)
/// proves nothing, and is an error: jobs stay refused. Until 7 Dec 2026 it read as "nothing is reachable".
pub(crate) fn probe_says(out: &str, err: &str) -> Result<Vec<String>> {
    if !out.lines().any(|l| l.trim() == PROBE_DONE) {
        let why: String = err.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("it said nothing").chars().take(200).collect();
        return Err(anyhow!("the exposure probe didn't run to its end ({why})"));
    }
    Ok(out.lines().filter_map(|l| l.trim().strip_prefix("OPEN ")).map(String::from).collect())
}
/// The probe, as its sandbox runs it. Many attempts at once, since with the firewall in place each waits out its time
/// limit; but in rounds, so that a computer with many addresses doesn't run the small VM out of processes.
/// IPv6 too: once its addresses settle, the VM asks who is on its link (this computer answers on its bridge) and tries
/// them as well. Seen on 23 Nov 2026: Screen Sharing, Kerberos and DNS on this Mac answered a VM over link-local IPv6.
fn probe_script(targets: &[String], ports: &[u16]) -> String {
    let round = ((targets.len() + 2) * ports.len() / 40).max(150);
    format!("for t in nc timeout ip awk; do command -v $t >/dev/null || {{ echo \"no $t in the probe's image\" >&2; exit 3; }}; done; \
        sleep 3; ping -6 -c 2 -W 1 ff02::1%eth0 >/dev/null 2>&1; me=$(ip -6 addr show dev eth0 2>/dev/null | awk '/inet6/{{print $2}}' | cut -d/ -f1); \
        v6=$(ip -6 neigh show dev eth0 2>/dev/null | awk '{{print $1}}' | while read a; do case \" $me \" in *\" $a \"*) ;; *) echo \"$a%eth0\";; esac; done); n=0; \
        for h in {} $v6; do for p in {}; do (timeout 2 nc -w 1 $h $p </dev/null >/dev/null 2>&1 && echo OPEN $h:$p) & n=$((n+1)); [ $((n % {round})) -ne 0 ] || wait; done; done; wait; echo {PROBE_DONE}",
        targets.join(" "), ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "))
}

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
    if rt == Runtime::Apple { sweep_networks(&rt, false, Some(&crate::accounts::iso(now_ms().saturating_sub(15 * 60_000)))).await; }
    let (gw, _) = make_network_in(&rt, &name, "pavilion.job=probe", &free_subnet(&networks(&rt).await, true)?).await?;
    let mut targets = vec![gw.clone()]; targets.extend(host_ipv4s());
    #[cfg(unix)]
    targets.extend(host_ipv6_beside(&gw));
    let script = probe_script(&targets, &ports);
    let mut args: Vec<String> = match rt {
        Runtime::Apple => ["run", "--progress", "none", "--name", &name, "--network", &name, "--no-dns", "--arch", "arm64", "-m", "256M", "-c", "1"].iter().map(|s| s.to_string()).collect(),
        // NET_RAW only for this probe's own fixed script: its IPv6 neighbour ping.
        Runtime::Podman { oci } => ["run", "--name", &name, "--network", &name, "--dns", "none", "--runtime", oci, "--memory", "256m", "--cap-drop", "ALL", "--cap-add", "NET_RAW"].iter().map(|s| s.to_string()).collect(),
    };
    for a in ["--label", "pavilion.job=probe", "--label", &node_label(), "docker.io/library/alpine:3.22", "sh", "-c", &script] { args.push(a.into()); }
    let mut c = runtime_command(rt.cli()); c.args(&args);
    let out = output_tail(c, 4 << 20, Some(Duration::from_secs(180))).await;
    remove(&rt, &name).await;
    let out = out.map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { anyhow!("the exposure probe timed out") } else { e.into() })?;
    #[allow(unused_mut)]
    let mut open = probe_says(&String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr))?;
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
            grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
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
            grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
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

#[cfg(test)]
mod warm_tests {
    use super::*;
    fn box_of(image: &str, busy: bool) -> WarmBox {
        WarmBox { name: "pav-wt".into(), project: "shop".into(), image: image.into(), gw: String::new(), sub: (0, 0), memory_mib: 1, last: std::time::Instant::now(), keep: Duration::from_secs(60), busy, job: "job_first".into(), ready: true }
    }
    #[tokio::test]
    async fn a_second_step_waits_for_its_sandbox_and_can_be_stopped() {
        let (ms, long) = (Duration::from_millis(10), Duration::from_secs(20));
        wait_turn("t/none", "shop", "a", "job_w0", long, ms).await.unwrap(); // no sandbox yet
        warm_boxes().lock().await.insert("t/one".into(), box_of("a", true));
        // Busy: it gives up only after its time, in words the Gate puts back in line.
        let e = wait_turn("t/one", "shop", "a", "job_w1", ms * 3, ms).await.unwrap_err().to_string();
        assert!(e.starts_with("the warm sandbox for this task is busy"), "{e}");
        assert!(wait_turn("t/one", "other", "a", "job_w2", long, ms).await.is_err()); // never another project's
        let waits = tokio::spawn(async move { wait_turn("t/one", "shop", "a", "job_w3", long, ms).await });
        tokio::time::sleep(ms * 5).await;
        assert!(!waits.is_finished());
        warm_boxes().lock().await.get_mut("t/one").unwrap().busy = false;
        waits.await.unwrap().unwrap();
        // Stopped while it waits.
        warm_boxes().lock().await.get_mut("t/one").unwrap().busy = true;
        let waits = tokio::spawn(async move { wait_turn("t/one", "shop", "a", "job_w4", long, ms).await });
        tokio::time::sleep(ms * 5).await;
        *warm_waiting().lock().unwrap().get_mut("job_w4").unwrap() = true;
        assert!(waits.await.unwrap().unwrap_err().to_string().starts_with("stopped while it waited"));
        assert!(!warm_waiting().lock().unwrap().contains_key("job_w4"));
        warm_boxes().lock().await.remove("t/one");
    }
}

/// The checks of 7 Dec 2026 (docs/security-audit-2026-12-07-node.md).
#[cfg(test)]
mod audit_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_probe_that_did_not_finish_proves_nothing() {
        assert!(probe_says("", "Error: image not found\n").unwrap_err().to_string().contains("image not found"));
        assert!(probe_says("OPEN 10.89.251.1:22\n", "").is_err(), "cut short");
        assert_eq!(probe_says("PROBE DONE\n", "").unwrap(), Vec::<String>::new());
        assert_eq!(probe_says("OPEN 10.89.251.1:22\r\nPROBE DONE\r\n", "").unwrap(), vec!["10.89.251.1:22"]);
    }

    /// The probe's own script under `sh`, with stand-ins for `nc` and `timeout`: nothing is dialled.
    #[cfg(unix)]
    #[test]
    fn the_probe_tries_everything_and_says_when_it_cannot() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pav-probe-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); std::fs::create_dir_all(&dir).unwrap();
        let tool = |n: &str, body: &str| { let p = dir.join(n); std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap(); std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap(); };
        for t in ["ip", "ping", "sleep"] { tool(t, ":"); }
        tool("timeout", "shift; exec \"$@\"");
        let path = format!("{}:/usr/bin:/bin", dir.display());
        // A Mac's /bin/sh is bash 3.2, which can't read a `case` inside `$(…)`; dash is kin to the shell in the probe's image.
        let sh = if std::path::Path::new("/bin/dash").exists() { "/bin/dash" } else { "/bin/sh" };
        let run = |s: &str, path: &str| { let o = std::process::Command::new(sh).args(["-c", s]).env("PATH", path).output().unwrap(); probe_says(&String::from_utf8_lossy(&o.stdout), &String::from_utf8_lossy(&o.stderr)) };
        let (targets, ports) = (vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()], (1..=90).collect::<Vec<u16>>());
        tool("nc", "[ \"$3:$4\" = 10.0.0.2:90 ] || [ \"$3:$4\" = 10.0.0.1:1 ]");
        let mut open = run(&probe_script(&targets, &ports), &path).unwrap(); open.sort();
        assert_eq!(open, vec!["10.0.0.1:1", "10.0.0.2:90"]); // 180 attempts: more than one round
        let only = dir.join("bin"); std::fs::create_dir_all(&only).unwrap(); // a PATH with no nc at all
        assert!(run(&probe_script(&targets, &ports), &only.to_string_lossy()).unwrap_err().to_string().contains("no nc in the probe's image"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaked_networks_never_use_up_the_probes_subnets() {
        // As found on a Mac on 7 Dec 2026: three of the four probe subnets held by networks left behind; here all four.
        let leaked: Vec<Value> = (251..=254).map(|n| json!({ "configuration": { "creationDate": "2026-12-07T01:32:58Z", "labels": { "pavilion.job": "probe" }, "name": format!("pav-probe-{n}") },
            "id": format!("pav-probe-{n}"), "status": { "ipv4Subnet": format!("10.89.{n}.0/24") } })).collect();
        let s = free_subnet(&leaked, true).unwrap();
        assert!(s.starts_with("10.89.") && !leaked.iter().any(|l| l["status"]["ipv4Subnet"] == s), "{s}");
        assert!(["10.89.251.0/24", "10.89.252.0/24"].contains(&free_subnet(&leaked[2..], true).unwrap().as_str()));
        let podman: Vec<Value> = (1..=250).map(|n| json!({ "name": "x", "subnets": [{ "subnet": format!("10.89.{n}.0/24") }] })).collect();
        assert!(free_subnet(&podman, false).is_err() && free_subnet(&podman[1..], false).unwrap() == "10.89.1.0/24");
        // Old ones from before the node label: the installed node's to clean, a test node's never.
        assert_eq!(stale_networks(&leaked, "me", true, None).len(), 4);
        assert!(stale_networks(&leaked, "me", false, None).is_empty());
        let net = |name: &str, job: &str, node: &str, at: &str| json!({ "configuration": { "name": name, "creationDate": at, "labels": { "pavilion.job": job, "pavilion.node": node } } });
        let l = [net("pav-probe-1", "probe", "me", "2026-12-07T01:00:00Z"), net("pav-probe-2", "probe", "me", "2026-12-07T09:00:00Z"), net("pav-job_1", "job_1", "me", "2026-12-07T01:00:00Z"),
            net("pav-probe-3", "probe", "other", "2026-12-07T01:00:00Z"), json!({ "configuration": { "name": "default", "labels": {} } })];
        assert_eq!(stale_networks(&l, "me", true, Some("2026-12-07T08:45")), vec!["pav-probe-1"]);
        assert_eq!(stale_networks(&l, "me", true, None), vec!["pav-probe-1", "pav-probe-2", "pav-job_1"]);
        assert_eq!(stale_networks(&[json!({ "name": "pav-x", "labels": { "pavilion.job": "x", "pavilion.node": "me" } })], "me", false, None), vec!["pav-x"]); // Podman's shape
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_end_of_a_jobs_output_is_held() {
        let sh = |s: &str| { let mut c = Command::new("/bin/sh"); c.args(["-c", s]); c };
        let o = output_tail(sh("head -c 5000000 /dev/zero | tr '\\0' a; echo END; echo bad >&2; exit 3"), 1000, None).await.unwrap();
        assert_eq!((o.status.code(), o.stdout.len()), (Some(3), 1000));
        assert!(o.stdout.ends_with(b"aEND\n") && o.stderr == b"bad\n");
        let t = std::time::Instant::now();
        let e = output_tail(sh("exec sleep 30"), 1000, Some(Duration::from_millis(200))).await.unwrap_err();
        assert!(e.kind() == std::io::ErrorKind::TimedOut && t.elapsed() < Duration::from_secs(5));
        assert!(cli_limit(&["run", "-d"]) > cli_limit(&["stop"]));
    }

    #[tokio::test]
    async fn a_job_lets_go_of_its_own_sandbox_only() {
        let mk = |name: &str, job: &str| WarmBox { name: name.into(), project: "shop".into(), image: "a".into(), gw: String::new(), sub: (0, 0), memory_mib: 1, last: std::time::Instant::now(),
            keep: Duration::from_secs(60), busy: true, job: job.into(), ready: true };
        // job_old was stopped; its key is already job_new's, in another sandbox. job_old winding down must not free it.
        warm_boxes().lock().await.insert("t/held".into(), mk("pav-wnew", "job_new"));
        Held { key: "t/held".into(), name: "pav-wold".into(), job: "job_old".into(), done: false }.free().await;
        assert!(warm_boxes().lock().await["t/held"].busy);
        assert!(!take_if("t/held", |b| b.name == "pav-wold").await);
        Held { key: "t/held".into(), name: "pav-wnew".into(), job: "job_new".into(), done: false }.free().await;
        assert!(!warm_boxes().lock().await["t/held"].busy);
        assert!(take_if("t/held", |b| b.name == "pav-wnew").await);
    }
}
