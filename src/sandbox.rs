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
/// A variable whose value stays off the command line, where every user of this computer can read it with `ps`
/// (docs/security-audit-2026-12-07-node.md). Only the node's own names: a value handed over in the environment of the
/// runtime's tool must never be one that tool, or the system loading it, reads for itself (PATH, HOME, DYLD_…, LD_…).
fn quiet(k: &str) -> bool { k.strip_prefix("PAVILION_").is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')) }

/// What a sandbox's process gets as environment. `args` names the quiet ones (`-e NAME`: the runtime's tool takes the
/// value from its own environment, which only its user and root can read) and writes the others out; `command` sets
/// those values. Both from one list, so a name never goes without its value (it would copy this computer's own).
#[derive(Clone, Default)]
pub(crate) struct SandboxEnv(Vec<(String, String)>);
impl SandboxEnv {
    pub(crate) fn new(env: &[(String, String)], broker: &str) -> SandboxEnv { SandboxEnv(with_broker(env, broker)) }
    pub(crate) fn add(&mut self, k: &str, v: String) { self.0.push((k.into(), v)); }
    pub(crate) fn args(&self) -> Vec<String> { self.0.iter().flat_map(|(k, v)| ["-e".to_string(), if quiet(k) { k.clone() } else { format!("{k}={v}") }]).collect() }
    fn hidden(&self) -> Vec<(String, String)> { self.0.iter().filter(|(k, _)| quiet(k)).cloned().collect() }
    /// The runtime's tool with these arguments and the quiet values, and what to write to it: on Windows its environment
    /// doesn't reach the distro, so there they arrive on stdin (sandbox/wsl.rs).
    pub(crate) fn command(&self, cli: &str, args: &[String]) -> (Command, Option<Vec<u8>>) {
        let hidden = self.hidden();
        #[cfg(windows)]
        if cli == "podman" && !hidden.is_empty() { let mut c = wsl::podman_quiet(); c.args(args); return (c, Some(wsl::quiet_lines(&hidden))); }
        let mut c = runtime_command(cli);
        c.args(args).envs(hidden);
        (c, None)
    }
}

/// A job's own command: it travels as a quiet variable, and `sh -c` runs it as it always did, without the variable.
const RUN_CMD: &str = r#"c=$PAVILION_CMD; unset PAVILION_CMD; exec sh -c "$c""#;

/// A job's whole environment: its own, the private destinations it may reach through its broker
/// (`PAVILION_PRIVATE=a:443,b:5432`: names only; the route and the checks are the broker's), the broker, and its command.
fn job_env(spec: &JobSpec, broker: &str) -> SandboxEnv {
    let mut e = SandboxEnv::new(&spec.env, broker);
    if !spec.private.is_empty() { e.add("PAVILION_PRIVATE", spec.private.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(",")); }
    e.add("PAVILION_BROKER", broker.into());
    e.add("PAVILION_JOB", spec.job.clone());
    e.add("PAVILION_CMD", crate::broker::with_private_setup(&with_ssh_setup(&spec.cmd)));
    e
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
pub async fn reap_warm(all: bool) -> usize { reap_where(|_, b| all || b.last.elapsed() > b.keep).await }
/// Removes every idle warm sandbox but `keep` (the one a new job would carry on in), so the job gets their memory.
pub async fn reap_warm_for(keep: Option<&str>) -> usize { reap_where(|k, _| Some(k) != keep).await }
async fn reap_where(take: impl Fn(&str, &WarmBox) -> bool) -> usize {
    let Ok(rt) = detect() else { return 0 };
    let gone: Vec<String> = {
        let mut m = warm_boxes().lock().await;
        let keys: Vec<String> = m.iter().filter(|(k, b)| !b.busy && take(k.as_str(), b)).map(|(k, _)| k.clone()).collect();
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
pub(crate) async fn output_tail(c: Command, keep: usize, most: Option<Duration>) -> std::io::Result<std::process::Output> { output_fed(c, None, keep, most).await }
/// The same, with something to write to the program first.
pub(crate) async fn output_fed(mut c: Command, input: Option<Vec<u8>>, keep: usize, most: Option<Duration>) -> std::io::Result<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if input.is_some() { c.stdin(Stdio::piped()); }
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
    let stdin = input.and_then(|b| child.stdin.take().map(|i| (i, b)));
    let feed = async { if let Some((mut i, b)) = stdin { let _ = i.write_all(&b).await; } };
    let work = async { let (_, o, e, s) = tokio::join!(feed, last(out, keep), last(err, keep), child.wait()); Ok(std::process::Output { status: s?, stdout: o?, stderr: e? }) };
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

/// Whether a tool's refusal means the thing is gone already (Apple: `notFound`; Podman: "no such", "not found").
fn gone(e: &str) -> bool { let e = e.to_lowercase(); e.replace(' ', "").contains("notfound") || e.contains("no such") }
/// Says in the log that a network (or a dead check's sandbox) couldn't be removed, once for each. Whether it was said.
fn stays(name: &str, why: &str) -> bool {
    static SAID: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut said = SAID.lock().unwrap_or_else(|p| p.into_inner());
    if gone(why) || said.len() > 500 || !said.insert(name.into()) { return false; }
    eprintln!("couldn't remove the sandbox or network {name}, which nobody uses: {}", crate::probe::clean(why, 300));
    true
}
/// Deletes a network. Right after its VM went Apple's tool may still call it in use: tried once more.
/// (7 Dec 2026: three probe networks were left on a Mac, of the four subnets probes chose from then.)
async fn drop_network(rt: &Runtime, name: &str) {
    for wait in [2, 0] {
        match cli(rt, &["network", if *rt == Runtime::Apple { "delete" } else { "rm" }, name]).await {
            Ok(_) => return,
            Err(e) if wait > 0 && !gone(&e.to_string()) => tokio::time::sleep(Duration::from_secs(wait)).await,
            Err(e) => { stays(name, &e.to_string()); return }
        }
    }
}

async fn remove(rt: &Runtime, name: &str) {
    match rt {
        Runtime::Apple => { let _ = cli(rt, &["stop", name]).await; let _ = cli(rt, &["delete", "--force", name]).await; drop_network(rt, name).await; }
        Runtime::Podman { .. } => { let _ = cli(rt, &["rm", "--force", "--time", "2", name]).await; if let Err(e) = cli(rt, &["network", "rm", "--force", name]).await { stays(name, &e.to_string()); } }
    }
}

/// This node's id on its sandboxes: a hash of its folder, so it stays the same across restarts and differs for every
/// node home on the computer (the installed node, a test's PAVILION_NODE_HOME).
pub fn node_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| node_of(&crate::state::dir()))
}
/// The id of the node whose folder is `d`.
pub fn node_of(d: &std::path::Path) -> String { crate::signing::sha256(d.to_string_lossy().as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect() }
/// A job's sandbox and its network. Two pavilions on one computer could give two jobs the same id: a second one's names
/// carry a part of its folder's (state.rs `box_tag`), or one would stop or meet the other's.
pub fn box_of(job: &str) -> String { format!("pav-{}{job}", crate::state::box_tag()) }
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
fn sweeps_unlabelled() -> bool { crate::state::own_home().is_none() && crate::state::first() }

/// Sandboxes this node started earlier and no longer knows about (it crashed or restarted): stop them.
pub async fn sweep() -> Vec<String> {
    #[cfg(unix)]
    let Ok(rt) = detect() else { return macos_vm::sweep() };
    #[cfg(not(unix))]
    let Ok(rt) = detect() else { return vec![] };
    let (me, legacy) = (node_id(), sweeps_unlabelled());
    let mut names: Vec<String> = sandboxes(&rt).await.iter().filter_map(|c| { let (name, labels) = named(c); sweepable(labels, me, legacy).then(|| name.map(String::from)).flatten() }).collect();
    names.retain(|n| !crate::plan_box::named_elsewhere(n)); // a sign-in going on beside the node
    let cut = crate::cut::sandboxes(); // they hold the work of jobs cut short, saved first
    names.retain(|n| !cut.contains(n));
    futures_util::future::join_all(names.iter().map(|n| halt(n))).await; // at once: a service being stopped has 20 seconds in all
    for n in &names { remove(&rt, n).await; }
    sweep_networks(&rt, legacy, None).await;
    if legacy { sweep_dead_probes(&rt).await; }
    #[cfg(windows)]
    wsl::sweep_relays().await;
    #[cfg(unix)]
    names.extend(macos_vm::sweep());
    names
}

async fn sandboxes(rt: &Runtime) -> Vec<Value> {
    match rt { Runtime::Apple => json(rt, &["list", "--all", "--format", "json"]).await, Runtime::Podman { .. } => json(rt, &["ps", "--all", "--filter", "label=pavilion.job", "--format", "json"]).await }
}
async fn networks(rt: &Runtime) -> Vec<Value> {
    match rt { Runtime::Apple => json(rt, &["network", "list", "--format", "json"]).await, Runtime::Podman { .. } => json(rt, &["network", "ls", "--format", "json"]).await }
}
/// The name and labels of a row in a list of sandboxes or networks: Apple's shape, Podman's sandboxes, Podman's networks.
fn named(row: &Value) -> (Option<&str>, &Value) {
    let c = &row["configuration"];
    if c.is_object() { return (c["id"].as_str().or(c["name"].as_str()), &c["labels"]); }
    if row["Names"].is_array() { return (row["Names"][0].as_str(), &row["Labels"]); }
    (row["name"].as_str(), &row["labels"])
}
/// When a row was made, in Unix milliseconds: Apple's `creationDate` (UTC), Podman's `Created` (seconds) or `created`
/// (local time with its offset).
fn made_ms(row: &Value) -> Option<u64> {
    if let Some(s) = row["Created"].as_u64() { return Some(s * 1000); }
    let t = row["configuration"]["creationDate"].as_str().or(row["created"].as_str())?;
    let local = crate::slot_auth::rfc3339_ms(t)?;
    let tail = t.get(19..)?.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if tail == "Z" { return Some(local); }
    let (h, m) = tail.get(1..)?.split_once(':')?;
    let off = (h.parse::<u64>().ok()? * 60 + m.parse::<u64>().ok()?) * 60_000;
    match tail.as_bytes()[0] { b'+' => local.checked_sub(off), b'-' => Some(local + off), _ => None }
}
/// A probe of any node (`pav-probe-…`, labelled `pavilion.job=probe`) made before `before` (Unix ms).
fn old_probe(row: &Value, before: u64) -> bool {
    let (name, labels) = named(row);
    name.is_some_and(|n| n.starts_with("pav-probe-")) && labels["pavilion.job"] == "probe" && made_ms(row).is_some_and(|t| t < before)
}
/// Stopped probe sandboxes of any node made before `before`: a test node whose folder is gone never comes back for its
/// own, and their networks stay in use (seen 7 Dec 2026). Never a job's, never one that runs, never one without our label.
fn dead_probes(list: &[Value], before: u64) -> Vec<String> {
    let stopped = |c: &Value| ["stopped", "exited"].iter().any(|s| c["status"] == *s || c["status"]["state"] == *s || c["State"] == *s);
    list.iter().filter(|c| stopped(c) && old_probe(c, before)).filter_map(|c| named(c).0.map(String::from)).collect()
}
/// A probe ends within minutes: one this old is nobody's any more.
const DEAD_PROBE: u64 = 60 * 60_000;
/// The installed node's clean-up after other nodes' probes. Without `--force`: one that runs after all is refused by the tool.
async fn sweep_dead_probes(rt: &Runtime) {
    let before = now_ms().saturating_sub(DEAD_PROBE);
    for n in dead_probes(&sandboxes(rt).await, before) {
        match cli(rt, &[if *rt == Runtime::Apple { "delete" } else { "rm" }, &n]).await { Ok(_) => eprintln!("removed {n}, a check's sandbox left by a node that is gone"), Err(e) => { stays(&n, &e.to_string()); } }
    }
    for n in networks(rt).await.iter().filter(|n| old_probe(n, before)).filter_map(|n| named(n).0) { drop_network(rt, n).await; }
}
/// The networks in a runtime's list that this node made and may delete (`sweepable`, as for sandboxes); with `before`
/// (Unix ms), only those of its probes made earlier than that.
fn stale_networks(list: &[Value], me: &str, legacy: bool, before: Option<u64>) -> Vec<String> {
    list.iter().filter_map(|n| {
        let (name, labels) = named(n);
        let name = name.filter(|n| n.starts_with("pav-"))?;
        (before.map_or(true, |b| old_probe(n, b)) && sweepable(labels, me, legacy)).then(|| name.to_string())
    }).collect()
}
/// Removes networks left without their sandbox (the node ended between making the two). One in use is refused by the tool.
async fn sweep_networks(rt: &Runtime, legacy: bool, before: Option<u64>) {
    let cut = crate::cut::sandboxes();
    for n in stale_networks(&networks(rt).await, node_id(), legacy, before).into_iter().filter(|n| !crate::plan_box::named_elsewhere(n) && !cut.contains(n)) { drop_network(rt, &n).await; }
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

pub async fn running_memory_mib() -> u64 { others_memory_mib("").await }
/// The memory of the sandboxes running now, but for this one.
pub(crate) async fn others_memory_mib(name: &str) -> u64 {
    let Ok(rt) = detect() else { return 0 };
    if rt != Runtime::Apple { return 0; } // Podman: the node's own record of running jobs is used instead.
    json(&rt, &["list", "--format", "json"]).await.iter()
        .filter(|c| c["configuration"]["labels"].get("pavilion.job").is_some() && c["configuration"]["id"] != name)
        .map(|c| c["configuration"]["resources"]["memoryInBytes"].as_u64().unwrap_or(0) >> 20).sum()
}

/// Jobs this node was told to stop, until they begin again (the pavilion may send one again later). The runtime can only
/// stop a sandbox that is there: one still being made (its image downloads, its macOS VM boots) would come up and run to
/// its end all the same (audit of 21 Dec 2026).
static ASKED: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
fn asked<R>(f: impl FnOnce(&mut std::collections::BTreeSet<String>) -> R) -> R { f(&mut ASKED.lock().unwrap_or_else(|p| p.into_inner())) }
/// A job starts (link.rs), or is over: nobody has asked to stop it.
pub fn not_stopped(job: &str) { asked(|a| a.remove(job)); }
pub(crate) fn told_to_stop(job: &str) -> bool { asked(|a| a.contains(job)) }
/// Returns `grace` after the job is told to stop. A sandbox that is up ends by itself before that.
async fn stopped_for(job: &str, grace: Duration) {
    while !told_to_stop(job) { tokio::time::sleep(Duration::from_millis(300)).await; }
    tokio::time::sleep(grace).await;
}
/// How long the runtime's tool may go on after its job was told to stop.
const STOP_GRACE: Duration = Duration::from_secs(20);
const NEVER_UP: &str = "stopped while its sandbox was starting";

pub async fn stop(job: &str) { stop_within(job, Duration::from_secs(20)).await }
/// `most`: how long reading out the files of a job without a repository may take first (keep.rs).
pub async fn stop_within(job: &str, most: Duration) {
    asked(|a| { if a.len() > 1000 { a.clear(); } a.insert(job.into()) });
    crate::plan_box::end(job); // a turn on a subscription runs in a VM of its own
    #[cfg(unix)]
    if macos_vm::stop_job(job) { return; }
    if let Some(stopped) = warm_waiting().lock().unwrap().get_mut(job) { *stopped = true; } // it waits for another step: it never starts
    let Ok(rt) = detect() else { return };
    let in_box = if crate::keep::wanted(job) { warm_boxes().lock().await.values().find(|b| b.busy && b.ready && b.job == job).map(|b| b.name.clone()) } else { None };
    if let Some(name) = in_box { crate::keep::collect(job, &name, most).await; }
    // A job running in a task's warm sandbox (agent jobs always do): that sandbox goes, and isn't reused.
    let warm = { let mut m = warm_boxes().lock().await; let k = m.iter().find(|(_, b)| b.busy && b.job == job).map(|(k, _)| k.clone()); k.and_then(|k| m.remove(&k)) };
    if let Some(b) = warm { remove(&rt, &b.name).await; return; }
    let name = box_of(job);
    match rt { Runtime::Apple => { let _ = cli(&rt, &["stop", &name]).await; } Runtime::Podman { .. } => { let _ = cli(&rt, &["stop", "--time", "2", &name]).await; } }
}

/// Ends the agent in a task's sandbox (the Gate's STOP_SCRIPT, gate/src/turn-stop.ts, with Gemini's): the job's script then
/// goes on to its last steps, which commit what is there and push it.
pub const END_AGENT: &str = r#"for d in /proc/[0-9]*; do
  set -f; set -- $(tr '\000' '\n' < "$d/cmdline" 2>/dev/null | head -n 3); set +f
  a=${1##*/}; b=${2##*/}
  case "$a:$b:${3:-}" in timeout:*:claude|timeout:*:codex|timeout:*:gemini|timeout:*:pi|claude:*|codex:*|gemini:*|pi:*|*:claude:*|*:codex:*|*:gemini:*|*:pi:*) kill "-$SIG" "${d#/proc/}" 2>/dev/null;; esac
done; :"#;

/// Stops a job and lets it save first, `wait` at most: an agent job's agent is ended, and its sandbox goes when its script
/// has pushed, or when the time is up, whatever runs in it. Any other job has nothing to push and stops now.
pub async fn stop_saved(job: &str, wait: Duration) {
    crate::plan_box::end(job);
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

/// Ends everything in a sandbox but its first process, which keeps it up.
const END_ALL: &str = "kill -9 -1 2>/dev/null; :";
/// The same for a sandbox: as its own user, and as root where the image's user isn't.
async fn end_all(rt: &Runtime, name: &str) {
    for user in [&[][..], &["--user", "0"][..]] { let mut a = vec!["exec"]; a.extend(user); a.extend([name, "sh", "-c", END_ALL]); let _ = cli(rt, &a).await; }
}
/// The node is stopping (cut.rs): a job's agent is ended, so its script saves now; of any other job, everything is.
pub(crate) async fn end_work(job: &str, hard: bool) {
    crate::plan_box::end(job);
    let at = warm_boxes().lock().await.iter().find(|(_, b)| b.busy && b.ready && b.job == job).map(|(k, b)| (k.starts_with("agent|"), b.name.clone()));
    match at {
        Some((true, n)) => { exec_in(&n, &[("SIG".into(), if hard { "KILL" } else { "TERM" }.into())], END_AGENT, 5).await; }
        Some((false, n)) => { exec_in(&n, &[], END_ALL, 5).await; }
        None => {}
    }
}
/// Stops a sandbox and keeps its disk.
pub(crate) async fn halt(name: &str) { if let Ok(rt) = detect() { let _ = cli(&rt, &["stop", "--time", "1", name]).await; } }
/// A sandbox as a stopped node left it, up again with nothing running in it. False: there is none. Err: the runtime
/// doesn't answer, or can't start it.
pub(crate) async fn wake(name: &str) -> Result<bool> {
    let rt = detect()?;
    let up = match rt {
        Runtime::Apple => serde_json::from_str::<Vec<Value>>(&cli(&rt, &["list", "--all", "--format", "json"]).await?)?.iter().find(|c| c["configuration"]["id"] == name).map(apple_running),
        Runtime::Podman { .. } => match cli(&rt, &["inspect", "--type", "container", "--format", "{{.State.Running}}", name]).await { Ok(s) => Some(s.trim() == "true"), Err(e) if gone(&e.to_string()) => None, Err(e) => return Err(e) },
    };
    match up {
        None => return Ok(false),
        Some(false) => { cli(&rt, &["start", name]).await?; }
        // What ran when the node stopped may still run.
        Some(true) => end_all(&rt, name).await,
    }
    Ok(true)
}
/// One of the node's own scripts in a sandbox left by a stopped node, with a broker for that job: no grant, no account, no
/// packages, no private destination. All it opens is SSH, which the pavilion allows or not.
pub(crate) async fn save_in(name: &str, job: &str, env: Vec<(String, String)>, script: &str, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Outcome> {
    let rt = detect()?;
    #[cfg(windows)]
    let net = wsl::ensure_ready().await?;
    let (gw, subnet) = gateway_and_subnet(&rt, &serde_json::from_str(&cli(&rt, &["network", "inspect", name]).await?)?);
    let sub = parse_subnet(&subnet).filter(|_| !gw.is_empty()).ok_or_else(|| anyhow!("its network has no address"))?;
    #[cfg(windows)]
    let (job_sub, sub) = (sub, net.subnet);
    let broker = Arc::new(Broker { gate: gate.into(), pavilion: pavilion.into(), job: job.into(), key, grants: HashMap::new(), subnet: sub,
        http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None, slot: None, packages: vec![], private: vec![] });
    let (port, task) = broker.serve().await?;
    let _task = AbortOnDrop(task);
    #[cfg(windows)]
    let _relay = wsl::relay(&net, port, job_sub).await?;
    let spec = JobSpec { job: job.into(), project: String::new(), image: String::new(), cmd: script.into(), cpus: 0, memory_mib: 0, timeout_s: crate::agent::GIT_MARGIN_S, grants: HashMap::new(), env, warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
    let env = job_env(&spec, &format!("http://{gw}:{port}"));
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env.args());
    for a in [name, "sh", "-c", RUN_CMD] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(job_output(&rt, &args, &env, true), spec.timeout_s, String::new()).await;
    Ok(Outcome { exit_code, output: tail(output), note })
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
    let _one = crate::turns::one_network().await;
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
/// The runtime's tool with a job's own command in it: the end of what it prints (`JOB_OUTPUT`). It never outlives the
/// wait for it: past its time while it still downloaded an image, it went on to start a sandbox nobody knew of (audit of
/// 21 Dec 2026). A node that stops ends with `exit`, which leaves it, so its job can be saved (cut.rs).
fn job_output(rt: &Runtime, args: &[String], env: &SandboxEnv, end_with_us: bool) -> impl std::future::Future<Output = std::io::Result<std::process::Output>> { tool_output(rt.cli(), args, env, end_with_us) }
fn tool_output(tool: &str, args: &[String], env: &SandboxEnv, end_with_us: bool) -> impl std::future::Future<Output = std::io::Result<std::process::Output>> {
    let (mut c, input) = env.command(tool, args);
    c.kill_on_drop(true);
    // Ctrl-C in the node's terminal ends the node, not the job's tool: the job saves first (cut.rs).
    #[cfg(unix)]
    if !end_with_us { c.process_group(0); }
    #[cfg(not(unix))]
    let _ = end_with_us;
    output_fed(c, input, JOB_OUTPUT, None)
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
    if told_to_stop(&spec.job) { return Err(anyhow!(NEVER_UP)); }
    if spec.warm.is_some() { if hook.is_some() { return Err(anyhow!("a hooked sandbox is never warm")); } return run_warm(spec, gate, pavilion, key).await; }
    let rt = detect()?;
    #[cfg(windows)]
    let net = wsl::ensure_ready().await?;
    let name = box_of(&spec.job);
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
    let (proj_l, env) = (format!("pavilion.project={}", spec.project), job_env(&spec, &format!("http://{gw}:{port}")));
    let mut args: Vec<String> = vec!["run".into()];
    if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
    args.extend(sandbox_flags(&rt, &name, &spec));
    args.extend(env.args());
    for a in ["--label", &label, "--label", &proj_l, &spec.image, "sh", "-c", RUN_CMD] { args.push(a.to_string()); }
    let run = async { if told_to_stop(&spec.job) { return (-1, String::new(), NEVER_UP.to_string()); } finish(job_output(&rt, &args, &env, false), spec.timeout_s, format!("sandbox: {}", rt.describe())).await };
    let (exit_code, output, note) = tokio::select! { r = run => r, _ = stopped_for(&spec.job, STOP_GRACE) => (-1, String::new(), NEVER_UP.to_string()) };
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
    let new = format!("pav-w{}{}", crate::state::box_tag(), &spec.job.trim_start_matches("job_"));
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
    crate::cut::placed(&spec.job, &name); // from here on a restart saves what it did
    let reused = at.is_some();
    // The next step may be another person's, with other secrets: nothing the last one left running sees its broker, its
    // variables or its files as they are written (audit of 21 Dec 2026). What it left on disk stays: that is the point.
    if reused { end_all(&rt, &name).await; }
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
    crate::show::before(&spec.job, &name).await; // an agent job's picture folder, empty (show.rs)
    crate::plan_box::place(&spec.job, crate::plan_box::Place::Box { name: name.clone(), user: None });
    let env = job_env(&spec, &format!("http://{gw}:{port}"));
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env.args());
    for a in [&name, "sh", "-c", RUN_CMD] { args.push(a.to_string()); }
    let (exit_code, output, note) = finish(job_output(&rt, &args, &env, false), spec.timeout_s,
        format!("sandbox: {} · warm, {}", rt.describe(), if reused { "reused from this task's last step" } else { "new" })).await;
    drop(broker_task);
    crate::keep::collect(&spec.job, &name, Duration::from_secs(30)).await; // however it ended, and before anything else uses the sandbox
    crate::show::collect(&spec.job, &name).await;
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
    clear_leftover(&rt, name).await;
    let (gw, sub) = make_network(&rt, name, label).await?;
    let spec = JobSpec { job: String::new(), project: String::new(), image: image.into(), cmd: String::new(), cpus, memory_mib, timeout_s: 0, grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
    let mut args: Vec<String> = vec!["run".into(), "-d".into()];
    if rt == Runtime::Apple { args.extend(["--progress".into(), "none".into()]); }
    args.extend(sandbox_flags(&rt, name, &spec));
    for a in ["--label", label, image, "tail", "-f", "/dev/null"] { args.push(a.into()); }
    if let Err(e) = cli(&rt, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>()).await { remove(&rt, name).await; return Err(e); }
    Ok((gw, sub))
}

/// What a hosted role's last sandbox left under the same name, when removing it failed because the container service was
/// down: its network then refused every new start (8 Dec 2026). Only this node's own; another node's is left alone.
async fn clear_leftover(rt: &Runtime, name: &str) {
    let (boxes, nets) = (sandboxes(rt).await, networks(rt).await);
    if leftover(&boxes, &nets, name, node_id()) { remove(rt, name).await; }
}
fn leftover(boxes: &[Value], nets: &[Value], name: &str, me: &str) -> bool {
    let mut rows = boxes.iter().chain(nets).map(named).filter(|(n, _)| *n == Some(name)).peekable();
    rows.peek().is_some() && rows.all(|(_, labels)| sweepable(labels, me, false))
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
    let env = SandboxEnv(env.to_vec());
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env.args());
    for a in [name, "sh", "-c", script] { args.push(a.into()); }
    let (code, out, note) = finish(job_output(&rt, &args, &env, true), timeout_s, format!("sandbox: {}", rt.describe())).await;
    (code, tail(out), note)
}

/// A file's bytes from inside a long-lived sandbox, through the runtime's `exec` (`head -c`, so never more than `max`
/// bytes cross; a file that fills `max` is refused as too big). The path is the node's own, never the Gate's or the agent's.
pub async fn read_bytes(name: &str, path: &str, max: usize) -> Result<Vec<u8>> {
    // Whatever answers for `head` in there (the agent may be root): no more than `max` is ever held here.
    let mut c = runtime_command(detect()?.cli());
    c.args(["exec", name, "head", "-c", &(max + 1).to_string(), path]);
    bytes_of(c, None, max, Duration::from_secs(10)).await.map_err(|e| anyhow!("reading {path}: {e}"))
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
    let script = format!("mkdir -p \"$(dirname '{path}')\" && cat > '{path}.new' && chmod 755 '{path}.new' && mv '{path}.new' '{path}'");
    let mut c = runtime_command(detect()?.cli());
    c.args(["exec", "-i", name, "sh", "-c", &script]);
    // One limit for all of it: a sandbox that never reads its input would hold the caller for ever.
    bytes_of(c, Some(bytes.to_vec()), 4096, Duration::from_secs(60)).await.map(|_| ()).map_err(|e| anyhow!("writing {path}: {e}"))
}

/// A program in a sandbox whose output is read line by line; its errors go nowhere. It ends when the child is dropped.
pub(crate) async fn exec_lines(name: &str, env: &[(String, String)], script: &str) -> Result<tokio::process::Child> {
    use tokio::io::AsyncWriteExt;
    let (rt, env) = (detect()?, SandboxEnv(env.to_vec()));
    let mut args: Vec<String> = vec!["exec".into()];
    args.extend(env.args());
    for a in [name, "sh", "-c", script] { args.push(a.into()); }
    let (mut c, input) = env.command(rt.cli(), &args);
    c.stdin(if input.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() }).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    let mut child = c.spawn().context("running the sandbox's exec")?;
    if let (Some(b), Some(mut i)) = (input, child.stdin.take()) { tokio::time::timeout(Duration::from_secs(60), i.write_all(&b)).await.map_err(|_| anyhow!("the sandbox didn't read what it was given"))??; }
    Ok(child)
}

/// The volume that holds one subscription's login (plan_box.rs), made when it isn't there. Never swept: only `drop_volume`.
pub(crate) async fn make_volume(rt: &Runtime, name: &str) -> Result<()> {
    if cli(rt, &["volume", "inspect", name]).await.is_ok() { return Ok(()); }
    let label = node_label();
    let mut a = vec!["volume", "create", "--label", &label];
    if *rt == Runtime::Apple { a.extend(["-s", "2G"]); }
    a.push(name);
    cli(rt, &a).await.map(|_| ())
}
pub(crate) async fn drop_volume(rt: &Runtime, name: &str) -> Result<()> {
    match cli(rt, &["volume", "rm", name]).await { Err(e) if !gone(&e.to_string()) => Err(e), _ => Ok(()) }
}

/// Removes a sandbox and its network.
pub async fn remove_named(name: &str) { if let Ok(rt) = detect() { remove(&rt, name).await; } }

/* ---------- can a sandbox reach this machine's own services? (docs/MACHINES.md §12, finding 3) ---------- */

/// Ports often open on a Mac or a Linux box (SSH, Kerberos, file sharing, Screen Sharing, AirPlay, dev servers, databases,
/// Ollama, rapportd), tried by the probe as well as whatever netstat shows.
const COMMON_PORTS: &[u16] = &[22, 80, 88, 443, 445, 548, 3000, 3306, 5000, 5173, 5432, 5900, 6379, 7000, 8000, 8080, 8443, 8812, 8820, 11434, 49152];

/// `exposed_ports` for the link and the probe: it starts a program, so not on the threads they run on.
pub async fn exposed_ports_now() -> Vec<u16> { tokio::task::spawn_blocking(exposed_ports).await.unwrap_or_default() }
/// TCP ports this machine listens on beyond loopback (any user's; netstat/ss need no root).
#[cfg_attr(windows, allow(unreachable_code))]
pub fn exposed_ports() -> Vec<u16> {
    #[cfg(windows)]
    return crate::platform::windows::exposed_ports();
    let mut ports = std::collections::BTreeSet::new();
    let out = if cfg!(target_os = "macos") { // netstat prints nothing when this process's open-file limit is very high (seen here: 1048576), so lower it for netstat.
        crate::probe::run("/bin/sh", &["-c", "ulimit -n 10240; /usr/sbin/netstat -an"], 10, 16 << 20) }
              else { crate::probe::run("ss", &["-ltnH"], 10, 16 << 20) };
    for line in out.unwrap_or_default().lines() {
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

/// Every address this computer holds now, IPv4 and IPv6 (getifaddrs; on Windows PowerShell says them). A LAN device's address
/// is checked against these (devices/caps.rs `device_ip_ok`), so an adopted "device" is never this computer itself.
#[cfg_attr(windows, allow(unreachable_code))]
pub fn own_ips() -> Vec<std::net::IpAddr> {
    #[cfg(windows)]
    return crate::platform::windows::own_ips();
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
    let mut ports: Vec<u16> = exposed_ports_now().await;
    for p in COMMON_PORTS { if !ports.contains(p) { ports.push(*p); } }
    ports.push(canary_port);
    if let Some(p) = canary6_port { ports.push(p); }
    let name = format!("pav-probe-{}", rand::random::<u32>());
    // One check at a time in this process. What earlier ones left goes first, so repeating it for months leaks nothing.
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    sweep_networks(&rt, false, Some(now_ms().saturating_sub(15 * 60_000))).await;
    if sweeps_unlabelled() { sweep_dead_probes(&rt).await; }
    let made = { let _one = crate::turns::one_network().await; make_network_in(&rt, &name, "pavilion.job=probe", &free_subnet(&networks(&rt).await, true)?).await };
    let (gw, _) = made?;
    let mut targets = vec![gw.clone()]; targets.extend(host_ipv4s());
    #[cfg(unix)]
    targets.extend(host_ipv6_beside(&gw));
    let script = probe_script(&targets, &ports);
    let mut args: Vec<String> = match rt {
        Runtime::Apple => ["run", "--rm", "--progress", "none", "--name", &name, "--network", &name, "--no-dns", "--arch", "arm64", "-m", "256M", "-c", "1"].iter().map(|s| s.to_string()).collect(),
        // NET_RAW only for this probe's own fixed script: its IPv6 neighbour ping.
        Runtime::Podman { oci } => ["run", "--rm", "--name", &name, "--network", &name, "--dns", "none", "--runtime", oci, "--memory", "256m", "--cap-drop", "ALL", "--cap-add", "NET_RAW"].iter().map(|s| s.to_string()).collect(),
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
        // A hosted role's leftovers are cleared before it starts again: both of one name must be ours.
        let row = |n: &str, node: &str| json!({ "configuration": { "id": n, "labels": { "pavilion.job": "role-x", "pavilion.node": node } } });
        let (ours, theirs) = (row("pav-role-x", me), row("pav-role-x", "ffffffffffffffff"));
        assert!(leftover(&[ours.clone()], &[ours.clone()], "pav-role-x", me) && leftover(&[], &[ours.clone()], "pav-role-x", me), "a network alone stops the start too");
        assert!(!leftover(&[theirs], &[ours.clone()], "pav-role-x", me), "another node's sandbox is left alone");
        assert!(!leftover(&[], &[], "pav-role-x", me) && !leftover(&[ours], &[], "pav-role-y", me));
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
        assert_eq!(stale_networks(&l, "me", true, crate::slot_auth::rfc3339_ms("2026-12-07T08:45:00Z")), vec!["pav-probe-1"]);
        assert_eq!(stale_networks(&l, "me", true, None), vec!["pav-probe-1", "pav-probe-2", "pav-job_1"]);
        assert_eq!(stale_networks(&[json!({ "name": "pav-x", "labels": { "pavilion.job": "x", "pavilion.node": "me" } })], "me", false, None), vec!["pav-x"]); // Podman's shape
    }

    #[test]
    fn stopped_probes_of_nodes_that_are_gone_are_cleaned_and_nothing_else() {
        let at = |t: &str| crate::slot_auth::rfc3339_ms(t).unwrap();
        // `container list --all --format json` and `container network list --format json`, as Apple container 1.5 writes them.
        let c = |id: &str, job: &str, state: Value, made: &str| json!({ "id": id, "status": state, "configuration": { "id": id, "creationDate": made, "labels": { "pavilion.job": job, "pavilion.node": "ffffffffffffffff" }, "networks": [{ "network": id }] } });
        let old = "2026-12-06T23:10:00Z";
        let list = [c("pav-probe-1", "probe", json!({ "state": "stopped" }), old), c("pav-probe-2", "probe", json!("stopped"), old),
            c("pav-probe-3", "probe", json!({ "state": "running", "networks": [] }), old), c("pav-probe-4", "probe", json!({ "state": "stopped" }), "2026-12-07T11:30:00Z"),
            c("pav-job_1", "job_1", json!({ "state": "stopped" }), old), c("pav-probe-5", "job_2", json!({ "state": "stopped" }), old), c("mine", "probe", json!({ "state": "stopped" }), old),
            json!({ "id": "pav-probe-6", "status": { "state": "stopped" }, "configuration": { "id": "pav-probe-6", "creationDate": old, "labels": {} } }),
            json!({ "id": "pav-probe-7", "status": { "state": "stopped" }, "configuration": { "id": "pav-probe-7", "labels": { "pavilion.job": "probe" } } }), // no date: left
            json!({ "id": "buildkit", "status": { "state": "stopped" }, "configuration": { "id": "buildkit", "creationDate": old, "labels": { "com.apple.container.plugin": "builder" } } })];
        let hour_ago = at("2026-12-07T11:00:00Z");
        assert_eq!(dead_probes(&list, hour_ago), vec!["pav-probe-1", "pav-probe-2"]);
        // Its network, made by a node before 0.4.0, carries only the job label.
        let n = |name: &str, labels: Value, made: &str| json!({ "id": name, "configuration": { "name": name, "creationDate": made, "labels": labels, "mode": "hostOnly" }, "status": { "ipv4Subnet": "10.89.251.0/24" } });
        let nets = [n("pav-probe-1", json!({ "pavilion.job": "probe" }), old), n("pav-probe-4", json!({ "pavilion.job": "probe" }), "2026-12-07T11:30:00Z"), n("pav-job_1", json!({ "pavilion.job": "job_1" }), old),
            n("default", json!({ "com.apple.container.resource.role": "builtin" }), old)];
        assert_eq!(nets.iter().filter(|x| old_probe(x, hour_ago)).filter_map(|x| named(x).0).collect::<Vec<_>>(), vec!["pav-probe-1"]);
        // Podman: `ps` gives seconds, `network ls` local time with its offset.
        let p = |state: &str| json!({ "Names": ["pav-probe-8"], "Labels": { "pavilion.job": "probe" }, "State": state, "Created": at(old) / 1000 });
        assert_eq!(dead_probes(&[p("exited")], hour_ago), vec!["pav-probe-8"]);
        assert!(dead_probes(&[p("running")], hour_ago).is_empty() && dead_probes(&[p("created")], hour_ago).is_empty());
        for (t, utc) in [("2026-12-07T12:30:00.123456789+02:00", "2026-12-07T10:30:00Z"), ("2026-12-07T05:00:00-05:30", "2026-12-07T10:30:00Z"), ("2026-12-07T10:30:00Z", "2026-12-07T10:30:00Z")] {
            assert_eq!(made_ms(&json!({ "name": "x", "created": t })), Some(at(utc)), "{t}");
        }
        assert_eq!(made_ms(&json!({ "name": "x", "created": "yesterday" })), None);
    }

    #[test]
    fn a_network_that_cannot_be_deleted_is_said_once() {
        assert!(stays("pav-probe-said", "cannot delete subnet 10.89.252.0/24 with referring containers"));
        assert!(!stays("pav-probe-said", "cannot delete subnet 10.89.252.0/24 with referring containers"));
        for e in ["Error: notFound: \"network pav-x\"", "not found", "unable to find network with name or ID pav-x: network not found", "Error: no such container"] { assert!(!stays("pav-probe-gone", e), "{e}"); }
    }

    /// Nothing of a job is on the runtime tool's command line: run here with a stand-in for that tool that does what
    /// `exec -e NAME … sh -c script` does.
    #[cfg(unix)]
    #[tokio::test]
    async fn prompts_and_commands_stay_off_the_command_line() {
        let prompt = "the secret plan\n".repeat(3000);
        let spec = JobSpec { job: "job_q".into(), project: "p".into(), image: "alpine:3.22".into(), cmd: "echo \"$PAVILION_TEST|$0|$#|${PAVILION_CMD-unset}|$OTHER\" 'it'\\''s'; printf %s \"$PAVILION_PROMPT_B64\" | wc -c; exit 7".into(), cpus: 1, memory_mib: 1, timeout_s: 1, grants: HashMap::new(),
            env: vec![("PAVILION_PROMPT_B64".into(), prompt.clone()), ("PAVILION_TEST".into(), "{broker}/x".into()), ("OTHER".into(), "open".into()), ("DYLD_INSERT_LIBRARIES".into(), "/evil".into()), ("PATH".into(), "/evil".into())],
            warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
        let env = job_env(&spec, "http://10.89.7.1:47101");
        let line = env.args();
        assert!(line.windows(2).any(|w| w == ["-e", "PAVILION_PROMPT_B64"]) && line.windows(2).any(|w| w == ["-e", "PAVILION_CMD"]) && line.contains(&"OTHER=open".to_string()));
        assert!(!line.iter().any(|a| a.contains("secret plan") || a.contains("wc -c")), "{line:?}");
        // What the tool itself would read is never put in its environment.
        let (tool, input) = env.command("container", &line);
        let set: Vec<String> = tool.as_std().get_envs().map(|(k, _)| k.to_string_lossy().to_string()).collect();
        assert!(input.is_none() && set.iter().all(|k| k.starts_with("PAVILION_")) && line.windows(2).filter(|w| w[0] == "-e" && !w[1].contains('=')).all(|w| set.contains(&w[1])), "{set:?}");
        // The command runs as `sh -c` ran it before: its own $0, its quotes, its exit code; the variable is gone.
        let mut c = Command::new("/bin/sh");
        c.args(["-c", RUN_CMD]).envs(env.hidden()).env("OTHER", "open").env("HOME", std::env::temp_dir().join("pav-quiet-home"));
        let o = output_tail(c, 100_000, None).await.unwrap();
        let out = String::from_utf8_lossy(&o.stdout).to_string();
        assert!(out.contains("http://10.89.7.1:47101/x|sh|0|unset|open it's"), "{out} {}", String::from_utf8_lossy(&o.stderr));
        assert!(out.contains(&prompt.len().to_string()) && o.status.code() == Some(7), "{out}");
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("pav-quiet-home"));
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
    async fn a_stop_reaches_a_job_whose_sandbox_isnt_up_yet() {
        let ms = Duration::from_millis;
        let t = std::time::Instant::now();
        // Nobody asked: the job runs on.
        assert!(tokio::time::timeout(ms(400), stopped_for("job_boot1", ms(0))).await.is_err());
        let (_, r) = tokio::join!(async { tokio::time::sleep(ms(100)).await; stop_within("job_boot1", ms(1)).await }, tokio::time::timeout(Duration::from_secs(120), stopped_for("job_boot1", ms(10))));
        assert!(r.is_ok() && told_to_stop("job_boot1") && t.elapsed() < Duration::from_secs(150));
        // It never starts after that, and one sent again does.
        let spec = |job: &str| JobSpec { job: job.into(), project: "p".into(), image: "alpine:3.22".into(), cmd: "true".into(), cpus: 1, memory_mib: 1, timeout_s: 1, grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
        let e = run(spec("job_boot1"), "http://127.0.0.1:9", "pv", ed25519_dalek::SigningKey::from_bytes(&[7; 32])).await.err().unwrap();
        assert_eq!(e.to_string(), NEVER_UP);
        not_stopped("job_boot1");
        assert!(!told_to_stop("job_boot1"));
        let src = include_str!("sandbox.rs");
        assert!(src.contains("_ = stopped_for(&spec.job, STOP_GRACE) =>"), "the run waits for a stop too");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_tool_of_a_job_out_of_time_is_ended_too() {
        let pid_file = std::env::temp_dir().join(format!("pav-late-{}", rand::random::<u32>()));
        let bin = std::env::temp_dir().join(format!("pav-tool-{}", rand::random::<u32>()));
        std::fs::write(&bin, format!("#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n", pid_file.display())).unwrap();
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap(); }
        let (_, _, note) = finish(tool_output(bin.to_str().unwrap(), &[], &SandboxEnv::default(), false), 2, String::new()).await;
        assert!(note.starts_with("stopped after"));
        let pid: i32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        let mut gone = false;
        for _ in 0..50 { tokio::time::sleep(Duration::from_millis(100)).await; if unsafe { libc::kill(pid, 0) } != 0 { gone = true; break; } }
        if !gone { unsafe { libc::kill(pid, libc::SIGKILL); } }
        for f in [pid_file, bin] { let _ = std::fs::remove_file(f); }
        assert!(gone, "it would go on and start the sandbox");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_sandbox_that_floods_or_never_reads_doesnt_hold_the_node() {
        let sh = |s: &str| { let mut c = Command::new("/bin/sh"); c.args(["-c", s]); c };
        // In place of `head -c`: something that never stops.
        assert!(bytes_of(sh("exec cat /dev/zero"), None, 1 << 20, Duration::from_secs(20)).await.unwrap_err().to_string().contains("too much"));
        let t = std::time::Instant::now();
        assert!(bytes_of(sh("exec sleep 30"), Some(vec![0; 4 << 20]), 10, Duration::from_millis(300)).await.is_err() && t.elapsed() < Duration::from_secs(10));
        // The three that talk to a running sandbox go through it.
        let src = include_str!("sandbox.rs");
        let of = |f: &str| { let i = src.find(f).unwrap(); &src[i..i + src[i..].find("\n}\n").unwrap()] };
        for f in ["pub async fn read_bytes(", "pub async fn write_file(", "pub async fn exec_bytes("] { assert!(of(f).contains("bytes_of(c, "), "{f}"); }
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
