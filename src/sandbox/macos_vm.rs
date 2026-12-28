//! `sandbox:macos-vm` (docs/MACHINES.md §13, §13c): one macOS VM per job, on Apple's Virtualization framework, for
//! Xcode, the iOS Simulator and anything else that needs macOS. Decided 12 Nov 2026: security first, VMs, never the
//! host-user mode.
//!
//! - **A fresh copy per job.** A prepared "Xcode image" (images/<name>/vm, a VM bundle; image.json says what's in it)
//!   is cloned with APFS `clonefile` (copy-on-write: nothing is copied until the job writes), the VM runs from the
//!   clone with a new machine identity, and the clone is deleted when the job ends, however it ends. Nothing from one
//!   job or project survives into the next.
//! - **No network device at all.** The helper (`pavilion-vmhost`, node/macos/vmhost) gives the VM a vsock device only.
//!   The guest program (`pavilion-vmguest`, node/vm-guest) offers the job a proxy on 127.0.0.1:3128 inside the VM, and
//!   every connection to it lands on this job's own broker, served on a Unix socket in a private folder of the node's
//!   user. So the job reaches the broker's doors (grants through the Gate, SSH through the Gate's proxy, the package
//!   route) and nothing else: no LAN, no host services, no internet.
//! - **The node's way in** is the guest program's control port (vsock 1024, reached through the helper's control
//!   socket): run an argument array, take a file or folder out (packed, unpacked here by pack.rs's strict rules),
//!   put one in. Everything the VM sends back is untrusted.
//! - **At most 2 at once** (Apple's licence for macOS VMs on one Mac), and only as many as fit: `macos_vm.max` in
//!   config.json, default 1 under 24 GB of memory. Each is admitted by the guard as a large slot (8 GiB by default)
//!   with 25 GiB of disk on the store's drive kept free above the floor.
//! - The store (images, clones, kept builds) lives where `macos_vm.store` says, on an external APFS drive ideally
//!   (§14); default `<node folder>/macos-vm`. Clones must be on the same APFS volume as the images.
use crate::broker::{Broker, Grant};
use anyhow::{anyhow, Context, Result};
use pavilion_vmguest::{pack, proto};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Apple's licence: at most two macOS VMs at once on one Mac, whatever its size.
pub const LICENCE_MAX: usize = 2;
pub const MEMORY_MIB: u64 = 8192;
/// What a job's clone may grow by (DerivedData, packages, the archive: 2–5 GB measured), kept free above the floor.
pub const JOB_DISK_MIB: u64 = 10 * 1024;
/// What the store's drive always keeps free, whatever its size (a sparse image's own size says nothing about the drive
/// under it; the owner's rule of 2 Dec 2026: never under 15 GB on the Extreme SSD).
pub const STORE_FLOOR_MIB: u64 = 15 * 1024;
/// macOS boots and logs `agent` in, and the guest program answers, within this.
const BOOT_WAIT: Duration = Duration::from_secs(300);
/// The longest a transfer out of (or into) a VM may go without a byte.
const TRANSFER_IDLE: Duration = Duration::from_secs(120);

/* ---------------------------------------------------------------- settings and images */

#[derive(Clone, Debug, PartialEq)]
pub struct Settings { pub store: PathBuf, pub max: usize, pub memory_mib: u64, pub cpus: u32, pub share_xcode: bool }

/// `macos_vm` in config.json: `{ "store": "/Volumes/…/pavilion-vms", "max": 1, "memory_mib": 8192, "cpus": 4, "share_xcode": false }`.
///
/// `share_xcode` (off unless the owner turns it on): images are made to use this Mac's Xcode, shared read-only into each
/// VM, instead of a copy inside the image (MACHINES §14b). It is the one switch: while it is off no VM is given the share,
/// and images made with it are not offered.
pub fn settings_from(cfg: &Value, mem_total_mib: u64) -> Settings {
    let c = &cfg["macos_vm"];
    let store = c["store"].as_str().filter(|s| s.starts_with('/')).map(PathBuf::from).unwrap_or_else(|| crate::state::root().join("macos-vm"));
    let default_max = if mem_total_mib >= 24 * 1024 { 2 } else { 1 };
    let max = c["max"].as_u64().map(|m| m as usize).unwrap_or(default_max).clamp(0, LICENCE_MAX);
    Settings { store, max, memory_mib: c["memory_mib"].as_u64().unwrap_or(MEMORY_MIB).clamp(4096, 32768), cpus: c["cpus"].as_u64().unwrap_or(4).clamp(2, 16) as u32,
        share_xcode: c["share_xcode"] == true }
}
pub fn settings() -> Settings { settings_from(&crate::state::config(), crate::guard::sample().mem_total_mib) }

/// An image's name: what an envelope says and the folder it lives in.
pub fn image_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.as_bytes()[0].is_ascii_alphanumeric() && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Image {
    pub name: String,
    /// "27.1 (27B60)"
    pub xcode: Option<String>,
    pub macos: Option<String>,
    /// Simulator runtimes in it: "iOS 27.1"…
    pub runtimes: Vec<String>,
    /// Simulator devices made in it, by name: "iPhone 17"…
    pub devices: Vec<String>,
    pub made: Option<String>,
    /// The image uses this Mac's own Xcode, shared read-only into each VM, instead of a copy (MACHINES §14b; only while `macos_vm.share_xcode` is on).
    pub xcode_shared: bool,
    /// Where jobs find Xcode (DEVELOPER_DIR), when not the image's selected one.
    pub developer_dir: Option<String>,
    /// The agent CLIs that answered in it when it was checked (`macos-image finish`): "claude-code". An agent job runs
    /// in a macOS VM only from an image that has its CLI (MACHINES §13c).
    pub agents: Vec<String>,
    #[serde(skip)]
    pub bundle: PathBuf,
}
/// The agent CLIs an image may report, and the program each is.
pub const IMAGE_AGENTS: &[(&str, &str)] = &[("claude-code", "claude")];

/// The ready images in a store: `images/<name>/image.json` with `"ready": true` and a VM bundle beside it.
pub fn images_in(store: &Path) -> Vec<Image> {
    let mut out = vec![];
    let Ok(rd) = std::fs::read_dir(store.join("images")) else { return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !image_name_ok(&name) { continue; }
        let Some(j) = std::fs::read(e.path().join("image.json")).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
        let bundle = e.path().join("vm");
        if j["ready"] != true || !["Disk.img", "AuxiliaryStorage", "HardwareModel"].iter().all(|f| bundle.join(f).is_file()) { continue; }
        let list = |k: &str| j[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).take(40).collect()).unwrap_or_default();
        let s = |k: &str| j[k].as_str().map(|s| s.chars().take(80).collect());
        out.push(Image { name, xcode: s("xcode"), macos: s("macos"), runtimes: list("runtimes"), devices: list("devices"), made: s("made"), xcode_shared: j["xcode_shared"] == true,
            developer_dir: j["developer_dir"].as_str().filter(|d| d.starts_with('/') && !d.contains("..") && d.ends_with("/Contents/Developer") && d.len() < 200).map(String::from),
            agents: list("agents").into_iter().filter(|a: &String| IMAGE_AGENTS.iter().any(|(n, _)| n == a)).collect(), bundle });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}
#[allow(dead_code)] // `pavilion-node macos-image list`
pub fn images() -> Vec<Image> { images_in(&settings().store) }

/// This Mac's selected Xcode (`xcode-select -p`, less /Contents/Developer) and its version line ("27.1 (27A9275)").
pub fn host_xcode() -> Option<(PathBuf, String)> {
    let p = std::process::Command::new("/usr/bin/xcode-select").arg("-p").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())?;
    let app = PathBuf::from(p.strip_suffix("/Contents/Developer")?);
    let v = std::process::Command::new("/usr/bin/xcodebuild").arg("-version").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).to_string())?;
    let ver = v.lines().find_map(|l| l.strip_prefix("Xcode ")).map(str::trim)?.to_string();
    let b = v.lines().find_map(|l| l.strip_prefix("Build version ")).map(str::trim).unwrap_or("");
    Some((app, if b.is_empty() { ver } else { format!("{ver} ({b})") }))
}
/// Where a shared Xcode appears inside the VM, and the DEVELOPER_DIR jobs use with it.
pub const SHARED_XCODE: &str = "/Volumes/My Shared Files/Xcode.app";

/// The helper: `PAVILION_VMHOST` (a development build only), else beside this program (Contents/MacOS in Pavilion Node.app).
pub fn helper() -> Option<PathBuf> {
    if let Some(p) = crate::dev_env("PAVILION_VMHOST") { let p = PathBuf::from(p); return p.is_file().then_some(p); }
    let p = std::env::current_exe().ok()?.parent()?.join("pavilion-vmhost");
    p.is_file().then_some(p)
}

/// Why this machine can't run macOS VMs, or None when it can. Only Apple silicon runs macOS guests.
/// Whether jobs may start from this image here: one that uses this Mac's Xcode only while the config shares it.
pub fn usable(st: &Settings, i: &Image) -> bool { !i.xcode_shared || st.share_xcode }
/// Why this image can't start here, in words; None when it can.
pub fn image_refusal(st: &Settings, imgs: &[Image], name: &str) -> Option<String> {
    match imgs.iter().find(|i| i.name == name) {
        None => Some(format!("this Mac has no macOS image {name}")),
        Some(i) if !usable(st, i) => Some(format!("the macOS image {name} uses this Mac's Xcode, and sharing it is off here (macos_vm.share_xcode in config.json)")),
        Some(_) => None,
    }
}

pub fn why_not(st: &Settings, helper: Option<&Path>, imgs: &[Image]) -> Option<String> {
    if !cfg!(target_os = "macos") || !cfg!(target_arch = "aarch64") { return Some("macOS VMs need a Mac with Apple silicon".into()); }
    if st.max == 0 { return Some("macOS VMs are switched off here (macos_vm.max is 0 in config.json)".into()); }
    if helper.is_none() { return Some("this node has no pavilion-vmhost (install Pavilion Node.app, or set PAVILION_VMHOST)".into()); }
    if imgs.is_empty() { return Some(format!("no Xcode image yet in {} (pavilion-node macos-image create)", st.store.join("images").display())); }
    if !imgs.iter().any(|i| usable(st, i)) { return Some("every Xcode image here uses this Mac's Xcode, and sharing it is off (macos_vm.share_xcode in config.json)".into()); }
    None
}

/// For the inventory and the live line: whether jobs can run here, and with what.
pub fn inventory() -> Value {
    let st = settings();
    let (h, imgs) = (helper(), images_in(&st.store));
    let why = why_not(&st, h.as_deref(), &imgs);
    let imgs: Vec<Image> = imgs.into_iter().filter(|i| usable(&st, i)).collect();
    json!({ "ready": why.is_none(), "why_not": why, "max": st.max.min(LICENCE_MAX), "running": running(), "memory_mib": st.memory_mib, "share_xcode": st.share_xcode, "images": imgs })
}

/* ---------------------------------------------------------------- slots */

static RUNNING: AtomicUsize = AtomicUsize::new(0);
/// The control socket of each running job VM, so a stream can watch it (macos_screen.rs). Gone when the VM is.
fn live() -> &'static Mutex<HashMap<String, (PathBuf, Option<u32>)>> { static L: std::sync::OnceLock<Mutex<HashMap<String, (PathBuf, Option<u32>)>>> = std::sync::OnceLock::new(); L.get_or_init(Default::default) }
/// The guard stops a job (link.rs `shed`): its VM's helper is told to stop the VM, so the job's own run ends and cleans
/// up as any failure does. True when this job had a VM here (security review of 1 Dec 2026 #3).
pub fn stop_job(job: &str) -> bool {
    let pid = live().lock().unwrap().get(job).map(|x| x.1);
    match pid { Some(Some(p)) => { unsafe { libc::kill(p as i32, libc::SIGTERM); } true } Some(None) => true, None => false }
}
/// Starts a program in a running job's VM and returns the connection its output frames come on (a stream's pictures).
/// The program ends when the connection is dropped (the guest program kills it when the node goes away).
pub fn open_exec(job: &str, argv: &[&str]) -> Result<UnixStream> {
    let c = live().lock().unwrap().get(job).map(|x| x.0.clone()).ok_or_else(|| anyhow!("no macOS VM runs that job on this Mac"))?;
    let mut s = UnixStream::connect(&c)?;
    proto::write_line(&mut s, &json!({ "op": "exec", "argv": argv, "env": [], "timeout_s": 1800 }))?;
    proto::write_frame(&mut s, proto::STDIN, b"")?;
    Ok(s)
}
/// Runs a program in a running job's VM with something to read; its exit code and the last `keep` bytes it printed.
pub fn exec_fed(job: &str, argv: &[String], input: &[u8], timeout_s: u64, keep: usize) -> Result<(i32, Vec<u8>)> {
    let c = live().lock().unwrap().get(job).map(|x| x.0.clone()).ok_or_else(|| anyhow!("no macOS VM runs that job on this Mac"))?;
    let mut s = UnixStream::connect(&c)?;
    s.set_read_timeout(Some(Duration::from_secs(timeout_s + 60)))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?; // a program that reads nothing of what it is given
    proto::write_line(&mut s, &json!({ "op": "exec", "argv": argv, "env": [], "timeout_s": timeout_s }))?;
    for part in input.chunks(64 << 10) { proto::write_frame(&mut s, proto::STDIN, part)?; }
    proto::write_frame(&mut s, proto::STDIN, b"")?;
    let mut out: Vec<u8> = vec![];
    loop {
        match proto::read_frame(&mut s)? {
            Some((proto::OUT | proto::ERR, b)) => { out.extend_from_slice(&b); if out.len() > keep * 2 { out.drain(..out.len() - keep); } }
            Some((proto::EXIT, b)) if b.len() == 4 => { let over = out.len().saturating_sub(keep); out.drain(..over); return Ok((i32::from_be_bytes([b[0], b[1], b[2], b[3]]), out)); }
            _ => return Err(anyhow!("the VM went away while the program ran")),
        }
    }
}
/// Tests that take places hold this, so they don't count each other's VMs.
#[cfg(test)]
pub static TEST_PLACES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// macOS VMs this node runs now (the live line's `macos_vms`).
pub fn running() -> usize { RUNNING.load(Ordering::SeqCst).max(taken_here()) }
/// The places of this Mac are its own, not a pavilion's: Apple's licence and the memory count them all. Each is a lock on a
/// file, let go by the system when its holder ends (docs/MACHINES.md, "One machine, several pavilions").
fn place_file(n: usize) -> PathBuf { crate::state::root().join("machine").join(format!("macos-vm-{n}.lock")) }
fn lock_place(max: usize) -> Option<std::fs::File> {
    crate::state::private_dir(place_file(0).parent()?).ok()?;
    (0..max).find_map(|n| crate::state::file_lock_within(&place_file(n), Duration::from_millis(100)))
}
fn taken_here() -> usize {
    if cfg!(test) { return 0; }
    (0..LICENCE_MAX).filter(|n| place_file(*n).exists() && crate::state::file_lock_within(&place_file(*n), Duration::ZERO).is_none()).count()
}
/// Where kept builds live in the store: a pavilion after the first has a folder of its own, or two pavilions with a
/// project of the same name would meet there.
pub fn builds_dir(store: &Path) -> PathBuf { store.join(crate::state::chosen().map_or("builds".to_string(), |id| format!("builds-{id}"))) }
/// One of the (at most two) macOS VM places, held for a job's whole life and given back when dropped.
pub struct Place(#[allow(dead_code)] Option<std::fs::File>);
impl Drop for Place { fn drop(&mut self) { RUNNING.fetch_sub(1, Ordering::SeqCst); } }
pub fn take_place(max: usize) -> Result<Place, String> {
    let max = max.min(LICENCE_MAX);
    let mut n = RUNNING.load(Ordering::SeqCst);
    loop {
        if n >= max { return Err(if max >= 2 { "both macOS VMs on this Mac are busy".into() } else { "this Mac's macOS VM is busy".into() }); }
        match RUNNING.compare_exchange(n, n + 1, Ordering::SeqCst, Ordering::SeqCst) { Ok(_) => {
            if cfg!(test) { return Ok(Place(None)); }
            let p = Place(lock_place(max));
            return if p.0.is_some() { Ok(p) } else { Err(if max >= 2 { "both macOS VMs on this Mac are busy".into() } else { "this Mac's macOS VM is busy".into() }) };
        } Err(now) => n = now }
    }
}

/// The bytes a file really takes on disk (st_blocks × 512): a sparse disk or a clone's own blocks.
pub fn allocated_bytes(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(p).map(|m| m.blocks() * 512).unwrap_or(0)
}

/// Room on the store's drive for one more clone: the floor (the larger of 10 GiB and 5%) plus what a job may write.
pub fn disk_room(free_mib: u64, _total_mib: u64) -> Result<(), String> {
    let floor = STORE_FLOOR_MIB;
    if free_mib < floor + JOB_DISK_MIB { return Err(format!("no disk for a macOS VM: {free_mib} MiB free on its drive, it needs {} MiB (the floor {floor} + {JOB_DISK_MIB} for the job)", floor + JOB_DISK_MIB)); }
    Ok(())
}

/* ---------------------------------------------------------------- one VM */

pub struct Start<'a> {
    pub job: &'a str,
    #[allow(dead_code)] // kept for the monitor's line
    pub project: &'a str,
    pub image: &'a str,
    pub grants: HashMap<String, Grant>,
    pub slot: Option<String>,
    pub gate: &'a str,
    pub pavilion: &'a str,
    pub key: ed25519_dalek::SigningKey,
}

pub struct Vm {
    pub job: String,
    clone: PathBuf,
    socks: PathBuf,
    control: PathBuf,
    child: Option<tokio::process::Child>,
    broker: Option<tokio::task::JoinHandle<()>>,
    events: Arc<Mutex<Vec<String>>>,
    _place: Place,
    /// Where the job's tools find the broker inside the VM.
    pub proxy: u16,
    /// The VM user's home folder.
    pub home: String,
    /// DEVELOPER_DIR for the job's programs, from the image (a shared or copied Xcode), if any.
    pub developer_dir: Option<String>,
}

/// A job id as it may appear in a file name.
fn safe_job(job: &str) -> Result<&str> {
    if job.is_empty() || job.len() > 64 || !job.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { return Err(anyhow!("a job id we don't accept")); }
    Ok(job)
}

/// APFS clone of a whole folder (copy-on-write). Fails rather than copying when the drive can't clone.
#[cfg(target_os = "macos")]
fn clone_dir(src: &Path, dst: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let (s, d) = (std::ffi::CString::new(src.as_os_str().as_bytes())?, std::ffi::CString::new(dst.as_os_str().as_bytes())?);
    // CLONE_NOFOLLOW: a link at the source is never followed.
    if unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0x0001) } != 0 { return Err(anyhow!("couldn't clone the image ({}); images and clones must be on one APFS drive", std::io::Error::last_os_error())); }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn clone_dir(_: &Path, _: &Path) -> Result<()> { Err(anyhow!("macOS VMs need macOS")) }

fn clones_dir(store: &Path) -> PathBuf { store.join("clones") }
fn clone_name(job: &str) -> String { format!("{}-{job}", super::node_id()) }
/// Private folders for the sockets live in the user's own temporary folder (0700 on macOS), short enough for a socket path.
fn socks_dir(job: &str) -> PathBuf { std::env::temp_dir().join(format!("pvm-{}-{}", &super::node_id()[..6], job.trim_start_matches("job_"))) }

impl Vm {
    pub async fn start(s: Start<'_>) -> Result<Vm> {
        let st = settings();
        // Room on the store's drive first: a clone grows as the job writes.
        let (free, total) = crate::platform::disk(&st.store);
        if st.store.exists() { disk_room(free, total).map_err(|e| anyhow!(e))?; }
        Vm::start_with(s, st, helper()).await
    }

    /// `start` with the settings and helper given (tests use a stand-in helper that runs the guest program directly).
    pub async fn start_with(s: Start<'_>, st: Settings, helper: Option<PathBuf>) -> Result<Vm> {
        let imgs = images_in(&st.store);
        if let Some(why) = why_not(&st, helper.as_deref(), &imgs) { return Err(anyhow!(why)); }
        if let Some(why) = image_refusal(&st, &imgs, s.image) { return Err(anyhow!(why)); }
        let img = imgs.into_iter().find(|i| i.name == s.image).ok_or_else(|| anyhow!("this Mac has no macOS image {}", s.image))?;
        Vm::start_image(s, st, helper.ok_or_else(|| anyhow!("no pavilion-vmhost"))?, img).await
    }

    /// Starts a clone of this image, ready or not (`macos-image finish` checks one before it is marked ready).
    pub async fn start_image(s: Start<'_>, st: Settings, helper: PathBuf, img: Image) -> Result<Vm> {
        let helper = Some(helper);
        // The config is the switch for the share (MACHINES §14b): never a host folder in a VM while it is off.
        if img.xcode_shared && !st.share_xcode { return Err(anyhow!("the macOS image {} uses this Mac's Xcode, and sharing it is off here (macos_vm.share_xcode in config.json)", img.name)); }
        let job = safe_job(s.job)?.to_string();
        let place = take_place(st.max).map_err(|e| anyhow!(e))?;
        std::fs::create_dir_all(clones_dir(&st.store))?;
        let clone = clones_dir(&st.store).join(clone_name(&job));
        if clone.exists() { return Err(anyhow!("a VM for this job is already here")); }
        clone_dir(&img.bundle, &clone)?;
        let socks = socks_dir(&job);
        let _ = std::fs::remove_dir_all(&socks);
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&socks).with_context(|| format!("making {}", socks.display()))?;
        }
        let (control, broker_sock) = (socks.join("c.sock"), socks.join("b.sock"));
        let mut vm = Vm { job: job.clone(), clone: clone.clone(), socks: socks.clone(), control: control.clone(), child: None, broker: None, events: Default::default(), _place: place, proxy: proto::PROXY_PORT, home: "/Users/agent".into(),
            developer_dir: if img.xcode_shared { Some(format!("{SHARED_XCODE}/Contents/Developer")) } else { img.developer_dir.clone() } };
        // This job's broker: its grants only, on a socket only the node's user can open.
        // No package door in a macOS VM yet (SwiftPM/CocoaPods through it is an open question, HANDOFF ios-e2e).
        let b = Arc::new(Broker { private: vec![], packages: vec![], gate: s.gate.into(), pavilion: s.pavilion.into(), job: job.clone(), key: s.key, grants: s.grants, subnet: (0, u32::MAX),
            http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: None,
            slot: s.slot.as_deref().and_then(|sl| crate::accounts::door_for(sl, &job)).map(Arc::new) });
        vm.broker = Some(b.serve_unix(&broker_sock).await?);
        let mut cmd = tokio::process::Command::new(helper.unwrap());
        // An image made to use this Mac's Xcode gets it read-only, and only the same Xcode it was checked with.
        let share = if img.xcode_shared {
            let (app, ver) = host_xcode().ok_or_else(|| anyhow!("this image uses this Mac's Xcode, and none is selected (xcode-select -p)"))?;
            if img.xcode.as_deref() != Some(ver.as_str()) { return Err(anyhow!("this image was made with Xcode {}, and this Mac now has {ver}: make the image again", img.xcode.as_deref().unwrap_or("?"))); }
            Some(format!("Xcode.app={}", app.display()))
        } else { None };
        cmd.args(["run", "--fresh-id", "--bundle"]).arg(&clone).arg("--control").arg(&control).arg("--broker").arg(&broker_sock)
            .args(["--cpus", &st.cpus.to_string(), "--memory-mib", &st.memory_mib.to_string()])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
        if let Some(s) = &share { cmd.arg("--share").arg(s); }
        let mut child = cmd.spawn().context("starting pavilion-vmhost")?;
        if let Some(pid) = child.id() { let _ = std::fs::write(clone.join("pid"), pid.to_string()); }
        for out in [child.stdout.take().map(|o| Box::new(o) as Box<dyn tokio::io::AsyncRead + Unpin + Send>), child.stderr.take().map(|o| Box::new(o) as Box<_>)].into_iter().flatten() {
            let ev = vm.events.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(out).lines();
                while let Ok(Some(l)) = lines.next_line().await { let mut e = ev.lock().unwrap(); e.push(l.chars().take(400).collect()); if e.len() > 50 { e.remove(0); } }
            });
        }
        vm.child = Some(child);
        // Wait for the guest program to answer.
        let t0 = Instant::now();
        loop {
            if let Some(Ok(Some(st))) = vm.child.as_mut().map(|c| c.try_wait()) { return Err(anyhow!("the VM stopped while starting ({st}): {}", vm.last_words())); }
            // Told to stop while it boots (minutes): nothing holds this VM yet but us, so leaving here ends it.
            if super::told_to_stop(&vm.job) { return Err(anyhow!("stopped while its macOS VM was starting")); }
            if t0.elapsed() > BOOT_WAIT { return Err(anyhow!("the VM didn't answer within {} s: {}", BOOT_WAIT.as_secs(), vm.last_words())); }
            let c = control.clone();
            if let Ok(Ok(v)) = tokio::task::spawn_blocking(move || ping(&c)).await {
                vm.proxy = v["proxy"].as_u64().filter(|p| *p > 0 && *p < 65536).unwrap_or(proto::PROXY_PORT as u64) as u16;
                if let Some(h) = v["home"].as_str().filter(|h| h.starts_with('/') && !h.contains("..")) { vm.home = h.to_string(); }
                live().lock().unwrap().insert(vm.job.clone(), (vm.control.clone(), vm.child.as_ref().and_then(|c| c.id())));
                // From here `stop_job` reaches it; a stop that came just before doesn't get lost either.
                if super::told_to_stop(&vm.job) { return Err(anyhow!("stopped while its macOS VM was starting")); }
                return Ok(vm);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// What the helper said last (its JSON lines and errors), for a failure's note.
    pub fn last_words(&self) -> String {
        let e = self.events.lock().unwrap();
        e.iter().rev().find_map(|l| serde_json::from_str::<Value>(l).ok().and_then(|v| v["why"].as_str().map(String::from)))
            .or_else(|| e.last().cloned()).unwrap_or_else(|| "no word from the VM".into())
    }

    /// Runs a program in the VM as its user: an argument array, never a shell unless the node asks for `sh -c` with
    /// its own script. Output is kept to its last 64 KiB. Returns the exit code (124 at the time limit) and the output.
    pub async fn exec(&self, argv: Vec<String>, env: Vec<(String, String)>, cwd: Option<String>, timeout_s: u64) -> Result<(i32, String)> {
        let c = self.control.clone();
        let req = json!({ "op": "exec", "argv": argv, "env": env.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(), "cwd": cwd, "timeout_s": timeout_s });
        let work = tokio::task::spawn_blocking(move || -> Result<(i32, String)> {
            let mut s = UnixStream::connect(&c)?;
            proto::write_line(&mut s, &req)?;
            proto::write_frame(&mut s, proto::STDIN, b"")?;
            let mut out: Vec<u8> = vec![];
            loop {
                match proto::read_frame(&mut s)? {
                    None => return Err(anyhow!("the VM went away while the program ran")),
                    Some((proto::OUT | proto::ERR, b)) => { out.extend_from_slice(&b); if out.len() > 128 << 10 { out.drain(..out.len() - (64 << 10)); } }
                    Some((proto::EXIT, b)) if b.len() == 4 => {
                        let code = i32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                        let keep = out.len().saturating_sub(64 << 10);
                        return Ok((code, String::from_utf8_lossy(&out[keep..]).to_string()));
                    }
                    Some(_) => return Err(anyhow!("the VM sent a frame we don't expect")),
                }
            }
        });
        match tokio::time::timeout(Duration::from_secs(timeout_s + 60), work).await {
            Ok(r) => r?,
            Err(_) => Err(anyhow!("stopped after the {timeout_s} s time limit")),
        }
    }

    /// A file or folder from the VM, unpacked under `dest` (an empty folder of the node's) by pack.rs's strict rules.
    pub async fn get_dir(&self, path: &str, dest: &Path, lim: pack::Limits) -> Result<pack::Unpacked> {
        let (c, path, dest) = (self.control.clone(), path.to_string(), dest.to_path_buf());
        tokio::task::spawn_blocking(move || -> Result<pack::Unpacked> {
            std::fs::create_dir_all(&dest)?;
            let mut s = UnixStream::connect(&c)?;
            // A job can stall the guest program: nothing waits on it longer than TRANSFER_IDLE (review #4).
            s.set_read_timeout(Some(TRANSFER_IDLE))?;
            proto::write_line(&mut s, &json!({ "op": "get", "path": path }))?;
            let mut r = proto::FrameReader::new(s, proto::PACK);
            let got = pack::unpack(&mut r, &dest, lim);
            let ended = r.ended_with.take();
            if let Some((proto::FAIL, w)) = &ended { return Err(anyhow!("{}", String::from_utf8_lossy(w).chars().take(300).collect::<String>())); }
            got.map_err(|e| anyhow!(e))
        }).await?
    }

    /// A file or folder from the VM, kept packed in `file` (at most `max` bytes), with its SHA-256.
    pub async fn get_pack(&self, path: &str, file: &Path, max: u64) -> Result<(u64, String)> {
        let (c, path, file) = (self.control.clone(), path.to_string(), file.to_path_buf());
        tokio::task::spawn_blocking(move || -> Result<(u64, String)> {
            let mut s = UnixStream::connect(&c)?;
            s.set_read_timeout(Some(TRANSFER_IDLE))?;
            proto::write_line(&mut s, &json!({ "op": "get", "path": path }))?;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&file)?;
            let (mut n, mut h) = (0u64, sha2::Sha256::new());
            loop {
                match proto::read_frame(&mut s)? {
                    Some((proto::PACK, b)) => { n += b.len() as u64; if n > max { drop(f); let _ = std::fs::remove_file(&file); return Err(anyhow!("over {} MB", max >> 20)); } h.update(&b); f.write_all(&b)?; }
                    Some((proto::END, _)) => break,
                    Some((proto::FAIL, w)) => { drop(f); let _ = std::fs::remove_file(&file); return Err(anyhow!("{}", String::from_utf8_lossy(&w).chars().take(300).collect::<String>())); }
                    _ => { drop(f); let _ = std::fs::remove_file(&file); return Err(anyhow!("the VM ended the transfer early")); }
                }
            }
            f.sync_all()?;
            Ok((n, h.finalize().iter().map(|b| format!("{b:02x}")).collect()))
        }).await?
    }

    #[allow(dead_code)] // the image step brings the guest program in this way
    /// A folder of the node's into the VM, at `guest_dir` (made there; it must be new or empty).
    pub async fn put_dir(&self, src: &Path, guest_dir: &str) -> Result<()> {
        let (c, src, gd) = (self.control.clone(), src.to_path_buf(), guest_dir.to_string());
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut s = UnixStream::connect(&c)?;
            s.set_read_timeout(Some(TRANSFER_IDLE))?;
            proto::write_line(&mut s, &json!({ "op": "put", "path": gd, "links": true }))?;
            let mut w = proto::FrameWriter::new(s.try_clone()?, proto::STDIN);
            pack::pack(&src, &mut w)?;
            let mut inner = w.finish()?;
            proto::write_frame(&mut inner, proto::STDIN, b"")?;
            match proto::read_frame(&mut s)? {
                Some((proto::END, _)) => Ok(()),
                Some((proto::FAIL, w)) => Err(anyhow!("{}", String::from_utf8_lossy(&w).chars().take(300).collect::<String>())),
                _ => Err(anyhow!("the VM didn't confirm the files")),
            }
        }).await?
    }

    /// Stops the VM (asking first, then forcing after 30 s) and deletes its clone.
    pub async fn stop(mut self) {
        if let Some(mut c) = self.child.take() {
            drop(c.stdin.take()); // the helper stops the VM when its input ends
            let _ = c.start_kill_after_term();
            if tokio::time::timeout(Duration::from_secs(30), c.wait()).await.is_err() { let _ = c.kill().await; }
        }
        self.cleanup();
    }

    fn cleanup(&mut self) {
        live().lock().unwrap().remove(&self.job);
        if let Some(c) = self.child.as_mut() { let _ = c.start_kill(); }
        if let Some(b) = self.broker.take() { b.abort(); }
        let _ = std::fs::remove_dir_all(&self.clone);
        let _ = std::fs::remove_dir_all(&self.socks);
    }
}

impl Drop for Vm { fn drop(&mut self) { self.cleanup(); } }

trait TermFirst { fn start_kill_after_term(&mut self) -> std::io::Result<()>; }
impl TermFirst for tokio::process::Child {
    /// SIGTERM: the helper asks the VM to stop and exits.
    fn start_kill_after_term(&mut self) -> std::io::Result<()> {
        if let Some(pid) = self.id() { unsafe { libc::kill(pid as i32, libc::SIGTERM); } }
        Ok(())
    }
}

fn ping(control: &Path) -> Result<Value> {
    let mut s = UnixStream::connect(control)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    proto::write_line(&mut s, &json!({ "op": "ping" }))?;
    let l = proto::read_line(&mut s)?;
    let v: Value = serde_json::from_str(&l)?;
    if v["ok"] != true { return Err(anyhow!("the guest program said no")); }
    Ok(v)
}

/// After a crash or restart: helpers this node started and clones it left are stopped and deleted (docs/MACHINES.md §5b
/// item 5). Another node's clones (another PAVILION_NODE_HOME) are left alone.
pub fn sweep() -> Vec<String> {
    let st = settings();
    let mut gone = vec![];
    let me = format!("{}-", super::node_id());
    // A release that crashed mid-way may have left its signing folder (a throwaway keychain, at worst the .p12): gone.
    if let Ok(projects) = std::fs::read_dir(builds_dir(&st.store)) {
        for p in projects.flatten() { if let Ok(bs) = std::fs::read_dir(p.path()) { for b in bs.flatten() {
            let sign = b.path().join("sign");
            if sign.exists() { let _ = std::process::Command::new("/usr/bin/security").arg("delete-keychain").arg(sign.join("signing.keychain-db")).output(); let _ = std::fs::remove_dir_all(&sign); }
        } } }
    }
    let Ok(rd) = std::fs::read_dir(clones_dir(&st.store)) else { return gone };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if !n.starts_with(&me) { continue; }
        if let Some(pid) = std::fs::read_to_string(e.path().join("pid")).ok().and_then(|p| p.trim().parse::<i32>().ok()).filter(|p| *p > 1) {
            let comm = std::process::Command::new("ps").args(["-o", "comm=", "-p", &pid.to_string()]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
            if comm.contains("pavilion-vmhost") { unsafe { libc::kill(pid, libc::SIGKILL); } }
        }
        let _ = std::fs::remove_dir_all(e.path());
        gone.push(n);
    }
    gone
}

/* ---------------------------------------------------------------- a command job in a macOS VM */

/// A `command` job whose envelope says `sandbox: "macos-vm"`: its `cmd` runs in a fresh VM from the named image, as the
/// VM's user, with the broker at `PAVILION_BROKER` (and SSH through it), exactly as a Linux command job.
pub async fn run_command(spec: super::JobSpec, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<super::Outcome> {
    let vm = Vm::start(Start { job: &spec.job, project: &spec.project, image: &spec.image, grants: spec.grants.clone(), slot: spec.slot.clone(), gate, pavilion, key }).await?;
    let broker = format!("http://127.0.0.1:{}", vm.proxy);
    let mut env = super::with_broker(&spec.env, &broker);
    env.push(("PAVILION_BROKER".into(), broker.clone()));
    env.push(("PAVILION_JOB".into(), spec.job.clone()));
    env.push(("PAVILION_SSH_DIR".into(), format!("{}/.pavilion-ssh", vm.home)));
    if let Some(d) = &vm.developer_dir { env.push(("DEVELOPER_DIR".into(), d.clone())); }
    crate::plan_box::place(&spec.job, crate::plan_box::Place::Mac(spec.job.clone()));
    let r = vm.exec(vec!["/bin/sh".into(), "-c".into(), crate::broker::with_ssh_setup(&spec.cmd)], env, Some(vm.home.clone()), spec.timeout_s).await;
    let note = format!("sandbox: macOS VM from {} (deleted after the job)", spec.image);
    vm.stop().await;
    let (exit_code, output, note) = match r { Ok((c, o)) => (c, o, note), Err(e) => (-1, String::new(), format!("{note}: {e}")) };
    Ok(super::Outcome { exit_code, output: super::tail(output), note })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_defaults_and_licence() {
        let s = settings_from(&json!({}), 16 * 1024);
        assert_eq!((s.max, s.memory_mib, s.cpus), (1, 8192, 4), "16 GB: one VM");
        assert_eq!(settings_from(&json!({}), 32 * 1024).max, 2);
        assert_eq!(settings_from(&json!({ "macos_vm": { "max": 5 } }), 64 * 1024).max, LICENCE_MAX, "never more than Apple's 2");
        assert_eq!(settings_from(&json!({ "macos_vm": { "max": 0 } }), 64 * 1024).max, 0);
        let s = settings_from(&json!({ "macos_vm": { "store": "/Volumes/X/vms", "memory_mib": 1 } }), 16 * 1024);
        assert_eq!((s.store, s.memory_mib), (PathBuf::from("/Volumes/X/vms"), 4096));
        assert_ne!(settings_from(&json!({ "macos_vm": { "store": "relative" } }), 0).store, PathBuf::from("relative"));
    }
    #[test]
    fn places_never_exceed_the_licence() {
        let _g = TEST_PLACES.blocking_lock();
        let a = take_place(5).unwrap();
        let b = take_place(5).unwrap();
        assert_eq!(take_place(5).err().unwrap(), "both macOS VMs on this Mac are busy");
        drop(a);
        let c = take_place(1);
        assert_eq!(c.err().unwrap(), "this Mac's macOS VM is busy", "one is running, a 1-VM Mac is full");
        drop(b);
        assert_eq!(running(), 0);
    }
    #[test]
    fn names_disk_and_why_not() {
        for ok in ["xcode-27.1", "x", "xcode_27"] { assert!(image_name_ok(ok), "{ok}"); }
        for bad in ["", "-x", "../x", "X", "a/b", "a b", &"a".repeat(65)] { assert!(!image_name_ok(bad), "{bad}"); }
        assert!(disk_room(26 * 1024, 700 * 1024).is_ok(), "the floor is 15 GB whatever the drive's size");
        assert!(disk_room(24 * 1024, 200 * 1024).unwrap_err().contains("no disk"));
        let st = Settings { store: "/nowhere".into(), max: 1, memory_mib: 8192, cpus: 4, share_xcode: false };
        let w = why_not(&st, None, &[]).unwrap();
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) { assert!(w.contains("pavilion-vmhost")); }
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) { assert!(why_not(&st, Some(Path::new("/h")), &[]).unwrap().contains("no Xcode image")); }
        assert!(why_not(&Settings { max: 0, ..st }, Some(Path::new("/h")), &[]).is_some());
    }
    #[test]
    fn share_xcode_is_the_configs_one_switch() {
        // Off unless the owner says so.
        assert!(!settings_from(&json!({}), 16 * 1024).share_xcode);
        assert!(!settings_from(&json!({ "macos_vm": { "share_xcode": "yes" } }), 16 * 1024).share_xcode, "only true turns it on");
        assert!(settings_from(&json!({ "macos_vm": { "share_xcode": true } }), 16 * 1024).share_xcode);
        let img = |name: &str, shared: bool| Image { name: name.into(), xcode: None, macos: None, runtimes: vec![], devices: vec![], made: None, xcode_shared: shared, developer_dir: None, agents: vec![], bundle: PathBuf::new() };
        let off = Settings { store: "/nowhere".into(), max: 1, memory_mib: 8192, cpus: 4, share_xcode: false };
        let on = Settings { share_xcode: true, ..off.clone() };
        let imgs = [img("copied", false), img("shared", true)];
        assert!(usable(&off, &imgs[0]) && !usable(&off, &imgs[1]) && usable(&on, &imgs[1]));
        assert!(image_refusal(&off, &imgs, "shared").unwrap().contains("macos_vm.share_xcode"));
        assert!(image_refusal(&on, &imgs, "shared").is_none() && image_refusal(&off, &imgs, "copied").is_none());
        assert!(image_refusal(&on, &imgs, "nope").unwrap().contains("no macOS image"));
        if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            let h = Some(Path::new("/h"));
            assert!(why_not(&off, h, &imgs[1..]).unwrap().contains("sharing it is off"), "only shared images and sharing off: not ready");
            assert!(why_not(&off, h, &imgs).is_none() && why_not(&on, h, &imgs[1..]).is_none());
        }
    }
    #[tokio::test]
    async fn a_vm_never_gets_the_share_while_it_is_off() {
        let st = Settings { store: std::env::temp_dir().join(format!("pvm-share-{}", std::process::id())), max: 1, memory_mib: 8192, cpus: 2, share_xcode: false };
        let img = Image { name: "shared".into(), xcode: Some("27.1 (27B60)".into()), macos: None, runtimes: vec![], devices: vec![], made: None, xcode_shared: true, developer_dir: None, agents: vec![], bundle: PathBuf::from("/nowhere/vm") };
        let s = Start { job: "job_share", project: "p", image: "shared", grants: HashMap::new(), slot: None, gate: "http://127.0.0.1:9", pavilion: "pv", key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]) };
        let e = Vm::start_image(s, st.clone(), PathBuf::from("/nowhere/pavilion-vmhost"), img).await.err().expect("refused").to_string();
        assert!(e.contains("macos_vm.share_xcode"), "{e}");
        assert!(!st.store.exists(), "refused before a clone or a socket is made");
    }
    #[test]
    fn images_need_ready_and_a_bundle() {
        let d = std::env::temp_dir().join(format!("pvm-img-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (name, ready, bundle) in [("xcode-27.1", true, true), ("half", false, true), ("nobundle", true, false), ("Bad", true, true)] {
            let p = d.join("images").join(name);
            std::fs::create_dir_all(p.join("vm")).unwrap();
            std::fs::write(p.join("image.json"), json!({ "ready": ready, "xcode": "27.1 (27B60)", "runtimes": ["iOS 27.1"], "devices": ["iPhone 17"] }).to_string()).unwrap();
            if bundle { for f in ["Disk.img", "AuxiliaryStorage", "HardwareModel"] { std::fs::write(p.join("vm").join(f), b"x").unwrap(); } }
        }
        let i = images_in(&d);
        assert_eq!(i.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["xcode-27.1"]);
        assert_eq!(i[0].devices, vec!["iPhone 17"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The whole path without a VM: the node's side (this file, the broker on its Unix socket) against the real guest
/// program, run by a stand-in helper that serves the control socket itself. Needs the guest program built:
/// `cargo build --manifest-path vm-guest/Cargo.toml` and PAVILION_TEST_VMGUEST=<its path> (the test says so if unset).
#[cfg(all(test, target_os = "macos"))]
mod guest_tests {
    use super::*;
    #[tokio::test]
    async fn a_stop_while_the_vm_boots_ends_it_and_leaves_nothing() {
        let _g = TEST_PLACES.lock().await;
        let root = std::env::temp_dir().join(format!("pvm-boot-{}", rand::random::<u32>()));
        let img = root.join("store/images/xcode-test");
        std::fs::create_dir_all(img.join("vm")).unwrap();
        std::fs::write(img.join("image.json"), json!({ "ready": true, "xcode": "27.1" }).to_string()).unwrap();
        for f in ["Disk.img", "AuxiliaryStorage", "HardwareModel"] { std::fs::write(img.join("vm").join(f), b"image").unwrap(); }
        // A helper whose VM never answers, as one that is still booting.
        let helper = root.join("helper.sh");
        std::fs::write(&helper, "#!/bin/sh\nexec sleep 120\n").unwrap();
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap(); }
        let st = Settings { store: root.join("store"), max: 1, memory_mib: 8192, cpus: 2, share_xcode: false };
        let s = Start { job: "job_vmboot", project: "p", image: "xcode-test", grants: HashMap::new(), slot: None, gate: "http://127.0.0.1:9", pavilion: "pv", key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]) };
        let stop = async { tokio::time::sleep(Duration::from_millis(300)).await; crate::sandbox::stop_within("job_vmboot", Duration::from_secs(1)).await };
        let (r, _) = tokio::join!(tokio::time::timeout(Duration::from_secs(60), Vm::start_with(s, st.clone(), Some(helper))), stop);
        assert!(r.expect("it waited for the whole boot").err().unwrap().to_string().contains("stopped while its macOS VM"));
        assert!(running() == 0 && !clones_dir(&st.store).join(clone_name("job_vmboot")).exists());
        crate::sandbox::not_stopped("job_vmboot");
        std::fs::remove_dir_all(&root).unwrap();
    }
    #[tokio::test]
    async fn a_job_runs_reaches_only_its_broker_and_leaves_nothing() {
        let Some(guest) = std::env::var_os("PAVILION_TEST_VMGUEST") else { eprintln!("SKIPPED: set PAVILION_TEST_VMGUEST to the built pavilion-vmguest"); return };
        let _g = TEST_PLACES.lock().await;
        let root = std::env::temp_dir().join(format!("pvm-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let img = root.join("store/images/xcode-test");
        std::fs::create_dir_all(img.join("vm")).unwrap();
        std::fs::write(img.join("image.json"), json!({ "ready": true, "xcode": "27.1" }).to_string()).unwrap();
        for f in ["Disk.img", "AuxiliaryStorage", "HardwareModel"] { std::fs::write(img.join("vm").join(f), b"image").unwrap(); }
        let helper = root.join("helper.sh");
        std::fs::write(&helper, format!("#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in --control) C=$2; shift;; --broker) S=$2; shift;; --bundle) B=$2; shift;; esac; shift; done\n[ -f \"$B/Disk.img\" ] || exit 9\necho '{{\"state\":\"running\"}}'\nexec '{}' serve --unix \"$C\" --broker-unix \"$S\" --proxy-port 0\n", std::path::Path::new(&guest).display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let st = Settings { store: root.join("store"), max: 1, memory_mib: 8192, cpus: 2, share_xcode: false };
        let start = |job: &'static str| Start { job, project: "p", image: "xcode-test", grants: HashMap::new(), slot: None, gate: "http://127.0.0.1:9", pavilion: "pv", key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]) };
        let vm = Vm::start_with(start("job_e2e1"), st.clone(), Some(helper.clone())).await.unwrap();
        assert_eq!(running(), 1);
        let clone = clones_dir(&st.store).join(clone_name("job_e2e1"));
        assert!(clone.join("Disk.img").is_file(), "the job runs from its own clone");
        // A second job waits for the only place.
        assert!(Vm::start_with(start("job_e2e2"), st.clone(), Some(helper.clone())).await.err().unwrap().to_string().contains("busy"));
        // A program: an argument array, its output and exit code; environment cleared but for what the node gives.
        let (code, out) = vm.exec(vec!["/bin/sh".into(), "-c".into(), "echo out; echo err >&2; echo \"x=$X\"; exit 3".into()], vec![("X".into(), "$(id)".into())], None, 30).await.unwrap();
        assert_eq!(code, 3);
        assert!(out.contains("out") && out.contains("err") && out.contains("x=$(id)"), "{out}");
        // The time limit.
        assert_eq!(vm.exec(vec!["/bin/sleep".into(), "20".into()], vec![], None, 1).await.unwrap().0, 124);
        // The way out lands on this job's broker, and only there.
        let (code, out) = vm.exec(vec!["/usr/bin/curl".into(), "-s".into(), format!("http://127.0.0.1:{}/", vm.proxy)], vec![], None, 20).await.unwrap();
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("pavilion-node broker") && out.contains("This job may use: nothing"), "{out}");
        // Files in and out, by the strict packing rules.
        let src = root.join("in");
        std::fs::create_dir_all(src.join("a/b")).unwrap();
        std::fs::write(src.join("a/b/c.txt"), b"hello").unwrap();
        let guest_dir = root.join("guest-in");
        vm.put_dir(&src, guest_dir.to_str().unwrap()).await.unwrap();
        assert_eq!(std::fs::read(guest_dir.join("a/b/c.txt")).unwrap(), b"hello");
        let back = root.join("back");
        let got = vm.get_dir(guest_dir.to_str().unwrap(), &back, pack::Limits { max_bytes: 1 << 20, max_entries: 10, links: true }).await.unwrap();
        assert_eq!(got.entries, 3);
        let (n, sha) = vm.get_pack(guest_dir.to_str().unwrap(), &root.join("p.pvpk"), 1 << 20).await.unwrap();
        assert!(n > 0 && sha.len() == 64);
        assert!(vm.get_pack("/nonexistent", &root.join("q.pvpk"), 1 << 20).await.is_err());
        assert!(!root.join("q.pvpk").exists());
        // A pack that breaks the rules is refused here, whatever the guest sends.
        std::os::unix::fs::symlink("/etc", guest_dir.join("escape")).unwrap();
        let bad = vm.get_dir(guest_dir.to_str().unwrap(), &root.join("back2"), pack::Limits { max_bytes: 1 << 20, max_entries: 10, links: true }).await;
        assert!(bad.err().unwrap().to_string().contains("outside"));
        // A live screen through the same connection (macos_screen.rs), with a stand-in for the simulator's loop.
        let bmp = root.join("s.bmp");
        std::fs::write(&bmp, super::super::macos_screen::test_bmp(6, -4, 32, |x, _| [x as u8, 0, 0])).unwrap();
        let script = format!("printf 'PVN%010d' 0; n=$(wc -c < '{0}' | tr -d ' '); printf 'PVF%010d' \"$n\"; cat '{0}'; sleep 30", bmp.display());
        let conn = open_exec("job_e2e1", &["/bin/sh", "-c", &script]).unwrap();
        let mut f = super::super::macos_screen::Frames::new(conn);
        assert!(f.next().unwrap().is_none());
        let p = f.next().unwrap().unwrap();
        assert_eq!((p.w, p.h, p.rgb[3]), (6, 4, 1));
        drop(f); // the stream ends: the guest program stops the loop
        assert!(open_exec("job_other", &["/bin/true"]).is_err(), "only a running job's VM");
        vm.stop().await;
        assert!(open_exec("job_e2e1", &["/bin/true"]).is_err(), "gone with the VM");
        assert!(!clone.exists(), "the clone is deleted");
        assert!(!socks_dir("job_e2e1").exists());
        assert_eq!(running(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
