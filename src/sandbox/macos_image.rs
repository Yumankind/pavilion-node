//! `pavilion-node macos-image …`: making and keeping the Xcode images macOS VM jobs start from (docs/MACHINES.md §14b).
//!
//!   pavilion-node macos-image                        the store, its drive's free space, each image, why jobs can't run
//!   pavilion-node macos-image create <name> [--disk-gib 100] [--ipsw FILE] [--keep-ipsw] [--watchdog-only]
//!         the newest macOS this Mac runs, from Apple's restore image, into images/<name>/vm (a sparse disk)
//!   pavilion-node macos-image prepare <name> [--simulator] [--copy-xcode]
//!         Xcode is shared from this Mac when the node's config says so (`macos_vm.share_xcode`, off by default), else
//!         copied into the image; --copy-xcode copies it even when sharing is on.
//!         with --simulator, downloads the iOS simulator here first (builds don't need it); opens the VM in a window with this
//!         Mac's Xcode and a kit shared read-only; the owner clicks through Setup Assistant once and runs the kit's
//!         setup.sh (node/macos/vmhost/setup.sh). The VM has no network, then or ever.
//!   pavilion-node macos-image finish <name> [--keep-kit]
//!         boots a clone headless, checks Xcode, the simulators and that the job account isn't an admin, and marks the
//!         image ready (image.json). Only then does the inventory report `sandbox:macos-vm`.
//!   pavilion-node macos-image remove <name>
//!
//! Keeping it: a new Xcode is a new image (create, prepare, finish under a new name, then remove the old one once no
//! project's builds name it). Space: about 20 GB for the restore image while it installs, ~45 GB for the image, ~10 GB
//! for the platform while preparing; each job's clone grows by what it writes and is deleted after.
use super::macos_vm::{self as mvm, Image};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const SETUP_SH: &str = include_str!("../../macos/vmhost/setup.sh");
const AGENT_PLIST: &str = include_str!("../../macos/vmhost/com.cloudpavilion.vmguest.plist");
const IPSW_GIB: u64 = 20;
/// macOS installed plus Xcode copied in (no simulator runtime): the measured base, with room.
const IMAGE_GIB: u64 = 30;
/// The optional simulator platform while it is imported (its DMG, deleted after).
const PLATFORM_GIB: u64 = 10;

fn opt(args: &[String], k: &str) -> Option<String> { args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned() }
/// The nearest folder that exists at or above `p` (the store may not be made yet; its drive is what matters).
fn on_disk(p: &Path) -> &Path { let mut q = p; while !q.exists() { match q.parent() { Some(x) => q = x, None => break } } q }

/// Whether a folder is on APFS (clones need it): `statfs`'s file system name.
#[cfg(not(target_os = "macos"))]
pub fn is_apfs(_: &Path) -> bool { false }
#[cfg(target_os = "macos")]
pub fn is_apfs(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return false };
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut s) } != 0 { return false; }
    let name: Vec<u8> = s.f_fstypename.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    name == b"apfs"
}

/// Room for a step: `need` GiB plus the store's floor (15 GiB, whatever the drive's size).
pub fn room(free_gib: u64, _total_gib: u64, need: u64, what: &str, at: &Path) -> Result<()> {
    let floor = mvm::STORE_FLOOR_MIB / 1024;
    if free_gib < need + floor { return Err(anyhow!("{what} needs {need} GB free on {} above the floor of {floor} GB; it has {free_gib} GB. Free space there, or set macos_vm.store in config.json to a bigger APFS drive.", at.display())); }
    Ok(())
}

fn name_arg(args: &[String]) -> Result<String> {
    let n = args.get(1).cloned().ok_or_else(|| anyhow!("which image? (a name like xcode-27.1)"))?;
    if !mvm::image_name_ok(&n) { return Err(anyhow!("an image name is lowercase letters, digits, . _ and -: {n:?}")); }
    Ok(n)
}

fn record(dir: &Path) -> Value { std::fs::read(dir.join("image.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(json!({})) }
fn write_record(dir: &Path, v: &Value) -> Result<()> { std::fs::write(dir.join("image.json"), serde_json::to_vec_pretty(v)?)?; Ok(()) }
fn now_iso() -> String { crate::monitor::iso(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)) }

/// A program beside this one (the app bundle's Contents/MacOS), or the path in an environment variable.
fn beside(var: &str, name: &str) -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(var) { let p = PathBuf::from(p); return p.is_file().then_some(p); }
    let p = std::env::current_exe().ok()?.parent()?.join(name);
    p.is_file().then_some(p)
}

pub async fn cli(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        None | Some("status") | Some("list") => status(),
        Some("create") => create(args).await,
        Some("prepare") => prepare(args).await,
        Some("finish") => finish(args).await,
        Some("remove") => remove(args),
        Some(x) => Err(anyhow!("macos-image {x}? status | create <name> | prepare <name> | finish <name> | remove <name>")),
    }
}

fn status() -> Result<()> {
    let st = mvm::settings();
    let (free, total) = crate::platform::disk(on_disk(&st.store));
    println!("store {} ({}, {} GB free of {} GB)", st.store.display(), if is_apfs(on_disk(&st.store)) { "APFS" } else { "not APFS: clones need APFS" }, free / 1024, total / 1024);
    println!("at most {} macOS VM(s) at once here (Apple allows 2), {} MiB and {} CPUs each; {} running", st.max, st.memory_mib, st.cpus, mvm::running());
    println!("Xcode for new images: {}", if st.share_xcode { "this Mac's, shared read-only (macos_vm.share_xcode is on)" } else { "copied in (macos_vm.share_xcode is off)" });
    let ready = mvm::images_in(&st.store);
    for i in &ready {
        let state = if mvm::usable(&st, i) { "ready " } else { "off   " };
        let how = match (i.xcode_shared, mvm::usable(&st, i)) { (false, _) => "", (true, true) => " (this Mac's, shared)", (true, false) => " (this Mac's: sharing is off in config.json)" };
        println!("  {state} {:<16} Xcode {}{how} · macOS {} · {} · made {}", i.name, i.xcode.as_deref().unwrap_or("?"), i.macos.as_deref().unwrap_or("?"), i.runtimes.join(", "), i.made.as_deref().unwrap_or("?"));
    }
    if let Ok(rd) = std::fs::read_dir(st.store.join("images")) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if ready.iter().any(|i| i.name == n) { continue; }
            println!("  {:<6} {n}  (next: pavilion-node macos-image {})", record(&e.path())["stage"].as_str().unwrap_or("?"), match record(&e.path())["stage"].as_str() { Some("installed") => "prepare", Some("prepared") => "finish", _ => "remove" });
        }
    }
    match mvm::why_not(&st, mvm::helper().as_deref(), &ready) { None => println!("macOS VM jobs: ready"), Some(w) => println!("macOS VM jobs: not yet — {w}") }
    Ok(())
}

async fn create(args: &[String]) -> Result<()> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) { return Err(anyhow!("macOS VMs need a Mac with Apple silicon")); }
    let name = name_arg(args)?;
    let st = mvm::settings();
    let helper = mvm::helper().ok_or_else(|| anyhow!("no pavilion-vmhost beside this node (install Pavilion Node.app, or set PAVILION_VMHOST)"))?;
    let dir = st.store.join("images").join(&name);
    if dir.exists() { return Err(anyhow!("{} already exists", dir.display())); }
    if !is_apfs(on_disk(&st.store)) { return Err(anyhow!("{} isn't on APFS: an image's clones need APFS. Set macos_vm.store in config.json to a folder on an APFS drive.", st.store.display())); }
    let disk_gib: u64 = opt(args, "--disk-gib").and_then(|d| d.parse().ok()).unwrap_or(100).clamp(64, 400);
    let (free, total) = crate::platform::disk(on_disk(&st.store));
    let given = opt(args, "--ipsw").map(PathBuf::from);
    // --watchdog-only: skip the estimate (a sparse image may reuse blocks a removed image freed) and rely on the
    // watchdog, which stops the install at the floor whatever happens. The boot disk is watched either way.
    if !args.iter().any(|a| a == "--watchdog-only") { room(free / 1024, total / 1024, IMAGE_GIB + if given.is_some() { 0 } else { IPSW_GIB }, "making an Xcode image", &st.store)?; }
    std::fs::create_dir_all(st.store.join("images"))?;
    let ipsw = match given {
        Some(p) => { if !p.is_file() { return Err(anyhow!("no restore image at {}", p.display())); } p }
        None => {
            let out = tokio::process::Command::new(&helper).arg("ipsw").output().await?;
            let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| anyhow!("pavilion-vmhost ipsw: {}", String::from_utf8_lossy(&out.stdout).trim()))?;
            let url = v["url"].as_str().ok_or_else(|| anyhow!("Apple named no restore image: {}", v["why"].as_str().unwrap_or("")))?;
            let u = reqwest::Url::parse(url)?;
            // Apple serves restore images from its CDN (updates.cdn-apple.com, seen 1 Dec 2026).
            if u.scheme() != "https" || !u.host_str().is_some_and(|h| ["apple.com", "cdn-apple.com"].iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))) { return Err(anyhow!("the restore image isn't on an Apple address: {url}")); }
            let build = v["build"].as_str().unwrap_or("latest").chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>();
            let p = st.store.join("ipsw").join(format!("{build}.ipsw"));
            std::fs::create_dir_all(p.parent().unwrap())?;
            println!("Downloading macOS {} ({build}) from Apple to {} …", v["version"].as_str().unwrap_or("?"), p.display());
            // curl resumes a partial download (-C -); arguments only, no shell.
            let ok = tokio::process::Command::new("/usr/bin/curl").args(["-fL", "--retry", "3", "-C", "-", "-o"]).arg(&p).arg(url).status().await?.success();
            if !ok { return Err(anyhow!("the download stopped; run the same command again to resume it")); }
            p
        }
    };
    std::fs::create_dir_all(&dir)?;
    write_record(&dir, &json!({ "ready": false, "stage": "installing", "made": now_iso() }))?;
    println!("Installing macOS into {} (a {disk_gib} GB sparse disk; it only takes what macOS writes) …", dir.join("vm").display());
    // Apple's installer unpacks the restore image in the temporary folder: by default the user's, on the boot disk
    // (1 Dec 2026: 7.3 GB there in minutes took this Mac's boot disk to 328 MB free). It goes on the store's drive.
    let tmp = st.store.join("tmp");
    std::fs::create_dir_all(&tmp)?;
    let mut child = tokio::process::Command::new(&helper).args(["install", "--ipsw"]).arg(&ipsw).arg("--bundle").arg(dir.join("vm")).args(["--disk-gib", &disk_gib.to_string()])
        .env("TMPDIR", format!("{}/", tmp.display())).kill_on_drop(true)
        .stdout(std::process::Stdio::piped()).spawn().context("starting pavilion-vmhost")?;
    // And a watchdog, whatever the installer does: it stops when the boot disk falls under 6 GB or the store's drive under its floor.
    let stopped: std::sync::Arc<std::sync::Mutex<Option<String>>> = Default::default();
    let watch = {
        let (pid, stopped, store) = (child.id(), stopped.clone(), st.store.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let boot = crate::platform::disk(Path::new(if cfg!(target_os = "macos") { "/System/Volumes/Data" } else { "/" })).0;
                let store_free = crate::platform::disk(&store).0;
                let why = if boot < 6 * 1024 { Some(format!("the boot disk fell to {boot} MiB free")) }
                    else if store_free < mvm::STORE_FLOOR_MIB { Some(format!("the store's drive fell to {store_free} MiB free, under its floor")) } else { None };
                if let Some(w) = why { *stopped.lock().unwrap() = Some(w); if let Some(p) = pid { unsafe { libc::kill(p as i32, libc::SIGKILL); } } break; }
            }
        })
    };
    let mut macos = None;
    if let Some(out) = child.stdout.take() {
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(out).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let v: Value = serde_json::from_str(&l).unwrap_or(json!({}));
            match v["state"].as_str() { Some("installing") => println!("  {}%", v["percent"]), Some("error") => println!("  {}", v["why"].as_str().unwrap_or("")), Some("installed") => macos = Some(true), _ => {} }
        }
    }
    let ok = child.wait().await?.success() && macos.is_some();
    watch.abort();
    // What the installer left in its temporary folder goes, success or not.
    if let Ok(rd) = std::fs::read_dir(&tmp) { for e in rd.flatten() { if e.file_name().to_string_lossy().starts_with("com.apple.Virtualization") { let _ = std::fs::remove_dir_all(e.path()); } } }
    if let Some(w) = stopped.lock().unwrap().clone() { write_record(&dir, &json!({ "ready": false, "stage": "failed", "made": now_iso() }))?; return Err(anyhow!("stopped the install: {w}. pavilion-node macos-image remove {name}, free space, and create it again")); }
    if !ok { write_record(&dir, &json!({ "ready": false, "stage": "failed", "made": now_iso() }))?; return Err(anyhow!("macOS didn't install; pavilion-node macos-image remove {name} and try again")); }
    write_record(&dir, &json!({ "ready": false, "stage": "installed", "made": now_iso(), "ipsw": ipsw.file_name().map(|n| n.to_string_lossy().to_string()) }))?;
    if !args.iter().any(|a| a == "--keep-ipsw") && ipsw.starts_with(st.store.join("ipsw")) { let _ = std::fs::remove_file(&ipsw); }
    println!("Installed. Next: pavilion-node macos-image prepare {name}");
    Ok(())
}

async fn prepare(args: &[String]) -> Result<()> {
    let name = name_arg(args)?;
    let st = mvm::settings();
    let helper = mvm::helper().ok_or_else(|| anyhow!("no pavilion-vmhost beside this node"))?;
    let dir = st.store.join("images").join(&name);
    if !matches!(record(&dir)["stage"].as_str(), Some("installed") | Some("prepared")) { return Err(anyhow!("{name} isn't installed yet (pavilion-node macos-image create {name})")); }
    let guest = beside("PAVILION_VMGUEST", "pavilion-vmguest").ok_or_else(|| anyhow!("no pavilion-vmguest beside this node (set PAVILION_VMGUEST)"))?;
    let xcode = std::process::Command::new("/usr/bin/xcode-select").arg("-p").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .and_then(|p| p.strip_suffix("/Contents/Developer").map(PathBuf::from)).filter(|p| p.join("Contents/Info.plist").is_file())
        .ok_or_else(|| anyhow!("this Mac has no Xcode selected (xcode-select -p)"))?;
    let kit = st.store.join("kit").join(&name);
    std::fs::create_dir_all(kit.join("platform"))?;
    std::fs::copy(&guest, kit.join("pavilion-vmguest"))?;
    std::fs::write(kit.join("setup.sh"), SETUP_SH)?;
    std::fs::write(kit.join("com.cloudpavilion.vmguest.plist"), AGENT_PLIST)?;
    let have_platform = std::fs::read_dir(kit.join("platform")).map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().ends_with(".dmg"))).unwrap_or(false);
    // Builds need no simulator (the iOS SDK is in Xcode): the simulator platform comes only when asked for (MACHINES §14b).
    // The node's config decides (macos_vm.share_xcode, MACHINES §14b); --copy-xcode copies it even when sharing is on.
    if args.iter().any(|a| a == "--share-xcode") && !st.share_xcode {
        return Err(anyhow!("sharing this Mac's Xcode is a setting of this node: set \"share_xcode\": true under \"macos_vm\" in config.json, then prepare again"));
    }
    let shared = st.share_xcode && !args.iter().any(|a| a == "--copy-xcode");
    println!("Xcode: {}", if shared { "this Mac's, shared read-only into each VM (macos_vm.share_xcode)" } else { "copied into the image" });
    if shared { std::fs::write(kit.join("share-xcode"), b"1")?; } else { let _ = std::fs::remove_file(kit.join("share-xcode")); }
    if !have_platform && args.iter().any(|a| a == "--simulator") {
        let (free, total) = crate::platform::disk(&st.store);
        room(free / 1024, total / 1024, PLATFORM_GIB, "the iOS platform download", &st.store)?;
        println!("Downloading the iOS platform for {} (on this Mac; the VM never downloads) …", xcode.display());
        let ok = std::process::Command::new(xcode.join("Contents/Developer/usr/bin/xcodebuild")).args(["-downloadPlatform", "iOS", "-exportPath"]).arg(kit.join("platform")).status()?.success();
        if !ok { return Err(anyhow!("the platform download failed; run prepare again, or --no-platform to go on without it")); }
    }
    println!("\nOpening {name} in a window. Inside it, once:\n  1. Setup Assistant: make an admin account (any name; keep its password), skip Apple ID, no FileVault.\n  2. Terminal: sh \"/Volumes/My Shared Files/kit/setup.sh\"\n  3. Apple menu › Shut Down.\nThen: pavilion-node macos-image finish {name}\n");
    let status = tokio::process::Command::new(&helper).args(["window", "--bundle"]).arg(dir.join("vm"))
        .arg("--share").arg(format!("kit={}", kit.display())).arg("--share").arg(format!("Xcode.app={}", xcode.display())).status().await?;
    let mut r = record(&dir);
    r["stage"] = json!("prepared");
    r["xcode_shared"] = json!(shared);
    write_record(&dir, &r)?;
    println!("The window closed ({status}). Next: pavilion-node macos-image finish {name}");
    Ok(())
}

/// What a finished image holds, from the probes' output. Errors name what's missing.
pub fn read_probes(xcode: &str, macos: &str, runtimes: &str, devicetypes: &str, groups: &str) -> Result<Value, String> {
    let xv = xcode.lines().find_map(|l| l.strip_prefix("Xcode ")).map(str::trim).ok_or("Xcode doesn't answer in the image (did setup.sh run?)")?;
    let xb = xcode.lines().find_map(|l| l.strip_prefix("Build version ")).map(str::trim).unwrap_or("");
    if groups.split_whitespace().any(|g| g == "admin") { return Err("the job account is an admin in the image: setup.sh makes it a standard account".into()); }
    let rt: Value = serde_json::from_str(runtimes).unwrap_or(json!({}));
    let rts: Vec<String> = rt["runtimes"].as_array().cloned().unwrap_or_default().iter().filter(|r| r["isAvailable"] == true).filter_map(|r| r["name"].as_str().map(String::from)).collect();
    let dt: Value = serde_json::from_str(devicetypes).unwrap_or(json!({}));
    let devs: Vec<String> = dt["devicetypes"].as_array().cloned().unwrap_or_default().iter().filter_map(|d| d["name"].as_str()).filter(|n| n.starts_with("iPhone") || n.starts_with("iPad")).map(String::from).take(40).collect();
    Ok(json!({ "xcode": if xb.is_empty() { xv.to_string() } else { format!("{xv} ({xb})") }, "macos": macos.trim(), "runtimes": rts, "devices": devs }))
}
/// Whether an agent CLI's `--version` answered with a version (its first line starts with a digit): "2.1.3 (Claude Code)".
pub fn agent_answered(out: &str) -> bool { out.lines().next().is_some_and(|l| l.trim().chars().next().is_some_and(|c| c.is_ascii_digit()) && l.len() < 200) }

async fn finish(args: &[String]) -> Result<()> {
    let name = name_arg(args)?;
    let st = mvm::settings();
    let helper = mvm::helper().ok_or_else(|| anyhow!("no pavilion-vmhost beside this node"))?;
    let dir = st.store.join("images").join(&name);
    if record(&dir)["stage"] != "prepared" && record(&dir)["ready"] != true { return Err(anyhow!("{name} isn't prepared yet (pavilion-node macos-image prepare {name})")); }
    let img = Image { name: name.clone(), xcode: None, macos: None, runtimes: vec![], devices: vec![], made: None, xcode_shared: record(&dir)["xcode_shared"] == true, developer_dir: None, agents: vec![], bundle: dir.join("vm") };
    println!("Starting a copy of {name} to check it (no network; deleted after) …");
    let key = ed25519_dalek::SigningKey::from_bytes(&rand::random::<[u8; 32]>());
    let vm = mvm::Vm::start_image(mvm::Start { job: "image-check", project: "", image: &name, grants: Default::default(), slot: None, gate: "http://127.0.0.1:9", pavilion: "", key },
        st.clone(), helper, img).await?;
    let run = |argv: &[&str]| { let v = argv.iter().map(|s| s.to_string()).collect(); let vm = &vm; async move { vm.exec(v, vec![], None, 120).await.map(|(_, o)| o).unwrap_or_default() } };
    // A shared-Xcode image is checked the way jobs will use it: DEVELOPER_DIR on the share.
    let shared = record(&dir)["xcode_shared"] == true;
    let dev: Vec<(String, String)> = if shared { vec![("DEVELOPER_DIR".into(), format!("{}/Contents/Developer", mvm::SHARED_XCODE))] } else { vec![] };
    let t0 = std::time::Instant::now();
    let xcode = vm.exec(vec!["/usr/bin/xcodebuild".into(), "-version".into()], dev.clone(), None, 300).await.map(|(_, o)| o).unwrap_or_default();
    let first_s = t0.elapsed().as_secs_f32();
    let macos = run(&["/usr/bin/sw_vers", "-productVersion"]).await;
    let runtimes = vm.exec(vec!["/usr/bin/xcrun".into(), "simctl".into(), "list".into(), "runtimes".into(), "-j".into()], dev.clone(), None, 120).await.map(|(_, o)| o).unwrap_or_default();
    let devicetypes = vm.exec(vec!["/usr/bin/xcrun".into(), "simctl".into(), "list".into(), "devicetypes".into(), "-j".into()], dev.clone(), None, 120).await.map(|(_, o)| o).unwrap_or_default();
    let groups = run(&["/usr/bin/id", "-Gn"]).await;
    let user = run(&["/usr/bin/id", "-un"]).await;
    // The agent CLIs put in the image while it was prepared (Claude Code for agent jobs in a macOS VM, MACHINES §13c):
    // asked for its version, as the job's user, on the PATH agent jobs use. Nothing is installed here.
    let mut agents = vec![];
    for (name, prog) in mvm::IMAGE_AGENTS {
        let probe = format!("PATH=\"$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\" {prog} --version");
        let out = vm.exec(vec!["/bin/sh".into(), "-c".into(), probe], vec![], None, 60).await.map(|(c, o)| if c == 0 { o } else { String::new() }).unwrap_or_default();
        if agent_answered(&out) { agents.push(name.to_string()); }
    }
    vm.stop().await;
    if user.trim() != "agent" { return Err(anyhow!("the guest program answered as {:?}, not agent: run setup.sh in the image again", user.trim())); }
    let p = read_probes(&xcode, &macos, &runtimes, &devicetypes, &groups).map_err(|e| anyhow!(e))?;
    let mut r = record(&dir);
    for k in ["xcode", "macos", "runtimes", "devices"] { r[k] = p[k].clone(); }
    r["agents"] = json!(agents);
    if agents.is_empty() { println!("Note: no Claude Code in it (`claude --version` didn't answer), so agent jobs won't run in this image; builds and commands still do."); }
    r["xcode_shared"] = json!(shared);
    r["first_xcodebuild_s"] = json!((first_s * 10.0).round() / 10.0);
    r["disk_gb"] = json!(((crate::sandbox::macos_vm::allocated_bytes(&dir.join("vm/Disk.img")) as f64) / 1e9 * 10.0).round() / 10.0);
    r["ready"] = json!(true);
    r["stage"] = json!("ready");
    r["checked"] = json!(now_iso());
    write_record(&dir, &r)?;
    if !args.iter().any(|a| a == "--keep-kit") { let _ = std::fs::remove_dir_all(st.store.join("kit").join(&name)); }
    println!("{name} is ready: Xcode {} · macOS {} · {}", p["xcode"].as_str().unwrap_or(""), p["macos"].as_str().unwrap_or(""), p["runtimes"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default());
    if p["runtimes"].as_array().is_none_or(|a| a.is_empty()) { println!("Note: no simulator runtime in it, so builds can't test or take screens. prepare again with the platform."); }
    Ok(())
}

fn remove(args: &[String]) -> Result<()> {
    let name = name_arg(args)?;
    if mvm::running() > 0 { return Err(anyhow!("a macOS VM is running; remove the image once it ends")); }
    let st = mvm::settings();
    let dir = st.store.join("images").join(&name);
    if !dir.exists() { return Err(anyhow!("no image {name}")); }
    std::fs::remove_dir_all(&dir)?;
    let _ = std::fs::remove_dir_all(st.store.join("kit").join(&name));
    println!("Removed {name}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn probes_and_room() {
        let rt = r#"{"runtimes":[{"name":"iOS 27.0","isAvailable":true},{"name":"watchOS 27.0","isAvailable":false}]}"#;
        let dt = r#"{"devicetypes":[{"name":"iPhone 17"},{"name":"Apple Watch Ultra"},{"name":"iPad Air 13-inch (M3)"}]}"#;
        let p = read_probes("Xcode 27.1\nBuild version 27A9275\n", "27.2.1\n", rt, dt, "staff everyone").unwrap();
        assert_eq!(p, json!({ "xcode": "27.1 (27A9275)", "macos": "27.2.1", "runtimes": ["iOS 27.0"], "devices": ["iPhone 17", "iPad Air 13-inch (M3)"] }));
        assert!(read_probes("", "", rt, dt, "staff").unwrap_err().contains("setup.sh"));
        assert!(read_probes("Xcode 27.1\n", "", rt, dt, "staff admin").unwrap_err().contains("admin"));
        assert!(room(64, 700, 50, "x", Path::new("/v")).unwrap_err().to_string().contains("needs 50 GB"), "floor 15 on any drive");
        assert!(room(65, 700, 50, "x", Path::new("/v")).is_ok());
    }
    #[test]
    fn the_kit_is_built_in() {
        assert!(SETUP_SH.contains("sysadminctl -addUser agent") && SETUP_SH.contains("-autologin set") && SETUP_SH.contains("importPlatform"));
        assert!(!SETUP_SH.contains("curl") && !SETUP_SH.contains("-admin"), "no downloads and agent is never an admin");
        assert!(AGENT_PLIST.contains("/usr/local/libexec/pavilion/pavilion-vmguest"));
        assert!(is_apfs(&std::env::temp_dir()) || !cfg!(target_os = "macos"));
    }

    #[test]
    fn an_agent_answers_with_its_version() {
        assert!(agent_answered("2.1.7 (Claude Code)\n"));
        assert!(!agent_answered(""));
        assert!(!agent_answered("zsh: command not found: claude\n"));
    }
}
