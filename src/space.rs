//! What fills this computer's storage, freeing it, getting more, and which disks there are (the owner, 28 Dec 2026: "can we
//! see the storage that we are using and the way to remove or increase the available storage? … what external disks or other
//! we are using, or if we can mount or connect other disks?"; docs/MACHINES.md §14c). macOS.
//!
//!   pavilion-node space [--json]            what uses the storage, by kind, and the disks of this computer
//!   pavilion-node space free <id>… --yes    removes images, the image builder's files and models named by that list
//!   pavilion-node space grow <GiB> --yes    makes the disk image that is the VM storage hold more
//!   pavilion-node space connect <disk>      mounts a disk that is plugged in but not connected (disk6s1)
//!
//! Only a person at this computer runs these: nothing on the Gate link reaches them. What is in use is never offered, and is
//! looked up again right before anything is removed. Nothing here knows a password: a locked disk is unlocked in macOS.
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Kept free on the drive that holds the disk image, when it grows.
const HOST_KEEP_MIB: u64 = 10 * 1024;
const MIB: u64 = 1 << 20;

/// An image's name as people write it.
pub fn short(name: &str) -> String { name.trim_start_matches("docker.io/library/").trim_start_matches("docker.io/").to_string() }
/// Whether an image comes from a registry (downloaded again when something needs it) or was built on this computer.
fn from_registry(name: &str) -> bool { name.starts_with("docker.io/library/") || name.split_once('/').is_some_and(|(h, _)| h.contains('.')) && !short(name).starts_with("pavilion-") }

/// The images here: size, whether something uses it, and what removing it means. `used`: the images of every container
/// there is, running or not; `keep`: the ones this node starts work from.
fn images(ls: &Value, used: &BTreeSet<String>, keep: &BTreeSet<String>, unpacked_mib: &dyn Fn(&str) -> u64) -> Vec<Value> {
    let mut out: Vec<Value> = ls.as_array().into_iter().flatten().filter_map(|x| {
        let full = x["configuration"]["name"].as_str()?;
        let name = short(full);
        let variants = x["variants"].as_array().cloned().unwrap_or_default();
        let mib: u64 = variants.iter().map(|v| v["size"].as_u64().unwrap_or(0) / MIB + v["digest"].as_str().map_or(0, |d| unpacked_mib(d.trim_start_matches("sha256:")))).sum();
        let why = if used.contains(&name) { Some("in use") } else if keep.contains(&name) { Some("agents’ computers start from it") } else { None };
        Some(json!({ "id": format!("image:{full}"), "name": name, "mib": mib, "in_use": why.is_some(), "why": why, "again": if from_registry(full) { "downloaded" } else { "built" } }))
    }).collect();
    out.sort_by_key(|x| std::cmp::Reverse(x["mib"].as_u64()));
    out
}

/// The images of the containers there are, running or not.
fn used_images(ls: &Value) -> BTreeSet<String> {
    ls.as_array().into_iter().flatten().flat_map(|c| {
        let i = &c["configuration"]["image"];
        [i["reference"].as_str().map(short), i["descriptor"]["annotations"]["com.apple.containerization.image.name"].as_str().map(short)]
    }).flatten().collect()
}

/// The images this node starts work from, whatever runs now.
fn kept_images(config: &Value) -> BTreeSet<String> {
    let mut k: BTreeSet<String> = [crate::agent_image::TAG, crate::agent::PI_IMAGE].iter().map(|s| short(s)).collect();
    k.insert(short(&crate::agent::image()));
    k.extend(config["host_image"].as_str().map(short));
    k.extend(config["cli_tools"].as_array().into_iter().flatten().filter_map(|t| t["image"].as_str()).map(short));
    k
}

/// The same for every pavilion this computer works for: each may set an image of its own (pavilions.rs).
fn kept_everywhere() -> BTreeSet<String> {
    let mut k = kept_images(&crate::state::config());
    for p in crate::pavilions::list() { k.append(&mut kept_images(&crate::state::config_at(&p.dir))); }
    k
}

/// The containers there are. None is removed from here: a stopped one may hold work not saved yet, and the node clears its own.
fn computers(ls: &Value) -> Vec<Value> {
    ls.as_array().into_iter().flatten().filter_map(|c| {
        let cfg = &c["configuration"];
        let id = cfg["id"].as_str().or(c["id"].as_str())?;
        let running = c["status"].as_str().or(c["status"]["state"].as_str()) == Some("running");
        let builder = cfg["labels"]["com.apple.container.resource.role"] == "builder";
        Some(json!({ "id": if builder { json!("builder") } else { Value::Null }, "name": id, "running": running, "builder": builder }))
    }).collect()
}

/// How far the disk image may grow: what is used now, plus what its drive has free, less what that drive keeps.
fn growth(total: u64, free: u64, host_free: Option<u64>) -> Value {
    let Some(host) = host_free else { return json!({ "ok": false, "why": "It isn’t a disk image: move it to a bigger disk to get more." }) };
    let most = (total.saturating_sub(free) + host.saturating_sub(HOST_KEEP_MIB)) / 1024;
    if most < total / 1024 + 10 {
        return json!({ "ok": false, "why": format!("The disk it is kept on has only {} GiB free, so it can’t hold more. Free space there, or move this storage to another disk.", host / 1024) });
    }
    json!({ "ok": true, "most_gib": most })
}

/// A disk's identifier as macOS writes it, and nothing else: it goes to a command.
fn disk_ok(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("disk") else { return false };
    let mut parts = rest.split('s');
    parts.clone().count() <= 3 && parts.all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The disks a person can see: this Mac's own, everything in /Volumes, and what is plugged in but not connected.
/// `list`: `diskutil list -plist`; `apfs`: `diskutil apfs list -plist`; `bus`: how a whole disk is connected; both as JSON.
fn drives(list: &Value, apfs: &Value, bus: &dyn Fn(&str) -> (String, bool)) -> Vec<Value> {
    let whole = |id: &str| id.strip_prefix("disk").map(|r| format!("disk{}", r.split('s').next().unwrap_or(""))).unwrap_or_default();
    let volumes: Vec<&Value> = apfs["Containers"].as_array().into_iter().flatten().flat_map(|c| c["Volumes"].as_array().into_iter().flatten()).collect();
    let mut out = vec![];
    for d in list["AllDisksAndPartitions"].as_array().into_iter().flatten() {
        let id = d["DeviceIdentifier"].as_str().unwrap_or("");
        let on = d["APFSPhysicalStores"][0]["DeviceIdentifier"].as_str().map(whole).unwrap_or_else(|| id.to_string());
        let (protocol, internal) = bus(&on);
        let kind = match protocol.as_str() { "Disk Image" => "disk-image", "USB" => "usb", "Thunderbolt" => "thunderbolt", "Secure Digital" => "card", _ if internal => "internal", _ => "external" };
        let parts = d["Partitions"].as_array().into_iter().flatten().chain(d["APFSVolumes"].as_array().into_iter().flatten());
        // A disk with no partitions is a volume itself (a camera's card, an old stick).
        let alone = if d["VolumeName"].is_string() { Some(d) } else { None };
        for v in parts.chain(alone) {
            let vid = v["DeviceIdentifier"].as_str().unwrap_or("");
            let mount = v["MountPoint"].as_str().filter(|m| !m.is_empty());
            let boot = mount == Some("/System/Volumes/Data");
            let content = v["Content"].as_str().unwrap_or("");
            let about = volumes.iter().find(|x| x["DeviceIdentifier"] == vid);
            let roles = about.and_then(|x| x["Roles"].as_array()).cloned().unwrap_or_default();
            if ["EFI", "Apple_APFS", "Apple_APFS_ISC", "Apple_APFS_Recovery", "Apple_Boot", "Microsoft Reserved", "Apple_partition_map", "Linux Swap"].contains(&content) { continue; }
            if !boot && (v["OSInternal"] == true || roles.iter().any(|r| r != "Backup" && r != "User") || mount.is_some_and(|m| !m.starts_with("/Volumes/"))) { continue; }
            if !boot && mount.is_none() && (v["VolumeName"].as_str().is_none_or(str::is_empty) || kind == "internal") { continue; }
            out.push(json!({ "id": vid, "name": if boot { "This Mac" } else { v["VolumeName"].as_str().unwrap_or("Disk") }, "kind": kind, "mount": mount,
                "size_mib": v["Size"].as_u64().unwrap_or(0) / MIB, "connected": mount.is_some(), "locked": about.is_some_and(|x| x["Locked"] == true),
                "encrypted": about.is_some_and(|x| x["FileVault"] == true || x["Encryption"] == true), "backup": roles.iter().any(|r| r == "Backup"), "boot": boot }));
        }
    }
    out
}

/// Shared folders of other computers that are connected (`mount`): only where they are, never the address, which can hold a name.
fn shares(mount: &str) -> Vec<Value> {
    mount.lines().filter_map(|l| {
        let (rest, opts) = l.rsplit_once(" (")?;
        let fs = opts.split([',', ')']).next()?;
        if !["smbfs", "afpfs", "nfs", "webdav"].contains(&fs) { return None; }
        let at = rest.split_once(" on ")?.1;
        Some(json!({ "id": null, "name": Path::new(at).file_name()?.to_string_lossy(), "kind": "network", "mount": at, "connected": true, "locked": false, "encrypted": false, "backup": false, "boot": false, "size_mib": 0 }))
    }).collect()
}

/// What a connected disk can be used for. An agent's computer needs APFS; models only a disk that can be written.
fn fits(kind: &str, fs: &str, writable: bool, backup: bool) -> Value {
    let any = writable && !backup && kind != "network";
    let why = if backup { Some("Time Machine keeps backups on it") } else if kind == "network" { Some("Too slow and unsure for agents’ computers and models") }
        else if !writable { Some("It can only be read") } else if fs != "apfs" { Some("Agents’ computers need a disk formatted as APFS") } else { None };
    json!({ "vms": any && fs == "apfs", "models": any, "why": why })
}

/* ================================================================ reading this Mac */

fn tool(cmd: &str, args: &[&str], secs: u64) -> Option<String> { crate::probe::run(cmd, args, secs, 8 << 20) }
fn read(cmd: &str, args: &[&str]) -> Value { tool(cmd, args, 20).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null) }

/// A property list as JSON, through macOS's own converter.
pub fn plist_json(plist: &[u8]) -> Option<Value> {
    let mut c = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-", "-"])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().ok()?;
    let (mut i, p) = (c.stdin.take()?, plist.to_vec());
    let w = std::thread::spawn(move || { let _ = std::io::Write::write_all(&mut i, &p); });
    let out = c.wait_with_output().ok()?.stdout;
    let _ = w.join();
    serde_json::from_slice(&out).ok()
}
fn read_plist(cmd: &str, args: &[&str]) -> Value { tool(cmd, args, 20).and_then(|t| plist_json(t.as_bytes())).unwrap_or(Value::Null) }

/// What a file really takes on its disk: a disk file says hundreds of GB and holds a few.
#[cfg(unix)]
fn on_disk_mib(p: &Path) -> u64 { use std::os::unix::fs::MetadataExt; std::fs::symlink_metadata(p).map_or(0, |m| m.blocks() * 512 / MIB) }
#[cfg(not(unix))]
fn on_disk_mib(p: &Path) -> u64 { std::fs::symlink_metadata(p).map_or(0, |m| m.len() / MIB) }

/// Where the storage is, and the disk image behind it with the drive that holds that.
struct Store { base: PathBuf, root: PathBuf, image: Option<PathBuf>, free: u64, total: u64, host_free: Option<u64>, missing: bool }
fn store() -> Store {
    let s = crate::guard::sample();
    let c = crate::state::config();
    let base = PathBuf::from(&s.storage);
    #[cfg(target_os = "macos")]
    let backing = crate::image_backing(&base);
    #[cfg(not(target_os = "macos"))]
    let backing: Option<String> = None;
    let image = backing.or_else(|| if s.storage_missing { c["vm_storage_image"].as_str().map(String::from) } else { None }).map(PathBuf::from);
    let host_free = image.as_ref().and_then(|i| i.parent()).filter(|p| p.is_dir()).map(|p| crate::platform::disk(p).0);
    Store { root: base.join("pavilion-vms"), base, image, free: s.disk_free_mib, total: s.disk_total_mib, host_free, missing: s.storage_missing }
}

fn all_drives(st: &Store) -> Vec<Value> {
    let bus = |id: &str| { let v = read_plist("diskutil", &["info", "-plist", id]); (v["BusProtocol"].as_str().unwrap_or("").to_string(), v["Internal"] == true) };
    let mut l = drives(&read_plist("diskutil", &["list", "-plist"]), &read_plist("diskutil", &["apfs", "list", "-plist"]), &bus);
    l.extend(shares(&tool("/sbin/mount", &[], 10).unwrap_or_default()));
    let at = |p: &Path| crate::media::store::fs_of(p).1;
    let models = crate::media::catalog::storage();
    let mut uses: Vec<(PathBuf, &str)> = vec![];
    if !st.missing { uses.push((at(&st.base), "agents’ computers")); }
    if !models.missing { let hub = models.hub.ancestors().find(|a| a.exists()).unwrap_or(Path::new("/")).to_path_buf(); uses.push((at(&hub), "AI models")); }
    if let Some(i) = st.image.as_ref().filter(|i| i.exists()) { uses.push((at(i), "the storage’s disk file")); }
    uses.push((at(&crate::state::dir()), "the app’s own files"));
    for d in &mut l {
        let Some(m) = d["mount"].as_str().map(PathBuf::from) else { continue };
        let (free, total) = crate::platform::disk(&m);
        let (fs, ro) = (crate::media::store::fs_of(&m).0, readonly(&m));
        let mut mine: Vec<&str> = uses.iter().filter(|(p, _)| *p == m).map(|(_, w)| *w).collect();
        mine.dedup();
        let kind = d["kind"].as_str().unwrap_or("").to_string();
        d["fits"] = fits(&kind, &fs, !ro, d["backup"] == true);
        d["free_mib"] = json!(free); d["size_mib"] = json!(total); d["fs"] = json!(fs); d["uses"] = json!(mine);
    }
    // What this app uses first, then what is connected, then the rest.
    l.sort_by_key(|d| (d["uses"].as_array().map_or(true, |u| u.is_empty()), d["connected"] != true, d["kind"] == "disk-image"));
    together(l)
}
/// Volumes of one APFS disk share its free space: those this app doesn't use are one line, the others named in `also`.
/// Seven lines with 18 GiB free each read as seven times 18.
fn together(l: Vec<Value>) -> Vec<Value> {
    let part = |d: &Value| (d["connected"] == true && d["fs"] == "apfs" && d["boot"] != true && d["uses"].as_array().is_some_and(|u| u.is_empty()))
        .then(|| d["id"].as_str().and_then(|i| i.strip_prefix("disk")).and_then(|i| i.split('s').next()).map(String::from)).flatten();
    let mut out: Vec<Value> = vec![];
    for d in l {
        let same = part(&d).and_then(|p| out.iter().position(|o| part(o).as_ref() == Some(&p) && o["fits"] == d["fits"]));
        let Some(i) = same else { out.push(d); continue };
        if !out[i]["also"].is_array() { out[i]["also"] = json!([]); }
        if let Some(a) = out[i]["also"].as_array_mut() { a.push(json!({ "name": d["name"], "mount": d["mount"] })); }
    }
    out
}
#[cfg(unix)]
fn readonly(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes()).is_ok_and(|c| unsafe { let mut s: libc::statvfs = std::mem::zeroed(); libc::statvfs(c.as_ptr(), &mut s) == 0 && s.f_flag as u64 & libc::ST_RDONLY as u64 != 0 })
}
#[cfg(not(unix))]
fn readonly(_: &Path) -> bool { false }

/// The models here: the app's own (one line per download, with every model that uses it), and Ollama's.
async fn models() -> Vec<Value> {
    let st = crate::media::catalog::storage();
    let mut by: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for m in crate::media::catalog::manifests() {
        for r in m.weights.iter().flat_map(|w| std::iter::once(w.hf.clone()).chain(w.also.iter().cloned())) {
            let l = by.entry(r).or_default();
            if !l.contains(&m.id) { l.push(m.id.clone()); }
        }
    }
    let loaded = crate::media::busy();
    let mut out: Vec<Value> = by.into_iter().filter_map(|(repo, ids)| {
        let dir = crate::media::catalog::repo_dir(&st.hub, &repo);
        if st.missing || !dir.is_dir() { return None; }
        Some(json!({ "id": format!("model:{repo}"), "name": ids.join(", "), "mib": crate::media::store::repo_bytes(&dir) / MIB, "in_use": loaded, "why": if loaded { Some("a media job is running") } else { None }, "again": "downloaded" }))
    }).collect();
    for m in crate::media::library::ollama_models().await.unwrap_or_default() {
        let Some(n) = m["name"].as_str() else { continue };
        out.push(json!({ "id": format!("ollama:{n}"), "name": n, "mib": (m["size_gb"].as_f64().unwrap_or(0.0) * 1e9 / MIB as f64) as u64, "in_use": false, "why": null, "again": "downloaded", "elsewhere": true }));
    }
    out.sort_by_key(|x| std::cmp::Reverse(x["mib"].as_u64()));
    out
}

fn sum(l: &[Value], f: impl Fn(&Value) -> bool) -> u64 { l.iter().filter(|x| f(x)).filter_map(|x| x["mib"].as_u64()).sum() }

/// Everything the Storage page shows.
pub async fn report() -> Value {
    let st = store();
    let (ls, df) = (read("container", &["ls", "-a", "--format", "json"]), read("container", &["system", "df", "--format", "json"]));
    let answered = ls.is_array();
    let snap = |d: &str| on_disk_mib(&st.root.join("snapshots").join(d).join("snapshot"));
    // While the container service doesn't answer, everything counts as in use: nothing is offered on a guess.
    let mut imgs = images(&read("container", &["image", "ls", "--format", "json"]), &used_images(&ls), &kept_everywhere(), &snap);
    if !answered { for i in &mut imgs { i["in_use"] = json!(true); i["why"] = json!("Apple container doesn’t answer now"); } }
    let mut boxes = computers(&ls);
    for b in &mut boxes { let n = b["name"].as_str().unwrap_or("").to_string(); b["mib"] = json!(folder_mib(&st.root.join("containers").join(n))); }
    let (builder, boxes): (Vec<Value>, Vec<Value>) = boxes.into_iter().partition(|b| b["builder"] == true);
    let builder: Vec<Value> = builder.into_iter().map(|b| json!({ "id": "builder", "name": "Files kept from building images", "mib": b["mib"], "in_use": b["running"], "why": if b["running"] == true { Some("an image is being built") } else { None }, "again": "built" })).collect();
    let boxes: Vec<Value> = boxes.into_iter().map(|b| json!({ "id": null, "name": b["name"], "mib": b["mib"], "in_use": true, "why": if b["running"] == true { "running" } else { "stopped: the app clears it itself" } })).collect();
    let mods = models().await;
    let same = crate::media::store::fs_of(&crate::media::catalog::storage().hub).1 == crate::media::store::fs_of(&st.base).1;
    let imgs_mib = df["images"]["sizeInBytes"].as_u64().map_or(sum(&imgs, |_| true), |b| b / MIB);
    let used = st.total.saturating_sub(st.free);
    let mine = imgs_mib + sum(&builder, |_| true) + sum(&boxes, |_| true) + if same { sum(&mods, |m| m["elsewhere"] != true) } else { 0 };
    json!({ "v": 1,
        "storage": { "path": st.base, "free_mib": st.free, "total_mib": st.total, "missing": st.missing, "image": st.image, "host_free_mib": st.host_free,
            // A disk image promises more than its drive may have: what can really still be written.
            "real_free_mib": st.host_free.map_or(st.free, |h| h.min(st.free)), "grow": growth(st.total, st.free, st.host_free) },
        "groups": [ { "id": "images", "mib": imgs_mib, "items": imgs }, { "id": "computers", "mib": sum(&boxes, |_| true), "items": boxes },
            { "id": "builds", "mib": sum(&builder, |_| true), "items": builder }, { "id": "models", "mib": sum(&mods, |_| true), "items": mods, "elsewhere": !same } ],
        "other_mib": used.saturating_sub(mine), "drives": all_drives(&st) })
}
/// A container's own files. They share blocks with the image they started from, so this is the most it can be.
fn folder_mib(p: &Path) -> u64 { crate::media::store::files_of(p).iter().map(|f| on_disk_mib(f)).sum() }

/// The few numbers the pavilion sees on the machine's page: no names of images, models or disks.
#[cfg(target_os = "macos")]
pub fn summary() -> Value {
    let df = read("container", &["system", "df", "--format", "json"]);
    if !df.is_object() { return Value::Null; }
    let g = |k: &str, f: &str| df[k][f].as_u64().unwrap_or(0) / MIB;
    json!({ "images_mib": g("images", "sizeInBytes"), "images_unused_mib": g("images", "reclaimable"), "computers_mib": g("containers", "sizeInBytes") })
}
#[cfg(not(target_os = "macos"))]
pub fn summary() -> Value { Value::Null }

/* ================================================================ changing it */

pub async fn cli(args: &[String]) -> Result<()> {
    if !cfg!(target_os = "macos") { bail!("only on a Mac so far; `pavilion-node storage` shows this computer's free space"); }
    let yes = args.iter().any(|a| a == "--yes");
    let words: Vec<&str> = args.iter().map(String::as_str).filter(|a| !a.starts_with("--")).collect();
    match words.first().copied() {
        None => {
            let r = report().await;
            if args.iter().any(|a| a == "--json") { println!("{r}"); return Ok(()); }
            let gb = |v: &Value| format!("{:.1} GiB", v.as_u64().unwrap_or(0) as f64 / 1024.0);
            println!("{}: {} free of {}", r["storage"]["path"].as_str().unwrap_or("—"), gb(&r["storage"]["real_free_mib"]), gb(&r["storage"]["total_mib"]));
            for g in r["groups"].as_array().into_iter().flatten() {
                println!("\n{} · {}", g["id"].as_str().unwrap_or(""), gb(&g["mib"]));
                for i in g["items"].as_array().into_iter().flatten() { println!("  {:>9}  {}{}", gb(&i["mib"]), i["id"].as_str().or(i["name"].as_str()).unwrap_or(""), i["why"].as_str().map(|w| format!(" ({w})")).unwrap_or_default()); }
            }
            println!("\neverything else there · {}", gb(&r["other_mib"]));
            Ok(())
        }
        Some("free") => free(&words[1..], yes).await,
        Some("grow") => grow(words.get(1).and_then(|n| n.parse().ok()).ok_or_else(|| anyhow!("usage: pavilion-node space grow <GiB> --yes"))?, yes),
        Some("connect") => connect(words.get(1).copied().unwrap_or("")),
        Some(x) => bail!("unknown: space {x}. Use: space [--json] | space free <id>… --yes | space grow <GiB> --yes | space connect <disk>"),
    }
}

/// The listed things a person chose, or why not: only what the list offers now, by its own id.
fn chosen<'a>(report: &'a Value, ids: &[&str]) -> Result<Vec<&'a Value>> {
    if ids.is_empty() { bail!("name what to remove, by its id in `pavilion-node space`"); }
    let all: Vec<&Value> = report["groups"].as_array().into_iter().flatten().flat_map(|g| g["items"].as_array().into_iter().flatten()).collect();
    ids.iter().map(|id| {
        let x = all.iter().find(|x| x["id"] == *id).ok_or_else(|| anyhow!("there is no {id} here"))?;
        if x["in_use"] == true { bail!("{} stays: {}", x["name"].as_str().unwrap_or(id), x["why"].as_str().unwrap_or("in use")); }
        Ok(*x)
    }).collect()
}

async fn free(ids: &[&str], yes: bool) -> Result<()> {
    let r = report().await;
    let picked = chosen(&r, ids)?;
    let total: u64 = picked.iter().filter_map(|x| x["mib"].as_u64()).sum();
    if !yes { for x in &picked { println!("{}", x["name"].as_str().unwrap_or("")); } println!("about {:.1} GiB; add --yes to remove them for good", total as f64 / 1024.0); return Ok(()); }
    let mut failed = 0;
    for x in picked {
        let (id, name) = (x["id"].as_str().unwrap_or(""), x["name"].as_str().unwrap_or(""));
        // Looked up again: work may have started since the list was made.
        let fresh = report().await;
        let done = match chosen(&fresh, &[id]) { Err(e) => Err(e), Ok(_) => remove(id).await };
        match done { Ok(()) => println!("Removed {name}"), Err(e) => { failed += 1; println!("{name} is still here: {e}"); } }
    }
    let st = store();
    println!("{:.1} GiB free now", st.host_free.map_or(st.free, |h| h.min(st.free)) as f64 / 1024.0);
    if failed > 0 { bail!("{failed} could not be removed"); }
    Ok(())
}
async fn remove(id: &str) -> Result<()> {
    let ran = |args: &[&str]| -> Result<()> {
        let o = std::process::Command::new("container").args(args).stdin(std::process::Stdio::null()).output()?;
        if o.status.success() { Ok(()) } else { Err(anyhow!("{}", String::from_utf8_lossy(&o.stderr).trim().chars().take(300).collect::<String>())) }
    };
    if id == "builder" { return ran(&["builder", "delete"]); }
    if let Some(n) = id.strip_prefix("image:") { if n.starts_with('-') { bail!("not an image's name"); } return ran(&["image", "rm", n]); }
    if let Some(n) = id.strip_prefix("ollama:") { return crate::media::library::ollama(&["rm".into(), n.into()]).await; }
    if let Some(repo) = id.strip_prefix("model:") {
        if crate::media::busy() { bail!("a media job is running"); }
        return crate::media::store::remove_repo(&crate::media::catalog::storage().hub, repo).map_err(|e| anyhow!(e));
    }
    bail!("not something this removes")
}

/// Makes the disk image hold more. macOS changes it only while it is disconnected, so nothing may run on it, and it is
/// connected again and Apple container started again whatever happens. Never forced: a disk something still reads stays.
fn grow(gib: u64, yes: bool) -> Result<()> {
    #[cfg(not(target_os = "macos"))] { let _ = (gib, yes); bail!("only on a Mac"); }
    #[cfg(target_os = "macos")] {
        let st = store();
        let Some(image) = st.image.clone().filter(|_| !st.missing) else { bail!("the storage isn't a disk image that is connected now; move it to a bigger disk instead: pavilion-node storage <folder>") };
        let g = growth(st.total, st.free, st.host_free);
        if g["ok"] != true { bail!("{}", g["why"].as_str().unwrap_or("it can't grow")); }
        let most = g["most_gib"].as_u64().unwrap_or(0);
        if gib <= st.total.div_ceil(1024) || gib > most { bail!("choose more than {} and at most {most} GiB", st.total.div_ceil(1024)); }
        if let Some(why) = crate::move_refusal(crate::state::own_home().is_some(), true, crate::sandboxes_running) { bail!("{}", if crate::state::own_home().is_some() { why } else { "an agent's computer is running on this storage. Pause all work, wait until none runs, and try again" }); }
        if crate::media::busy() { bail!("a media job is running; try again when it is done"); }
        if !yes { println!("{} would hold {gib} GiB instead of {}; add --yes to do it", image.display(), st.total / 1024); return Ok(()); }
        let hd = |args: &[&str], p: &Path| std::process::Command::new("/usr/bin/hdiutil").args(args).arg(p).stdin(std::process::Stdio::null()).output();
        println!("Disconnecting the storage for a moment…");
        let _ = std::process::Command::new("container").args(["system", "stop"]).status();
        let out = hd(&["detach"], &st.base)?;
        let mut did: Result<()> = if out.status.success() { Ok(()) } else { Err(anyhow!("something else is using that disk, so nothing was changed")) };
        if did.is_ok() {
            did = match hd(&["resize", "-size", &format!("{gib}g")], &image) {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => Err(anyhow!("macOS didn't change it: {}", String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("").trim())),
                Err(e) => Err(e.into()),
            };
        }
        if !st.base.is_dir() { let _ = hd(&["attach", "-nobrowse"], &image); }
        if !st.base.is_dir() { bail!("the storage didn't connect again: open {} in Finder. Its files are untouched", image.display()); }
        crate::start_container_at(&st.root)?;
        did?;
        let now = store();
        println!("The storage holds {} GiB now, {} GiB free", now.total / 1024, now.free / 1024);
        Ok(())
    }
}

fn connect(id: &str) -> Result<()> {
    if !disk_ok(id) { bail!("name a disk by its id in `pavilion-node space --json`"); }
    let l = all_drives(&store());
    let d = l.iter().find(|d| d["id"] == id).ok_or_else(|| anyhow!("{id} isn't plugged in"))?;
    if d["connected"] == true { println!("{} is connected already", d["name"].as_str().unwrap_or(id)); return Ok(()); }
    if d["locked"] == true { bail!("{} is locked: unlock it with its password in Disk Utility", d["name"].as_str().unwrap_or(id)); }
    let o = std::process::Command::new("/usr/sbin/diskutil").args(["mount", id]).stdin(std::process::Stdio::null()).output()?;
    if !o.status.success() { bail!("macOS couldn't connect it: {}", String::from_utf8_lossy(if o.stderr.is_empty() { &o.stdout } else { &o.stderr }).trim()); }
    println!("{} is connected", d["name"].as_str().unwrap_or(id));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn set(l: &[&str]) -> BTreeSet<String> { l.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn images_in_use_or_needed_are_never_offered() {
        let ls = json!([
            { "configuration": { "name": "docker.io/library/alpine:3.22" }, "variants": [{ "digest": "sha256:aa", "size": 5 * MIB }] },
            { "configuration": { "name": "pavilion-dev:4" }, "variants": [{ "digest": "sha256:bb", "size": 1000 * MIB }] },
            { "configuration": { "name": "docker.io/library/postgres:17-alpine" }, "variants": [{ "digest": "sha256:cc", "size": 100 * MIB }] },
            { "configuration": { "name": "pavilion-android:1" }, "variants": [] } ]);
        let boxes = json!([{ "configuration": { "id": "x", "image": { "reference": "docker.io/library/postgres:17-alpine" } }, "status": "stopped" }]);
        let l = images(&ls, &used_images(&boxes), &set(&["pavilion-dev:4"]), &|d| if d == "bb" { 4000 } else { 0 });
        assert_eq!(l.iter().map(|x| (x["name"].as_str().unwrap(), x["mib"].as_u64().unwrap(), x["in_use"].as_bool().unwrap(), x["again"].as_str().unwrap())).collect::<Vec<_>>(),
            [("pavilion-dev:4", 5000, true, "built"), ("postgres:17-alpine", 100, true, "downloaded"), ("alpine:3.22", 5, false, "downloaded"), ("pavilion-android:1", 0, false, "built")]);
        let named = json!([{ "configuration": { "image": { "reference": "docker.io/library/x@sha256:1", "descriptor": { "annotations": { "com.apple.containerization.image.name": "pavilion-dev:4" } } } } }]);
        assert!(used_images(&named).contains("pavilion-dev:4"));
        assert!(kept_images(&json!({ "host_image": "docker.io/library/mine:2", "cli_tools": [{ "image": "tool:1" }] })).is_superset(&set(&["mine:2", "tool:1", "pavilion-dev:4", "pavilion-dev:5"])));
    }

    #[test]
    fn only_what_the_list_offers_is_removed_and_by_its_id() {
        let r = json!({ "groups": [{ "items": [{ "id": "image:a", "name": "a", "in_use": false }, { "id": "image:b", "name": "b", "in_use": true, "why": "in use" }, { "id": null, "name": "pav-1", "in_use": true }] }] });
        assert_eq!(chosen(&r, &["image:a"]).unwrap().len(), 1);
        assert!(chosen(&r, &["image:b"]).unwrap_err().to_string().contains("b stays: in use"));
        for no in ["image:zz", "pav-1", "", "/", "../x"] { assert!(chosen(&r, &[no]).is_err(), "{no}"); }
        assert!(chosen(&r, &[]).is_err());
    }

    #[test]
    fn a_disk_image_grows_only_into_what_its_drive_has() {
        let g = |gib: u64| gib * 1024;
        assert_eq!(growth(g(225), g(17), Some(g(18)))["ok"], false, "this Mac on 28 Dec 2026: 208 used + 8 is less than it promises already");
        assert_eq!(growth(g(225), g(17), Some(g(200))), json!({ "ok": true, "most_gib": 398 }));
        assert_eq!(growth(g(225), g(17), None)["ok"], false);
    }

    #[test]
    fn the_disks_people_see_and_nothing_of_the_systems_own() {
        let list = json!({ "AllDisksAndPartitions": [
            { "DeviceIdentifier": "disk3", "APFSPhysicalStores": [{ "DeviceIdentifier": "disk0s2" }], "APFSVolumes": [
                { "DeviceIdentifier": "disk3s1", "VolumeName": "Macintosh HD", "Size": 1, "OSInternal": false },
                { "DeviceIdentifier": "disk3s5", "VolumeName": "Data", "MountPoint": "/System/Volumes/Data", "Size": 245 * 1024 * MIB, "OSInternal": false }] },
            { "DeviceIdentifier": "disk6", "Partitions": [{ "DeviceIdentifier": "disk6s1", "Content": "Microsoft Basic Data", "VolumeName": "Extreme SSD", "MountPoint": "/Volumes/Extreme SSD", "Size": MIB }, { "DeviceIdentifier": "disk6s2", "Content": "EFI", "VolumeName": "EFI", "Size": MIB }] },
            { "DeviceIdentifier": "disk7", "APFSPhysicalStores": [{ "DeviceIdentifier": "disk9s2" }], "APFSVolumes": [{ "DeviceIdentifier": "disk7s1", "VolumeName": "Archive", "Size": MIB }, { "DeviceIdentifier": "disk7s2", "VolumeName": "Vault", "Size": MIB }] },
            { "DeviceIdentifier": "disk8", "APFSPhysicalStores": [{ "DeviceIdentifier": "disk4s1" }], "APFSVolumes": [{ "DeviceIdentifier": "disk8s1", "VolumeName": "iOS 27.0 Simulator", "MountPoint": "/private/var/run/x", "Size": MIB }] }] });
        let apfs = json!({ "Containers": [{ "Volumes": [{ "DeviceIdentifier": "disk3s1", "Roles": ["System"] }, { "DeviceIdentifier": "disk3s5", "Roles": ["Data"], "FileVault": true }, { "DeviceIdentifier": "disk7s2", "Roles": [], "Locked": true, "Encryption": true }] }] });
        let l = drives(&list, &apfs, &|d| match d { "disk0" => ("Apple Fabric".into(), true), "disk4" => ("Disk Image".into(), false), _ => ("USB".into(), false) });
        let seen: Vec<_> = l.iter().map(|d| (d["id"].as_str().unwrap(), d["name"].as_str().unwrap(), d["kind"].as_str().unwrap(), d["connected"] == true, d["locked"] == true)).collect();
        assert_eq!(seen, [("disk3s5", "This Mac", "internal", true, false), ("disk6s1", "Extreme SSD", "usb", true, false), ("disk7s1", "Archive", "usb", false, false), ("disk7s2", "Vault", "usb", false, true)]);
        let s = shares("//ana@nas._smb._tcp.local/media on /Volumes/media (smbfs, nodev, nosuid)\n/dev/disk6s1 on /Volumes/Extreme SSD (exfat, local)\n");
        assert_eq!((s.len(), s[0]["mount"].as_str()), (1, Some("/Volumes/media")));
        assert!(!json!(s).to_string().contains("ana"), "no name or address of the other computer");
    }

    #[test]
    fn volumes_that_share_one_disk_are_one_line() {
        let v = |id: &str, name: &str, uses: Value, fs: &str| json!({ "id": id, "name": name, "mount": format!("/Volumes/{name}"), "connected": true, "boot": false, "uses": uses, "fs": fs, "fits": fits("disk-image", fs, true, false) });
        let l = together(vec![v("disk12s7", "Mine", json!(["AI models"]), "apfs"), v("disk12s1", "One", json!([]), "apfs"), v("disk14s1", "Other", json!([]), "apfs"), v("disk12s2", "Two", json!([]), "apfs"),
            v("disk6s1", "A", json!([]), "exfat"), v("disk6s2", "B", json!([]), "exfat"), json!({ "id": null, "name": "media", "connected": true, "uses": [] })]);
        assert_eq!(l.iter().map(|d| d["name"].as_str().unwrap()).collect::<Vec<_>>(), ["Mine", "One", "Other", "A", "B", "media"], "one in use, and parts with a size of their own, stay apart");
        assert_eq!((&l[1]["also"], l[2]["also"].is_null()), (&json!([{ "name": "Two", "mount": "/Volumes/Two" }]), true));
    }

    #[test]
    fn what_a_disk_is_good_for_and_which_ids_reach_a_command() {
        assert_eq!(fits("usb", "apfs", true, false), json!({ "vms": true, "models": true, "why": null }));
        assert!(fits("usb", "exfat", true, false)["vms"] == false && fits("usb", "exfat", true, false)["models"] == true);
        for (k, w, b) in [("network", true, false), ("usb", false, false), ("usb", true, true)] { assert!(fits(k, "apfs", w, b)["models"] == false && fits(k, "apfs", w, b)["why"].is_string()); }
        for ok in ["disk6", "disk6s1", "disk12s1s1"] { assert!(disk_ok(ok), "{ok}"); }
        for no in ["", "disk", "disk6s", "disk6s1; rm", "/dev/disk6", "-f", "disk1s1s1s1", "disk99999"] { assert!(!disk_ok(no), "{no}"); }
    }
}
