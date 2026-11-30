//! What is plugged into or set up on this machine (docs/MACHINES.md §4): phones, simulators and emulators; cameras and
//! printers; USB devices; disks; network links; uptime and load. All read without opening anything: no camera is
//! opened, no printer is asked to print, no phone is unlocked, no permission prompt appears.
//!
//! Privacy, as for the rest of the inventory: models, kinds, versions and sizes only. Never a serial number, a UDID, a
//! MAC or IP address, a printer's URI or queue name, or a name a person gave a device, a simulator, an emulator or a
//! volume (a volume's name only when the owner set `inventory_names: "on"` in config.json). Where something needs to be
//! recognised across reports it gets `probe::hashed_id`. Each list is bounded. Read once per 15 minutes at most.
use crate::probe::{clean, hashed_id, home, on_path, plist_text, read_small, run};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const MAX_LIST: usize = 40;

/* ================================================================ phones, simulators, emulators */

/// `com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro` → `iPhone 17 Pro`; `…SimRuntime.iOS-26-1` → `iOS 26.1`.
fn sim_model(id: &str) -> String { clean(&id.rsplit('.').next().unwrap_or(id).replace('-', " "), 60) }
fn sim_runtime(id: &str) -> String {
    let t = id.rsplit('.').next().unwrap_or(id);
    match t.split_once('-') { Some((p, v)) => format!("{p} {}", v.replace('-', ".")), None => t.to_string() }.chars().take(30).collect()
}
/// `xcrun simctl list devices -j`: model (from the device type, never the name a person may have given it), OS, state.
pub fn parse_simctl(j: &Value) -> Vec<Value> {
    let mut v = vec![];
    for (rt, list) in j["devices"].as_object().cloned().unwrap_or_default() {
        for d in list.as_array().cloned().unwrap_or_default() {
            let model = d["deviceTypeIdentifier"].as_str().map(sim_model).unwrap_or_default();
            if model.is_empty() { continue; }
            let mut e = json!({ "model": model, "os": sim_runtime(&rt), "state": if d["state"] == "Booted" { "booted" } else { "shutdown" }, "available": d["isAvailable"].as_bool().unwrap_or(true) });
            // A stable id to act on it by (sims.rs, MACHINES.md §4d): hashed from the UDID with this node's own secret.
            if let Some(u) = d["udid"].as_str() { e["id"] = json!(sim_id(u)); }
            v.push(e);
        }
    }
    v.sort_by(|a, b| (a["state"] != "booted", a["os"].as_str(), a["model"].as_str()).cmp(&(b["state"] != "booted", b["os"].as_str(), b["model"].as_str())));
    v.truncate(MAX_LIST);
    v
}
/// The id the pavilion knows a simulator by, never its UDID: `sim_` and 12 hex digits (`probe::hashed_id`).
pub fn sim_id(udid: &str) -> String { format!("sim_{}", hashed_id("ios-sim", udid)) }
/// The id the pavilion knows an Android emulator by, never its AVD's name: `avd_` and 12 hex digits.
pub fn avd_id(avd: &str) -> String { format!("avd_{}", hashed_id("avd", avd)) }
/// The AVDs here: (the AVD's name, as `emulator -avd` takes it; its folder).
pub fn avd_dirs() -> Vec<(String, PathBuf)> {
    let Some(dir) = std::env::var_os("ANDROID_AVD_HOME").map(PathBuf::from).or_else(|| home().map(|h| h.join(".android/avd"))) else { return vec![] };
    std::fs::read_dir(&dir).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "avd"))
        .filter_map(|p| p.file_stem().map(|n| (n.to_string_lossy().to_string(), p.clone()))).take(MAX_LIST).collect()).unwrap_or_default()
}
/// `emulator-5554`: the only serials acted on (sims.rs).
pub fn emulator_serial_ok(s: &str) -> bool { s.strip_prefix("emulator-").is_some_and(|n| (4..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())) }
/// Running emulators: each `emulator-NNNN` serial `adb devices` lists, with the AVD it runs (`adb -s … emu avd name`).
pub fn running_emulators(adb: &str) -> Vec<(String, String)> {
    let text = run(adb, &["devices"], 10, 64_000).unwrap_or_default();
    text.lines().filter_map(|l| { let mut f = l.split_whitespace(); let (s, st) = (f.next()?, f.next()?); (st == "device" && emulator_serial_ok(s)).then(|| s.to_string()) })
        .take(8).filter_map(|s| run(adb, &["-s", &s, "emu", "avd", "name"], 5, 4_000).and_then(|o| o.lines().next().map(|n| n.trim().to_string())).filter(|n| !n.is_empty()).map(|n| (s, n))).collect()
}
pub fn adb() -> Option<PathBuf> { adb_path() }
/// `xcrun devicectl list devices --json-output <file>`: connected iPhones and iPads by model and OS, how they connect
/// and whether they are paired. Not the device's name (it is often its owner's), not its UDID.
pub fn parse_devicectl(j: &Value) -> Vec<Value> {
    j["result"]["devices"].as_array().cloned().unwrap_or_default().iter().filter_map(|d| {
        let c = &d["connectionProperties"];
        if c["tunnelState"] == "unavailable" || c["transportType"].is_null() { return None; }
        // devicectl lists the simulators too (`reality: simulated`, transport `sameMachine`): those are simctl's.
        if d["hardwareProperties"]["reality"] == "simulated" || c["transportType"] == "sameMachine" { return None; }
        let model = d["hardwareProperties"]["marketingName"].as_str().or(d["hardwareProperties"]["productType"].as_str())?;
        let os = d["deviceProperties"]["osVersionNumber"].as_str().map(|v| format!("{} {}", d["hardwareProperties"]["platform"].as_str().unwrap_or("iOS"), clean(v, 20)));
        Some(json!({ "model": clean(model, 60), "os": os, "connection": if c["transportType"] == "wired" { "usb" } else { "wifi" }, "paired": c["pairingState"] == "paired", "connected": c["tunnelState"] == "connected" }))
    }).take(MAX_LIST).collect()
}
/// An AVD's `config.ini`: its own name (`AvdId`, a developer's label like "Medium_Phone_API_35", so two emulators of one
/// profile can be told apart: the owner, 27 Nov), the device profile, API level, Android version and ABI.
pub fn parse_avd(config: &str) -> Option<Value> {
    let get = |k: &str| config.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.trim_start().strip_prefix('=')).map(|v| v.trim().to_string()));
    let sys = get("image.sysdir.1").unwrap_or_default();
    let api = sys.split('/').find_map(|p| p.strip_prefix("android-")).and_then(|a| a.parse::<u32>().ok());
    let android = api.map(|a| match a { 36 => "16", 35 => "15", 34 => "14", 33 => "13", 32 => "12L", 31 => "12", 30 => "11", 29 => "10", 28 => "9", 27 => "8.1", 26 => "8.0", _ => "" }).filter(|s| !s.is_empty());
    let device = get("hw.device.name").map(|d| clean(&d, 40))?;
    Some(json!({ "name": get("avd.ini.displayname").or_else(|| get("AvdId")).map(|n| clean(&n, 40)), "device": device, "api": api, "android": android, "abi": get("abi.type").map(|a| clean(&a, 20)) }))
}
/// `adb devices -l`: phones (not emulators), each `(serial, model, connection)`; the serial stays on this machine.
pub fn parse_adb(text: &str) -> Vec<(String, String, &'static str)> {
    text.lines().skip_while(|l| !l.starts_with("List of devices")).skip(1).filter_map(|l| {
        let mut f = l.split_whitespace();
        let (serial, state) = (f.next()?, f.next()?);
        if state != "device" || serial.starts_with("emulator-") { return None; }
        if !serial.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c)) || serial.len() > 80 { return None; }
        let model = l.split_whitespace().find_map(|w| w.strip_prefix("model:")).map(|m| clean(&m.replace('_', " "), 60)).unwrap_or_else(|| "Android phone".into());
        Some((serial.to_string(), model, if serial.contains(':') || serial.contains("adb-tls-connect") { "wifi" } else { "usb" }))
    }).take(MAX_LIST).collect()
}

fn adb_path() -> Option<PathBuf> { crate::software::android_sdk_root().map(|r| r.join("platform-tools/adb")).filter(|p| p.is_file()).or_else(|| on_path("adb")) }

pub fn phones() -> Value {
    let mut out = json!({ "ios_simulators": [], "ios_devices": [], "android_emulators": [], "android_devices": [] });
    #[cfg(target_os = "macos")]
    if on_path("xcrun").is_some() && Path::new("/Applications/Xcode.app").exists() || std::env::var_os("DEVELOPER_DIR").is_some() {
        if let Some(j) = run("xcrun", &["simctl", "list", "devices", "-j"], 15, 4_000_000).and_then(|s| serde_json::from_str::<Value>(&s).ok()) { out["ios_simulators"] = json!(parse_simctl(&j)); }
        let tmp = crate::state::dir().join(format!("devicectl-{}.json", rand::random::<u32>()));
        if let Some(t) = tmp.to_str() {
            let _ = run("xcrun", &["devicectl", "list", "devices", "--quiet", "--json-output", t], 20, 10_000);
            if let Some(j) = read_small(&tmp, 4_000_000).and_then(|s| serde_json::from_str::<Value>(&s).ok()) { out["ios_devices"] = json!(parse_devicectl(&j)); }
            let _ = std::fs::remove_file(&tmp);
        }
    }
    let avds = avd_dirs();
    if !avds.is_empty() {
        // Which ones run now (since 0.2.2, for Start and Stop, sims.rs): asked of adb only when it is here.
        let running: Vec<String> = adb_path().map(|a| running_emulators(&a.to_string_lossy()).into_iter().map(|(_, n)| n).collect()).unwrap_or_default();
        let mut v: Vec<Value> = avds.iter().filter_map(|(stem, p)| read_small(&p.join("config.ini"), 256_000).and_then(|t| parse_avd(&t)).map(|mut a| {
            // Older AVDs keep no `AvdId`/display name in config.ini: the folder's own name is the AVD's name.
            if a["name"].is_null() { a["name"] = json!(clean(stem, 40)); }
            a["id"] = json!(avd_id(stem));
            a["running"] = json!(running.iter().any(|n| n == stem));
            a
        })).collect();
        v.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
        out["android_emulators"] = json!(v);
    }
    if let Some(adb) = adb_path() {
        let adb = adb.to_string_lossy().to_string();
        // `adb devices` starts adb's own server when it isn't running; that is adb's normal way and needs nothing else.
        let list = run(&adb, &["devices", "-l"], 10, 64_000).map(|t| parse_adb(&t)).unwrap_or_default();
        out["android_devices"] = json!(list.iter().take(4).map(|(serial, model, conn)| {
            let android = run(&adb, &["-s", serial, "shell", "getprop", "ro.build.version.release"], 4, 100).map(|v| clean(&v, 10)).filter(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'));
            json!({ "model": model, "android": android, "connection": conn })
        }).chain(list.iter().skip(4).map(|(_, model, conn)| json!({ "model": model, "android": Value::Null, "connection": conn }))).collect::<Vec<_>>());
    }
    out
}

/* ================================================================ cameras and printers */

/// `system_profiler SPCameraDataType -json`: each camera's model; built in or not; an id hashed from its unique id.
pub fn parse_cameras_macos(j: &Value) -> Vec<Value> {
    j["SPCameraDataType"].as_array().cloned().unwrap_or_default().iter().filter_map(|c| {
        let name = c["_name"].as_str()?;
        let conn = if name.contains("FaceTime") || name.contains("Built-in") { "built-in" } else if name.contains("Continuity") || name.contains("iPhone") || name.contains("Desk View") { "other" } else { "usb" };
        // A Continuity Camera's name carries the phone's name ("Ana's iPhone Camera"): only its kind is sent.
        let model = if conn == "other" { "iPhone (Continuity Camera)".to_string() } else { clean(name, 80) };
        Some(json!({ "model": model, "connection": conn, "id": hashed_id("camera", c["spcamera_unique-id"].as_str().unwrap_or(name)) }))
    }).take(MAX_LIST).collect()
}
#[cfg(target_os = "linux")]
fn cameras_linux() -> Vec<Value> {
    let mut seen = std::collections::BTreeMap::new();
    for e in std::fs::read_dir("/sys/class/video4linux").map(|r| r.flatten().collect::<Vec<_>>()).unwrap_or_default() {
        let p = e.path();
        // One node per camera: index 0 (the others are its metadata streams).
        if read_small(&p.join("index"), 100).map(|s| s.trim().to_string()).as_deref().is_some_and(|i| i != "0") { continue; }
        let Some(name) = read_small(&p.join("name"), 400) else { continue };
        let dev = std::fs::canonicalize(p.join("device")).unwrap_or_default();
        let usb = dev.to_string_lossy().contains("/usb");
        let fixed = dev.ancestors().find_map(|a| read_small(&a.join("removable"), 100)).map(|r| r.trim() == "fixed").unwrap_or(false);
        let conn = if fixed { "built-in" } else if usb { "usb" } else { "other" };
        seen.insert(dev.to_string_lossy().to_string(), json!({ "model": clean(&name, 80), "connection": conn, "id": hashed_id("camera", &dev.to_string_lossy()) }));
    }
    seen.into_values().take(MAX_LIST).collect()
}
fn cameras() -> Vec<Value> {
    #[cfg(target_os = "macos")]
    return run("system_profiler", &["SPCameraDataType", "-json"], 20, 1_000_000).and_then(|s| serde_json::from_str::<Value>(&s).ok()).map(|j| parse_cameras_macos(&j)).unwrap_or_default();
    #[cfg(target_os = "linux")]
    return cameras_linux();
    #[allow(unreachable_code)]
    { vec![] }
}

/// A CUPS device URI's kind: the URI itself (an address, a serial) never leaves the machine.
pub fn printer_connection(uri: &str) -> &'static str {
    let s = uri.split(':').next().unwrap_or("").to_ascii_lowercase();
    match s.as_str() { "usb" => "usb", "ipp" | "ipps" | "dnssd" | "mdns" => "ipp", "socket" | "lpd" | "http" | "https" | "smb" => "network", "bluetooth" => "bluetooth", "cups-pdf" | "file" => "virtual", _ => "other" }
}
/// `lpstat -v` → queue → URI; `lpstat -p` → queue → idle | printing | stopped.
pub fn parse_lpstat(v: &str, p: &str) -> Vec<(String, String, &'static str)> {
    let state = |q: &str| -> &'static str {
        p.lines().find(|l| l.strip_prefix("printer ").and_then(|r| r.split_whitespace().next()) == Some(q)).map(|l| if l.contains("disabled") { "stopped" } else if l.contains("now printing") { "printing" } else { "idle" }).unwrap_or("idle")
    };
    v.lines().filter_map(|l| {
        let r = l.strip_prefix("device for ")?;
        let (q, uri) = r.split_once(": ")?;
        (q.chars().all(|c| c.is_ascii_alphanumeric() || "_.@-".contains(c)) && q.len() <= 127).then(|| (q.to_string(), uri.trim().to_string(), state(q)))
    }).take(MAX_LIST).collect()
}
/// `lpoptions -p <queue>`: its `printer-make-and-model`.
pub fn make_and_model(opts: &str) -> Option<String> {
    let i = opts.find("printer-make-and-model=")? + "printer-make-and-model=".len();
    let rest = &opts[i..];
    let v = if let Some(r) = rest.strip_prefix('\'') { r.split('\'').next()? } else { rest.split_whitespace().next()? };
    let v = clean(&v.replace("\\ ", " "), 80);
    (!v.is_empty()).then_some(v)
}
fn printers() -> Vec<Value> {
    if on_path("lpstat").is_none() { return vec![]; }
    let v = run("lpstat", &["-v"], 10, 200_000).unwrap_or_default();
    let p = run("lpstat", &["-p"], 10, 200_000).unwrap_or_default();
    parse_lpstat(&v, &p).into_iter().map(|(q, uri, st)| {
        let model = run("lpoptions", &["-p", &q], 5, 64_000).and_then(|o| make_and_model(&o)).unwrap_or_else(|| "Printer".into());
        json!({ "model": model, "connection": printer_connection(&uri), "state": st, "id": hashed_id("printer", &uri) })
    }).collect()
}
pub fn peripherals() -> Value { json!({ "cameras": cameras(), "printers": printers() }) }

/* ================================================================ USB */

/// A USB device's kind, from its class (Linux) or its name and maker (macOS, whose list has no class).
pub fn usb_kind(class: Option<u8>, name: &str, vendor: u16) -> &'static str {
    let n = name.to_ascii_lowercase();
    match class {
        Some(0x09) => return "hub", Some(0x08) => return "storage", Some(0x0e) => return "camera", Some(0x01) => return "audio", Some(0x03) => return "input",
        Some(0x02) | Some(0x0a) => return "serial", Some(0x06) => return "camera", Some(0x07) => return "printer", Some(0xe0) => return "wireless", _ => {}
    }
    if [0x2341, 0x2a03, 0x1a86, 0x10c4, 0x0403, 0x2e8a, 0x303a, 0x239a, 0x1366].contains(&vendor) { return "dev-board"; }
    if n.contains("hub") { "hub" } else if n.contains("iphone") || n.contains("ipad") || n.contains("android") || n.contains("pixel") || n.contains("galaxy") { "phone" }
    else if n.contains("camera") || n.contains("webcam") || n.contains("facetime") { "camera" } else if n.contains("keyboard") || n.contains("mouse") || n.contains("trackpad") || n.contains("receiver") { "input" }
    else if n.contains("audio") || n.contains("microphone") || n.contains("headset") || n.contains("speaker") || n.contains("dac") { "audio" }
    else if n.contains("disk") || n.contains("ssd") || n.contains("storage") || n.contains("flash") || n.contains("drive") || n.contains("card reader") { "storage" }
    else if n.contains("printer") { "printer" } else if n.contains("bluetooth") || n.contains("wireless") || n.contains("wi-fi") { "wireless" } else { "other" }
}
fn hex16(s: &str) -> Option<u16> { u16::from_str_radix(s.trim().trim_start_matches("0x").split_whitespace().next()?, 16).ok() }
fn usb_entry(name: &str, maker: Option<&str>, vendor: Option<u16>, product: Option<u16>, speed: Option<String>, class: Option<u8>) -> Value {
    json!({ "name": clean(name, 80), "maker": maker.map(|m| clean(m, 60)).filter(|m| !m.is_empty()), "id": match (vendor, product) { (Some(v), Some(p)) => json!(format!("{v:04x}:{p:04x}")), _ => Value::Null },
        "kind": usb_kind(class, name, vendor.unwrap_or(0)), "speed": speed })
}
/// `system_profiler SPUSBDataType -json` (and `SPUSBHostDataType`, newer macOS): every device in the tree, without the
/// buses and root hubs, never its serial number.
pub fn parse_usb_macos(j: &Value) -> Vec<Value> {
    fn walk(v: &Value, out: &mut Vec<Value>) {
        for it in v.as_array().cloned().unwrap_or_default() {
            let name = it["_name"].as_str().or(it["USBDeviceKeyProductName"].as_str()).unwrap_or("");
            let bus = name.contains("Bus") && (name.starts_with("USB") || it["host_controller"].is_string()) || name.ends_with("Root Hub") || it["USBKeyHostControllerName"].is_string();
            if !name.is_empty() && !bus {
                let vendor = it["vendor_id"].as_str().and_then(hex16).or_else(|| it["USBDeviceKeyVendorID"].as_str().and_then(hex16));
                let product = it["product_id"].as_str().and_then(hex16).or_else(|| it["USBDeviceKeyProductID"].as_str().and_then(hex16));
                let maker = it["manufacturer"].as_str().or(it["USBDeviceKeyVendorName"].as_str());
                let speed = it["device_speed"].as_str().or(it["USBDeviceKeyLinkSpeed"].as_str()).map(|s| clean(&s.replace('_', " "), 30));
                out.push(usb_entry(name, maker, vendor, product, speed, None));
            }
            walk(&it["_items"], out);
        }
    }
    let mut out = vec![];
    walk(&j["SPUSBDataType"], &mut out);
    walk(&j["SPUSBHostDataType"], &mut out);
    out.truncate(MAX_LIST);
    out
}
#[cfg(target_os = "linux")]
fn usb_linux() -> Vec<Value> {
    let mut out = vec![];
    let root = Path::new("/sys/bus/usb/devices");
    let mut es: Vec<PathBuf> = std::fs::read_dir(root).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    es.sort();
    for p in es {
        let n = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if n.starts_with("usb") || n.contains(':') { continue; } // root hubs, interfaces
        let r = |f: &str| read_small(&p.join(f), 400).map(|s| s.trim().to_string());
        let class = r("bDeviceClass").and_then(|c| u8::from_str_radix(&c, 16).ok());
        let class = if class == Some(0) { r(&format!("{n}:1.0/bInterfaceClass")).and_then(|c| u8::from_str_radix(&c, 16).ok()) } else { class };
        let name = r("product").unwrap_or_else(|| "USB device".into());
        out.push(usb_entry(&name, r("manufacturer").as_deref(), r("idVendor").and_then(|v| hex16(&v)), r("idProduct").and_then(|v| hex16(&v)), r("speed").map(|s| format!("{s} Mb/s")), class));
        if out.len() >= MAX_LIST { break; }
    }
    out
}
pub fn usb() -> Vec<Value> {
    #[cfg(target_os = "macos")]
    {
        let j = run("system_profiler", &["SPUSBDataType", "SPUSBHostDataType", "-json"], 25, 4_000_000).and_then(|s| serde_json::from_str::<Value>(&s).ok()).unwrap_or(Value::Null);
        return parse_usb_macos(&j);
    }
    #[cfg(target_os = "linux")]
    return usb_linux();
    #[allow(unreachable_code)]
    { vec![] }
}

/* ================================================================ disks */

fn names_on() -> bool { crate::state::config()["inventory_names"] == "on" }
/// statvfs: (size, free) in bytes.
#[cfg(unix)]
fn space(p: &str) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(p).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 { return None; }
    let f = st.f_frsize as u64;
    Some((st.f_blocks as u64 * f, st.f_bavail as u64 * f))
}
/// `diskutil info -plist <mount>`: kind, file system, encryption, read-only, its name (kept only when names are on).
pub fn parse_diskutil(plist: &str) -> Value {
    let p = plist_text(plist, 1);
    let b = |k: &str| p.get(k).map(|v| v == "true");
    let bus = p.get("BusProtocol").map(String::as_str).unwrap_or("");
    let kind = if b("Internal") == Some(true) && !matches!(bus, "USB" | "Thunderbolt") { "internal" } else if bus == "USB" { "usb" } else if bus == "Thunderbolt" { "thunderbolt" } else if bus == "Disk Image" { "disk-image" } else if b("Internal") == Some(false) { "external" } else { "other" };
    json!({ "kind": kind, "fs": p.get("FilesystemType").or(p.get("FilesystemName")).map(|f| clean(f, 20)),
        "encrypted": b("FileVault").filter(|x| *x).or(b("Encrypted")).or(b("CoreStorageEncrypted")),
        "read_only": b("WritableVolume").map(|w| !w), "name": p.get("VolumeName").map(|n| clean(n, 60)) })
}
/// `/proc/mounts` → the mounts worth showing: real file systems, each device once.
pub fn parse_mounts(text: &str) -> Vec<(String, String, String, bool)> {
    const FS: &[&str] = &["ext4", "ext3", "ext2", "xfs", "btrfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "zfs", "f2fs", "nfs", "nfs4", "cifs", "smb3", "apfs", "hfsplus"];
    let mut seen = std::collections::HashSet::new();
    text.lines().filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (dev, mnt, fs, opts) = (*f.first()?, f.get(1)?.replace("\\040", " "), *f.get(2)?, *f.get(3)?);
        if !FS.contains(&fs) || mnt.starts_with("/snap/") || mnt.starts_with("/var/lib/docker") || mnt.starts_with("/run/") || !seen.insert(dev.to_string()) { return None; }
        Some((dev.to_string(), mnt, fs.to_string(), opts.split(',').any(|o| o == "ro")))
    }).take(MAX_LIST).collect()
}
pub fn disks() -> Vec<Value> {
    let guard = crate::guard::storage_path();
    let mut out: Vec<Value> = vec![];
    #[cfg(target_os = "macos")]
    {
        let mut mounts = vec!["/".to_string()];
        if let Ok(rd) = std::fs::read_dir("/Volumes") { for e in rd.flatten() { let p = e.path(); if std::fs::symlink_metadata(&p).map(|m| !m.file_type().is_symlink()).unwrap_or(false) { mounts.push(p.to_string_lossy().to_string()); } } }
        mounts.truncate(MAX_LIST);
        for m in mounts {
            let Some((size, free)) = space(&m) else { continue };
            let mut d = run("diskutil", &["info", "-plist", &m], 10, 400_000).map(|t| parse_diskutil(&t)).unwrap_or_else(|| json!({ "kind": "other" }));
            d["size_bytes"] = json!(size); d["free_bytes"] = json!(free); d["mounted"] = json!(true); d["system"] = json!(m == "/");
            out.push(finish_disk(d, &m));
        }
    }
    #[cfg(target_os = "linux")]
    for (dev, m, fs, ro) in parse_mounts(&read_small(Path::new("/proc/mounts"), 2_000_000).unwrap_or_default()) {
        let Some((size, free)) = space(&m) else { continue };
        let base = dev.trim_start_matches("/dev/").trim_start_matches("mapper/").to_string();
        let block = std::fs::canonicalize(format!("/sys/class/block/{base}")).unwrap_or_default();
        let top = block.parent().filter(|p| p.join("removable").exists()).map(Path::to_path_buf).unwrap_or(block.clone());
        let removable = read_small(&top.join("removable"), 10).is_some_and(|r| r.trim() == "1");
        let usb = block.to_string_lossy().contains("/usb");
        let kind = if fs.starts_with("nfs") || fs == "cifs" || fs == "smb3" { "network" } else if usb { "usb" } else if removable { "external" } else { "internal" };
        let crypt = read_small(&block.join("dm/uuid"), 200).map(|u| u.starts_with("CRYPT-"));
        out.push(finish_disk(json!({ "kind": kind, "fs": fs, "encrypted": crypt, "read_only": ro, "size_bytes": size, "free_bytes": free, "mounted": true, "system": m == "/", "name": Path::new(&m).file_name().map(|n| n.to_string_lossy().to_string()) }), &m));
    }
    // The disk the guard watches (its free-space floor, §5b): the mount holding the VM storage folder.
    let best = out.iter().enumerate().filter(|(_, d)| d["_mount"].as_str().is_some_and(|m| guard.starts_with(m))).max_by_key(|(_, d)| d["_mount"].as_str().map(str::len).unwrap_or(0)).map(|(i, _)| i);
    if let Some(i) = best { out[i]["guard"] = json!(true); }
    for d in &mut out { if let Some(o) = d.as_object_mut() { o.remove("_mount"); } }
    out
}
fn finish_disk(mut d: Value, mount: &str) -> Value {
    d["id"] = json!(hashed_id("volume", mount));
    d["_mount"] = json!(mount);
    if !names_on() { d["name"] = Value::Null; }
    d
}

/* ================================================================ network links, uptime, load */

/// `networksetup -listallhardwareports`: device → port name (Wi-Fi, Ethernet, Thunderbolt Bridge…). The
/// "Ethernet Address" lines (MAC addresses) are skipped.
pub fn parse_hardware_ports(t: &str) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    let mut port = None;
    for l in t.lines() {
        if let Some(p) = l.strip_prefix("Hardware Port: ") { port = Some(p.trim().to_string()); }
        else if let Some(d) = l.strip_prefix("Device: ") { if let Some(p) = port.take() { m.insert(d.trim().to_string(), p); } }
    }
    m
}
/// `ifconfig` → (device, active, media speed in Mb/s).
pub fn parse_ifconfig(t: &str) -> Vec<(String, bool, Option<u64>)> {
    let mut out: Vec<(String, bool, Option<u64>)> = vec![];
    for l in t.lines() {
        if !l.starts_with(['\t', ' ']) { if let Some((n, _)) = l.split_once(':') { out.push((n.to_string(), false, None)); } continue; }
        let Some(cur) = out.last_mut() else { continue };
        let l = l.trim();
        if l == "status: active" { cur.1 = true; }
        if let Some(media) = l.strip_prefix("media: ") {
            // "autoselect (1000baseT <full-duplex>)", "(10Gbase-T …)", "(2500Base-T …)"
            let tok = media.split('(').nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("").to_ascii_lowercase();
            if let Some(i) = tok.find("base") {
                let (num, giga) = match tok[..i].strip_suffix('g') { Some(n) => (n, true), None => (&tok[..i], false) };
                cur.2 = num.parse::<u64>().ok().map(|x| if giga { x * 1000 } else { x });
            }
        }
    }
    out
}
pub fn network() -> Vec<Value> {
    let mut out = vec![];
    #[cfg(target_os = "macos")]
    {
        let ports = parse_hardware_ports(&run("networksetup", &["-listallhardwareports"], 10, 64_000).unwrap_or_default());
        for (dev, up, speed) in parse_ifconfig(&run("ifconfig", &[], 10, 400_000).unwrap_or_default()) {
            let Some(port) = ports.get(&dev) else { continue };
            let kind = if port == "Wi-Fi" { "wifi" } else if port.contains("Thunderbolt") { "thunderbolt" } else if port.contains("Ethernet") || port.contains("LAN") { "wired" } else { continue };
            if up { out.push(json!({ "kind": kind, "up": up, "speed_mbps": if kind == "wifi" { Value::Null } else { json!(speed) } })); } // links in use only
        }
    }
    #[cfg(target_os = "linux")]
    for e in std::fs::read_dir("/sys/class/net").map(|r| r.flatten().collect::<Vec<_>>()).unwrap_or_default() {
        let n = e.file_name().to_string_lossy().to_string();
        if n == "lo" || ["docker", "veth", "br-", "virbr", "tun", "tap", "podman", "cni", "flannel", "vmnet", "wg", "tailscale", "zt"].iter().any(|p| n.starts_with(p)) { continue; }
        let p = e.path();
        if !p.join("device").exists() { continue; } // virtual
        let wifi = p.join("wireless").exists() || p.join("phy80211").exists();
        let up = read_small(&p.join("operstate"), 20).is_some_and(|s| s.trim() == "up");
        let speed = read_small(&p.join("speed"), 20).and_then(|s| s.trim().parse::<i64>().ok()).filter(|s| *s > 0);
        out.push(json!({ "kind": if wifi { "wifi" } else { "wired" }, "up": up, "speed_mbps": speed }));
    }
    out.truncate(MAX_LIST);
    out
}

/// Seconds since the machine started.
pub fn uptime_s() -> Option<u64> {
    #[cfg(target_os = "linux")]
    return read_small(Path::new("/proc/uptime"), 100).and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok()).map(|f| f as u64);
    #[cfg(target_os = "macos")]
    {
        // `{ sec = 1732612345, usec = 0 } Tue Nov 26 …`
        let t = run("sysctl", &["-n", "kern.boottime"], 5, 200)?;
        let sec: u64 = t.split("sec = ").nth(1)?.split(',').next()?.trim().parse().ok()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        return now.checked_sub(sec);
    }
    #[allow(unreachable_code)]
    None
}
/// The 1, 5 and 15 minute load averages.
pub fn load() -> Option<[f64; 3]> {
    #[cfg(unix)]
    {
        let mut l = [0f64; 3];
        if unsafe { libc::getloadavg(l.as_mut_ptr(), 3) } == 3 { return Some(l.map(|x| (x * 100.0).round() / 100.0)); }
    }
    None
}

/* ================================================================ all of it, at most every 15 minutes */

/// The inventory's hardware extras. Some readers take a second or two (system_profiler): kept for 15 minutes.
pub fn collect() -> Value {
    static CACHE: std::sync::Mutex<Option<(std::time::Instant, Value)>> = std::sync::Mutex::new(None);
    if let Ok(c) = CACHE.lock() { if let Some((at, v)) = c.as_ref() { if at.elapsed() < std::time::Duration::from_secs(840) { return v.clone(); } } }
    let v = json!({ "phones": phones(), "dev_tools": crate::software::dev_tools(), "peripherals": peripherals(), "usb": usb(), "disks": disks(), "network": network(), "uptime_s": uptime_s(), "load": load() });
    if let Ok(mut c) = CACHE.lock() { *c = Some((std::time::Instant::now(), v.clone())); }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simulators_by_model_never_by_name_or_udid() {
        let j = json!({ "devices": {
            "com.apple.CoreSimulator.SimRuntime.iOS-26-1": [ { "name": "Ana's test phone", "udid": "5A0C-…", "state": "Booted", "isAvailable": true, "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro" },
              { "name": "iPad", "udid": "x", "state": "Shutdown", "isAvailable": true, "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPad-Air-11-inch-M3" } ],
            "com.apple.CoreSimulator.SimRuntime.watchOS-11-4": [ { "name": "w", "state": "Shutdown", "isAvailable": false, "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-10-46mm" } ] } });
        let v = parse_simctl(&j);
        assert_eq!(v[0], json!({ "model": "iPhone 17 Pro", "os": "iOS 26.1", "state": "booted", "available": true, "id": sim_id("5A0C-…") }));
        assert!(v[0]["id"].as_str().unwrap().starts_with("sim_") && v[0]["id"].as_str().unwrap().len() == 16 && v[1]["id"] == sim_id("x"));
        assert!(emulator_serial_ok("emulator-5554") && !emulator_serial_ok("emulator-55;4") && !emulator_serial_ok("1A2B3C"));
        assert_eq!(v[1]["model"], "iPad Air 11 inch M3");
        assert!(!serde_json::to_string(&v).unwrap().contains("Ana") && !serde_json::to_string(&v).unwrap().contains("5A0C"));
    }
    #[test]
    fn connected_iphones_by_model() {
        let j = json!({ "result": { "devices": [
            { "hardwareProperties": { "marketingName": "iPhone 16", "platform": "iOS", "udid": "00008140-X", "serialNumber": "F2LX" }, "deviceProperties": { "name": "Bruno's iPhone", "osVersionNumber": "26.1" }, "connectionProperties": { "transportType": "wired", "pairingState": "paired", "tunnelState": "connected" } },
            { "hardwareProperties": { "marketingName": "iPad Pro" }, "deviceProperties": {}, "connectionProperties": { "tunnelState": "unavailable" } },
            { "hardwareProperties": { "marketingName": "iPhone 17 Pro", "reality": "simulated" }, "deviceProperties": {}, "connectionProperties": { "transportType": "sameMachine", "tunnelState": "connected" } } ] } });
        let v = parse_devicectl(&j);
        assert_eq!(v, vec![json!({ "model": "iPhone 16", "os": "iOS 26.1", "connection": "usb", "paired": true, "connected": true })]);
    }
    #[test]
    fn android_emulators_and_phones() {
        let avd = "AvdId=Bruno_Pixel\nhw.device.name=pixel_8\nimage.sysdir.1=system-images/android-35/google_apis_playstore/arm64-v8a/\nabi.type=arm64-v8a\n";
        assert_eq!(parse_avd(avd).unwrap(), json!({ "name": "Bruno_Pixel", "device": "pixel_8", "api": 35, "android": "15", "abi": "arm64-v8a" }));
        let adb = "* daemon started *\nList of devices attached\n1A2B3C4D device usb:1-1 product:husky model:Pixel_8_Pro device:husky transport_id:1\nemulator-5554 device product:sdk model:sdk\n192.168.1.20:5555 device model:SM_S911B\nZZ unauthorized\nbad;id device model:x\n";
        let v = parse_adb(adb);
        assert_eq!(v.iter().map(|(_, m, c)| format!("{m}/{c}")).collect::<Vec<_>>(), vec!["Pixel 8 Pro/usb", "SM S911B/wifi"]);
    }
    #[test]
    fn cameras_and_printers_without_ids_or_addresses() {
        let j = json!({ "SPCameraDataType": [ { "_name": "FaceTime HD Camera", "spcamera_model-id": "UVC Camera VendorID_1452", "spcamera_unique-id": "0x1420000005ac8600" }, { "_name": "Ana’s iPhone Camera" }, { "_name": "Logitech BRIO" } ] });
        let v = parse_cameras_macos(&j);
        assert_eq!(v.iter().map(|c| format!("{}/{}", c["model"].as_str().unwrap(), c["connection"].as_str().unwrap())).collect::<Vec<_>>(),
            vec!["FaceTime HD Camera/built-in", "iPhone (Continuity Camera)/other", "Logitech BRIO/usb"]);
        assert!(!v.iter().any(|c| c.to_string().contains("0x1420") || c.to_string().contains("Ana")));
        let lv = "device for HP_LaserJet_Office: ipp://192.168.1.30/ipp/print\ndevice for Bruno_Label: usb://DYMO/LabelWriter?serial=123\ndevice for x;y: socket://1.2.3.4\n";
        let lp = "printer HP_LaserJet_Office is idle.  enabled since Tue\nprinter Bruno_Label disabled since Mon -\n\treason unknown\n";
        let q = parse_lpstat(lv, lp);
        assert_eq!(q.iter().map(|(_, u, s)| format!("{}/{s}", printer_connection(u))).collect::<Vec<_>>(), vec!["ipp/idle", "usb/stopped"]);
        assert_eq!(make_and_model("copies=1 printer-make-and-model='HP LaserJet Pro M404' printer-type=0x1").as_deref(), Some("HP LaserJet Pro M404"));
        assert_eq!(printer_connection("dnssd://HP%20LaserJet._ipp._tcp.local./?uuid=x"), "ipp");
    }
    #[test]
    fn usb_tree_without_buses_or_serials() {
        let j = json!({ "SPUSBDataType": [ { "_name": "USB31Bus", "host_controller": "AppleT8122USBXHCI", "_items": [
            { "_name": "USB2.0 Hub", "vendor_id": "0x05e3  (Genesys Logic, Inc.)", "product_id": "0x0610", "serial_num": "SECRET", "_items": [
                { "_name": "Arduino Uno", "vendor_id": "0x2341", "product_id": "0x0043", "manufacturer": "Arduino (www.arduino.cc)", "device_speed": "full_speed", "serial_num": "75830333" },
                { "_name": "USB Receiver", "vendor_id": "0x046d", "product_id": "0xc52b", "manufacturer": "Logitech" } ] } ] } ] });
        let v = parse_usb_macos(&j);
        assert_eq!(v.iter().map(|d| format!("{}/{}/{}", d["name"].as_str().unwrap(), d["kind"].as_str().unwrap(), d["id"].as_str().unwrap())).collect::<Vec<_>>(),
            vec!["USB2.0 Hub/hub/05e3:0610", "Arduino Uno/dev-board/2341:0043", "USB Receiver/input/046d:c52b"]);
        assert!(!serde_json::to_string(&v).unwrap().contains("SECRET") && !serde_json::to_string(&v).unwrap().contains("75830333"));
        assert_eq!(usb_kind(Some(0x08), "x", 0), "storage");
    }
    #[test]
    fn disks_from_diskutil_and_proc_mounts() {
        let p = r#"<?xml version="1.0"?><plist><dict><key>BusProtocol</key><string>USB</string><key>FilesystemType</key><string>apfs</string><key>Internal</key><false/><key>VolumeName</key><string>Ana Backup</string><key>WritableVolume</key><true/><key>FileVault</key><true/><key>Partitions</key><array><dict><key>VolumeName</key><string>inner</string></dict></array></dict></plist>"#;
        assert_eq!(parse_diskutil(p), json!({ "kind": "usb", "fs": "apfs", "encrypted": true, "read_only": false, "name": "Ana Backup" }));
        let m = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\nproc /proc proc rw 0 0\n/dev/sdb1 /media/ana/USB\\040Stick vfat ro,nosuid 0 0\n/dev/loop3 /snap/core/1 squashfs ro 0 0\n/dev/nvme0n1p2 /var/snap ext4 rw 0 0\n";
        assert_eq!(parse_mounts(m), vec![("/dev/nvme0n1p2".into(), "/".into(), "ext4".into(), false), ("/dev/sdb1".into(), "/media/ana/USB Stick".into(), "vfat".into(), true)]);
    }
    #[test]
    fn network_links_without_addresses() {
        let ports = parse_hardware_ports("Hardware Port: Ethernet\nDevice: en0\nEthernet Address: a4:83:e7:00:11:22\n\nHardware Port: Wi-Fi\nDevice: en1\nEthernet Address: 3c:22:fb:00:00:01\n");
        assert_eq!(ports.get("en0").map(String::as_str), Some("Ethernet"));
        let ifc = "en0: flags=8863<UP> mtu 1500\n\tether a4:83:e7:00:11:22\n\tinet 192.168.1.10 netmask 0xffffff00\n\tmedia: autoselect (1000baseT <full-duplex>)\n\tstatus: active\nen1: flags=8863<UP> mtu 1500\n\tmedia: autoselect\n\tstatus: inactive\nen5: flags=1\n\tmedia: autoselect (10Gbase-T <full-duplex>)\n\tstatus: active\n";
        assert_eq!(parse_ifconfig(ifc), vec![("en0".into(), true, Some(1000)), ("en1".into(), false, None), ("en5".into(), true, Some(10_000))]);
    }
}
