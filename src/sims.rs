//! Actions on this machine's iOS simulators and Android emulators (docs/MACHINES.md §4d): start, stop, a screenshot,
//! open a link, install an app build from the pavilion, launch an app installed that way.
//!
//! Each one is a typed message the pavilion signs with its key (pinned when this machine joined), on the node socket:
//!   Gate → node  {t: "sim.action", payload, sig}   payload = base64url of
//!                {v: 1, pavilion, machine, id: "sac_…", action, device: "sim_…" | "avd_…", args, by, issuedAt, expiresAt}
//!                signed over `pavilion-sim-action-v1\n<payload>` (its own prefix: a job's signature never passes here)
//!   node → Gate  {t: "sim.result", id, status: running | done | failed | refused, note?, app?, asset?, running?}
//!   A screenshot goes up as `PUT /p/:pav/node/sims/:id/shot` (PNG), and an app build comes down from
//!   `GET /p/:pav/node/sims/:id/build`, both signed with this machine's key and taken by the Gate only for that action.
//!
//! The node checks everything before it runs anything: the signature, this machine, not expired, never seen before
//! (remembered on disk), a known action with exactly its arguments, and this machine's own ceiling in config.json
//! (off until the owner switches them on here, `pavilion-node sims on`, which writes `"simulators": "on"`: security audit
//! 3 Dec 2026, M7; `"simulator_actions": [...]` lists the ones it takes: by default start, stop, screenshot and open a
//! link; install and launch run an app on this Mac as its user, so the owner adds them here; a link to this computer or
//! its own network, `localhost`, a private, link-local or loopback address, is refused unless `"simulator_urls": "local"`,
//! `pavilion-node sims urls local`, since a simulator's browser stands inside that network). Each action maps to
//! one fixed argument list (`xcrun simctl …`, `emulator -avd …`, `adb -s emulator-NNNN …`), never a shell on this
//! machine. The pavilion names a device by the inventory's hashed id; its UDID or AVD name never leaves this machine,
//! and is scrubbed from any error sent back. An app build is an untrusted file: size and hash as the signed message
//! says, its archive read here first (no links, no `..`, no absolute paths, one `.app`, bounded sizes) before anything
//! unpacks it, and it is unpacked in the node's own folder, never at a path from the message. One action at a time;
//! every one is written to `sims/history.jsonl`.
use crate::signing::{sha256, signed_headers, unb64};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt;

pub const ACTIONS: [&str; 6] = ["boot", "shutdown", "screenshot", "open_url", "install", "launch"];
/// What a machine takes when config.json doesn't list `simulator_actions`: never install or launch (MACHINES.md §4d).
pub const DEFAULT_ACTIONS: [&str; 4] = ["boot", "shutdown", "screenshot", "open_url"];
/// The pavilion's own file limit: an app build is never bigger.
pub const MAX_BUILD: u64 = 50 << 20;
const MAX_SHOT: usize = 15 << 20;
/// What an app build may unpack to, and how many files.
const MAX_UNPACKED: u64 = 1 << 30;
const MAX_ENTRIES: usize = 20_000;
/// A message lives at most this long (the Gate gives 2 minutes; a little room for clocks).
const MAX_LIFE_MS: u64 = 16 * 60_000;

/* ================================================================ the machine's own ceiling (config.json) */

#[derive(Debug, Clone, PartialEq)]
pub struct Ceiling { pub on: bool, pub actions: Vec<String>, pub problem: Option<String>, pub local_urls: bool }
/// Said when the owner never switched simulator actions on here: what to type, on this machine.
pub const OFF_UNTIL_ON: &str = "simulator actions are off on this machine until its owner switches them on there: pavilion-node sims on";
/// `"simulators": "on"` or `"off"` (the default since 3 Dec 2026, M7: off, with the one command that switches them on);
/// `"simulator_actions"` lists which of the six it takes. Without that list, DEFAULT_ACTIONS: an app installed or
/// launched runs on this Mac as its user (an iOS simulator is no sandbox; an emulator's app reaches this Mac's 127.0.0.1
/// as 10.0.2.2), so the owner turns those on here. `"simulator_urls": "local"` lets a link reach this computer and its
/// own network (`url_is_local`). Anything else: off, with why.
pub fn ceiling(cfg: &Value) -> Ceiling {
    let all = || DEFAULT_ACTIONS.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let off = |why: &str| Ceiling { on: false, actions: vec![], problem: Some(why.to_string()), local_urls: false };
    match &cfg["simulators"] {
        Value::Null => return off(OFF_UNTIL_ON),
        Value::String(s) if s == "on" => {}
        Value::String(s) if s == "off" => return Ceiling { on: false, actions: vec![], problem: None, local_urls: false },
        _ => return off("config.json: simulators is \"on\" or \"off\"; anything else switches them off"),
    }
    let local_urls = match &cfg["simulator_urls"] {
        Value::Null => false,
        Value::String(s) if s == "local" => true,
        Value::String(s) if s == "public" => false,
        _ => return off("config.json: simulator_urls is \"public\" or \"local\"; anything else switches simulator actions off"),
    };
    match &cfg["simulator_actions"] {
        Value::Null => Ceiling { on: true, actions: all(), problem: None, local_urls },
        Value::Array(a) => {
            let mut v = vec![];
            for x in a {
                match x.as_str().filter(|s| ACTIONS.contains(s)) { Some(s) => { if !v.iter().any(|y| y == s) { v.push(s.to_string()); } } None => return off(&format!("config.json: simulator_actions lists only {}", ACTIONS.join(", "))) }
            }
            Ceiling { on: !v.is_empty(), actions: v, problem: None, local_urls }
        }
        _ => off("config.json: simulator_actions is a list"),
    }
}
/// `pavilion-node sims on|off|status|urls public|local`: the owner's switch, at the machine (M7). It writes config.json;
/// a running node reads it at the next action, and tells the pavilion with its next inventory.
pub fn cli(args: &[String]) -> anyhow::Result<()> {
    let say = |c: &Ceiling| println!("simulator actions: {}{}", if c.on { format!("on ({})", c.actions.join(", ")) } else { c.problem.clone().unwrap_or_else(|| "off".into()) },
        if c.on { if c.local_urls { "; links may go to this computer and its own network" } else { "; links to this computer and its own network are refused" } } else { "" });
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["status"] => {}
        ["on"] => crate::state::set_config("simulators", json!("on"))?,
        ["off"] => crate::state::set_config("simulators", json!("off"))?,
        ["urls", w @ ("public" | "local")] => crate::state::set_config("simulator_urls", json!(w))?,
        _ => anyhow::bail!("usage: pavilion-node sims [on|off|status|urls public|local]"),
    }
    say(&ceiling(&crate::state::config()));
    Ok(())
}
/// What the inventory says, so the Gate doesn't ask for what this machine refuses. `v` is this protocol's version.
/// `live`: an emulator can be watched as a sealed stream (stream.rs, source `emulator`); older nodes have stills only.
pub fn report(cfg: &Value) -> Value { let c = ceiling(cfg); json!({ "v": 1, "on": c.on, "actions": c.actions, "live": true }) }

/* ================================================================ the message: checked before anything runs */

#[derive(Debug, Clone, PartialEq)]
pub enum Platform { Ios, Android }
#[derive(Debug, Clone, PartialEq)]
pub enum Op { Boot, Shutdown, Screenshot, OpenUrl(String), Install { asset: String, size: u64, sha256: String, launch: bool }, Launch(String) }
#[derive(Debug, Clone, PartialEq)]
pub struct Act { pub id: String, pub action: String, pub device: String, pub platform: Platform, pub op: Op, pub by: String, pub expires_ms: u64 }

pub fn verify_sig(pavilion_key_b64: &str, payload_b64: &str, sig_b64: &str) -> bool {
    use ed25519_dalek::{Verifier, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (unb64(pavilion_key_b64), unb64(sig_b64)) else { return false };
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk.as_slice()), ed25519_dalek::Signature::from_slice(&sig)) else { return false };
    let msg = format!("pavilion-sim-action-v1\n{payload_b64}");
    VerifyingKey::from_bytes(&pk).map(|k| k.verify(msg.as_bytes(), &sig).is_ok()).unwrap_or(false)
}

pub fn id_ok(s: &str) -> bool { s.len() == 24 && s.starts_with("sac_") && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn device_ok(s: &str) -> Option<Platform> {
    let p = if s.starts_with("sim_") { Platform::Ios } else if s.starts_with("avd_") { Platform::Android } else { return None };
    (s.len() == 16 && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(p)
}
/// An https link with no login in it, in characters that need no quoting anywhere (it is quoted for the emulator's
/// shell anyway, and a `'` is never one of them).
pub fn url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..host_end];
    u.len() <= 2048 && !authority.is_empty() && !authority.contains('@') && authority.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&b))
}
/// Whether an https link's host is this computer or its own network (M7): `localhost` and `*.localhost`, `*.local`
/// (mDNS on the LAN), `*.internal`, a name with no dot (an intranet name), and any loopback, private, link-local, shared
/// (100.64/10), unspecified or broadcast address, IPv4 or IPv6 (and IPv4 inside IPv6). A public name that resolves to
/// such an address isn't caught here (the simulator resolves it itself); this is about links that name them.
pub fn url_is_local(u: &str) -> bool { url_host(u).is_some_and(|h| host_is_local(&h)) }
/// The host of an https link, lower-case, without brackets, port or a final dot.
fn url_host(u: &str) -> Option<String> {
    let rest = u.strip_prefix("https://")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host = if let Some(h) = authority.strip_prefix('[') { h.split(']').next().unwrap_or_default().to_string() }
        else { authority.rsplit_once(':').map(|(h, p)| if p.bytes().all(|b| b.is_ascii_digit()) { h } else { authority }).unwrap_or(authority).to_string() };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}
/// Whether any address a name resolves to is local (`host_is_local`): `10.0.2.2.nip.io`, `127.0.0.1.sslip.io` or any
/// name pointed at this computer's network (review of 3 Dec 2026).
pub fn answers_local(ips: &[std::net::IpAddr]) -> bool { ips.iter().any(|ip| host_is_local(&ip.to_string())) }
/// For a link the ceiling doesn't let reach this computer's network: its host resolved here, and refused if any answer
/// is local, or if it doesn't resolve. The simulator resolves the name again itself, so a name whose answers change
/// between the two (DNS rebinding) isn't caught; a link naming a public address needs no lookup.
pub async fn resolves_public(u: &str) -> Result<(), String> {
    let host = url_host(u).ok_or("not an https link")?;
    if host.parse::<std::net::IpAddr>().is_ok() { return if host_is_local(&host) { Err(LOCAL_LINK.into()) } else { Ok(()) }; }
    let ips: Vec<std::net::IpAddr> = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host.as_str(), 443))).await
        .map_err(|_| format!("finding {host} took too long, so the link isn't opened"))?
        .map_err(|_| format!("{host} wasn't found from this machine, so the link isn't opened"))?.map(|a| a.ip()).collect();
    if ips.is_empty() { return Err(format!("{host} has no address, so the link isn't opened")); }
    if answers_local(&ips) { return Err(LOCAL_LINK.into()); }
    Ok(())
}
const LOCAL_LINK: &str = "the link goes to this computer or its own network, which this machine's owner hasn't allowed (pavilion-node sims urls local, on it)";
fn host_is_local(host: &str) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    let v4 = |a: Ipv4Addr| { let o = a.octets(); a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || o[0] == 0 || (o[0] == 100 && (64..128).contains(&o[1])) || (o[0] == 198 && (18..20).contains(&o[1])) };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(a) => v4(a),
            IpAddr::V6(a) => {
                let s = a.segments();
                // NAT64 (64:ff9b::/96 and the local-use 64:ff9b:1::/48) reaches IPv4 addresses, private ones too.
                let nat64 = s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1);
                nat64 || a.is_loopback() || a.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0
                    || a.to_ipv4_mapped().is_some_and(v4) || (s[..6] == [0, 0, 0, 0, 0, 0] && v4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8)))
            }
        };
    }
    // An address written another way (a bare number, hex, octal, two or three parts) is read by browsers as IPv4.
    if !host.is_empty() && host.split('.').all(|p| !p.is_empty() && (p.bytes().all(|b| b.is_ascii_digit()) || p.starts_with("0x"))) { return true; }
    !host.contains('.') || host == "localhost" || [".localhost", ".local", ".internal", ".lan", ".home.arpa"].iter().any(|t| host.ends_with(t))
}
/// A bundle id (com.example.App) or a package name (com.example.app).
pub fn app_ok(a: &str, p: &Platform) -> bool {
    let parts: Vec<&str> = a.split('.').collect();
    a.len() <= 155 && parts.len() >= 2 && parts.iter().all(|x| !x.is_empty() && match p {
        Platform::Ios => x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        Platform::Android => x.as_bytes()[0].is_ascii_alphabetic() && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
    })
}
fn asset_ok(a: &str) -> bool { a.len() == 28 && a.starts_with("ast_") && a[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// The message's content, checked: for this pavilion and machine, alive, an action this ceiling allows, exactly its arguments.
pub fn check(env: &Value, pavilion: &str, machine: &str, now_ms: u64, c: &Ceiling) -> Result<Act, String> {
    if env["v"] != 1 { return Err("an unknown version of a simulator action".into()); }
    let id = env["id"].as_str().filter(|s| id_ok(s)).ok_or("the action has no valid id")?.to_string();
    if env["pavilion"] != pavilion || env["machine"] != machine { return Err("meant for another machine".into()); }
    let exp = env["expiresAt"].as_u64().unwrap_or(0);
    if now_ms > exp { return Err("it expired before it arrived".into()); }
    if exp > now_ms + MAX_LIFE_MS { return Err("it claims to live longer than any action may".into()); }
    let action = env["action"].as_str().filter(|a| ACTIONS.contains(a)).ok_or("an action this node doesn't know")?;
    if !c.on { return Err(c.problem.clone().unwrap_or_else(|| "simulator actions are switched off on this machine (config.json)".into())); }
    if !c.actions.iter().any(|a| a == action) { return Err(format!("{action} is switched off on this machine (config.json simulator_actions)")); }
    let device = env["device"].as_str().unwrap_or_default().to_string();
    let platform = device_ok(&device).ok_or("the device is a sim_… or avd_… id")?;
    let args = env["args"].as_object().cloned().unwrap_or_default();
    let keys = |allowed: &[&str]| -> Result<(), String> { match args.keys().find(|k| !allowed.contains(&k.as_str())) { Some(k) => Err(format!("{action} takes no {}", k.chars().take(30).collect::<String>())), None => Ok(()) } };
    let s = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let op = match action {
        "boot" => { keys(&[])?; Op::Boot }
        "shutdown" => { keys(&[])?; Op::Shutdown }
        "screenshot" => { keys(&[])?; Op::Screenshot }
        "open_url" => {
            keys(&["url"])?; let u = s("url");
            if !url_ok(&u) { return Err("url is an https link, without a login or quotes in it".into()); }
            if !c.local_urls && url_is_local(&u) { return Err(LOCAL_LINK.into()); }
            Op::OpenUrl(u)
        }
        "install" => {
            keys(&["asset", "size", "sha256", "launch"])?;
            let (asset, sha) = (s("asset"), s("sha256"));
            let size = args.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if !asset_ok(&asset) { return Err("asset is an ast_… id".into()); }
            if size == 0 || size > MAX_BUILD { return Err("an app build is 1 byte to 50 MB".into()); }
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err("sha256 is the build's hash".into()); }
            let launch = match args.get("launch") { None => true, Some(Value::Bool(b)) => *b, _ => return Err("launch is true or false".into()) };
            // Launching after an install is a launch: only when this machine takes launches too.
            let launch = launch && c.actions.iter().any(|a| a == "launch");
            Op::Install { asset, size, sha256: sha, launch }
        }
        "launch" => { keys(&["app"])?; let a = s("app"); if !app_ok(&a, &platform) { return Err("app is a bundle id or package name, like com.example.app".into()); } Op::Launch(a) }
        _ => unreachable!(),
    };
    Ok(Act { id, action: action.to_string(), device, platform, op, by: env["by"].as_str().unwrap_or("").chars().take(80).collect(), expires_ms: exp })
}

/// The fields a member's order covers (orders.rs KINDS "sim"), from what this node is about to act on: for an install,
/// the hash its downloaded bytes are compared with in `run`, so a signed install runs only the build that was signed.
pub fn sim_fields(act: &Act, env: &Value) -> Vec<(&'static str, String)> {
    let (sha, launch) = match &act.op { Op::Install { sha256, .. } => (json!(sha256), env["args"]["launch"].clone()), _ => (Value::Null, Value::Null) };
    crate::orders::fields_of("sim", &json!({ "action": act.action, "device": act.device, "url": env["args"]["url"], "asset": env["args"]["asset"], "app": env["args"]["app"], "sha256": sha, "launch": launch }))
}

/* ================================================================ which device, and the fixed argument lists */

#[derive(Debug, Clone, PartialEq)]
pub enum Target { Ios { udid: String }, Android { avd: String, serial: Option<String> } }
pub fn udid_ok(u: &str) -> bool { u.len() == 36 && u.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') }
pub fn avd_ok(a: &str) -> bool { !a.is_empty() && a.len() <= 100 && !a.starts_with(['-', '.']) && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) }

/// The simulator the id names, from `xcrun simctl list devices -j`.
pub fn find_sim(list: &Value, id: &str) -> Option<String> {
    list["devices"].as_object()?.values().flat_map(|l| l.as_array().cloned().unwrap_or_default())
        .filter_map(|d| d["udid"].as_str().map(String::from)).find(|u| udid_ok(u) && crate::hardware::sim_id(u) == id)
}

/// One program and its arguments. Never a shell here; the emulator's own shell gets only checked, quoted values.
pub fn argv(op: &Op, t: &Target, tools: &Tools, file: Option<&Path>) -> Result<Vec<String>, String> {
    let p = |x: &Path| x.to_string_lossy().to_string();
    let file = || file.ok_or_else(|| "no file for this action".to_string());
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    Ok(match t {
        Target::Ios { udid } => {
            if !udid_ok(udid) { return Err("not a simulator".into()); }
            let x = tools.xcrun.clone().ok_or("Xcode's command-line tools aren't here")?;
            let mut a = vec![p(&x), "simctl".into()];
            match op {
                Op::Boot => a.extend(v(&["boot", udid])),
                Op::Shutdown => a.extend(v(&["shutdown", udid])),
                Op::Screenshot => a.extend(v(&["io", udid, "screenshot", "--type=png", &p(file()?)])),
                Op::OpenUrl(u) => a.extend(v(&["openurl", udid, u])),
                Op::Install { .. } => a.extend(v(&["install", udid, &p(file()?)])),
                Op::Launch(app) => a.extend(v(&["launch", udid, app])),
            }
            a
        }
        Target::Android { avd, serial } => {
            if !avd_ok(avd) { return Err("not an emulator".into()); }
            if let Op::Boot = op {
                let e = tools.emulator.clone().ok_or("the Android emulator isn't here (Android SDK › emulator)")?;
                return Ok(vec![p(&e), "-avd".into(), avd.clone()]);
            }
            let s = serial.clone().filter(|s| crate::hardware::emulator_serial_ok(s)).ok_or("the emulator isn't running: start it first")?;
            let mut a = vec![p(tools.adb.as_ref().ok_or("adb isn't here (Android SDK › platform-tools)")?), "-s".into(), s];
            match op {
                Op::Boot => unreachable!(),
                Op::Shutdown => a.extend(v(&["emu", "kill"])),
                Op::Screenshot => a.extend(v(&["exec-out", "screencap", "-p"])),
                // adb joins these into one command for the emulator's shell: the link is single-quoted, and url_ok never lets a quote in.
                Op::OpenUrl(u) => { if !url_ok(u) { return Err("not a link".into()); } a.extend(v(&["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", &format!("'{u}'")])) }
                Op::Install { .. } => a.extend(v(&["install", "-r", &p(file()?)])),
                Op::Launch(app) => { if !app_ok(app, &Platform::Android) { return Err("not a package name".into()); } a.extend(v(&["shell", "monkey", "-p", app, "-c", "android.intent.category.LAUNCHER", "1"])) }
            }
            a
        }
    })
}

#[derive(Debug, Clone, Default)]
pub struct Tools { pub xcrun: Option<PathBuf>, pub adb: Option<PathBuf>, pub emulator: Option<PathBuf> }
fn tools() -> Tools {
    let sdk = crate::software::android_sdk_root();
    Tools {
        xcrun: Some(PathBuf::from("/usr/bin/xcrun")).filter(|p| cfg!(target_os = "macos") && p.is_file()),
        adb: crate::hardware::adb(),
        emulator: sdk.map(|r| r.join("emulator/emulator")).filter(|p| p.is_file()),
    }
}

/* ================================================================ an app build: read before anything unpacks it */

#[derive(Debug, PartialEq)]
pub struct Archive { pub names: Vec<String>, pub unpacked: u64 }
fn u16le(b: &[u8], i: usize) -> Option<u64> { b.get(i..i + 2).map(|x| u16::from_le_bytes([x[0], x[1]]) as u64) }
fn u32le(b: &[u8], i: usize) -> Option<u64> { b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as u64) }

/// A ZIP archive, read from its central directory and checked against each local header: no encryption, no ZIP64,
/// stored or deflated only, no links or device files, no absolute paths, no `..`, no backslashes, no two names that
/// differ only by case, bounded counts and sizes, and no entry that claims to grow more than 1000 times.
pub fn inspect_zip(b: &[u8]) -> Result<Archive, String> {
    let bad = |w: &str| Err(format!("the app build isn't a usable archive: {w}"));
    if b.len() < 22 || b[..4] != [0x50, 0x4b, 0x03, 0x04] { return bad("not a ZIP file"); }
    let from = b.len().saturating_sub(22 + 65_535);
    let Some(e) = (from..=b.len() - 22).rev().find(|&i| b[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]) else { return bad("no end record") };
    let (disk, cd_disk, n_disk, n, cd_size, cd_off) = (u16le(b, e + 4).unwrap(), u16le(b, e + 6).unwrap(), u16le(b, e + 8).unwrap(), u16le(b, e + 10).unwrap(), u32le(b, e + 12).unwrap(), u32le(b, e + 16).unwrap());
    if disk != 0 || cd_disk != 0 || n_disk != n { return bad("split archives aren't taken"); }
    if n == 0xffff || cd_off == 0xffff_ffff || cd_size == 0xffff_ffff { return bad("ZIP64 archives aren't taken"); }
    if n as usize > MAX_ENTRIES { return bad("too many files"); }
    if cd_off + cd_size > e as u64 { return bad("the directory is out of place"); }
    let (mut at, mut names, mut lower, mut total) = (cd_off as usize, vec![], std::collections::HashSet::new(), 0u64);
    for _ in 0..n {
        // A whole entry's fixed part, so nothing below reads past the end (audit of 7 Dec 2026).
        if at + 46 > b.len() || b[at..at + 4] != [0x50, 0x4b, 0x01, 0x02] { return bad("a damaged directory entry"); }
        let made_by = u16le(b, at + 4).unwrap();
        let (flags, method, csize, usize_, nlen, xlen, clen) = (u16le(b, at + 8).unwrap(), u16le(b, at + 10).unwrap(), u32le(b, at + 20).unwrap(), u32le(b, at + 24).unwrap(), u16le(b, at + 28).unwrap() as usize, u16le(b, at + 30).unwrap() as usize, u16le(b, at + 32).unwrap() as usize);
        let (ext, local) = (u32le(b, at + 38).unwrap(), u32le(b, at + 42).unwrap() as usize);
        let Some(name) = b.get(at + 46..at + 46 + nlen) else { return bad("a damaged name") };
        let Ok(name) = std::str::from_utf8(name) else { return bad("a name that isn't text") };
        if flags & 1 != 0 { return bad("encrypted files aren't taken"); }
        if method != 0 && method != 8 { return bad("a compression this node doesn't read"); }
        if (made_by >> 8) == 3 { let kind = (ext >> 16) & 0o170000; if kind != 0 && kind != 0o100000 && kind != 0o040000 { return bad("it has links or special files"); } }
        if !name_ok(name) { return bad("a file name that climbs out, starts at the root, or has odd characters"); }
        if !lower.insert(name.to_lowercase()) { return bad("two files with the same name"); }
        if csize > MAX_BUILD || usize_ > MAX_UNPACKED || (usize_ > 1_000_000 && usize_ > csize.saturating_mul(1000)) { return bad("a file that claims to grow too much"); }
        if method == 0 && csize != usize_ { return bad("a stored file with two sizes"); }
        total += usize_;
        if total > MAX_UNPACKED { return bad("it would unpack to more than 1 GB"); }
        // The local header names the same file, and its data lies before the directory.
        if b.get(local..local + 4) != Some(&[0x50, 0x4b, 0x03, 0x04]) { return bad("a damaged file header"); }
        let (ln, lx) = (u16le(b, local + 26).unwrap_or(0) as usize, u16le(b, local + 28).unwrap_or(0) as usize);
        if b.get(local + 30..local + 30 + ln) != Some(name.as_bytes()) { return bad("a file whose two headers disagree"); }
        if (local + 30 + ln + lx) as u64 + csize > cd_off { return bad("a file that runs into the directory"); }
        names.push(name.to_string());
        at += 46 + nlen + xlen + clen;
    }
    Ok(Archive { names, unpacked: total })
}
fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 1024 && !n.starts_with('/') && !n.contains('\\') && !n.contains(':') && !n.chars().any(|c| c.is_control())
        && n.trim_end_matches('/').split('/').all(|p| !p.is_empty() && p != "." && p != "..")
}
/// A zipped simulator build: one `Name.app/` at the top, everything inside it. Returns `Name.app`.
pub fn app_dir_of(a: &Archive) -> Result<String, String> {
    let tops: std::collections::BTreeSet<&str> = a.names.iter().map(|n| n.split('/').next().unwrap_or("")).collect();
    let top = match tops.into_iter().collect::<Vec<_>>().as_slice() { [t] => t.to_string(), _ => return Err("the zip holds one .app and nothing beside it".into()) };
    if !top.ends_with(".app") || top.len() > 200 || !top.bytes().all(|b| b.is_ascii_alphanumeric() || b" ._-+".contains(&b)) { return Err("the zip holds one .app (a simulator build) and nothing beside it".into()); }
    if !a.names.iter().any(|n| n == &format!("{top}/Info.plist")) { return Err("the .app has no Info.plist".into()); }
    Ok(top)
}
/// An .apk: a ZIP with AndroidManifest.xml at its top.
pub fn apk_ok(a: &Archive) -> Result<(), String> {
    if a.names.iter().any(|n| n == "AndroidManifest.xml") { Ok(()) } else { Err("that isn't an Android app (.apk): no AndroidManifest.xml".into()) }
}
/// After unpacking: every path a real file or folder under `root`, no links, sizes as read.
fn walk_ok(root: &Path, max_files: usize, max_bytes: u64) -> Result<(), String> {
    let (mut files, mut bytes, mut stack) = (0usize, 0u64, vec![root.to_path_buf()]);
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let m = std::fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
            if m.file_type().is_symlink() { return Err("the build unpacked a link".into()); }
            if m.is_dir() { stack.push(e.path()); } else if m.is_file() { bytes += m.len(); } else { return Err("the build unpacked a special file".into()); }
            files += 1;
            if files > max_files + 64 || bytes > max_bytes { return Err("the build unpacked more than it said".into()); }
        }
    }
    Ok(())
}

/* ================================================================ running: bounded, scrubbed */

/// Runs one argument list: no shell, stdin closed, a time limit, stdout up to `max` bytes. Err: why, in a few words.
async fn exec(a: &[String], secs: u64, max: usize) -> Result<Vec<u8>, String> {
    let (prog, rest) = a.split_first().ok_or("nothing to run")?;
    let mut c = tokio::process::Command::new(prog);
    c.args(rest).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).env("LC_ALL", "C").kill_on_drop(true);
    let mut child = c.spawn().map_err(|e| format!("couldn't start {}: {e}", Path::new(prog).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default()))?;
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let work = async {
        let (mut o, mut e) = (vec![], vec![]);
        let (mut to, mut te) = ((&mut out).take(max as u64 + 1), (&mut err).take(8_000));
        let (r1, _) = tokio::join!(to.read_to_end(&mut o), te.read_to_end(&mut e));
        r1.map_err(|x| x.to_string())?;
        let st = child.wait().await.map_err(|x| x.to_string())?;
        Ok::<_, String>((st, o, e))
    };
    let (st, o, e) = tokio::time::timeout(Duration::from_secs(secs), work).await.map_err(|_| format!("it took longer than {secs} s"))??;
    if o.len() > max { return Err("it answered with more than expected".into()); }
    if !st.success() { let e = String::from_utf8_lossy(&e); return Err(e.lines().map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or("it failed").chars().take(300).collect()); }
    Ok(o)
}
/// Words that go back to the pavilion: the device's UDID or AVD name, its serial and this machine's folders taken out.
pub fn scrub(s: &str, secret: &[&str]) -> String {
    let mut t: String = s.chars().filter(|c| !c.is_control()).take(400).collect();
    for x in secret.iter().filter(|x| x.len() >= 3) { t = t.replace(x, "…"); }
    if let Ok(h) = std::env::var("HOME") { if h.len() > 3 { t = t.replace(&h, "~"); } }
    t.chars().take(300).collect()
}

/* ================================================================ one action */

pub struct Ctx { pub gate: String, pub pavilion: String, pub machine: String, pub pavilion_key: String, pub key: ed25519_dalek::SigningKey, pub out: tokio::sync::mpsc::UnboundedSender<Value> }
pub fn dir() -> PathBuf { crate::state::dir().join("sims") }
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }
static QUEUE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A socket message: `{t: "sim.action", payload, sig}`. true if it was one (then handled in the background).
pub fn incoming(v: &Value, ctx: impl FnOnce() -> Option<Ctx>) -> bool {
    if v["t"] != "sim.action" { return false; }
    let (Some(p), Some(s)) = (v["payload"].as_str().filter(|p| p.len() <= 16_000), v["sig"].as_str().filter(|s| s.len() <= 200)) else { return true };
    let Some(c) = ctx() else { return true };
    let (p, s) = (p.to_string(), s.to_string());
    tokio::spawn(async move { let _turn = QUEUE.lock().await; handle(&c, &p, &s).await; });
    true
}

async fn handle(c: &Ctx, payload: &str, sig: &str) {
    let history = crate::devices::History::at(&dir());
    let send = |id: &str, status: &str, extra: Value| { let mut m = json!({ "t": "sim.result", "id": id, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); } let _ = c.out.send(m); };
    if !verify_sig(&c.pavilion_key, payload, sig) { eprintln!("sims: refused an action with a bad signature"); history.add(json!({ "at": now_ms(), "status": "refused", "error": "bad signature" })); return; }
    let Some(env) = unb64(payload).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return };
    let id = env["id"].as_str().filter(|s| id_ok(s)).unwrap_or_default().to_string();
    let cfg = crate::state::config();
    let act = match check(&env, &c.pavilion, &c.machine, now_ms(), &ceiling(&cfg)) {
        Ok(a) => a,
        Err(why) => {
            history.add(json!({ "at": now_ms(), "act": id, "status": "refused", "error": why }));
            // Said once, for an id never seen: a replay is dropped quietly.
            if !id.is_empty() && crate::devices::Seen::at(&dir()).first_time(&id, now_ms() / 1000 + 900, now_ms() / 1000).unwrap_or(false) { send(&id, "refused", json!({ "note": why })); }
            return;
        }
    };
    // A link's name resolved here (review of 3 Dec 2026): refused if it points at this computer's network.
    if let (Op::OpenUrl(u), false) = (&act.op, ceiling(&cfg).local_urls) {
        if let Err(why) = resolves_public(u).await {
            history.add(json!({ "at": now_ms(), "act": act.id, "status": "refused", "error": why }));
            if crate::devices::Seen::at(&dir()).first_time(&act.id, act.expires_ms / 1000, now_ms() / 1000).unwrap_or(false) { send(&act.id, "refused", json!({ "note": why })); }
            return;
        }
    }
    // A member's own signature beside the action (orders.rs, MACHINES.md phase 4): needed once the key list asks for it.
    // An agent's action carries none, so a machine that requires them takes simulator actions from people only.
    // Fail closed (review of 30 Nov 2026): without its state the node can't tell whether an order is needed, so it refuses.
    let checked = crate::state::load().map_err(|e| format!("this machine couldn't read its own state to check the signature ({e})")).and_then(|st| {
        // An install's `sha256` is covered: the bytes are later compared with the hash in this same envelope, which is
        // then the hash the member signed, not one the Gate chose (review of 30 Nov 2026). `launch` too.
        let f = sim_fields(&act, &env);
        crate::orders::check(&crate::orders::Policy::now(&st), &st, "sim", &f, &env["order"], now_ms(), &mut crate::orders::seen_store())
    });
    if let Err(why) = checked {
        history.add(json!({ "at": now_ms(), "act": act.id, "status": "refused", "error": why }));
        send(&act.id, "refused", json!({ "note": why }));
        return;
    }
    // Single use: from here on this id is spent, whatever happens, even across restarts.
    match crate::devices::Seen::at(&dir()).first_time(&act.id, act.expires_ms / 1000, now_ms() / 1000) { Ok(true) => {} _ => return }
    if crate::state::paused() { send(&act.id, "refused", json!({ "note": "this machine's owner paused the node" })); return; }
    send(&act.id, "running", json!({}));
    let base = json!({ "at": now_ms(), "act": act.id, "action": act.action, "device": act.device, "by": act.by });
    let log = |extra: Value| { let mut b = base.clone(); if let (Some(o), Some(e)) = (b.as_object_mut(), extra.as_object()) { o.extend(e.clone()); } history.add(b); };
    match run(c, &act).await {
        Ok(extra) => { log(json!({ "status": "done" })); send(&act.id, "done", extra); }
        Err(why) => { log(json!({ "status": "failed", "error": why })); send(&act.id, "failed", json!({ "note": why })); }
    }
    let _ = std::fs::remove_dir_all(dir().join("work").join(&act.id));
}

/// Finds the device, does the one thing, and says what came of it.
async fn run(c: &Ctx, act: &Act) -> Result<Value, String> {
    let tools = tools();
    let work = dir().join("work").join(&act.id);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(dir(), std::fs::Permissions::from_mode(0o700)); }
    let mut names: Vec<String> = vec![];
    let target = match act.platform {
        Platform::Ios => {
            let x = tools.xcrun.clone().ok_or("this machine has no Xcode")?;
            let list = exec(&[x.to_string_lossy().to_string(), "simctl".into(), "list".into(), "devices".into(), "-j".into()], 30, 4_000_000).await?;
            let list: Value = serde_json::from_slice(&list).map_err(|_| "simctl's list didn't read")?;
            let udid = find_sim(&list, &act.device).ok_or("no simulator with that id here any more")?;
            // The name a person gave it (often theirs) is scrubbed from errors too, like the UDID.
            names = list["devices"].as_object().map(|o| o.values().flat_map(|l| l.as_array().cloned().unwrap_or_default()).filter(|d| d["udid"] == udid.as_str()).filter_map(|d| d["name"].as_str().map(String::from)).collect()).unwrap_or_default();
            Target::Ios { udid }
        }
        Platform::Android => {
            let avd = crate::hardware::avd_dirs().into_iter().map(|(n, _)| n).find(|n| avd_ok(n) && crate::hardware::avd_id(n) == act.device).ok_or("no emulator with that id here any more")?;
            let serial = match &tools.adb { Some(a) => { let a = a.to_string_lossy().to_string(); let avd2 = avd.clone(); tokio::task::spawn_blocking(move || crate::hardware::running_emulators(&a)).await.unwrap_or_default().into_iter().find(|(_, n)| *n == avd2).map(|(s, _)| s) } None => None };
            Target::Android { avd, serial }
        }
    };
    let mut secrets: Vec<String> = match &target { Target::Ios { udid } => vec![udid.clone()], Target::Android { avd, serial } => [Some(avd.clone()), serial.clone()].into_iter().flatten().collect() };
    secrets.extend(names);
    let sref: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let scrubbed = |e: String| scrub(&e, &sref);
    match &act.op {
        Op::Boot => {
            if let Target::Android { serial: Some(_), .. } = &target { return Ok(json!({ "note": "it was already running", "running": true })); }
            let a = argv(&act.op, &target, &tools, None)?;
            if let Target::Android { avd, .. } = &target {
                // The emulator keeps running after this: its own process group, nothing read from it, waited on so it never lingers as a zombie.
                let mut cmd = tokio::process::Command::new(&a[0]);
                cmd.args(&a[1..]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
                #[cfg(unix)] cmd.process_group(0);
                let mut child = cmd.spawn().map_err(|e| scrubbed(format!("couldn't start the emulator: {e}")))?;
                tokio::spawn(async move { let _ = child.wait().await; });
                // Up to 3 minutes for it to show in adb.
                let adb = tools.adb.clone().map(|p| p.to_string_lossy().to_string());
                for _ in 0..60 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    if let Some(adb) = adb.clone() { let avd = avd.clone(); if tokio::task::spawn_blocking(move || crate::hardware::running_emulators(&adb)).await.unwrap_or_default().iter().any(|(_, n)| *n == avd) { return Ok(json!({ "running": true })); } }
                }
                return Ok(json!({ "note": "started; it is still starting up", "running": true }));
            }
            match exec(&a, 120, 64_000).await {
                Ok(_) => Ok(json!({ "running": true })),
                Err(e) if e.contains("current state: Booted") => Ok(json!({ "note": "it was already running", "running": true })),
                Err(e) => Err(scrubbed(e)),
            }
        }
        Op::Shutdown => match exec(&argv(&act.op, &target, &tools, None)?, 60, 64_000).await {
            Ok(_) => Ok(json!({ "running": false })),
            Err(e) if e.contains("current state: Shutdown") => Ok(json!({ "note": "it wasn't running", "running": false })),
            Err(e) => Err(scrubbed(e)),
        },
        Op::OpenUrl(_) => { exec(&argv(&act.op, &target, &tools, None)?, 30, 64_000).await.map_err(scrubbed)?; Ok(json!({})) }
        Op::Screenshot => {
            let file = work.join("shot.png");
            let a = argv(&act.op, &target, &tools, Some(&file))?;
            let png = match &target {
                Target::Ios { .. } => { exec(&a, 60, 64_000).await.map_err(scrubbed)?; let m = std::fs::metadata(&file).map_err(|_| "no picture came")?; if m.len() as usize > MAX_SHOT { return Err("the picture is too big".into()); } std::fs::read(&file).map_err(|e| e.to_string())? }
                Target::Android { .. } => exec(&a, 60, MAX_SHOT).await.map_err(scrubbed)?,
            };
            if png.len() < 24 || png[..8] != [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a] { return Err("the picture isn't a PNG".into()); }
            let asset = gate(c, "PUT", &format!("/p/{}/node/sims/{}/shot", c.pavilion, act.id), "image/png", png).await?;
            Ok(json!({ "asset": asset["asset"] }))
        }
        Op::Install { asset: _, size, sha256: want, launch } => {
            if let Target::Android { serial: None, .. } = &target { return Err("the emulator isn't running: start it first".into()); }
            let bytes = fetch_build(c, &act.id, *size).await?;
            let got: String = sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            if bytes.len() as u64 != *size || got != *want { return Err("the build isn't the one that was asked for (size or hash differs)".into()); }
            let ar = inspect_zip(&bytes)?;
            let app = match &target {
                Target::Ios { .. } => {
                    let top = app_dir_of(&ar)?;
                    let free = crate::guard::sample().disk_free_mib;
                    if free < (ar.unpacked >> 20) + 2048 { return Err("not enough free disk here to unpack it".into()); }
                    let zip = work.join("build.zip");
                    crate::state::write_private(&zip, &bytes).map_err(|e| e.to_string())?;
                    let out = work.join("app");
                    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
                    // ditto unpacks what inspect_zip has read: no links, nothing outside `out`. Then checked again on disk.
                    exec(&["/usr/bin/ditto".into(), "-x".into(), "-k".into(), "--norsrc".into(), "--noextattr".into(), "--noacl".into(), zip.to_string_lossy().to_string(), out.to_string_lossy().to_string()], 180, 64_000).await.map_err(|e| format!("couldn't unpack it: {}", scrubbed(e)))?;
                    walk_ok(&out, ar.names.len() * 2, ar.unpacked)?;
                    let app_path = out.join(&top);
                    let id = exec(&["/usr/bin/plutil".into(), "-extract".into(), "CFBundleIdentifier".into(), "raw".into(), "-o".into(), "-".into(), app_path.join("Info.plist").to_string_lossy().to_string()], 10, 1_000).await
                        .ok().map(|b| String::from_utf8_lossy(&b).trim().to_string()).filter(|a| app_ok(a, &Platform::Ios)).ok_or("the .app has no usable bundle id")?;
                    exec(&argv(&act.op, &target, &tools, Some(&app_path))?, 300, 64_000).await.map_err(|e| scrubbed(e))?;
                    id
                }
                Target::Android { .. } => {
                    apk_ok(&ar)?;
                    let apk = work.join("build.apk");
                    crate::state::write_private(&apk, &bytes).map_err(|e| e.to_string())?;
                    let adb_s = |rest: &[&str]| { let mut a = argv(&Op::Shutdown, &target, &tools, None).unwrap_or_default(); a.truncate(3); a.extend(rest.iter().map(|s| s.to_string())); a };
                    let before = exec(&adb_s(&["shell", "pm", "list", "packages", "-3"]), 30, 1_000_000).await.unwrap_or_default();
                    exec(&argv(&act.op, &target, &tools, Some(&apk))?, 300, 64_000).await.map_err(|e| scrubbed(e))?;
                    let after = exec(&adb_s(&["shell", "pm", "list", "packages", "-3"]), 30, 1_000_000).await.unwrap_or_default();
                    let pk = |t: &[u8]| String::from_utf8_lossy(t).lines().filter_map(|l| l.trim().strip_prefix("package:").map(String::from)).collect::<std::collections::BTreeSet<_>>();
                    let new: Vec<String> = pk(&after).difference(&pk(&before)).cloned().collect();
                    match new.as_slice() { [one] if app_ok(one, &Platform::Android) => one.clone(), _ => aapt_package(&apk).await.unwrap_or_default() }
                }
            };
            if app.is_empty() { return Ok(json!({ "note": "installed; its package name couldn't be read, so it wasn't launched" })); }
            remember(&act.device, &app);
            if *launch { exec(&argv(&Op::Launch(app.clone()), &target, &tools, None)?, 60, 64_000).await.map_err(|e| format!("installed, but it didn't launch: {}", scrubbed(e)))?; }
            Ok(json!({ "app": app, "launched": launch }))
        }
        Op::Launch(app) => {
            if !installed(&act.device).iter().any(|a| a == app) { return Err("only an app installed here from the pavilion can be launched".into()); }
            exec(&argv(&act.op, &target, &tools, None)?, 60, 64_000).await.map_err(scrubbed)?;
            Ok(json!({ "app": app }))
        }
    }
}

/// The package name of an .apk, from the SDK's own aapt2 when it is here (a re-install adds no new package to compare).
async fn aapt_package(apk: &Path) -> Option<String> {
    let bt = crate::software::android_sdk_root()?.join("build-tools");
    let mut vs: Vec<PathBuf> = std::fs::read_dir(bt).ok()?.flatten().map(|e| e.path().join("aapt2")).filter(|p| p.is_file()).collect();
    vs.sort();
    let out = exec(&[vs.pop()?.to_string_lossy().to_string(), "dump".into(), "packagename".into(), apk.to_string_lossy().to_string()], 30, 1_000).await.ok()?;
    Some(String::from_utf8_lossy(&out).trim().to_string()).filter(|a| app_ok(a, &Platform::Android))
}

fn installed_path() -> PathBuf { dir().join("installed.json") }
fn installed(device: &str) -> Vec<String> {
    std::fs::read(installed_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v[device].as_array().cloned()).unwrap_or_default().iter().filter_map(|x| x.as_str().map(String::from)).collect()
}
fn remember(device: &str, app: &str) {
    let mut v = std::fs::read(installed_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
    let mut l = installed(device); l.retain(|a| a != app); l.push(app.to_string());
    if l.len() > 50 { l.drain(..l.len() - 50); }
    v[device] = json!(l);
    let _ = crate::state::write_private(&installed_path(), &serde_json::to_vec(&v).unwrap_or_default());
}

/* ================================================================ the Gate, signed with this machine's key */

fn gate_parts(c: &Ctx) -> Result<(reqwest::Client, String), String> {
    let url = reqwest::Url::parse(&c.gate).map_err(|e| e.to_string())?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok((crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(180)).build().map_err(|e| e.to_string())?, host))
}
async fn gate(c: &Ctx, method: &str, path: &str, ctype: &str, body: Vec<u8>) -> Result<Value, String> {
    let (http, host) = gate_parts(c)?;
    let mut rb = http.request(method.parse().unwrap(), format!("{}{path}", c.gate.trim_end_matches('/')));
    for (k, v) in signed_headers(&c.key, &host, method, path, &body) { rb = rb.header(k, v); }
    if !body.is_empty() { rb = rb.header("content-type", ctype).body(body); }
    let r = rb.send().await.map_err(|e| format!("the pavilion: {e}"))?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() { return Err(format!("the pavilion didn't take it: {}", v["error"].as_str().unwrap_or(status.as_str()).chars().take(200).collect::<String>())); }
    Ok(v)
}
/// The action's app build, read up to the size the signed message named and never more.
async fn fetch_build(c: &Ctx, id: &str, size: u64) -> Result<Vec<u8>, String> {
    let (http, host) = gate_parts(c)?;
    let path = format!("/p/{}/node/sims/{id}/build", c.pavilion);
    let mut rb = http.get(format!("{}{path}", c.gate.trim_end_matches('/')));
    for (k, v) in signed_headers(&c.key, &host, "GET", &path, b"") { rb = rb.header(k, v); }
    let mut r = rb.send().await.map_err(|e| format!("the pavilion: {e}"))?;
    if !r.status().is_success() { return Err(format!("the pavilion didn't give the build ({})", r.status())); }
    let mut out = Vec::with_capacity(size.min(MAX_BUILD) as usize);
    while let Some(chunk) = r.chunk().await.map_err(|e| format!("reading the build: {e}"))? {
        if out.len() as u64 + chunk.len() as u64 > size.min(MAX_BUILD) { return Err("the build is bigger than it should be".into()); }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/* ================================================================ watching an emulator live (APP-BUILDS.md §7) */
//
// The same stills as a sandbox's screen (screen.rs, `still.lease` → `still.frame`, JPEG under 160 kB, one per 2 s at
// most), from a running Android emulator of this machine. The lease names the emulator by its hashed id (`avd_…`) and
// carries the pavilion's signature over what it allows (`watch`), so a lease the cloud made up without the pavilion's
// key is refused, like a simulator action:
//   watch = {payload, sig}; payload = base64url of {v: 1, pavilion, machine, device, lease, expiresAt},
//   sig = Ed25519 by the pavilion's key over `pavilion-emulator-watch-v1\n<payload>` (its own prefix).
// The Gate gives a lease only to a person who sees the build installed on that emulator. Here: the machine's simulator
// ceiling is on and takes screenshots, the node isn't paused, and a key list that wants members' signatures on
// simulator actions isn't bypassed: such a machine says no (watching isn't member-signed yet).

/// The frame size and pixel layout of `adb exec-out screencap` (raw, no PNG): a 12-byte header (width, height, format,
/// little-endian), 16 bytes on Android 9 and later (a colour space after them), then the pixels.
pub fn raw_screencap(b: &[u8]) -> Result<crate::screen::Picture, String> {
    let r = |i: usize| b.get(i..i + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let (w, h, f) = (r(0).ok_or("no header")?, r(4).ok_or("no header")?, r(8).ok_or("no header")?);
    if w == 0 || h == 0 || w > 4096 || h > 4096 { return Err(format!("an unusual screen size {w}×{h}")); }
    let bpp: usize = match f { 1 | 2 | 5 => 4, 3 => 3, 4 => 2, _ => return Err(format!("pixel format {f} isn't one this node reads")) };
    let n = w as usize * h as usize * bpp;
    let off = if b.len() == 16 + n { 16 } else if b.len() == 12 + n { 12 } else { return Err("the screen's bytes don't match its size".into()) };
    let px = &b[off..];
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    match f {
        1 | 2 => for c in px.chunks_exact(4) { rgb.extend_from_slice(&c[..3]); },
        5 => for c in px.chunks_exact(4) { rgb.extend_from_slice(&[c[2], c[1], c[0]]); },
        3 => rgb.extend_from_slice(px),
        _ => for c in px.chunks_exact(2) {
            let v = u16::from_le_bytes([c[0], c[1]]);
            let (r5, g6, b5) = ((v >> 11) & 0x1f, (v >> 5) & 0x3f, v & 0x1f);
            rgb.extend_from_slice(&[((r5 << 3) | (r5 >> 2)) as u8, ((g6 << 2) | (g6 >> 4)) as u8, ((b5 << 3) | (b5 >> 2)) as u8]);
        },
    }
    Ok(crate::screen::Picture { w, h, rgb })
}

/// What a lease for an emulator allows, checked against this machine and the lease itself: the device's id.
pub fn check_watch(v: &Value, pavilion_key: &str, pavilion: &str, machine: &str, now_ms: u64) -> Result<String, String> {
    let (Some(p), Some(s)) = (v["watch"]["payload"].as_str().filter(|p| p.len() <= 2000), v["watch"]["sig"].as_str().filter(|s| s.len() <= 200)) else { return Err("the request isn't signed by the pavilion".into()) };
    let ok = (|| {
        use ed25519_dalek::{Verifier, VerifyingKey};
        let pk = <[u8; 32]>::try_from(unb64(pavilion_key).ok()?.as_slice()).ok()?;
        let sig = ed25519_dalek::Signature::from_slice(&unb64(s).ok()?).ok()?;
        VerifyingKey::from_bytes(&pk).ok()?.verify(format!("pavilion-emulator-watch-v1\n{p}").as_bytes(), &sig).ok()
    })().is_some();
    if !ok { return Err("the request's signature isn't the pavilion's".into()); }
    let e: Value = unb64(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or("the request didn't read")?;
    if e["v"] != 1 || e["pavilion"] != pavilion || e["machine"] != machine { return Err("the request is for another machine".into()); }
    if e["lease"] != v["lease"] || e["device"] != v["device"] { return Err("the request's signature covers another lease".into()); }
    if now_ms > e["expiresAt"].as_u64().unwrap_or(0) || e["expiresAt"].as_u64().unwrap_or(0) > now_ms + MAX_LIFE_MS { return Err("the request expired".into()); }
    let d = e["device"].as_str().unwrap_or_default();
    if !d.starts_with("avd_") || device_ok(d).is_none() { return Err("only an Android emulator can be watched this way".into()); }
    Ok(d.to_string())
}

/// When each emulator last sent a still, and which are being captured now (one at a time, one per 2 s at most).
static WATCHED: std::sync::Mutex<Option<(std::collections::HashMap<String, std::time::Instant>, Vec<String>)>> = std::sync::Mutex::new(None);

/// The answer to a `still.lease` naming an emulator (`device`): a `still.frame`, a `still.none` with why, or nothing
/// when asked again sooner than every 2 s. Never the host's own screen: only the emulator's, through adb.
pub async fn emulator_still(v: &Value) -> Option<Value> {
    // A signature made for a sealed stream (`str_`) can't be turned into pictures the Gate reads.
    let lease = v["lease"].as_str().filter(|s| (1..=40).contains(&s.len()) && !s.starts_with("str_"))?.to_string();
    let agent = v["agent"].as_str().filter(|s| (1..=80).contains(&s.len()))?.to_string();
    let none = |why: &str| json!({ "t": "still.none", "lease": lease, "agent": agent, "why": why });
    let st = match crate::state::load() { Ok(s) => s, Err(_) => return Some(none("this machine couldn't read its own state")) };
    let device = match check_watch(v, &st.pavilion_key, &st.pavilion, &st.machine, now_ms()) { Ok(d) => d, Err(why) => return Some(none(&why)) };
    let c = ceiling(&crate::state::config());
    if !c.on || !c.actions.iter().any(|a| a == "screenshot") { return Some(none("this machine's owner switched off screenshots of its simulators and emulators")); }
    if crate::state::paused() { return Some(none("this machine's owner paused the node")); }
    if crate::viewer::signed_only() { return Some(none(crate::viewer::NOT_SEALED)); }
    if crate::orders::Policy::now(&st).required("sim") { return Some(none("this machine takes simulator actions only when a member signed them, and watching isn't signed yet")); }
    let side = |k: &str, d: u32| v[k].as_u64().map_or(d, |x| x.clamp(16, crate::screen::MAX_SIDE as u64) as u32);
    let (mw, mh) = (side("max_w", 640), side("max_h", 400));
    let go = {
        let mut g = WATCHED.lock().unwrap_or_else(|p| p.into_inner());
        let (sent, busy) = g.get_or_insert_with(Default::default);
        if busy.contains(&device) || sent.get(&device).is_some_and(|t| t.elapsed() < Duration::from_millis(2000)) { false } else {
            busy.push(device.clone());
            sent.retain(|_, t| t.elapsed() < Duration::from_secs(600));
            sent.insert(device.clone(), std::time::Instant::now());
            true
        }
    };
    if !go { return None; }
    let r = emulator_capture(&device, mw, mh).await;
    if let Some((_, busy)) = WATCHED.lock().unwrap_or_else(|p| p.into_inner()).as_mut() { busy.retain(|d| d != &device); }
    Some(match r {
        Ok(jpg) => {
            let (w, h) = crate::screen::jpeg_size(&jpg).unwrap_or((0, 0));
            json!({ "t": "still.frame", "lease": lease, "agent": agent, "at": now_ms(), "mime": "image/jpeg", "w": w, "h": h, "b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &jpg) })
        }
        Err(why) => none(&why),
    })
}

/// An emulator's stream (docs/APP-BUILDS.md §7), allowed as a still's lease is: the pavilion's signature over this stream
/// and device, and the machine's simulator switch, read again before each picture.
pub fn stream_device(v: &Value) -> Result<String, String> {
    let st = crate::state::load().map_err(|_| "this machine couldn't read its own state")?;
    let ask = json!({ "lease": v["stream"], "device": v["source"]["device"], "watch": v["source"]["watch"] });
    let device = check_watch(&ask, &st.pavilion_key, &st.pavilion, &st.machine, now_ms())?;
    watchable().map(|()| device)
}
fn watchable() -> Result<(), String> {
    if crate::state::paused() { return Err("this machine's owner paused the node".into()); }
    let c = ceiling(&crate::state::config());
    if c.on && c.actions.iter().any(|a| a == "screenshot") { Ok(()) } else { Err("this machine's owner switched off screenshots of its simulators and emulators".into()) }
}
/// One picture for that stream, shrunk to fit 720 × 1280.
pub async fn stream_picture(device: &str) -> Result<crate::screen::Picture, String> {
    watchable()?;
    emulator_picture(device, 720, 1280).await
}

/// adb's raw screen of the emulator → fit → JPEG under 160 kB.
async fn emulator_capture(device: &str, mw: u32, mh: u32) -> Result<Vec<u8>, String> {
    let p = emulator_picture(device, mw, mh).await?;
    tokio::task::spawn_blocking(move || {
        for q in [80, 65, 50, 35, 20] { let j = crate::screen::jpeg(&p, q); if j.len() <= crate::screen::MAX_BYTES { return Ok(j); } }
        Err("even at the lowest quality the picture is over 160 kB".to_string())
    }).await.map_err(|e| e.to_string())?
}
/// adb's raw screen of the emulator, shrunk to fit. Its AVD name and serial never leave in an error.
async fn emulator_picture(device: &str, mw: u32, mh: u32) -> Result<crate::screen::Picture, String> {
    let adb = crate::hardware::adb().ok_or("adb isn't here (Android SDK › platform-tools)")?.to_string_lossy().to_string();
    let avd = crate::hardware::avd_dirs().into_iter().map(|(n, _)| n).find(|n| avd_ok(n) && crate::hardware::avd_id(n) == device).ok_or("no emulator with that id here any more")?;
    let (a2, avd2) = (adb.clone(), avd.clone());
    let serial = tokio::task::spawn_blocking(move || crate::hardware::running_emulators(&a2)).await.unwrap_or_default().into_iter().find(|(_, n)| *n == avd2).map(|(s, _)| s)
        .filter(|s| crate::hardware::emulator_serial_ok(s)).ok_or("the emulator isn't running now")?;
    let raw = exec(&[adb, "-s".into(), serial.clone(), "exec-out".into(), "screencap".into()], 20, 4096 * 4096 * 4 + 16).await
        .map_err(|e| format!("the emulator's screen couldn't be read: {}", scrub(&e, &[&avd, &serial])))?;
    tokio::task::spawn_blocking(move || raw_screencap(&raw).map(|p| crate::screen::fit(&p, mw, mh))).await.map_err(|e| e.to_string())?
}

/// The context for one message, from what this node keeps.
pub fn ctx_from_state(out: &tokio::sync::mpsc::UnboundedSender<Value>) -> Option<Ctx> {
    let st = crate::state::load().ok()?;
    Some(Ctx { gate: st.gate, pavilion: st.pavilion, machine: st.machine, pavilion_key: st.pavilion_key, key: crate::state::key().ok()?, out: out.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::b64;
    use ed25519_dalek::{Signer, SigningKey};

    fn env(action: &str, args: Value) -> Value {
        json!({ "v": 1, "pavilion": "pav", "machine": "mch_a", "id": "sac_0123456789abcdef0123", "action": action, "device": "sim_0123456789ab", "args": args, "by": "Ana", "issuedAt": 1_000, "expiresAt": 100_000 })
    }
    fn all() -> Ceiling { ceiling(&json!({ "simulators": "on", "simulator_actions": ACTIONS })) }

    #[tokio::test]
    async fn a_streams_signature_is_never_a_stills_lease() {
        assert!(emulator_still(&json!({ "lease": "str_0123456789abcdef0123", "agent": "emu:x" })).await.is_none());
    }

    #[test]
    fn the_ceiling_is_off_until_the_owner_switches_it_on_and_strict_about_mistakes() {
        // Never switched on here (M7): off, saying the one command that switches them on.
        let never = ceiling(&json!({}));
        assert!(!never.on && never.problem.as_deref() == Some(OFF_UNTIL_ON));
        assert!(check(&env("boot", json!({})), "pav", "mch_a", 5_000, &never).unwrap_err().contains("pavilion-node sims on"));
        assert_eq!(report(&json!({})), json!({ "v": 1, "on": false, "actions": [], "live": true }));
        let on = json!({ "simulators": "on" });
        // Install and launch run an app on this Mac as its user: off until the owner lists them here.
        assert_eq!(ceiling(&on), Ceiling { on: true, actions: vec!["boot".into(), "shutdown".into(), "screenshot".into(), "open_url".into()], problem: None, local_urls: false });
        assert!(check(&env("install", json!({ "asset": "ast_0123456789abcdef01234567", "size": 10, "sha256": "a".repeat(64) })), "pav", "mch_a", 5_000, &ceiling(&on)).unwrap_err().contains("switched off"));
        assert!(check(&env("launch", json!({ "app": "com.example.app" })), "pav", "mch_a", 5_000, &ceiling(&on)).unwrap_err().contains("switched off"));
        assert_eq!(all().actions.len(), 6);
        assert_eq!(report(&on), json!({ "v": 1, "on": true, "actions": DEFAULT_ACTIONS, "live": true }));
        assert!(!ceiling(&json!({ "simulators": "off" })).on);
        assert!(!ceiling(&json!({ "simulators": "yes" })).on && ceiling(&json!({ "simulators": "yes" })).problem.is_some());
        assert_eq!(ceiling(&json!({ "simulators": "on", "simulator_actions": ["screenshot", "boot"] })).actions, vec!["screenshot", "boot"]);
        assert!(!ceiling(&json!({ "simulators": "on", "simulator_actions": ["screenshot", "rm"] })).on);
        assert_eq!(report(&json!({ "simulators": "on", "simulator_actions": [] })), json!({ "v": 1, "on": false, "actions": [], "live": true }));
        assert!(ceiling(&json!({ "simulators": "on", "simulator_urls": "local" })).local_urls);
        assert!(!ceiling(&json!({ "simulators": "on", "simulator_urls": "lan" })).on);
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_this_computer_is_refused() {
        // `localhost` resolves to loopback here (no network needed): refused as a resolved name too.
        assert!(resolves_public("https://localhost/").await.unwrap_err().contains("own network"));
        assert!(resolves_public("https://127.0.0.1/").await.unwrap_err().contains("own network"));
        assert!(resolves_public("https://[64:ff9b::a00:202]/").await.is_err());
        assert!(resolves_public("https://93.184.216.34/").await.is_ok(), "a public address needs no lookup");
        assert!(resolves_public("https://no-such-name.invalid/").await.unwrap_err().contains("wasn't found"));
    }

    #[test]
    fn a_link_to_this_computer_or_its_network_needs_the_owner() {
        for u in ["https://localhost/", "https://localhost:8443/x", "https://app.localhost/", "https://127.0.0.1/", "https://127.1/", "https://2130706433/",
                  "https://0x7f000001/", "https://10.0.2.2:3000/", "https://192.168.1.20/", "https://172.16.0.1/", "https://169.254.169.254/latest/meta-data",
                  "https://100.100.1.1/", "https://0.0.0.0/", "https://[::1]/", "https://[fe80::1]/", "https://[fd00::5]:8080/", "https://[::ffff:192.168.0.1]/",
                  "https://router/", "https://nas.local/", "https://printer.lan/", "https://db.internal/", "https://LOCALHOST./"] {
            assert!(url_is_local(u), "{u}");
            assert!(check(&env("open_url", json!({ "url": u })), "pav", "mch_a", 5_000, &all()).unwrap_err().contains("own network"), "{u}");
        }
        for u in ["https://example.com/", "https://8.8.8.8/", "https://[2606:4700::1111]/", "https://cloudpavilion.net:443/a?b=c", "https://a.b.example.org/x#y"] {
            assert!(!url_is_local(u), "{u}");
            assert!(check(&env("open_url", json!({ "url": u })), "pav", "mch_a", 5_000, &all()).is_ok(), "{u}");
        }
        // NAT64 prefixes reach IPv4, private addresses too.
        for u in ["https://[64:ff9b::a00:202]/", "https://[64:ff9b::7f00:1]/", "https://[64:ff9b:1::1]/"] { assert!(url_is_local(u), "{u}"); }
        assert!(!url_is_local("https://[64:ff9c::1]/"));
        // A name's answers: any local one makes it local (10.0.2.2.nip.io, 127.0.0.1.sslip.io and the like).
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(answers_local(&[ip("93.184.216.34"), ip("10.0.2.2")]));
        assert!(answers_local(&[ip("127.0.0.1")]) && answers_local(&[ip("::ffff:192.168.1.1")]) && answers_local(&[ip("64:ff9b::a00:1")]));
        assert!(!answers_local(&[ip("93.184.216.34"), ip("2606:2800:220:1::1")]));
        // The owner allowed it here: a local link opens.
        let local = ceiling(&json!({ "simulators": "on", "simulator_urls": "local" }));
        assert!(check(&env("open_url", json!({ "url": "https://localhost:3000/" })), "pav", "mch_a", 5_000, &local).is_ok());
    }

    #[test]
    fn a_message_is_checked_before_anything_runs() {
        let ok = check(&env("open_url", json!({ "url": "https://example.com/a?b=1&c=2" })), "pav", "mch_a", 5_000, &all()).unwrap();
        assert_eq!(ok.op, Op::OpenUrl("https://example.com/a?b=1&c=2".into()));
        assert_eq!(ok.platform, Platform::Ios);
        let no = |e: Value, now: u64| check(&e, "pav", "mch_a", now, &all()).unwrap_err();
        assert!(no(env("boot", json!({})), 200_000).contains("expired"));
        assert!(no(env("rm", json!({})), 5_000).contains("doesn't know"));
        assert!(no(env("boot", json!({ "udid": "X" })), 5_000).contains("takes no udid"));
        assert!(no(env("open_url", json!({ "url": "http://example.com" })), 5_000).contains("https"));
        assert!(no(env("open_url", json!({ "url": "https://x.com/'; reboot; '" })), 5_000).contains("https"));
        assert!(no(env("open_url", json!({ "url": "https://user:pw@x.com/" })), 5_000).contains("https"));
        assert!(no(env("launch", json!({ "app": "com.x; rm -rf /" })), 5_000).contains("bundle id"));
        assert!(no(env("install", json!({ "asset": "ast_0123456789abcdef01234567", "size": 60 << 20, "sha256": "0".repeat(64) })), 5_000).contains("50 MB"));
        let mut e = env("boot", json!({})); e["machine"] = json!("mch_b");
        assert!(no(e, 5_000).contains("another machine"));
        let mut e = env("boot", json!({})); e["expiresAt"] = json!(10_000_000);
        assert!(no(e, 5_000).contains("longer"));
        let mut e = env("boot", json!({})); e["device"] = json!("../../etc");
        assert!(no(e, 5_000).contains("sim_"));
        assert!(check(&env("install", json!({ "asset": "ast_0123456789abcdef01234567", "size": 10, "sha256": "a".repeat(64) })), "pav", "mch_a", 5_000, &ceiling(&json!({ "simulators": "on", "simulator_actions": ["screenshot"] }))).unwrap_err().contains("switched off"));
        assert!(check(&env("boot", json!({})), "pav", "mch_a", 5_000, &ceiling(&json!({ "simulators": "off" }))).unwrap_err().contains("switched off"));
    }

    #[test]
    fn a_signed_install_covers_the_build_not_only_its_file_id() {
        // A member signs an install of the build they uploaded (its hash); the Gate swaps the file's bytes and puts the
        // new hash in its own envelope: the order no longer matches, refused even where nothing requires one.
        use crate::orders::{self, tests::{member, order, st}};
        let o = member(1);
        let mut s = st(&o); s.machine = "mch_a".into(); s.pavilion = "acme".into();
        let args = json!({ "asset": "ast_0123456789abcdef01234567", "size": 10, "sha256": "a".repeat(64), "launch": true });
        let e = env("install", args.clone());
        let act = check(&e, "pav", "mch_a", 5_000, &all()).unwrap();
        let f = sim_fields(&act, &e);
        assert_eq!(f.iter().find(|(k, _)| *k == "sha256").unwrap().1, "a".repeat(64));
        assert_eq!(f.iter().find(|(k, _)| *k == "launch").unwrap().1, "true");
        let signed = order(&o, "mch_a", "sim", &f, 1_800_000_000_000, "nonce-nonce-nonce-1");
        let p = orders::Policy::default();
        let mut seen = |_: &str, _: u64| true;
        assert!(orders::check(&p, &s, "sim", &f, &signed, 1_800_000_000_000, &mut seen).is_ok());
        let mut swapped = e.clone(); swapped["args"]["sha256"] = json!("b".repeat(64));
        let act2 = check(&swapped, "pav", "mch_a", 5_000, &all()).unwrap();
        assert!(orders::check(&p, &s, "sim", &sim_fields(&act2, &swapped), &signed, 1_800_000_000_000, &mut seen).unwrap_err().contains("changed after it was signed"));
        // Launch-after flipped by the Gate: changed too.
        let mut relaunch = e.clone(); relaunch["args"]["launch"] = json!(false);
        let act3 = check(&relaunch, "pav", "mch_a", 5_000, &all()).unwrap();
        assert!(orders::check(&p, &s, "sim", &sim_fields(&act3, &relaunch), &signed, 1_800_000_000_000, &mut seen).is_err());
        // And the hash the bytes are compared with in `run` is the one that was signed.
        assert!(matches!(act.op, Op::Install { ref sha256, .. } if *sha256 == "a".repeat(64)));
    }

    #[test]
    fn the_signature_has_its_own_prefix() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let pk = b64(k.verifying_key().as_bytes());
        let payload = b64(serde_json::to_vec(&env("boot", json!({}))).unwrap().as_slice());
        let sig = b64(&k.sign(format!("pavilion-sim-action-v1\n{payload}").as_bytes()).to_bytes());
        assert!(verify_sig(&pk, &payload, &sig));
        let job_sig = b64(&k.sign(format!("pavilion-job-v1\n{payload}").as_bytes()).to_bytes());
        assert!(!verify_sig(&pk, &payload, &job_sig));
        assert!(!verify_sig(&pk, &(payload.clone() + "A"), &sig));
    }

    #[test]
    fn fixed_argument_lists_never_a_shell_here() {
        let t = Tools { xcrun: Some("/usr/bin/xcrun".into()), adb: Some("/sdk/platform-tools/adb".into()), emulator: Some("/sdk/emulator/emulator".into()) };
        let ios = Target::Ios { udid: "5A0C1E2D-0000-4000-8000-123456789ABC".into() };
        assert_eq!(argv(&Op::Boot, &ios, &t, None).unwrap(), ["/usr/bin/xcrun", "simctl", "boot", "5A0C1E2D-0000-4000-8000-123456789ABC"]);
        assert_eq!(argv(&Op::Screenshot, &ios, &t, Some(Path::new("/n/shot.png"))).unwrap()[2..5], ["io", "5A0C1E2D-0000-4000-8000-123456789ABC", "screenshot"]);
        assert_eq!(argv(&Op::OpenUrl("https://a.b/?x=1&y=2".into()), &ios, &t, None).unwrap()[2..], ["openurl", "5A0C1E2D-0000-4000-8000-123456789ABC", "https://a.b/?x=1&y=2"]);
        let off = Target::Android { avd: "Pixel_8".into(), serial: None };
        assert_eq!(argv(&Op::Boot, &off, &t, None).unwrap(), ["/sdk/emulator/emulator", "-avd", "Pixel_8"]);
        assert!(argv(&Op::Screenshot, &off, &t, None).unwrap_err().contains("start it first"));
        let on = Target::Android { avd: "Pixel_8".into(), serial: Some("emulator-5554".into()) };
        assert_eq!(argv(&Op::OpenUrl("https://a.b/?x=1&y=2".into()), &on, &t, None).unwrap().last().unwrap(), "'https://a.b/?x=1&y=2'");
        assert_eq!(argv(&Op::Launch("com.example.app".into()), &on, &t, None).unwrap()[3..6], ["shell", "monkey", "-p"]);
        assert_eq!(argv(&Op::Shutdown, &on, &t, None).unwrap(), ["/sdk/platform-tools/adb", "-s", "emulator-5554", "emu", "kill"]);
        assert!(argv(&Op::Boot, &Target::Android { avd: "-wipe-data".into(), serial: None }, &t, None).is_err());
        assert!(argv(&Op::Shutdown, &Target::Android { avd: "x".into(), serial: Some("1.2.3.4:5555".into()) }, &t, None).is_err());
        assert!(argv(&Op::Boot, &Target::Ios { udid: "--set".into() }, &t, None).is_err());
        assert_eq!(scrub("Invalid device: 5A0C1E2D-0000 in /Users/x", &["5A0C1E2D-0000"]), "Invalid device: … in /Users/x");
    }

    /// A ZIP written by hand: (name, data, unix mode).
    fn zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let (mut out, mut cd) = (vec![], vec![]);
        for (name, data, mode) in entries {
            let off = out.len() as u32;
            out.extend([0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend((data.len() as u32).to_le_bytes()); out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes()); out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes()); out.extend(*data);
            cd.extend([0x50, 0x4b, 0x01, 0x02, 20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend((data.len() as u32).to_le_bytes()); cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes()); cd.extend([0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend((mode << 16).to_le_bytes()); cd.extend(off.to_le_bytes()); cd.extend(name.as_bytes());
        }
        let (cd_off, n) = (out.len() as u32, entries.len() as u16);
        out.extend(&cd);
        out.extend([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]); out.extend(n.to_le_bytes()); out.extend(n.to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes()); out.extend(cd_off.to_le_bytes()); out.extend([0, 0]);
        out
    }

    #[test]
    fn app_builds_are_read_before_anything_unpacks_them() {
        let good = zip(&[("Demo.app/", b"", 0o040755), ("Demo.app/Info.plist", b"<plist/>", 0o100644), ("Demo.app/Demo", b"\xcf\xfa\xed\xfe", 0o100755)]);
        let a = inspect_zip(&good).unwrap();
        assert_eq!(app_dir_of(&a).unwrap(), "Demo.app");
        assert!(apk_ok(&a).is_err());
        let no = |b: Vec<u8>| inspect_zip(&b).unwrap_err();
        assert!(no(zip(&[("Demo.app/../../.ssh/authorized_keys", b"x", 0o100644)])).contains("climbs"));
        assert!(no(zip(&[("/etc/passwd", b"x", 0o100644)])).contains("climbs"));
        assert!(no(zip(&[("Demo.app\\..\\x", b"x", 0o100644)])).contains("climbs"));
        assert!(no(zip(&[("Demo.app/link", b"/Users", 0o120777)])).contains("links"));
        assert!(no(zip(&[("Demo.app/a", b"x", 0o100644), ("Demo.app/A", b"y", 0o100644)])).contains("same name"));
        assert!(no(b"not a zip at all, just text".to_vec()).contains("ZIP"));
        let mut cut = good.clone(); cut.truncate(cut.len() - 30);
        assert!(inspect_zip(&cut).is_err());
        assert!(app_dir_of(&inspect_zip(&zip(&[("Demo.app/Info.plist", b"x", 0o100644), ("other.txt", b"x", 0o100644)])).unwrap()).is_err());
        assert!(app_dir_of(&inspect_zip(&zip(&[("Demo/Info.plist", b"x", 0o100644)])).unwrap()).is_err());
        assert!(apk_ok(&inspect_zip(&zip(&[("AndroidManifest.xml", b"\x03\x00", 0o100644), ("classes.dex", b"dex", 0o100644)])).unwrap()).is_ok());
        // Two headers that disagree about a name: refused (what one unpacker reads must be what was checked).
        let mut liar = zip(&[("Demo.app/Info.plist", b"x", 0o100644)]);
        liar[30] = b'X';
        assert!(inspect_zip(&liar).unwrap_err().contains("disagree"));
        // A directory whose last entry says it is longer than the file: refused, where it used to stop the task (7 Dec 2026).
        for cut_at in 0..46usize {
            let mut b = zip(&[("Demo.app/Info.plist", b"x", 0o100644)]);
            let end = b.len() - 22;
            let cd = u32::from_le_bytes(b[end + 16..end + 20].try_into().unwrap()) as usize;
            b[end + 8..end + 12].copy_from_slice(&[2, 0, 2, 0]);
            // The second entry would start `cut_at` bytes before the end of the file, over a signature put there.
            let want = b.len() + 4 - cut_at.min(4) - (cd + 46 + "Demo.app/Info.plist".len());
            b[cd + 30..cd + 32].copy_from_slice(&(want as u16).to_le_bytes());
            b[end + 20..end + 22].copy_from_slice(&(cut_at as u16).to_le_bytes());
            b.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02][..]);
            b.extend(vec![0u8; cut_at]);
            assert!(inspect_zip(&b).is_err(), "{cut_at}");
        }
    }

    #[test]
    fn simulators_are_found_by_their_hashed_id_only() {
        let u = "5A0C1E2D-0000-4000-8000-123456789ABC";
        let list = json!({ "devices": { "com.apple.CoreSimulator.SimRuntime.iOS-26-1": [ { "udid": "11111111-0000-4000-8000-000000000000" }, { "udid": u } ] } });
        assert_eq!(find_sim(&list, &crate::hardware::sim_id(u)).as_deref(), Some(u));
        assert_eq!(find_sim(&list, "sim_000000000000"), None);
        assert!(url_ok("https://example.com") && !url_ok("https://") && !url_ok("https://a b") && !url_ok("javascript:alert(1)") && !url_ok("https://a.com/\"x"));
        assert!(app_ok("com.example.My-App", &Platform::Ios) && !app_ok("com.example.My-App", &Platform::Android) && app_ok("com.example.my_app", &Platform::Android) && !app_ok("example", &Platform::Ios));
    }

    #[test]
    fn an_emulators_raw_screen_reads_in_each_format() {
        let head = |w: u32, h: u32, f: u32, cs: bool| { let mut b = [w, h, f].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>(); if cs { b.extend_from_slice(&1u32.to_le_bytes()); } b };
        // 2×1, RGBA (Android 9+ header with a colour space): red, green.
        let mut b = head(2, 1, 1, true); b.extend_from_slice(&[255, 0, 0, 255, 0, 255, 0, 255]);
        let p = raw_screencap(&b).unwrap();
        assert_eq!((p.w, p.h, p.rgb.clone()), (2, 1, vec![255, 0, 0, 0, 255, 0]));
        // BGRA, older 12-byte header.
        let mut b = head(1, 1, 5, false); b.extend_from_slice(&[10, 20, 30, 255]);
        assert_eq!(raw_screencap(&b).unwrap().rgb, vec![30, 20, 10]);
        // RGB565: pure red, pure blue.
        let mut b = head(2, 1, 4, false); b.extend_from_slice(&0xf800u16.to_le_bytes()); b.extend_from_slice(&0x001fu16.to_le_bytes());
        assert_eq!(raw_screencap(&b).unwrap().rgb, vec![255, 0, 0, 0, 0, 255]);
        // Bad sizes, formats and short files are refused, never a panic.
        assert!(raw_screencap(&head(5000, 1, 1, false)).is_err());
        assert!(raw_screencap(&head(2, 2, 9, false)).is_err());
        assert!(raw_screencap(&head(2, 2, 1, false)).unwrap_err().contains("don't match"));
        assert!(raw_screencap(&[1, 2]).is_err());
        // A full phone screen becomes a still under the Gate's limit.
        let (w, h) = (1080u32, 2400u32);
        let mut b = head(w, h, 1, true);
        for i in 0..w * h { let (x, y) = (i % w, i / w); b.extend_from_slice(&[(x & 0xff) as u8, (y & 0xff) as u8, ((x ^ y) & 0xff) as u8, 255]); }
        let p = crate::screen::fit(&raw_screencap(&b).unwrap(), 640, 400);
        assert!(crate::screen::jpeg(&p, 50).len() <= crate::screen::MAX_BYTES);
    }

    #[test]
    fn watching_an_emulator_needs_the_pavilions_signature_over_that_lease() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let pk = b64(k.verifying_key().as_bytes());
        let dev = crate::hardware::avd_id("Pixel_9");
        let lease = |payload: &Value, prefix: &str| {
            let p = b64(serde_json::to_vec(payload).unwrap().as_slice());
            let sig = b64(&k.sign(format!("{prefix}\n{p}").as_bytes()).to_bytes());
            json!({ "t": "still.lease", "lease": "lse_0123456789abcdef", "agent": format!("emu:{dev}"), "device": dev, "watch": { "payload": p, "sig": sig } })
        };
        let good = json!({ "v": 1, "pavilion": "pav", "machine": "mch_a", "device": dev, "lease": "lse_0123456789abcdef", "expiresAt": 60_000 });
        assert_eq!(check_watch(&lease(&good, "pavilion-emulator-watch-v1"), &pk, "pav", "mch_a", 1_000).unwrap(), dev);
        assert!(check_watch(&lease(&good, "pavilion-sim-action-v1"), &pk, "pav", "mch_a", 1_000).unwrap_err().contains("isn't the pavilion's"), "its own prefix");
        assert!(check_watch(&lease(&good, "pavilion-emulator-watch-v1"), &pk, "pav", "mch_b", 1_000).unwrap_err().contains("another machine"));
        assert!(check_watch(&lease(&good, "pavilion-emulator-watch-v1"), &pk, "pav", "mch_a", 61_000).unwrap_err().contains("expired"));
        let mut other = lease(&good, "pavilion-emulator-watch-v1"); other["device"] = json!(crate::hardware::avd_id("Other"));
        assert!(check_watch(&other, &pk, "pav", "mch_a", 1_000).unwrap_err().contains("another lease"));
        let mut other = lease(&good, "pavilion-emulator-watch-v1"); other["lease"] = json!("lse_ffffffffffffffff");
        assert!(check_watch(&other, &pk, "pav", "mch_a", 1_000).unwrap_err().contains("another lease"));
        let mut sim = good.clone(); sim["device"] = json!("sim_0123456789abcdef01234567"); let mut l = lease(&sim, "pavilion-emulator-watch-v1"); l["device"] = sim["device"].clone();
        assert!(check_watch(&l, &pk, "pav", "mch_a", 1_000).unwrap_err().contains("Android emulator"));
        let mut unsigned = lease(&good, "pavilion-emulator-watch-v1"); unsigned.as_object_mut().unwrap().remove("watch");
        assert!(check_watch(&unsigned, &pk, "pav", "mch_a", 1_000).unwrap_err().contains("isn't signed"));
    }
}
