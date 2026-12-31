//! What this machine has (docs/MACHINES.md §4). A claim, used to pick machines, never to trust them.
//! No serial numbers, MAC addresses or user names. `pavilion-node inventory` prints exactly what would be sent.
use serde_json::{json, Value};
use std::time::Duration;

/// One of the system's own programs, 20 s at most: a driver's tool that hangs (nvidia-smi after a driver update does)
/// costs one line of the inventory, not the whole of it (audit of 21 Dec 2026).
fn run(cmd: &str, args: &[&str]) -> Option<String> { crate::probe::run(cmd, args, 20, 8 << 20) }

fn first_line(s: Option<String>) -> Option<String> { s.map(|s| s.lines().next().unwrap_or("").trim().to_string()) }

#[cfg(target_os = "macos")]
fn sysctl_str(name: &str) -> Option<String> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut len = 0usize;
    unsafe { libc::sysctlbyname(c.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) };
    if len == 0 { return None; }
    let mut buf = vec![0u8; len];
    unsafe { libc::sysctlbyname(c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, &mut len, std::ptr::null_mut(), 0) };
    Some(String::from_utf8_lossy(&buf[..len.saturating_sub(1)]).to_string())
}

fn os() -> Value {
    #[cfg(target_os = "macos")]
    {
        return json!({ "family": "macos", "name": "macOS", "version": run("sw_vers", &["-productVersion"]), "build": run("sw_vers", &["-buildVersion"]),
            "kernel": run("uname", &["-r"]), "arch": std::env::consts::ARCH });
    }
    #[cfg(target_os = "linux")]
    {
        let rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let get = |k: &str| rel.lines().find(|l| l.starts_with(&format!("{k}="))).map(|l| l[k.len() + 1..].trim_matches('"').to_string());
        return json!({ "family": "linux", "name": get("NAME"), "id": get("ID"), "version": get("VERSION_ID"), "kernel": run("uname", &["-r"]), "arch": std::env::consts::ARCH });
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    return json!({ "family": std::env::consts::OS, "arch": std::env::consts::ARCH });
}

fn cpu() -> Value {
    #[cfg(target_os = "macos")]
    {
        return json!({ "model": sysctl_str("machdep.cpu.brand_string"), "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "performance_cores": run("sysctl", &["-n", "hw.perflevel0.physicalcpu"]).and_then(|s| s.parse::<u32>().ok()),
            "efficiency_cores": run("sysctl", &["-n", "hw.perflevel1.physicalcpu"]).and_then(|s| s.parse::<u32>().ok()) });
    }
    #[allow(unreachable_code)]
    {
        let ci = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let model = ci.lines().find(|l| l.starts_with("model name")).and_then(|l| l.split(':').nth(1)).map(|s| s.trim().to_string());
        json!({ "model": model, "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0) })
    }
}

fn gpus() -> Value {
    let mut out = vec![];
    #[cfg(target_os = "macos")]
    if let Some(j) = run("system_profiler", &["SPDisplaysDataType", "-json"]).and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
        for g in j["SPDisplaysDataType"].as_array().cloned().unwrap_or_default() {
            out.push(json!({ "vendor": g["spdisplays_vendor"].as_str().map(|v| v.replace("sppci_vendor_", "")), "model": g["sppci_model"], "cores": g["sppci_cores"],
                "metal": g["spdisplays_mtlgpufamilysupport"], "memory": "unified (shares RAM)", "api": "metal", "in_sandbox": false }));
        }
    }
    if let Some(s) = run("nvidia-smi", &["--query-gpu=name,memory.total,driver_version,memory.free", "--format=csv,noheader,nounits"]) {
        for l in s.lines() {
            let f: Vec<&str> = l.split(',').map(|x| x.trim()).collect();
            out.push(json!({ "vendor": "nvidia", "model": f.first(), "vram_mib": f.get(1).and_then(|v| v.parse::<u64>().ok()), "driver": f.get(2),
                "vram_free_mib": f.get(3).and_then(|v| v.parse::<u64>().ok()), "api": "cuda", "in_sandbox": false }));
        }
    }
    if let Some(s) = run("rocm-smi", &["--showproductname"]) { out.push(json!({ "vendor": "amd", "detail": s.lines().take(5).collect::<Vec<_>>().join(" / "), "api": "rocm" })); }
    Value::Array(out)
}

fn sandboxes() -> Value {
    let mut v = vec![];
    if let Some(s) = first_line(run("container", &["--version"])) { v.push(json!({ "runtime": "apple-container", "version": s, "isolation": "vm" })); }
    if let Some(s) = first_line(run("podman", &["--version"])) {
        v.push(json!({ "runtime": "podman", "version": s, "kvm": std::path::Path::new("/dev/kvm").exists(), "krun": run("which", &["krun"]).is_some(), "gvisor": run("which", &["runsc"]).is_some() }));
    }
    // Windows: rootless Podman in the node's WSL distro (sandbox/wsl.rs).
    #[cfg(windows)]
    v.push(crate::sandbox::wsl::inventory());
    Value::Array(v)
}

fn macos_vm() -> Value {
    #[cfg(unix)]
    return crate::sandbox::macos_vm::inventory();
    #[cfg(not(unix))]
    json!({ "ready": false, "why_not": "macOS VMs need a Mac with Apple silicon" })
}

/// Xcode and its simulator runtimes (docs/WORK-ROUTING.md §4): what an iOS build or test needs. macOS only; read with
/// `xcodebuild -version` and `xcrun simctl list runtimes -j`, never by opening Xcode. Null without Xcode.
fn xcode() -> Value {
    #[cfg(target_os = "macos")]
    {
        let Some(v) = run("xcodebuild", &["-version"]) else { return Value::Null };
        let version = v.lines().find_map(|l| l.strip_prefix("Xcode ")).map(|s| s.trim().to_string());
        let build = v.lines().find_map(|l| l.strip_prefix("Build version ")).map(|s| s.trim().to_string());
        let rts = run("xcrun", &["simctl", "list", "runtimes", "-j"]).and_then(|s| serde_json::from_str::<Value>(&s).ok()).map(|j| simulator_runtimes(&j)).unwrap_or_default();
        return json!({ "version": version, "build": build, "runtimes": rts });
    }
    #[allow(unreachable_code)]
    Value::Null
}
/// `simctl list runtimes -j` trimmed to platform, version and whether it is usable.
fn simulator_runtimes(j: &Value) -> Vec<Value> {
    j["runtimes"].as_array().cloned().unwrap_or_default().iter().take(20).map(|r| json!({
        "platform": r["platform"].as_str().or_else(|| r["name"].as_str().and_then(|n| n.split(' ').next())), "version": r["version"], "available": r["isAvailable"].as_bool().unwrap_or(true) })).collect()
}

/// On mains or battery, the charge, and the thermal state (docs/WORK-ROUTING.md §4). The guard samples none of these
/// every 2 seconds; they go in the full record, sent every 15 minutes.
fn power() -> Value {
    #[cfg(target_os = "macos")]
    {
        let b = run("pmset", &["-g", "batt"]).unwrap_or_default();
        let source = if b.contains("'AC Power'") { Some("mains") } else if b.contains("'Battery Power'") { Some("battery") } else { None };
        let pct = b.split_whitespace().find_map(|w| w.strip_suffix("%;").and_then(|p| p.parse::<u32>().ok()));
        let t = run("pmset", &["-g", "therm"]).unwrap_or_default();
        // "Thermal warning level set to N." only while one is in force; otherwise "No thermal warning level has been recorded".
        let thermal = if t.is_empty() { None } else if t.contains("warning level set to") { Some("warning") } else { Some("nominal") };
        return json!({ "source": source, "battery_pct": pct, "thermal": thermal });
    }
    #[cfg(target_os = "linux")]
    {
        let dir = std::fs::read_dir("/sys/class/power_supply").map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect::<Vec<_>>()).unwrap_or_default();
        let read = |p: &std::path::Path, f: &str| std::fs::read_to_string(p.join(f)).ok().map(|s| s.trim().to_string());
        let bat = dir.iter().find(|p| read(p, "type").as_deref() == Some("Battery"));
        let mains = dir.iter().find(|p| read(p, "type").as_deref() == Some("Mains")).and_then(|p| read(p, "online")).map(|o| o == "1");
        let source = match (bat, mains) { (None, _) => Some("mains"), (_, Some(true)) => Some("mains"), (_, Some(false)) => Some("battery"), _ => None };
        return json!({ "source": source, "battery_pct": bat.and_then(|p| read(p, "capacity")).and_then(|c| c.parse::<u32>().ok()), "thermal": Value::Null });
    }
    #[allow(unreachable_code)]
    { json!({ "source": Value::Null, "battery_pct": Value::Null, "thermal": Value::Null }) }
}

/// Tools the pavilion cares about, with versions (for picking machines and for CVE matching, docs/MACHINES.md §4b).
fn tools() -> Value {
    let mut v = serde_json::Map::new();
    for (name, args) in [("claude", vec!["--version"]), ("codex", vec!["--version"]), ("gemini", vec!["--version"]), ("ollama", vec!["--version"]),
        ("ffmpeg", vec!["-version"]), ("git", vec!["--version"]), ("node", vec!["--version"]), ("python3", vec!["--version"]), ("docker", vec!["--version"]),
        ("brew", vec!["--version"]), ("comfy", vec!["--version"])] {
        // With a limit: the first record is sent before the Gate is read, so a tool that hangs would keep every job waiting
        // (7 Dec 2026: a machine took no work for 3.5 minutes after connecting).
        if let Some(s) = first_line(crate::probe::run(name, &args, 15, 64_000)) { v.insert(name.into(), Value::String(s.chars().take(120).collect())); }
    }
    Value::Object(v)
}

/// The local model runtimes' own answers, read on loopback only and trimmed to what the pavilion parses
/// (`parseLocalModels` in gate/src/model-providers/machine.ts): Ollama's `/api/tags`, `/api/show` per model
/// (capabilities and context length; never its template, licence or tokenizer) and `/api/ps` (what is loaded now), and
/// LM Studio's `/api/v1/models`, or `/api/v0/models` from an older LM Studio. Nothing pulls, loads or changes a model.
pub async fn model_runtimes(b: &crate::relay::Bases) -> Value {
    // `num_ctx`: how much the model's own file tells Ollama to read at once; null when it doesn't say.
    let c = crate::tls::builder().no_proxy().timeout(Duration::from_millis(1500)).build().unwrap_or_default();
    async fn get(c: &reqwest::Client, u: String) -> Option<Value> { c.get(u).send().await.ok()?.error_for_status().ok()?.json::<Value>().await.ok() }
    let mut out = json!({});
    if let Some(tags) = get(&c, format!("{}/api/tags", b.ollama)).await {
        let list: Vec<Value> = tags["models"].as_array().cloned().unwrap_or_default().into_iter().take(MAX_LOCAL_MODELS).collect();
        let mut show = serde_json::Map::new();
        for m in &list {
            let Some(name) = m["name"].as_str().or(m["model"].as_str()) else { continue };
            let r = async { c.post(format!("{}/api/show", b.ollama)).json(&json!({ "model": name })).send().await.ok()?.error_for_status().ok()?.json::<Value>().await.ok() }.await;
            if let Some(s) = r {
                let info: serde_json::Map<String, Value> = s["model_info"].as_object().map(|o| o.iter().filter(|(k, _)| k.ends_with(".context_length") || *k == "general.architecture").map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
                show.insert(name.to_string(), json!({ "capabilities": s["capabilities"], "details": s["details"], "model_info": info, "num_ctx": num_ctx(s["parameters"].as_str().unwrap_or_default()), "remote_host": s["remote_host"] }));
            }
        }
        let tags: Vec<Value> = list.iter().map(|m| json!({ "name": m["name"], "model": m["model"], "size": m["size"], "details": m["details"] })).collect();
        let ps: Vec<Value> = get(&c, format!("{}/api/ps", b.ollama)).await.and_then(|p| p["models"].as_array().cloned()).unwrap_or_default().into_iter()
            .map(|m| json!({ "name": m["name"], "model": m["model"], "size_vram": m["size_vram"], "context_length": m["context_length"], "expires_at": m["expires_at"] })).collect();
        out["ollama"] = json!({ "tags": { "models": tags }, "show": show, "ps": { "models": ps } });
    }
    let v1 = get(&c, format!("{}/api/v1/models", b.lmstudio)).await.filter(|j| j["models"].is_array() || j["data"].is_array());
    if let Some(mut v1) = v1 {
        for k in ["models", "data"] { if let Some(a) = v1[k].as_array_mut() { a.truncate(MAX_LOCAL_MODELS); } }
        out["lmstudio"] = json!({ "v1": v1 });
    } else if let Some(mut v0) = get(&c, format!("{}/api/v0/models", b.lmstudio)).await {
        if let Some(a) = v0["data"].as_array_mut() { a.truncate(MAX_LOCAL_MODELS); }
        out["lmstudio"] = json!({ "v0": v0 });
    }
    out
}
/// `num_ctx` in the parameters `/api/show` answers (one `name value` per line), or null.
fn num_ctx(parameters: &str) -> Value {
    parameters.lines().filter_map(|l| { let mut w = l.split_whitespace(); (w.next()? == "num_ctx").then(|| w.next()?.parse::<u64>().ok()).flatten() }).next_back().map_or(Value::Null, Value::from)
}

/// Which local models are loaded, and how much each reads at once. One line, to tell when it changed.
async fn loaded_models(b: &crate::relay::Bases) -> String {
    let c = crate::tls::builder().no_proxy().timeout(Duration::from_millis(1500)).build().unwrap_or_default();
    async fn get(c: &reqwest::Client, u: String) -> Value { async { c.get(u).send().await.ok()?.error_for_status().ok()?.json::<Value>().await.ok() }.await.unwrap_or_default() }
    let mut v: Vec<String> = vec![];
    for m in get(&c, format!("{}/api/ps", b.ollama)).await["models"].as_array().into_iter().flatten() { v.push(format!("{}={}", m["name"], m["context_length"])); }
    for m in get(&c, format!("{}/api/v1/models", b.lmstudio)).await["models"].as_array().into_iter().flatten() {
        for i in m["loaded_instances"].as_array().into_iter().flatten() { v.push(format!("{}={}", m["key"], i["config"]["context_length"])); }
    }
    v.sort();
    v.join(" ")
}

/// Whether a local model was loaded, unloaded or set to another size since the last time this said so. It answers at
/// once from the last look and starts the next one on its own task, so the link never waits for a model server.
pub fn loaded_changed() -> bool {
    use std::sync::{atomic::{AtomicBool, Ordering}, Mutex};
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    static CHANGED: AtomicBool = AtomicBool::new(false);
    static LOOKING: AtomicBool = AtomicBool::new(false);
    if !LOOKING.swap(true, Ordering::SeqCst) {
        tokio::spawn(async {
            let now = loaded_models(&crate::relay::Bases::from_config(&crate::state::config())).await;
            let was = LAST.lock().unwrap_or_else(|e| e.into_inner()).replace(now.clone());
            if was.is_some_and(|w| w != now) { CHANGED.store(true, Ordering::SeqCst); }
            LOOKING.store(false, Ordering::SeqCst);
        });
    }
    CHANGED.swap(false, Ordering::SeqCst)
}

/// The pavilion's inventory has room for this many models per runtime (gate `cleanInventory` keeps 128 KB in all).
pub const MAX_LOCAL_MODELS: usize = 30;

/// The older short list (runner and name), derived from the runtimes' answers: `llm:local` and the console read it.
fn local_models(r: &Value) -> Value {
    let mut v = vec![];
    for m in r["ollama"]["tags"]["models"].as_array().cloned().unwrap_or_default() { v.push(json!({ "runner": "ollama", "name": m["name"], "size": m["size"] })); }
    let lm = &r["lmstudio"];
    let list = lm["v1"]["models"].as_array().or(lm["v1"]["data"].as_array()).or(lm["v0"]["data"].as_array()).cloned().unwrap_or_default();
    for m in list { if m["type"] == "llm" || m["type"] == "vlm" { v.push(json!({ "runner": "lm-studio", "name": m["key"].as_str().or(m["id"].as_str()) })); } }
    Value::Array(v)
}

/// `agent-jobs` (agent.rs): this node runs agent jobs on task branches, because it has a strong sandbox and the worker
/// image is already here; `agent-jobs:<harness>` for each CLI that image has (`claude-code`, `codex`, `gemini-cli`). The
/// Gate sends agent work only to machines that report it, and Codex or Gemini work only where that CLI is.
fn capabilities(gpus: &Value, tools: &Value, models: &Value, sandboxes: &Value, agent_harnesses: &[&str]) -> Vec<String> {
    let agent_jobs = !agent_harnesses.is_empty();
    let mut c = vec![];
    for sb in sandboxes.as_array().cloned().unwrap_or_default() {
        if sb["isolation"] == "vm" || (sb["kvm"] == true && sb["krun"] == true) { c.push("sandbox:vm".into()); }
        else if sb["gvisor"] == true { c.push("sandbox:gvisor".into()); }
    }
    for g in gpus.as_array().cloned().unwrap_or_default() { if let Some(api) = g["api"].as_str() { c.push(format!("gpu:{api}-host")); } }
    if models.as_array().map_or(false, |a| !a.is_empty()) { c.push("llm:local".into()); }
    if tools.get("claude").is_some() { c.push("agent:claude-code".into()); }
    if tools.get("codex").is_some() { c.push("agent:codex".into()); }
    if tools.get("ffmpeg").is_some() { c.push("media:ffmpeg".into()); }
    // `agent-jobs:scratch`: this node takes agent jobs with no repository (agent.rs `scratch`); the Gate sends one only then.
    if agent_jobs { c.push("agent-jobs".into()); c.push("agent-jobs:scratch".into());
        // `agent-jobs:merge`: two runs of one task may push its branch at once (agent.rs, the rescue branch).
        c.push("agent-jobs:merge".into());
        c.push("broker:fetch".into()); // its broker takes Node's own fetch, so Wrangler (broker.rs from_a_browser)
        // `agent-jobs:sources`: a job may have several code sources side by side (job_sources.rs).
        c.push("agent-jobs:sources".into()); }
    // `jobs:keep`: the files of a job without a repository go back to the pavilion (keep.rs).
    if c.iter().any(|x| x.starts_with("sandbox:")) { c.push("jobs:keep".into()); }
    // `jobs:pictures`: an agent job's pictures, saved in /tmp/pavilion-show, go with its result (show.rs).
    if c.iter().any(|x| x.starts_with("sandbox:")) { c.push("jobs:pictures".into()); }
    for h in agent_harnesses { c.push(format!("agent-jobs:{h}")); }
    c.sort(); c.dedup(); c
}

/// What the hardware adds for placement (§17): phones, emulators, cameras, printers, a dev board on a serial port.
fn hardware_capabilities(hw: &Value) -> Vec<String> {
    let mut c = vec![];
    let has = |k: &str| hw["phones"][k].as_array().is_some_and(|a| !a.is_empty());
    if has("ios_simulators") { c.push("ios-sim".to_string()); }
    if has("ios_devices") { c.push("ios-device".into()); }
    if has("android_emulators") { c.push("android-emu".into()); }
    if has("android_devices") { c.push("android-device".into()); }
    if hw["peripherals"]["cameras"].as_array().is_some_and(|a| !a.is_empty()) { c.push("camera".into()); }
    if hw["peripherals"]["printers"].as_array().is_some_and(|a| !a.is_empty()) { c.push("printer".into()); }
    if hw["usb"].as_array().is_some_and(|a| a.iter().any(|d| d["kind"] == "dev-board" || d["kind"] == "serial")) { c.push("usb-serial".into()); }
    c
}

pub async fn collect() -> Value {
    let s = crate::guard::sample();
    let limits = crate::guard::Limits::defaults(&s);
    // Each of these starts programs and waits for them: on threads of their own, never on the ones the link runs on.
    let aside = |f: fn() -> Value| async move { tokio::task::spawn_blocking(f).await.unwrap_or(Value::Null) };
    let (g, t, sb, hw, osv, cpuv, xc, pw, mvm) = tokio::join!(aside(gpus), aside(tools), aside(sandboxes), aside(crate::hardware::collect), aside(os), aside(cpu), aside(xcode), aside(power), aside(macos_vm));
    let platform = aside(|| json!(crate::media::catalog::platform())).await;
    let caps_hw = hardware_capabilities(&hw);
    let cfg = crate::state::config();
    let runtimes = model_runtimes(&crate::relay::Bases::from_config(&cfg)).await;
    let m = local_models(&runtimes);
    let relay = crate::relay::settings_from(&cfg);
    let agent = crate::agent::resolved().await;
    let mut harnesses: Vec<&str> = agent.as_ref().map(|(_, h)| h.clone()).unwrap_or_default();
    // Pi has an image of its own (agent.rs `PI_IMAGE`).
    if !harnesses.is_empty() && !harnesses.contains(&"pi") && crate::agent::image_for("pi").await.is_some() { harnesses.push("pi"); }
    let mut caps = capabilities(&g, &t, &m, &sb, &harnesses); caps.extend(caps_hw);
    // macOS VMs (sandbox/macos_vm.rs, MACHINES.md §13c): the helper and at least one ready Xcode image. The router
    // places `sandbox: macos-vm` work only where this is reported, and counts `macos_vms` on the live line.
    if mvm["ready"] == true { caps.push("sandbox:macos-vm".into()); }
    // Work from members' own agents (remote.rs, MACHINES.md §5e): a worker image here, a strong sandbox, and the ceiling's
    // jobs: kinds allowing `remote`. The pavilion also needs the owner's switch; this says only that the node can.
    if agent.is_some() && !cfg!(windows) && crate::ceiling::load_jobs().is_ok_and(|j| j.allows_kind("remote").is_ok()) { caps.push("remote-jobs".into()); }
    caps.sort(); caps.dedup();
    let mut v = json!({
        "os": osv, "cpu": cpuv,
        "memory_mib": s.mem_total_mib,
        "disk": { "free_mib": s.disk_free_mib, "total_mib": s.disk_total_mib },
        "gpus": g, "sandboxes": sb, "tools": t, "local_models": m,
        // Programs the owner offers to CLI connectors, each in its sandbox image (cli.rs, docs/CONNECTORS.md §8b).
        "cli_tools": crate::cli::inventory(),
        // The model relay (relay.rs): the runtimes' raw answers, and what the owner allows on this machine.
        "model_runtimes": runtimes,
        "model_relay": { "on": relay.on, "slots": relay.slots, "offered": relay.only },
        "capabilities": caps,
        // Whether nobody operates this computer, and its own auto-approval of members' agents' work (ceiling `remote:`).
        "remote_approval": crate::ceiling::load_remote().0.to_json(),
        "agent_image": agent.as_ref().map(|(i, _)| json!(i)).unwrap_or(Value::Null),
        "slots": { "vm_budget_mib": limits.vm_budget_mib(&s), "small_1gib": crate::guard::slots(&s, &limits, 1024), "large_3gib": crate::guard::slots(&s, &limits, 3072),
                   "small_now": crate::guard::slots_now(&s, &limits, 1024, 0), "large_now": crate::guard::slots_now(&s, &limits, 3072, 0), "vm_storage": s.storage,
                   "owner_reserve_mib": limits.owner_reserve_mib, "disk_floor_mib": limits.disk_floor_mib },
        "platform": platform,
        "media_models": crate::media::catalog::report(&crate::media::catalog::catalog()),
        "model_storage": crate::media::catalog::storage_report(&crate::media::catalog::storage()),
        "media_loaded_model": crate::media::loaded_model(),
        // The capability record's new fields (docs/WORK-ROUTING.md §4): simulators for iOS work, and the power state.
        "xcode": xc, "power": pw,
        // What the macOS VMs offer: images by name with their Xcode, runtimes and devices; why not, when they can't run.
        "macos_vm": mvm,
        // This machine's own account slots (accounts.rs, WORK-ROUTING §9): labels and states only, never a credential.
        "accounts": crate::accounts::current(),
        // This node sends live lines (live.rs): until this connection's first one, the router places nothing here.
        "live_lines": 1,
        "node": env!("CARGO_PKG_VERSION"),
        // Since 0.2.2 (docs/MACHINES.md §4): swap, uptime and load; phones, simulators and developer tools; cameras and
        // printers; USB devices; disks; network links. Models and kinds only (hardware.rs). The software list and LAN
        // devices are their own messages (software.rs, lan.rs).
        "swap": { "total_mib": s.swap_total_mib, "used_mib": s.swap_used_mib }, "memory_free_pct": s.mem_free_pct,
        "phones": hw["phones"], "dev_tools": hw["dev_tools"], "peripherals": hw["peripherals"], "usb": hw["usb"], "disks": hw["disks"],
        "network": hw["network"], "uptime_s": hw["uptime_s"], "load": hw["load"],
        // Since 0.2.2: which simulator and emulator actions this machine takes (sims.rs, MACHINES.md §4d; config.json can switch them off).
        "sim_actions": crate::sims::report(&cfg),
        // Phase 4 (orders.rs, selfupdate.rs): the key list it holds and what it requires signed; its update level and the
        // newest release it has seen.
        "orders": crate::state::load().map(|st| crate::orders::Policy::now(&st).describe()).unwrap_or(Value::Null),
        // Who may use it (access.rs, docs/MACHINE-ACCESS.md §7): the allow list it holds, {version, kind, paused, damaged}.
        "access": crate::access::describe_now(),
        "self_update": crate::packages::without_names(crate::selfupdate::status()),
        // After an automatic rollback of a bad update (rollback.rs): {from, to, why, at}, from the bad version to the one
        // put back; null otherwise, and again once a later update passes its trial.
        "update_rolled_back": crate::rollback::report(),
        // H.264 for sandbox streams (openh264.rs, docs/STREAMS.md step 7): on or off, Cisco's version, why it can't be
        // used when it can't, and whether the console may switch it on here (the ceiling's `h264:` line).
        "h264": crate::openh264::state(),
    });
    v["space"] = crate::space::summary(); // sizes only (space.rs); set apart, the macro above is at its limit
    // Stills and the window list sealed to the viewer (one_shot.rs), and who this computer shows its screens to (viewer.rs).
    v["sealed_stills"] = json!(1);
    v["stream_pq"] = json!(1); // a viewer may send both keys, P-256 and ML-KEM-768 (stream.rs `agree_keys`, STREAMS.md §2h)
    v["screens"] = json!(crate::viewer::rule().word());
    v["screen_people"] = json!(1); // several people on this computer's own screen, each let in by itself (crowd.rs, STREAMS.md §4h)
    if let Ok(st) = crate::state::load() {
        v["link"] = crate::link_sign::describe(&st); // whether the pavilion signs its other messages to this machine (link_sign.rs)
        v["key_moves"] = json!(crate::key_moves::list(&st)); // each past key's word for the next (key_moves.rs)
    }
    v["machine_updates"] = crate::machine_update::report(); // which updates an Owner may send here, and whether someone here is asked first
    // Whether it was installed supervised (ceiling.rs, MACHINE-ACCESS.md §14). The Gate keeps what was said at the join.
    v["supervised"] = json!(crate::ceiling::supervised());
    // Why the ceiling refuses media jobs, or null: a model ready here is not one that will run (gate/src/media-asks.ts).
    v["media_refused"] = json!(crate::ceiling::load_jobs().and_then(|j| j.allows_kind("media")).err());
    // Private destinations (private_net.rs, docs/PRIVATE-NETWORKS.md): the host:port pairs this computer's ceiling lists
    // (names and ports only), whether each answered a TCP connect (checked on change and hourly), the relay switch, and
    // how this node reaches the pavilion (direct or through a proxy; never a password). Set after the macro, which is at
    // its recursion limit.
    v["private_network"] = crate::private_net::inventory().await;
    v
}

/// `pavilion-node inventory [software|lan]`: exactly what goes to the pavilion. Nothing is sent from here.
pub async fn cli(what: Option<&str>) -> anyhow::Result<()> {
    match what {
        None => {
            println!("{}", serde_json::to_string_pretty(&collect().await)?);
            eprintln!("(the software list goes as its own message: pavilion-node inventory software; devices on the network: pavilion-node inventory lan)");
            for l in crate::platform::gaps::hardware(crate::platform::gaps::HERE) { eprintln!("Not in it: {l}."); }
        }
        Some("software") => println!("{}", serde_json::to_string_pretty(&tokio::task::spawn_blocking(crate::software::collect).await?)?),
        Some("lan") => match crate::lan::collect().await {
            Some(v) => println!("{}", serde_json::to_string_pretty(&v)?),
            None => println!("Off. Devices on this network are listed only when you switch it on here: \"lan_discovery\": \"on\" in config.json (passive: the neighbour table and Bonjour, no scanning)."),
        },
        Some(x) => anyhow::bail!("pavilion-node inventory [software|lan], not {x}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `agent-jobs` only when the node said the image is here (and the runtime works); never from tools alone.
    #[test]
    fn agent_jobs_only_with_the_image() {
        let sb = json!([{ "runtime": "apple-container", "version": "1.5.0", "isolation": "vm" }]);
        let tools = json!({ "claude": "2.1.310 (Claude Code)", "git": "git version 2.50" });
        let without = capabilities(&json!([]), &tools, &json!([]), &sb, &[]);
        assert!(!without.contains(&"agent-jobs".to_string()) && without.contains(&"agent:claude-code".to_string()), "{without:?}");
        let with = capabilities(&json!([]), &json!({}), &json!([]), &sb, &["claude-code"]);
        assert!(with.contains(&"agent-jobs".to_string()) && with.contains(&"sandbox:vm".to_string()) && with.contains(&"agent-jobs:claude-code".to_string()), "{with:?}");
        assert!(!with.contains(&"agent-jobs:codex".to_string()), "an image without Codex says so");
        let all = capabilities(&json!([]), &json!({}), &json!([]), &sb, &["claude-code", "codex", "gemini-cli"]);
        assert!(all.contains(&"agent-jobs:codex".to_string()) && all.contains(&"agent-jobs:gemini-cli".to_string()), "{all:?}");
    }

    /// The simulators an iOS job needs, as `simctl` lists them: platform, version, usable or not.
    #[test]
    fn simulator_runtimes_are_trimmed() {
        let j = json!({ "runtimes": [
            { "name": "iOS 26.0", "platform": "iOS", "version": "26.0", "isAvailable": true, "bundlePath": "/Library/…", "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-26-0" },
            { "name": "watchOS 11.4", "version": "11.4", "isAvailable": false } ] });
        assert_eq!(simulator_runtimes(&j), vec![json!({ "platform": "iOS", "version": "26.0", "available": true }), json!({ "platform": "watchOS", "version": "11.4", "available": false })]);
        assert!(simulator_runtimes(&json!({})).is_empty());
    }

    /// Ollama's list, capabilities and what is loaded; LM Studio's newer list, or its older one when the newer is
    /// missing. Raw, as the Gate parses them, without the model files, templates or tokenizers `/api/show` also sends.
    #[tokio::test]
    async fn model_runtimes_from_a_stand_in() {
        use crate::relay::{standin, Bases};
        let (_o, ollama) = standin::start("ollama").await;
        let (_l1, v1) = standin::start("lmstudio-v1").await;
        let (_l0, v0) = standin::start("lmstudio-v0").await;
        let r = model_runtimes(&Bases { ollama: ollama.clone(), lmstudio: v1 }).await;
        assert_eq!(r["ollama"]["tags"]["models"].as_array().unwrap().len(), 3);
        assert_eq!(r["ollama"]["show"]["qwen3:8b"]["capabilities"], json!(["completion", "tools", "thinking"]));
        assert_eq!(r["ollama"]["show"]["qwen3:8b"]["model_info"], json!({ "general.architecture": "qwen3", "qwen3.context_length": 40960 }));
        assert_eq!(r["ollama"]["show"]["llava:7b"]["capabilities"], json!(["completion", "vision"]));
        assert_eq!(r["ollama"]["ps"]["models"][0]["name"], "qwen3:8b");
        assert_eq!(r["ollama"]["show"]["qwen3:8b"]["num_ctx"], 65536);
        assert!(r["ollama"]["show"]["llava:7b"]["num_ctx"].is_null());
        assert_eq!(num_ctx("stop \"<|end|>\"\nnum_ctx    32768\ntemperature 0.6"), 32768);
        assert!(num_ctx("").is_null() && num_ctx("num_ctx lots").is_null());
        assert_eq!(loaded_models(&Bases { ollama: ollama.clone(), lmstudio: "http://127.0.0.1:9".into() }).await, "\"qwen3:8b\"=4096");
        let text = r.to_string();
        assert!(!text.contains("tokenizer") && !text.contains("modelfile") && !text.contains("license") && text.len() < 4000, "{}", text.len());
        assert_eq!(r["lmstudio"]["v1"]["models"][0]["capabilities"]["trained_for_tool_use"], true);
        let names: Vec<String> = local_models(&r).as_array().unwrap().iter().map(|m| format!("{}:{}", m["runner"].as_str().unwrap(), m["name"].as_str().unwrap())).collect();
        assert_eq!(names, vec!["ollama:qwen3:8b", "ollama:llava:7b", "ollama:nomic-embed-text:latest", "lm-studio:qwen/qwen3-vl-8b"]);
        let r = model_runtimes(&Bases { ollama: "http://127.0.0.1:9".into(), lmstudio: v0 }).await;
        assert!(r["ollama"].is_null() && r["lmstudio"]["v1"].is_null() && r["lmstudio"]["v0"]["data"][0]["type"] == "vlm", "{r}");
        // What the relay checks a call against: the same lists, read now.
        let ids = crate::relay::local_ids(&Bases { ollama, lmstudio: "http://127.0.0.1:9".into() }).await;
        assert_eq!(ids, vec!["ollama:qwen3:8b", "ollama:llava:7b", "ollama:nomic-embed-text:latest"]);
    }
}
