//! The accounts app's door to this node (docs/ACCOUNTS-APP.md; docs/WORK-ROUTING.md §21). Pavilion Accounts on macOS,
//! Windows and Linux is a window only: everything that touches a credential happens here, in the node, and the app reads
//! and writes JSON. A sign-in, a key and the person's own signing key never pass through the app, never reach the
//! pavilion and are never printed.
//!
//!   accounts --json                               this machine's slots, their states and meters; the person; the node
//!   accounts add claude|codex|gemini <label> --app   the provider's own sign-in on a terminal of the node's own (pty.rs):
//!                                                 JSON lines out ({t: text|url|done|failed}), what the person types in
//!   accounts key anthropic|openai|google <label>  the person's own API key, read from stdin, kept as a slot
//!   accounts disable|enable|remove <provider> <label> --json
//!   accounts person [--json]                      who is signed in on this computer for the order
//!   accounts person sign-in [--app]               the pavilion's sign-in page in the browser (OAuth with PKCE, a loopback
//!                                                 redirect): a new P-256 key of the person's, made here, kept here, that
//!                                                 can read and set only their own order and accounts (an accounts key)
//!   accounts person sign-out                      that key forgotten here and removed from the pavilion
//!   accounts order [--json]                       GET /work/order and /work/slots, signed by the person's key
//!   accounts order set                            stdin {"order": [...] | null} → PUT /work/order, signed by it
//!
//! Times are ISO 8601 UTC. Errors are `{"error": "..."}` on stdout with exit status 1 when `--json` or `--app` is given.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Read, Write};
use zeroize::Zeroizing;

/// The version of this JSON, for the apps.
pub const V: u32 = 1;
/// The pavilion's sign-in client for this app (gate/src/oauth.ts `CLIENTS`).
pub const CLIENT_ID: &str = "pavilion-accounts";
const PERSON_FILE: &str = "person.json";
/// At most this many places in an order (the Gate's own cap is the one that counts).
const MAX_ORDER: usize = 40;

/// Whether `accounts …` is one of the app's calls (JSON), rather than a person's at a terminal.
pub fn is_app_call(args: &[String]) -> bool {
    let has = |f: &str| args.iter().any(|a| a == f);
    matches!(args.first().map(String::as_str), Some("key" | "kinds" | "models" | "person" | "order" | "app" | "credits")) || has("--json") || has("--app")
}

fn emit(v: &Value) { let mut o = std::io::stdout().lock(); let _ = writeln!(o, "{v}"); let _ = o.flush(); }
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }
fn iso(ms: Option<u64>) -> Value { ms.map(|m| Value::String(crate::slot_auth::rfc3339(m))).unwrap_or(Value::Null) }
fn b64u(b: &[u8]) -> String { URL_SAFE_NO_PAD.encode(b) }

pub async fn cli(args: &[String]) -> Result<()> {
    let r = run(args).await;
    if let Err(e) = &r {
        // The app reads one JSON line; a person at a terminal reads the words (main prints them).
        if args.iter().any(|a| a == "--json" || a == "--app") || matches!(args.first().map(String::as_str), Some("key" | "kinds" | "models" | "order")) {
            emit(&json!({ "t": "failed", "error": format!("{e:#}") }));
            std::process::exit(1);
        }
    }
    r
}

async fn run(args: &[String]) -> Result<()> {
    let words: Vec<&str> = args.iter().map(String::as_str).filter(|a| !a.starts_with("--")).collect();
    let flag = |f: &str| args.iter().any(|a| a == f);
    match words.as_slice() {
        [] | ["list"] => { emit(&list()); Ok(()) }
        ["app"] => open_app(),
        ["found"] => { emit(&json!({ "v": V, "found": found().await, "terms": crate::accounts::TERMS_LINE })); Ok(()) }
        ["add", provider] if flag("--app") => {
            let harness = crate::accounts::harness_of(provider).ok_or_else(|| anyhow!("the provider is claude or codex"))?;
            let label = crate::accounts::label_for(harness);
            tokio::task::spawn_blocking(move || add_app(harness, &label)).await?
        }
        ["add", provider, label] if flag("--app") => {
            let harness = crate::accounts::harness_of(provider).ok_or_else(|| anyhow!("the provider is claude, codex or gemini"))?;
            let label = label_of(label)?;
            tokio::task::spawn_blocking(move || add_app(harness, &label)).await?
        }
        // What the app's Add an API key offers: each service, the harnesses it can run here and the APIs it speaks.
        ["kinds"] => { emit(&json!({ "t": "kinds", "key_kinds": key_kinds(crate::agent::image_for("pi").await.is_some()) })); Ok(()) }
        // The models a general key's service offers, for the app's picker (no model is ever typed): its own list, asked
        // of its own host with the key (OpenRouter's is public, so its key is optional). Only names come back.
        ["models", vendor] => {
            let g = crate::slot_auth::general(vendor).ok_or_else(|| anyhow!("the service is openrouter, overblast or custom"))?;
            let opt = |k: &str| args.iter().find_map(|a| a.strip_prefix(&format!("--{k}="))).map(str::trim).filter(|v| !v.is_empty());
            let base = if g.id == "custom" { opt("base").ok_or_else(|| anyhow!("a custom service needs its https address"))? } else { g.base };
            let (host, path) = crate::slot_auth::base_parts(base).map_err(|e| anyhow!(e))?;
            let mut key = Zeroizing::new(String::new());
            std::io::stdin().lock().take(1024).read_line(&mut key)?;
            let key = Zeroizing::new(key.trim().to_string());
            if !key.is_empty() { crate::slot_auth::general_key_shape(g, &key).map_err(|e| anyhow!(e))?; }
            if key.is_empty() && g.id != "openrouter" { bail!("paste the key first: {} lists its models to its own keys only", g.name); }
            let models = list_models(g.id == "custom", &host, &path, &key).await?;
            emit(&json!({ "t": "models", "models": models }));
            Ok(())
        }
        ["key", "sponsoredtokens" | "sponsored-tokens", _] => {
            bail!("a Sponsored Tokens key is for chat only, never for agent work (its answers carry a sponsor's line that must stay): add it in the pavilion's vault on the web")
        }
        ["key", vendor, label] if crate::slot_auth::general(vendor).is_some() || crate::slot_auth::service(vendor).is_some() => {
            let label = label_of(label)?;
            let opt = |k: &str| args.iter().find_map(|a| a.strip_prefix(&format!("--{k}="))).map(str::trim).filter(|v| !v.is_empty());
            let g = crate::slot_auth::general(vendor);
            let name = g.map(|g| g.name).or(crate::slot_auth::service(vendor).map(|s| s.name)).unwrap_or("its");
            let mut key = Zeroizing::new(String::new());
            let _quiet = Quiet::on();
            if _quiet.is_some() { eprint!("Paste your {name} API key (not shown) and press Enter: "); }
            std::io::stdin().lock().take(1024).read_line(&mut key)?;
            if _quiet.is_some() { eprintln!(); }
            if g.is_some() {
                // Pi where it is here, unless the person picked Claude Code or Codex; the model is required (the service has many).
                let pi = crate::agent::image_for("pi").await.is_some();
                let harness = opt("harness").unwrap_or(if pi { "pi" } else { "claude-code" });
                if harness == "pi" && !pi { bail!("Pi isn't on this computer (node/images/pi/build.sh adds it): pick Claude Code or Codex"); }
                let model = opt("model").ok_or_else(|| anyhow!("name the model with --model=, like --model=anthropic/claude-sonnet-4.5"))?;
                let id = crate::accounts::put_general(vendor, harness, &label, key.trim(), opt("base"), opt("api"), model)?;
                drop(key);
                emit(&json!({ "t": "done", "slot": id, "harness": harness, "label": label, "auth": "api-key", "provider": vendor }));
            } else {
                let id = crate::accounts::put_service(vendor, &label, key.trim())?;
                drop(key);
                emit(&json!({ "t": "done", "slot": id, "harness": vendor, "label": label, "auth": "service-key", "provider": vendor }));
            }
            Ok(())
        }
        ["key", vendor, label] => {
            let harness = crate::slot_auth::harness_of_vendor(vendor).ok_or_else(|| anyhow!("the provider is anthropic, openai, google, openrouter, overblast, custom or prson"))?;
            let label = label_of(label)?;
            // The key is read from stdin, never taken from the command line (where other programs on this computer see it).
            let mut key = Zeroizing::new(String::new());
            let _quiet = Quiet::on();
            if _quiet.is_some() { eprint!("Paste your {} API key (not shown) and press Enter: ", crate::slot_auth::vendor_name(harness)); }
            std::io::stdin().lock().take(1024).read_line(&mut key)?;
            if _quiet.is_some() { eprintln!(); }
            let id = crate::accounts::put_key(harness, &label, key.trim())?;
            drop(key);
            emit(&json!({ "t": "done", "slot": id, "harness": harness, "label": label, "auth": "api-key" }));
            Ok(())
        }
        [op @ ("disable" | "enable" | "remove"), provider, label] => {
            let harness = crate::accounts::kind_of(provider).ok_or_else(|| anyhow!("the provider is claude, codex, gemini, pi or prson"))?;
            let label = label_of(label)?;
            let hit = if *op == "remove" { crate::accounts::remove(harness, &label)? } else { crate::accounts::set_disabled(harness, &label, *op == "disable")? };
            if !hit { bail!("no {} slot called {label} on this machine", crate::slot_auth::by_harness(harness).map(|p| p.name).unwrap_or(harness)); }
            emit(&json!({ "t": "done", "ok": true }));
            Ok(())
        }
        // A saved limit reset, spent on the person's own press (docs/SUBSCRIPTIONS.md S11).
        ["reset", provider, label] if flag("--json") => {
            let harness = crate::accounts::kind_of(provider).ok_or_else(|| anyhow!("the provider is codex"))?;
            let label = label_of(label)?;
            let outcome = crate::accounts::spend_reset(harness, &label).await?;
            // Its own day's token budget still rests it: the person is told, or the reset would look as if it did nothing.
            let rest = crate::accounts::own().into_iter().find(|s| s.harness == harness && s.label == label).and_then(|s| s.rest_until).filter(|u| *u > now_ms());
            emit(&json!({ "t": "done", "outcome": outcome, "rests_until": iso(rest) }));
            Ok(())
        }
        ["credits"] => { emit(&json!({ "t": "credits", "on": crate::accounts::credits_on() })); Ok(()) }
        ["credits", on @ ("on" | "off")] => {
            crate::accounts::set_credits(*on == "on")?;
            emit(&json!({ "t": "done", "credits": *on == "on" }));
            Ok(())
        }
        ["person"] => { emit(&person_view()); Ok(()) }
        ["person", "sign-in"] => person_sign_in(!flag("--no-open")).await,
        ["person", "sign-out"] => person_sign_out().await,
        ["order"] => { let v = order_get().await?; emit(&v); Ok(()) }
        ["order", "set"] => {
            let mut raw = String::new();
            std::io::stdin().lock().take(64 * 1024).read_to_string(&mut raw)?;
            let v = order_set(&raw).await?;
            emit(&v);
            Ok(())
        }
        _ => bail!("usage: pavilion-node accounts --json | add <provider> <label> --app | key <vendor> <label> [--harness=pi|claude-code|codex --model=<model> --api=chat|messages|responses --base=https://…] | disable|enable|remove <provider> <label> --json | person [sign-in|sign-out] | order [set]"),
    }
}

/// A key typed at a terminal isn't shown: echo off while it is read, back on when this is dropped. None when stdin is
/// not a terminal (the app hands the key over a pipe).
struct Quiet(#[cfg(unix)] libc::termios, #[cfg(windows)] u32);
impl Quiet {
    #[cfg(unix)]
    fn on() -> Option<Quiet> {
        // SAFETY: tcgetattr fills the struct; both calls are on stdin only.
        unsafe {
            if libc::isatty(0) != 1 { return None; }
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) != 0 { return None; }
            let mut q = t; q.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(0, libc::TCSANOW, &q) != 0 { return None; }
            Some(Quiet(t))
        }
    }
    /// Windows: the console's echo off (ENABLE_ECHO_INPUT), when stdin is a console.
    #[cfg(windows)]
    fn on() -> Option<Quiet> {
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE};
        // SAFETY: the console calls take stdin's own handle and a mode word.
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            let mut mode = 0u32;
            if GetConsoleMode(h, &mut mode) == 0 { return None; }
            if SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) == 0 { return None; }
            Some(Quiet(mode))
        }
    }
}
#[cfg(unix)]
impl Drop for Quiet { fn drop(&mut self) { unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0); } } }
#[cfg(windows)]
impl Drop for Quiet {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{GetStdHandle, SetConsoleMode, STD_INPUT_HANDLE};
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.0); }
    }
}

fn label_of(l: &str) -> Result<String> {
    let l = l.trim().to_lowercase();
    if crate::accounts::label_ok(&l) { Ok(l) } else { bail!("a label is a short lower-case name like work or personal (letters, digits, - and _)") }
}

/// `pavilion-node accounts app`: opens Pavilion Accounts — on a Mac the helper app inside Pavilion Node.app, elsewhere
/// `pavilion-accounts` beside this program or on PATH (node/desktop).
fn open_app() -> Result<()> {
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    {
        let app = exe.parent().and_then(|d| d.parent()).map(|c| c.join("Helpers/Pavilion Accounts.app")).filter(|a| a.is_dir())
            .ok_or_else(|| anyhow!("no Pavilion Accounts.app beside {} (it comes with Pavilion Node.app); `pavilion-node accounts` lists them here", exe.display()))?;
        if !std::process::Command::new("/usr/bin/open").arg(&app).status()?.success() { bail!("couldn't open {}", app.display()); }
        return Ok(());
    }
    #[cfg(not(target_os = "macos"))]
    {
        let name = if cfg!(windows) { "pavilion-accounts.exe" } else { "pavilion-accounts" };
        let beside = exe.parent().map(|d| d.join(name)).filter(|p| p.is_file());
        let prog = beside.unwrap_or_else(|| name.into());
        std::process::Command::new(&prog).spawn().map_err(|e| anyhow!("couldn't start {} ({e}); it comes with the Linux and Windows installs", prog.display()))?;
        Ok(())
    }
}

/* ---------------------------------------------------------------- the list */

/// The AI tools on this computer that have a plan login, and whether each says it is signed in, for setup's checkboxes. Each
/// tool is asked itself (`claude auth status`, `codex login status`); its files are never read, and nothing it says but yes
/// or no is kept. `signed_in` is null for one that can't say.
pub async fn found() -> Vec<Value> {
    let mut out = vec![];
    for (harness, args, yes) in [("claude-code", &["auth", "status", "--json"][..], "\"loggedIn\":true"), ("codex", &["login", "status"][..], "usingchatgpt"), ("grok", &[][..], "")] {
        let p = crate::slot_auth::by_harness(harness).expect("a known harness");
        let Some(exe) = tool(p.cli).filter(|_| PLANS.contains(&harness)) else { continue };
        let signed = if args.is_empty() { None } else {
            let mut c = tokio::process::Command::new(&exe);
            c.args(args).stdin(std::process::Stdio::null()).current_dir(std::env::temp_dir());
            crate::sandbox::output_tail(c, 16 << 10, Some(std::time::Duration::from_secs(15))).await.ok().map(|o| {
                let said: String = [o.stdout, o.stderr].iter().flat_map(|b| String::from_utf8_lossy(b).chars().filter(|c| !c.is_whitespace()).collect::<Vec<_>>()).collect();
                o.status.success() && (said.contains(yes) || said.to_lowercase().contains(yes))
            })
        };
        let have = crate::accounts::load().iter().any(|s| s.harness == harness && s.boxed && !s.signed_out);
        out.push(json!({ "harness": harness, "provider": p.name, "vendor": crate::slot_auth::vendor_name(harness), "signed_in": signed, "added": have }));
    }
    out
}
/// A tool on the PATH, or where its own installer puts it (an app's PATH is short).
fn tool(cli: &str) -> Option<std::path::PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(std::path::PathBuf::from);
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(h) = home { for d in [".local/bin", ".claude/local", ".grok/bin", ".npm-global/bin", "AppData/Roaming/npm"] { dirs.push(h.join(d)); } }
    if cfg!(target_os = "macos") { dirs.push("/opt/homebrew/bin".into()); }
    if cfg!(unix) { dirs.push("/usr/local/bin".into()); }
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd"] } else { &[""] };
    dirs.iter().filter(|d| d.is_absolute()).find_map(|d| exts.iter().map(|e| d.join(format!("{cli}{e}"))).find(|p| p.is_file()))
}

/// This machine's slots, as the app draws them. The same facts the pavilion gets (accounts.rs `report`), with words for
/// each provider and times as ISO 8601 UTC; never a credential.
pub fn list() -> Value {
    let now = now_ms();
    let held = crate::accounts::current();
    let (all, own) = (crate::accounts::load(), crate::accounts::own());
    let slots: Vec<Value> = all.iter().map(|s| {
        let same = crate::accounts::same_login(&all, &s.id);
        let rep = held.as_array().and_then(|a| a.iter().find(|r| r["slot"] == s.id.as_str())).cloned().unwrap_or(Value::Null);
        let p = crate::slot_auth::by_harness(&s.harness);
        let today = crate::accounts::day_of(now);
        // A general key's or a service key's service names the vendor; else the harness's own provider does.
        let service = crate::slot_auth::general(&s.provider).map(|g| g.name).or(crate::slot_auth::service(&s.provider).map(|v| v.name));
        let base_host = crate::slot_auth::base_parts(&s.base).ok().map(|(h, _)| h);
        json!({
            "slot": s.id, "harness": s.harness, "provider": p.map(|p| p.name).or(service).unwrap_or(&s.harness), "vendor": service.unwrap_or(crate::slot_auth::vendor_name(&s.harness)),
            "service": s.provider, "model": s.model, "api": s.api, "host": base_host,
            "label": s.label, "auth": crate::accounts::auth_word(s), "state": if rep.is_null() { json!(crate::accounts::state_of(s, false, now)) } else { rep["state"].clone() },
            "limited_until": iso(s.out_until(now)), "last_used_at": iso(s.last_used_at), "last_limited_at": iso(s.last_limited_at), "added_at": iso(Some(s.added_at).filter(|a| *a > 0)),
            "used_today": if s.tokens_day == today { s.tokens_today } else { 0 }, "plan": s.plan.as_ref().map(crate::plan_usage::report),
            // Another plan here that is the same account: for the person at this computer, never the pavilion.
            "same_as": same.as_ref().map(|o| &o.label), "same_sure": same.as_ref().map(|o| o.sure),
            // Its saved limit resets, the same: a press here spends one, nothing else does.
            "resets": crate::accounts::resets_to_use(s, &own).map(|r| json!({ "left": r.left, "first_ends": iso(r.first_ends.filter(|t| *t > now)) })),
        })
    }).collect();
    let st = crate::state::load().ok();
    json!({
        "v": V,
        "node": st.as_ref().map(|s| json!({ "pavilion": s.pavilion, "machine": s.machine, "name": s.name, "gate": s.gate, "running": crate::monitor::running(), "paused": crate::state::paused() })),
        "person": person_view(),
        "slots": slots,
        // A plan is signed in inside its own VM, so nothing of the provider's has to be installed here.
        "plans": PLANS,
        "terms": crate::accounts::TERMS_LINE,
        "max_slots": 12,
        // Pavilion credits for your own work on this machine: off unless turned on here (WORK-ROUTING §21e).
        "credits": crate::accounts::credits_on(),
    })
}

/// A service's `/v1/models`: ids, names, context and price per million tokens where it says them; for OpenRouter only the
/// models that take tools (an agent needs them). At most 2 000, sorted by name; anything that isn't a plain model id is
/// left out. No redirect is followed, so the key never goes anywhere but this address; a custom service's is checked at
/// the connection (slot_auth.rs `public_client`).
async fn list_models(custom: bool, host: &str, path: &str, key: &str) -> Result<Vec<Value>> {
    use crate::slot_auth as sa;
    if custom && sa::through_proxy(host) { bail!("{}", sa::THROUGH_PROXY); }
    let http = if custom { sa::public_client()? } else { crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()? };
    let mut rb = http.get(format!("https://{host}{path}/v1/models")).timeout(std::time::Duration::from_secs(20)).header("accept", "application/json");
    if !key.is_empty() { rb = rb.bearer_auth(key); }
    let mut res = rb.send().await.map_err(|e| anyhow!("couldn't reach the service: {}", why(&e.without_url())))?;
    let status = res.status();
    if status.as_u16() == 401 || status.as_u16() == 403 { bail!("the service refused this key ({status})"); }
    if !status.is_success() { bail!("the service answered {status} for its model list"); }
    let mut bytes = vec![];
    while let Some(c) = res.chunk().await.map_err(|e| e.without_url())? { if bytes.len() + c.len() > 16 << 20 { bail!("the model list is too large"); } bytes.extend_from_slice(&c); }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| anyhow!("the service's model list isn't JSON"))?;
    Ok(models_from(&v))
}
/// An error's innermost words: reqwest's own say only "error sending request".
fn why(e: &dyn std::error::Error) -> String { let mut e = e; while let Some(s) = e.source() { e = s; } e.to_string() }
pub fn models_from(v: &Value) -> Vec<Value> {
    let per_m = |x: &Value| x.as_str().and_then(|s| s.parse::<f64>().ok()).or(x.as_f64()).filter(|p| *p >= 0.0).map(|p| (p * 1e6 * 100.0).round() / 100.0);
    let mut out: Vec<Value> = v["data"].as_array().into_iter().flatten().filter_map(|m| {
        let id = m["id"].as_str().filter(|i| crate::slot_auth::general_model_ok(i))?;
        if let Some(sp) = m["supported_parameters"].as_array() { if !sp.iter().any(|p| p == "tools") { return None; } }
        let name = m["name"].as_str().map(|n| n.chars().filter(|c| !c.is_control()).take(120).collect::<String>()).unwrap_or_else(|| id.to_string());
        Some(json!({ "id": id, "name": name, "context": m["context_length"].as_u64().or(m["context_window"].as_u64()),
            "in_per_m": per_m(&m["pricing"]["prompt"]), "out_per_m": per_m(&m["pricing"]["completion"]) }))
    }).take(2000).collect();
    out.sort_by(|a, b| a["name"].as_str().unwrap_or("").to_lowercase().cmp(&b["name"].as_str().unwrap_or("").to_lowercase()));
    out
}

/// The kinds of key the app can add, in its menu's order. `chat_only` ones are for the web vault, never kept here. Pi is
/// offered only where its image is (agent.rs `PI_IMAGE`).
pub fn key_kinds(pi: bool) -> Value {
    use crate::slot_auth as sa;
    let mut v = vec![
        json!({ "id": "anthropic", "name": "Anthropic", "harnesses": ["claude-code"], "prefix": "sk-ant-" }),
        json!({ "id": "openai", "name": "OpenAI", "harnesses": ["codex"], "prefix": "sk-" }),
        json!({ "id": "google", "name": "Google AI Studio", "harnesses": ["gemini-cli"], "prefix": "AIza" }),
    ];
    for g in sa::GENERALS {
        v.push(json!({ "id": g.id, "name": g.name, "harnesses": sa::GENERAL_HARNESSES.into_iter().filter(|h| pi || *h != "pi").collect::<Vec<_>>(), "default_harness": if pi { "pi" } else { "claude-code" }, "apis": g.apis,
            "prefix": g.prefixes.first(), "needs_model": true, "needs_base": g.id == "custom" }));
    }
    for s in sa::SERVICES { v.push(json!({ "id": s.id, "name": s.name, "service": true, "host": s.host, "prefix": s.prefixes.first() })); }
    v.push(json!({ "id": "sponsoredtokens", "name": "Sponsored Tokens", "chat_only": true }));
    Value::Array(v)
}

/* ---------------------------------------------------------------- a plan's own sign-in, on a terminal of the node's */

/// The plans this version can sign in, in the order they are offered.
pub const PLANS: &[&str] = &["claude-code", "codex"];
/// Hosts a sign-in may send the person to; a link to any of them is offered to the app as a button.
const SIGN_IN_HOSTS: &[&str] = &["claude.ai", "claude.com", "console.anthropic.com", "platform.claude.com", "auth.openai.com", "chatgpt.com", "auth.x.ai", "accounts.x.ai", "grok.com"];

/// The https links in a piece of shown text whose host is a sign-in host (the CLI usually opens the browser itself; the
/// app offers the link too, in case it didn't).
pub fn sign_in_links(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = text;
    while let Some(i) = rest.find("https://") {
        let tail = &rest[i..];
        let end = tail.find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>' || c.is_control()).unwrap_or(tail.len());
        let url = tail[..end].trim_end_matches(['.', ',', ')', ']']);
        // Read as a browser reads it: `https://claude.ai\@evil.example/` isn't Claude's.
        let ours = reqwest::Url::parse(url).is_ok_and(|u| u.username().is_empty() && u.password().is_none() && u.port().is_none() && u.host_str().is_some_and(|h| SIGN_IN_HOSTS.contains(&h))) && !url.contains('\\');
        if ours && url.len() <= 4096 && !out.iter().any(|u| u == url) { out.push(url.to_string()); }
        rest = &tail[end.max(8)..];
    }
    out
}

/// Runs the provider's own sign-in for the app: its output as JSON lines, and
/// each line the app writes to stdin typed into it (Enter after each). The app closing stdin, or writing `\u0003`
/// alone, cancels it, and nothing is kept.
fn add_app(harness: &'static str, label: &str) -> Result<()> {
    crate::accounts::can_add(harness)?;
    let p = crate::slot_auth::by_harness(harness).expect("a known harness");
    let h = tokio::runtime::Handle::current();
    let id = crate::accounts::plan_id(harness, label)?;
    emit(&json!({ "t": "started", "provider": p.name, "label": label, "terms": crate::accounts::TERMS_LINE }));
    if h.block_on(crate::agent::plan_image(harness)).is_none() { h.block_on(crate::agent_image::ensure(&|l| emit(&json!({ "t": "text", "text": format!("{l}\n") }))))?; }
    // The provider's own sign-in, in the slot's own VM, on a terminal the app shows.
    h.block_on(crate::accounts::before_sign_in(&id))?;
    let b = h.block_on(crate::plan_box::LoginBox::start(&id, harness, None, 1200))?;
    let r = show_sign_in(harness, &b).and_then(|_| h.block_on(crate::accounts::keep_plan(&b, &id, harness, label)));
    h.block_on(b.close()); // a new sign-in that wasn't kept is deleted here (`before_sign_in`)
    let same = r?;
    emit(&json!({ "t": "done", "slot": id, "harness": harness, "label": label, "auth": "plan", "same_as": same.as_ref().map(|o| &o.label), "same_sure": same.as_ref().map(|o| o.sure) }));
    Ok(())
}
fn show_sign_in(harness: &str, b: &crate::plan_box::LoginBox) -> Result<()> {
    let (program, args) = b.sign_in(harness)?;
    let mut pty = crate::pty::spawn(&program, &args.iter().map(String::as_str).collect::<Vec<_>>(), &[])?;
    // What the CLI prints, read on a thread of its own: a terminal's output may stay open past the program's end
    // (ConPTY until it is closed), so the end is the program's, seen below.
    let mut reader = pty.reader()?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        loop { match reader.read(&mut buf) { Ok(0) => break, Ok(n) => { if tx.send(buf[..n].to_vec()).is_err() { break; } } Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue, Err(_) => break } }
        buf.iter_mut().for_each(|b| *b = 0);
    });
    let mut writer = pty.writer()?;
    // What the person types in the app, typed into the CLI's terminal.
    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c2 = cancelled.clone();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else { break };
            if line == "\u{3}" { break; }
            // Arrow keys and Enter for the CLIs' menus, by name; anything else is text followed by Enter.
            let bytes: Vec<u8> = match line.as_str() { "\u{1b}[A" | "\u{1b}[B" => line.into_bytes(), "" => b"\r".to_vec(), _ => [line.as_bytes(), b"\r"].concat() };
            if writer.write_all(&bytes).and_then(|_| writer.flush()).is_err() { return; }
        }
        c2.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    let (mut carry, mut line, mut offered, mut ended_at) = (Vec::<u8>::new(), String::new(), Vec::<String>::new(), None::<std::time::Instant>);
    // A link is offered once it is whole: something came after it, or the program paused.
    let links = |line: &mut String, all: bool, offered: &mut Vec<String>| {
        let upto = if all { line.len() } else { line.rfind(char::is_whitespace).unwrap_or(0) };
        for u in sign_in_links(&line[..upto]) { if !offered.contains(&u) { emit(&json!({ "t": "url", "url": u })); offered.push(u); } }
        if !all { line.drain(..upto); }
    };
    loop {
        if cancelled.load(std::sync::atomic::Ordering::Relaxed) { pty.kill(); bail!("the sign-in was cancelled; nothing was kept"); }
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(mut chunk) => {
                carry.extend_from_slice(&chunk);
                chunk.iter_mut().for_each(|b| *b = 0);
                let valid = readable(&mut carry);
                let raw = String::from_utf8_lossy(&carry[..valid]).into_owned();
                let whole = raw.len() - open_escape(&raw);
                let text = crate::onboard::strip_ansi(&raw[..whole]);
                carry.drain(..whole);
                if text.is_empty() { continue; }
                emit(&json!({ "t": "text", "text": mask_long_runs(&text) }));
                line.push_str(&text);
                links(&mut line, false, &mut offered);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => links(&mut line, true, &mut offered),
        }
        // The program ended: what it printed last is read for a moment more, then the sign-in is over.
        if ended_at.is_none() && matches!(pty.try_wait(), Ok(Some(_))) { ended_at = Some(std::time::Instant::now()); }
        if ended_at.is_some_and(|t| t.elapsed() > std::time::Duration::from_millis(600)) { break; }
    }
    carry.iter_mut().for_each(|b| *b = 0);
    let code = pty.wait()?;
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) { bail!("the sign-in was cancelled; nothing was kept"); }
    if code != 0 { bail!("the sign-in stopped; nothing was kept"); }
    Ok(())
}

/// How many bytes at the end are a terminal escape that isn't whole yet (64 KB at most: anything longer is no escape).
fn open_escape(s: &str) -> usize {
    let Some(i) = s.rfind('\u{1b}') else { return 0 };
    let t = &s[i + 1..];
    let open = match t.chars().next() { None => true, Some('[') => !t[1..].contains(|c| ('\u{40}'..='\u{7e}').contains(&c)), Some(']') => !t.contains('\u{7}'), _ => false };
    if open && s.len() - i < 64 << 10 { s.len() - i } else { 0 }
}

/// A sign-in shows no token, and this makes sure of it: any run of 40 or more token characters outside an https link is
/// shown as "[hidden]". No word or code a person needs to read is that long, and links are offered whole as buttons.
pub fn mask_long_runs(text: &str) -> String {
    const LONG: usize = 40;
    let tok = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let mut out = String::with_capacity(text.len());
    let (mut run, mut in_url) = (String::new(), false);
    let flush = |run: &mut String, out: &mut String, in_url: bool| {
        if !in_url && run.chars().count() >= LONG { out.push_str("[hidden]"); } else { out.push_str(run); }
        run.clear();
    };
    let mut i = 0;
    while i < text.len() {
        if !in_url && text[i..].starts_with("https://") { flush(&mut run, &mut out, false); in_url = true; }
        let c = text[i..].chars().next().unwrap();
        if in_url && (c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>') { in_url = false; }
        if tok(c) { run.push(c); } else { flush(&mut run, &mut out, in_url); out.push(c); }
        i += c.len_utf8();
    }
    flush(&mut run, &mut out, in_url);
    out
}

/* ---------------------------------------------------------------- the person on this computer */

/// The person's own key on this computer: a P-256 key made here when they signed in, kept beside the node's own key and
/// readable only by this user. The pavilion knows it as an accounts key (gate/src/oauth.ts): it can read that person's
/// own accounts and set their order, nothing else, so a copy of this file can't reach projects, money or members.
#[derive(serde::Serialize, serde::Deserialize)]
struct Person { v: u32, gate: String, pavilion: String, key: String, public: String, secret: String, member: String, role: String, at: u64 }
impl Drop for Person { fn drop(&mut self) { use zeroize::Zeroize; self.secret.zeroize(); } }

fn person_path() -> std::path::PathBuf { crate::state::dir().join(PERSON_FILE) }
fn person_load() -> Option<Person> { person_at(&person_path()) }
fn person_at(p: &std::path::Path) -> Option<Person> {
    let b = Zeroizing::new(std::fs::read(p).ok()?);
    serde_json::from_slice::<Person>(&b).ok()
}
/// The same for another folder of this computer (pavilions.rs).
pub fn person_key_in(d: &std::path::Path) -> Option<String> { person_at(&d.join(PERSON_FILE)).map(|p| p.key.clone()) }
/// The key id of the person signed in to the accounts app here, if one is (accounts.rs binds new slots to it too).
pub fn person_key() -> Option<String> { person_load().map(|p| p.key.clone()) }
/// The member name of the person signed in to the accounts app here, if one is: whose a plan added now becomes.
pub fn person_name() -> Option<String> { person_load().map(|p| if p.member.is_empty() { p.key.clone() } else { p.member.clone() }) }
fn person_view() -> Value {
    match person_load() {
        Some(p) => json!({ "member": p.member, "role": p.role, "key": p.key, "pavilion": p.pavilion, "since": iso(Some(p.at)) }),
        None => Value::Null,
    }
}
fn signing_key(p: &Person) -> Result<p256::ecdsa::SigningKey> {
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(&p.secret).map_err(|_| anyhow!("{} is damaged", PERSON_FILE))?);
    p256::ecdsa::SigningKey::from_slice(&raw).map_err(|_| anyhow!("{} is damaged", PERSON_FILE))
}
/// base64url(SHA-256("P-256:" + raw public key)), 22 characters, as the Gate computes a key's id.
pub fn p256_key_id(raw_public: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"P-256:"); h.update(raw_public);
    b64u(&h.finalize())[..22].to_string()
}
/// What a member request signs (gate/src/auth.ts `canonical`).
pub fn canonical(host: &str, method: &str, path_and_query: &str, time: &str, nonce: &str, body: &[u8]) -> String {
    ["pavilion-v1", &host.to_lowercase(), &method.to_uppercase(), path_and_query, time, nonce, &b64u(&Sha256::digest(body))].join("\n")
}
/// The four headers of a member request signed by `key` (ECDSA P-256 with SHA-256, the signature as r‖s).
pub fn sign_headers(key: &p256::ecdsa::SigningKey, key_id: &str, url: &reqwest::Url, method: &str, body: &[u8]) -> Vec<(&'static str, String)> {
    use p256::ecdsa::signature::Signer;
    let time = (now_ms() / 1000).to_string();
    let nonce = crate::signing::random_b64(18);
    let host = match url.port() { Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")), None => url.host_str().unwrap_or("").to_string() };
    let pq = match url.query() { Some(q) => format!("{}?{q}", url.path()), None => url.path().to_string() };
    let sig: p256::ecdsa::Signature = key.sign(canonical(&host, method, &pq, &time, &nonce, body).as_bytes());
    vec![("x-pavilion-key", key_id.to_string()), ("x-pavilion-time", time), ("x-pavilion-nonce", nonce), ("x-pavilion-signature", b64u(&sig.to_bytes()))]
}

fn computer_name() -> String {
    #[cfg(unix)]
    let n = { let mut b = [0u8; 256]; if unsafe { libc::gethostname(b.as_mut_ptr() as *mut libc::c_char, b.len()) } == 0 { String::from_utf8_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(0)]).to_string() } else { String::new() } };
    #[cfg(windows)]
    let n = std::env::var("COMPUTERNAME").unwrap_or_default();
    let n: String = n.trim_end_matches(".local").chars().filter(|c| c.is_alphanumeric() || " -_.'’".contains(*c)).take(30).collect();
    if n.is_empty() { "computer".into() } else { n }
}

/// Opens a link in the person's browser, by argument list (never a shell), and only an https or loopback-http one.
pub fn open_browser(url: &str) {
    if !(url.starts_with("https://") || url.starts_with("http://127.0.0.1:")) { return; }
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("/usr/bin/open").arg(url).status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32.exe").arg("url.dll,FileProtocolHandler").arg(url).status();
    let _ = r;
}

/// Signs the person in on this computer: the pavilion's own sign-in page in their browser (they allow it with their
/// console key or a passkey), back to a one-time listener on 127.0.0.1, then `POST /oauth/token` signed by the new key.
async fn person_sign_in(open: bool) -> Result<()> {
    let st = crate::state::load().context("this computer hasn't joined a pavilion yet: run pavilion-node join first")?;
    let gate = reqwest::Url::parse(&st.gate).context("the pavilion's address in state.json is damaged")?;
    let key = p256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    let public = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let key_id = p256_key_id(&public);
    let verifier = Zeroizing::new(crate::signing::random_b64(32));
    let challenge = b64u(&Sha256::digest(verifier.as_bytes()));
    let state = crate::signing::random_b64(24);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let redirect = format!("http://127.0.0.1:{}/oauth", listener.local_addr()?.port());
    let mut url = gate.join("/oauth/authorize")?;
    url.query_pairs_mut().append_pair("response_type", "code").append_pair("client_id", CLIENT_ID).append_pair("redirect_uri", &redirect)
        .append_pair("code_challenge", &challenge).append_pair("code_challenge_method", "S256").append_pair("state", &state)
        .append_pair("pavilion", &st.pavilion).append_pair("key", &key_id).append_pair("scope", "accounts");
    emit(&json!({ "t": "url", "url": url.as_str(), "words": "Allow it in your browser, on the pavilion's own page." }));
    if open { open_browser(url.as_str()); }
    // One answer, from the browser, within ten minutes.
    let code = tokio::time::timeout(std::time::Duration::from_secs(600), wait_for_code(&listener, &state)).await.map_err(|_| anyhow!("no answer from the browser in 10 minutes; try again"))??;
    let body = serde_json::to_vec(&json!({ "grant_type": "authorization_code", "code": code.as_str(), "code_verifier": verifier.as_str(), "client_id": CLIENT_ID,
        "redirect_uri": redirect, "alg": "P-256", "publicKey": b64u(&public), "name": computer_name() }))?;
    let token_url = gate.join("/oauth/token")?;
    let mut rb = crate::tls::client().post(token_url.clone()).header("content-type", "application/json");
    for (k, v) in sign_headers(&key, &key_id, &token_url, "POST", &body) { rb = rb.header(k, v); }
    let res = rb.body(body).send().await.map_err(|e| anyhow!("couldn't reach the pavilion: {}", e.without_url()))?;
    let ok = res.status().is_success();
    let v: Value = res.json().await.unwrap_or(Value::Null);
    if !ok { bail!("the pavilion refused it: {}", v["error_description"].as_str().or(v["error"].as_str()).unwrap_or("unknown error")); }
    let p = Person { v: 1, gate: st.gate.clone(), pavilion: st.pavilion.clone(), key: key_id, public: b64u(&public), secret: b64u(&key.to_bytes()),
        member: v["member"].as_str().unwrap_or("").chars().take(80).collect(), role: v["role"].as_str().unwrap_or("").chars().take(16).collect(), at: now_ms() };
    crate::state::write_private(&person_path(), &Zeroizing::new(serde_json::to_vec_pretty(&p)?))?;
    emit(&json!({ "t": "done", "person": person_view() }));
    Ok(())
}

/// Waits for the browser to come back to the loopback address with the code for this `state`. Anything else gets a 404
/// and is ignored; an `error` (the person said no) ends it.
async fn wait_for_code(listener: &tokio::net::TcpListener, state: &str) -> Result<Zeroizing<String>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let (mut s, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() { continue; }
        let mut buf = vec![0u8; 8192];
        let n = match tokio::time::timeout(std::time::Duration::from_secs(10), s.read(&mut buf)).await { Ok(Ok(n)) => n, _ => continue };
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        buf.iter_mut().for_each(|b| *b = 0);
        let target = req.lines().next().and_then(|l| l.strip_prefix("GET ")).and_then(|l| l.split(' ').next()).unwrap_or("");
        let Some(q) = target.strip_prefix("/oauth?") else { let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await; continue; };
        let pairs: Vec<(String, String)> = url_pairs(q);
        let get = |k: &str| pairs.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone());
        let page = |title: &str, words: &str| format!("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>{title}</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:420px;margin:64px auto;padding:0 16px;color:#17171a;background:#f6f4ef}}@media(prefers-color-scheme:dark){{body{{color:#f2f0ea;background:#0f1012}}}}</style><h1 style='font-size:22px;font-weight:600'>{title}</h1><p>{words}</p>");
        let answer = |html: String| format!("HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{html}", html.len());
        if get("state").as_deref() != Some(state) { let _ = s.write_all(answer(page("That wasn't this sign-in", "Start it again from Pavilion Accounts.")).as_bytes()).await; continue; }
        if let Some(e) = get("error") {
            let _ = s.write_all(answer(page("Not signed in", "Nothing was kept. You can close this tab.")).as_bytes()).await;
            bail!("the sign-in wasn't allowed ({})", e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect::<String>());
        }
        let Some(code) = get("code") else { continue };
        let _ = s.write_all(answer(page("Signed in", "Go back to Pavilion Accounts. You can close this tab.")).as_bytes()).await;
        return Ok(Zeroizing::new(code));
    }
}
fn url_pairs(q: &str) -> Vec<(String, String)> {
    let dec = |s: &str| -> String {
        let b = s.as_bytes(); let mut out = Vec::with_capacity(b.len()); let mut i = 0;
        while i < b.len() {
            match b[i] { b'+' => { out.push(b' '); i += 1; } b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) { Ok(v) => { out.push(v); i += 3; } Err(_) => { out.push(b'%'); i += 1; } } }
                c => { out.push(c); i += 1; } }
        }
        String::from_utf8_lossy(&out).to_string()
    };
    q.split('&').filter_map(|p| { let (a, b) = p.split_once('=').unwrap_or((p, "")); (!a.is_empty()).then(|| (dec(a), dec(b))) }).collect()
}

async fn person_sign_out() -> Result<()> {
    let Some(p) = person_load() else { emit(&json!({ "t": "done", "person": null })); return Ok(()) };
    // The pavilion forgets the key too (an accounts key may remove itself, gate/src/oauth.ts); if it can't be reached the
    // key is still forgotten here, and the person removes it from Members.
    let gone = signed(&p, "DELETE", "/members/me/phone", None).await.is_ok();
    let path = person_path();
    if let Ok(m) = std::fs::metadata(&path) { let _ = std::fs::write(&path, vec![0u8; m.len() as usize]); }
    std::fs::remove_file(&path).ok();
    emit(&json!({ "t": "done", "person": null, "removed_from_pavilion": gone }));
    Ok(())
}

/// A member request to the person's own pavilion, signed by their key on this computer.
async fn signed(p: &Person, method: &str, rest: &str, body: Option<Vec<u8>>) -> Result<Value> {
    let base = reqwest::Url::parse(&p.gate).context("the pavilion's address is damaged")?;
    let url = base.join(&format!("/p/{}{rest}", p.pavilion))?;
    let key = signing_key(p)?;
    let bytes = body.unwrap_or_default();
    let m = reqwest::Method::from_bytes(method.as_bytes())?;
    let mut rb = crate::tls::builder().timeout(std::time::Duration::from_secs(20)).build()?.request(m, url.clone());
    for (k, v) in sign_headers(&key, &p.key, &url, method, &bytes) { rb = rb.header(k, v); }
    if !bytes.is_empty() { rb = rb.header("content-type", "application/json").body(bytes); }
    let res = rb.send().await.map_err(|e| anyhow!("couldn't reach the pavilion: {}", e.without_url()))?;
    let status = res.status();
    let v: Value = res.json().await.unwrap_or(Value::Null);
    if status.as_u16() == 401 && v["error"].as_str().is_some_and(|e| e.contains("not a member")) { bail!("this computer's sign-in was removed in the pavilion: sign in again"); }
    if !status.is_success() { bail!("{}", v["error"].as_str().unwrap_or(status.canonical_reason().unwrap_or("the pavilion refused it"))); }
    Ok(v)
}

/* ---------------------------------------------------------------- the order */

fn places_of(order: &Value) -> Vec<crate::accounts::Place> {
    order.as_array().map(|a| a.iter().filter_map(|e| {
        if e["credits"] == true { Some(crate::accounts::Place::Credits { credits: true }) }
        else { Some(crate::accounts::Place::Account { harness: e["harness"].as_str()?.to_string(), label: e["label"].as_str()?.to_string() }) }
    }).collect()).unwrap_or_default()
}

/// The person's order and their accounts on every machine, as the pavilion has them; a copy of the order is kept here
/// for the node's own use (accounts.rs `pick_own`).
async fn order_get() -> Result<Value> {
    let p = person_load().ok_or_else(|| anyhow!("sign in on this computer first (Sign in, in Pavilion Accounts)"))?;
    let order = signed(&p, "GET", "/work/order", None).await?;
    let slots = signed(&p, "GET", "/work/slots", None).await.unwrap_or(Value::Null);
    let _ = crate::accounts::keep_order(&places_of(&order["order"]));
    // GET /work/slots answers a list (older Gates: `{slots: […]}`).
    let slots = if slots.is_array() { slots } else { slots["slots"].clone() };
    Ok(json!({ "t": "order", "order": order, "slots": slots, "read_at": iso(Some(now_ms())) }))
}

/// Checks an order the app sends before it is signed: `{"order": [{harness, label} | {credits: true}, …] | null}`.
pub fn check_order(raw: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(raw).map_err(|_| anyhow!("the order is JSON: {{\"order\": [...]}}"))?;
    let order = &v["order"];
    if order.is_null() { return Ok(json!({ "order": null })); }
    let list = order.as_array().ok_or_else(|| anyhow!("order is a list"))?;
    if list.len() > MAX_ORDER { bail!("at most {MAX_ORDER} places in an order"); }
    let mut out = vec![];
    for e in list {
        if e["credits"] == true { out.push(json!({ "credits": true })); continue; }
        let h = e["harness"].as_str().and_then(crate::accounts::harness_of).ok_or_else(|| anyhow!("each place is {{harness, label}} or {{credits: true}}"))?;
        let l = e["label"].as_str().filter(|l| crate::accounts::label_ok(l)).ok_or_else(|| anyhow!("a label is a short lower-case name"))?;
        out.push(json!({ "harness": h, "label": l }));
    }
    Ok(json!({ "order": out }))
}

async fn order_set(raw: &str) -> Result<Value> {
    let p = person_load().ok_or_else(|| anyhow!("sign in on this computer first (Sign in, in Pavilion Accounts)"))?;
    let body = check_order(raw)?;
    let v = signed(&p, "PUT", "/work/order", Some(serde_json::to_vec(&body)?)).await?;
    let _ = crate::accounts::keep_order(&places_of(&v["order"]));
    Ok(json!({ "t": "order", "order": v }))
}

/// How much of a program's output can be read as text now; a letter cut in two waits for its other half. A byte that is
/// no text becomes `?`: it used to hold back everything after it, the sign-in link included (audit of 21 Dec 2026).
fn readable(b: &mut [u8]) -> usize {
    let mut at = 0;
    loop {
        let (ok, bad) = match std::str::from_utf8(&b[at..]) { Ok(_) => return b.len(), Err(e) => (e.valid_up_to(), e.error_len()) };
        let Some(n) = bad else { return at + ok };
        b[at + ok..at + ok + n].fill(b'?');
        at += ok + n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_byte_that_isnt_text_doesnt_stop_what_comes_after_it() {
        let mut c = b"a\xffb\xc3".to_vec(); // a stray byte, and the first half of a letter
        assert_eq!((readable(&mut c), &c[..3]), (3, &b"a?b"[..]));
        c.drain(..3);
        c.push(0xa9);
        assert_eq!((readable(&mut c), std::str::from_utf8(&c).unwrap()), (2, "\u{e9}"));
    }

    /// A member request signed here checks as the Gate checks it: the canonical text, the key id, r‖s.
    #[test]
    fn a_request_signed_by_the_persons_key_checks_as_the_gate_checks_it() {
        use p256::ecdsa::signature::Verifier;
        let key = p256::ecdsa::SigningKey::from_slice(&[3u8; 32]).unwrap();
        let public = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        assert_eq!(public.len(), 65);
        let id = p256_key_id(&public);
        assert_eq!(id.len(), 22);
        let url = reqwest::Url::parse("https://gate.example:8443/p/acme/work/order?project=p1").unwrap();
        let h = sign_headers(&key, &id, &url, "PUT", b"{\"order\":null}");
        let get = |k: &str| h.iter().find(|(a, _)| *a == k).unwrap().1.clone();
        assert_eq!(get("x-pavilion-key"), id);
        let msg = canonical("gate.example:8443", "PUT", "/p/acme/work/order?project=p1", &get("x-pavilion-time"), &get("x-pavilion-nonce"), b"{\"order\":null}");
        let sig = p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(get("x-pavilion-signature")).unwrap()).unwrap();
        assert!(key.verifying_key().verify(msg.as_bytes(), &sig).is_ok());
        assert!(msg.starts_with("pavilion-v1\ngate.example:8443\nPUT\n/p/acme/work/order?project=p1\n"));
    }

    /// Only links to the providers' own sign-in pages are offered as buttons; anything else stays text.
    #[test]
    fn sign_in_links_are_the_providers_own() {
        let t = "Browser didn't open? Use the url below to sign in:\nhttps://claude.ai/oauth/authorize?code=true&client_id=abc&state=x. Then https://evil.example/claude.ai and https://auth.openai.com/oauth/authorize?x=1";
        assert_eq!(sign_in_links(t), vec!["https://claude.ai/oauth/authorize?code=true&client_id=abc&state=x".to_string(), "https://auth.openai.com/oauth/authorize?x=1".to_string()]);
        assert!(sign_in_links("https://claude.ai.evil.example/x").is_empty());
        for u in ["https://claude.ai:x@evil.example/", "https://claude.ai@evil.example/", "https://claude.ai\\@evil.example/", "https://me@claude.ai/", "https://claude.ai:444/x"] { assert!(sign_in_links(u).is_empty(), "{u}"); }
        assert!(sign_in_links("no links").is_empty());
    }

    /// What reaches the app never holds a long secret-like run, even one split from its `sk-ant-` start; links stay.
    #[test]
    fn long_runs_are_hidden_but_links_and_words_stay() {
        let piece = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdEf";
        assert_eq!(mask_long_runs(&format!("│ {piece} │")), "│ [hidden] │");
        assert_eq!(mask_long_runs("Paste code here if prompted > "), "Paste code here if prompted > ");
        let url = format!("https://claude.ai/oauth/authorize?code_challenge={piece}&state=x");
        assert_eq!(mask_long_runs(&format!("open {url} now")), format!("open {url} now"));
        assert_eq!(mask_long_runs(&format!("{url}\n{piece}")), format!("{url}\n[hidden]"));
        assert_eq!(mask_long_runs("short-words_and 1234"), "short-words_and 1234");
    }

    /// An order from the app: accounts and credits, nothing else, in the pavilion's words for providers.
    #[test]
    fn an_order_from_the_app_is_checked_before_it_is_signed() {
        let v = check_order(r#"{"order":[{"harness":"claude","label":"work"},{"harness":"codex","label":"personal","x":1},{"credits":true}]}"#).unwrap();
        assert_eq!(v, json!({ "order": [{ "harness": "claude-code", "label": "work" }, { "harness": "codex", "label": "personal" }, { "credits": true }] }));
        assert_eq!(check_order(r#"{"order":null}"#).unwrap(), json!({ "order": null }));
        assert!(check_order(r#"{"order":[{"harness":"bard","label":"x"}]}"#).is_err());
        assert!(check_order(r#"{"order":[{"harness":"codex","label":"Has Spaces"}]}"#).is_err());
        assert!(check_order("not json").is_err());
    }

    /// The loopback answer's query: percent-decoding, and nothing taken from a malformed one.
    #[test]
    fn the_browsers_answer_is_read() {
        let p = url_pairs("code=acme~AbC-_9&state=s%2Bt&error=");
        assert_eq!(p, vec![("code".into(), "acme~AbC-_9".into()), ("state".into(), "s+t".into()), ("error".into(), String::new())]);
        assert_eq!(url_pairs("a=%zz%4"), vec![("a".into(), "%zz%4".into())]);
    }

    /// The app's list never carries a credential: a plan token and an API key are both kept, and neither is in it.
    #[test]
    fn the_list_never_carries_a_credential() {
        crate::accounts::tests::with_home(|| {
            crate::accounts::tests::plan("claude-code", "work");
            crate::accounts::put_key("codex", "mykey", "sk-proj-SECRETSECRETSECRET123").unwrap();
            let l = list().to_string();
            assert!(!l.contains("SECRET"), "{l}");
            assert!(l.contains("\"auth\":\"api-key\"") && l.contains("\"auth\":\"plan\""), "{l}");
            assert!(l.contains("\"vendor\":\"OpenAI\""), "{l}");
        });
    }

    /// The picker's list: plain ids only, tool-taking models only where the service says, prices per million tokens.
    #[test]
    fn a_services_model_list_becomes_the_pickers_choices() {
        let v = serde_json::json!({ "data": [
            { "id": "z-ai/glm-4.6", "name": "Z.AI: GLM 4.6", "context_length": 200000, "pricing": { "prompt": "0.0000006", "completion": "0.0000022" }, "supported_parameters": ["tools", "temperature"] },
            { "id": "some/image-only", "name": "Image only", "supported_parameters": ["temperature"] },
            { "id": "openai/gpt-5:online", "name": "Online" },
            { "id": "bad id\"x", "name": "Bad" },
            { "id": "gpt-5", "context_window": 400000 },
        ] });
        let m = models_from(&v);
        let ids: Vec<&str> = m.iter().map(|x| x["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["gpt-5", "z-ai/glm-4.6"]);
        assert_eq!(m[1]["in_per_m"], 0.6);
        assert_eq!(m[1]["out_per_m"], 2.2);
        assert_eq!(m[0]["context"], 400000);
    }
}
