//! Updates an Owner sends to this computer (docs/MACHINES.md §4e; the owner of the project, 27 Dec 2026: "is there any way
//! we can send an update to a machine"). The pavilion names what, from the short list below; this node decides how.
//!
//!   Gate → node  {t: "machine.update", payload, sig}   payload = base64url of
//!                {v: 1, pavilion, machine, id: "mup_<20 hex>", items: [{item, from, to}], by, issuedAt, expiresAt, order}
//!                signed over `pavilion-machine-update-v1\n<payload>` by the pavilion's key
//!   node → Gate  {t: "machine.update.result", id, status, note?, items?: [{item, ok, version?, note?}]}
//!                status: waiting (the question is on the screen here) | running | done | failed | refused | expired
//!
//! **It never takes a command.** An item is one of `pavilion-node`, `claude-code`, `codex`, `gemini-cli`. Nothing new is
//! ever installed, no address, argument or path is read from the message, and each item is updated only while it is at the
//! version the Owner saw. Homebrew's own formulae stay with the person here: one at a time they move libraries under
//! programs that aren't upgraded with them (packages.rs).
//!
//! **An Owner's own device signs it, always** (order kind `machine-update`, orders.rs), whatever the machine's key list
//! requires: the order covers this machine, the items and both versions, works once and for an hour. On a person's own
//! computer it must be that person's device (access.rs). A pavilion that was broken into can't make one up.
//!
//! **Then the person here says yes**, in this app's own window (devices/ `platform_ask`), for up to eight hours. Only the
//! root-owned ceiling lets it go on alone: `updates: all` for everything on the list, `node-only` or above for
//! `pavilion-node`. Where nobody can be asked (Linux) and the ceiling doesn't say so, it is refused and says what to set.
use crate::devices::{platform_ask, Ask, Decision};
use crate::selfupdate::Level;
use crate::signing::{b64, sha256, unb64};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const KIND: &str = "machine-update";
/// How old an Owner's signature may be when it arrives.
const ORDER_MS: u64 = 3600 * 1000;
/// How long the question stays on the screen.
const ASK_S: u64 = 8 * 3600;
const MAX_ITEMS: usize = 20;
/// The agents' programs this node knows how to update: its id, the program, its npm package.
const TOOLS: &[(&str, &str, &str, &str)] = &[
    ("claude-code", "Claude Code", "claude", "@anthropic-ai/claude-code"),
    ("codex", "Codex CLI", "codex", "@openai/codex"),
    ("gemini-cli", "Gemini CLI", "gemini", "@google/gemini-cli"),
];

#[derive(Clone, Debug, PartialEq)]
pub struct Item { pub item: String, pub from: String, pub to: String }
#[derive(Clone, Debug, PartialEq)]
pub struct Update { pub id: String, pub items: Vec<Item>, pub expires_ms: u64 }

/* ================================================================ what may be asked */

pub fn item_ok(item: &str) -> bool { item == "pavilion-node" || TOOLS.iter().any(|t| t.0 == item) }
fn version_ok(v: &str) -> bool { (1..=60).contains(&v.len()) && v.as_bytes()[0].is_ascii_alphanumeric() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b".+_~:-".contains(&b)) }
/// The items as the one value an order covers: each hashed on its own, sorted, joined by commas. The same in
/// gate/src/machine-updates.ts and console/machine-updates.js, with a shared vector.
pub fn items_value(items: &[Item]) -> String {
    let mut h: Vec<String> = items.iter().map(|i| b64(&sha256(format!("pavilion-machine-update-item-v1\n{}\n{}\n{}", i.item, i.from, i.to).as_bytes()))).collect();
    h.sort();
    h.join(",")
}
fn name_of(item: &str) -> String {
    if item == "pavilion-node" { return "Pavilion Node".into(); }
    TOOLS.iter().find(|t| t.0 == item).map(|t| t.1.to_string()).unwrap_or_else(|| item.to_string())
}
pub fn id_ok(s: &str) -> bool { s.len() == 24 && s.starts_with("mup_") && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

fn verify_sig(pavilion_key: &str, payload: &str, sig: &str) -> bool {
    use ed25519_dalek::{Verifier, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (unb64(pavilion_key), unb64(sig)) else { return false };
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk.as_slice()), ed25519_dalek::Signature::from_slice(&sig)) else { return false };
    VerifyingKey::from_bytes(&pk).is_ok_and(|k| k.verify(format!("pavilion-machine-update-v1\n{payload}").as_bytes(), &sig).is_ok())
}
/// The envelope, read strictly: this pavilion, this machine, in time, and only items from the list.
pub fn check(env: &Value, pavilion: &str, machine: &str, now_ms: u64) -> Result<Update, String> {
    if env["v"] != 1 || env["pavilion"] != pavilion || env["machine"] != machine { return Err("it is for another computer".into()); }
    let id = env["id"].as_str().filter(|s| id_ok(s)).ok_or("its id can't be read")?.to_string();
    let (at, end) = (env["issuedAt"].as_u64().unwrap_or(0), env["expiresAt"].as_u64().unwrap_or(0));
    if at > now_ms + crate::orders::FUTURE_MS { return Err("it is dated in the future (check this computer's clock)".into()); }
    if end <= now_ms || end.saturating_sub(at) > ORDER_MS { return Err("it came too late".into()); }
    let raw = env["items"].as_array().filter(|a| (1..=MAX_ITEMS).contains(&a.len())).ok_or("it names no updates, or too many")?;
    let mut items: Vec<Item> = vec![];
    for x in raw {
        let g = |k: &str| x[k].as_str().unwrap_or_default().to_string();
        let i = Item { item: g("item"), from: g("from"), to: g("to") };
        if !item_ok(&i.item) { return Err("it names something this computer doesn't update for the pavilion".into()); }
        if !version_ok(&i.from) || !version_ok(&i.to) || i.from == i.to { return Err(format!("the versions of {} can't be read", name_of(&i.item))); }
        if items.iter().any(|y| y.item == i.item) { return Err(format!("{} is named twice", name_of(&i.item))); }
        items.push(i);
    }
    Ok(Update { id, items, expires_ms: end })
}
/// Whether an Owner's device signed exactly this. Never "unsigned is fine": in every mode an order must be there and hold.
pub fn signed_by(policy: &crate::orders::Policy, held: &crate::access::Held, st: &crate::state::State, u: &Update, order: &Value, now_ms: u64, seen: &mut dyn FnMut(&str, u64) -> bool) -> Result<String, String> {
    if order["at"].as_u64().is_none_or(|at| now_ms > at.saturating_add(ORDER_MS)) { return Err("it needs an Owner's signature from the last hour".into()); }
    // A person's own computer: their devices only, whoever else is an Owner of the pavilion.
    if let crate::access::Held::Damaged(why) = held { return Err(format!("this computer can't read who may use it ({why})")); }
    if crate::access::personal(held) && !order["key"].as_str().is_some_and(|k| crate::access::owner_keys(held, st).iter().any(|o| o == k)) {
        return Err("this is a person's own computer: only its owner sends updates to it".into());
    }
    let f = crate::orders::fields_of(KIND, &json!({ "items": items_value(&u.items) }));
    match crate::orders::check(policy, st, KIND, &f, order, now_ms, seen)? {
        v @ crate::orders::Verdict::Signed { .. } => Ok(v.by().unwrap_or_else(|| "an Owner".into())),
        crate::orders::Verdict::Unsigned => Err("no Owner's device this computer believes signed it (Machines, Signed commands)".into()),
    }
}
/// Whether this computer's own limits let it go on with nobody here.
pub fn alone(level: Level, items: &[Item]) -> bool {
    level == Level::All || (level >= Level::NodeOnly && items.iter().all(|i| i.item == "pavilion-node"))
}
/// The question, in this node's own words.
fn question(items: &[Item], by: &str, now_s: u64) -> Ask {
    Ask { text: if items.len() == 1 { format!("Update {} on this computer?", name_of(&items[0].item)) } else { format!("Install {} updates on this computer?", items.len()) },
        reason: None, agent: by.to_string(), device: None,
        detail: items.iter().map(|i| format!("{} {} to {}", name_of(&i.item), i.from, i.to)).collect::<Vec<_>>().join("\n"), presence: false, expires_at: now_s + ASK_S }
}

/* ================================================================ doing it */

/// How a program got here, from where it really is on the disk.
#[derive(Debug, PartialEq)]
pub enum Way { Claude(PathBuf), Npm { prefix: PathBuf }, Cask { prefix: PathBuf, name: String } }
pub fn way_of(item: &str, real: &Path) -> Option<Way> {
    let t = TOOLS.iter().find(|t| t.0 == item)?;
    let s = real.to_string_lossy().to_string();
    if let Some((prefix, rest)) = s.split_once("/Caskroom/") {
        let name = rest.split('/').next().unwrap_or_default();
        return (!name.is_empty() && !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"@.+_-".contains(&b))).then(|| Way::Cask { prefix: prefix.into(), name: name.into() });
    }
    if s.contains("/Cellar/") { return None; } // a formula: `brew upgrade`, by the person here
    if item == "claude-code" { return Some(Way::Claude(real.into())); }
    let (prefix, _) = s.split_once(&format!("/lib/node_modules/{}/", t.3))?;
    Some(Way::Npm { prefix: prefix.into() })
}
/// It changed. Claude Code's own updater and Homebrew's apps only take the newest, so what came may not be the version
/// the Owner signed: then the answer says both (security review 28 Dec 2026).
fn landed(i: &Item, v: &str) -> Value {
    if v == i.to { return json!({ "item": i.item, "ok": true, "version": v }); }
    json!({ "item": i.item, "ok": true, "version": v, "note": format!("{v} came, not the {} that was approved: its updater only takes the newest", i.to) })
}

/// The exact words run, never through a shell. `to` was checked by `version_ok`.
pub fn argv(w: &Way, item: &str, to: &str) -> Vec<String> {
    let s = |p: PathBuf| p.to_string_lossy().to_string();
    match w {
        Way::Claude(p) => vec![s(p.clone()), "update".into()],
        Way::Npm { prefix } => vec![s(prefix.join("bin/npm")), "install".into(), "--global".into(), "--prefix".into(), s(prefix.clone()), "--no-fund".into(), "--no-audit".into(),
            format!("{}@{to}", TOOLS.iter().find(|t| t.0 == item).map(|t| t.3).unwrap_or_default())],
        Way::Cask { prefix, name } => vec![s(prefix.join("bin/brew")), "upgrade".into(), "--cask".into(), name.clone()],
    }
}
async fn run(a: &[String]) -> Result<(), String> {
    let prog = Path::new(&a[0]);
    if !prog.is_file() { return Err(format!("{} isn't on this computer", prog.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default())); }
    let mut c = tokio::process::Command::new(prog);
    let home = crate::probe::home().ok_or("this computer's home folder can't be found")?;
    // An environment of its own: no key or setting of the node's reaches an installer.
    c.args(&a[1..]).env_clear().env("HOME", &home).env("LC_ALL", "en_US.UTF-8").env("TMPDIR", std::env::temp_dir()).env("USER", std::env::var("USER").unwrap_or_default())
        .env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", prog.parent().unwrap_or(Path::new("/usr/bin")).display()))
        .envs(["HOMEBREW_NO_ENV_HINTS", "HOMEBREW_NO_INSTALL_CLEANUP", "NONINTERACTIVE", "CI"].map(|k| (k, "1"))).env("SUDO_ASKPASS", "/usr/bin/false")
        .current_dir(&home).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
    #[cfg(unix)] c.process_group(0);
    let mut child = c.spawn().map_err(|e| format!("it couldn't start: {e}"))?;
    let (pid, mut err) = (child.id(), child.stderr.take().unwrap());
    let work = async {
        use tokio::io::AsyncReadExt;
        // The end of what it said, whatever its length: read to the end so it never blocks on a full pipe.
        let (mut end, mut b) = (Vec::<u8>::new(), [0u8; 4096]);
        while let Ok(n) = err.read(&mut b).await { if n == 0 { break; } end.extend_from_slice(&b[..n]); if end.len() > 16_000 { end.drain(..end.len() - 8_000); } }
        (child.wait().await, end)
    };
    let Ok((st, end)) = tokio::time::timeout(Duration::from_secs(1800), work).await else {
        #[cfg(unix)] if let Some(p) = pid { unsafe { libc::kill(-(p as i32), libc::SIGKILL); } }
        #[cfg(not(unix))] let _ = pid;
        return Err("it took longer than half an hour, so it was stopped".into());
    };
    if st.map_err(|e| e.to_string())?.success() { return Ok(()); }
    let last = String::from_utf8_lossy(&end).lines().map(str::trim).filter(|l| !l.is_empty()).next_back().unwrap_or("it failed").to_string();
    Err(crate::sims::scrub(&last, &[]))
}
/// The version here now: the program's own word.
fn installed(item: &str) -> Option<String> {
    if item == "pavilion-node" { return Some(env!("CARGO_PKG_VERSION").into()); }
    TOOLS.iter().find(|t| t.0 == item).and_then(|t| crate::software::tool_version(t.2))
}
async fn one(i: &Item) -> Value {
    let item = i.item.clone();
    let have = tokio::task::spawn_blocking(move || installed(&item)).await.ok().flatten();
    let no = |why: String| json!({ "item": i.item, "ok": false, "note": why });
    let Some(have) = have else { return no("it isn't installed here".into()) };
    if have == i.to { return json!({ "item": i.item, "ok": true, "version": i.to, "note": "it was already updated" }); }
    if have != i.from { return no(format!("it is at {have} here, not {}: look again in the pavilion", i.from)); }
    let way = TOOLS.iter().find(|t| t.0 == i.item).and_then(|t| crate::probe::on_path(t.2)).and_then(|p| p.canonicalize().ok()).and_then(|p| way_of(&i.item, &p));
    let Some(w) = way else { return no("it was installed another way, so it is updated by hand".into()) };
    if let Err(e) = run(&argv(&w, &i.item, &i.to)).await { return no(e); }
    let item = i.item.clone();
    match tokio::task::spawn_blocking(move || installed(&item)).await.ok().flatten() { Some(v) if v != have => landed(i, &v), _ => no(format!("it is still at {}", i.from)) }
}

/* ================================================================ one message */

fn dir() -> PathBuf { crate::state::dir().join("machine-update") }
fn last_path() -> PathBuf { dir().join("last.json") }
fn now_ms() -> u64 { crate::orders::now_ms() }
static QUEUE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Only the first pavilion of a computer sends updates to it: they change it for every other one too.
const ELSEWHERE: &str = "this computer takes updates from the first pavilion it joined only. Install them at the computer";
/// What the inventory says, so the pavilion offers only what this node takes. `asks`: whether a person here is asked first.
pub fn report() -> Value {
    let l = crate::selfupdate::level().0;
    json!({ "v": 1, "node": crate::state::first() && crate::selfupdate::platform().is_some(), "asks": l != Level::All, "window": cfg!(any(target_os = "macos", windows)) })
}
/// true if it was one (then handled in the background).
pub fn incoming(v: &Value, out: &tokio::sync::mpsc::UnboundedSender<Value>) -> bool {
    if v["t"] != "machine.update" { return false; }
    let (Some(p), Some(s)) = (v["payload"].as_str().filter(|p| p.len() <= 16_000), v["sig"].as_str().filter(|s| s.len() <= 200)) else { return true };
    let (p, s, out) = (p.to_string(), s.to_string(), out.clone());
    tokio::spawn(async move { handle(&p, &s, &out).await; });
    true
}
/// Kept as well as sent: said again on the next connection (`again`), since an update can cut this one.
fn say(out: &tokio::sync::mpsc::UnboundedSender<Value>, id: &str, status: &str, extra: Value) {
    let mut m = json!({ "t": "machine.update.result", "id": id, "status": status });
    if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
    if let Err(e) = crate::state::write_private(&last_path(), json!({ "at": now_ms(), "said": m }).to_string().as_bytes()) { eprintln!("updates: {e}"); }
    let _ = out.send(m);
}
async fn handle(payload: &str, sig: &str, out: &tokio::sync::mpsc::UnboundedSender<Value>) {
    let Ok(st) = crate::state::load() else { return };
    if !verify_sig(&st.pavilion_key, payload, sig) { eprintln!("updates: refused one with a bad signature"); return; }
    let Some(env) = unb64(payload).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return };
    if let Err(e) = std::fs::create_dir_all(dir()) { eprintln!("updates: {e}"); return; }
    let history = crate::devices::History::at(&dir());
    let id = env["id"].as_str().filter(|s| id_ok(s)).unwrap_or_default().to_string();
    // Single use, even across restarts: a replay is dropped quietly.
    if id.is_empty() || !crate::devices::Seen::at(&dir()).first_time(&id, now_ms() / 1000 + 86_400, now_ms() / 1000).unwrap_or(false) { return; }
    let no = |why: String| { history.add(json!({ "at": now_ms(), "act": id, "status": "refused", "error": why })); say(out, &id, "refused", json!({ "note": why })); };
    let u = match check(&env, &st.pavilion, &st.machine, now_ms()) { Ok(u) => u, Err(why) => return no(why) };
    let by = match signed_by(&crate::orders::Policy::now(&st), &crate::access::load(&st), &st, &u, &env["order"], now_ms(), &mut crate::orders::seen_store()) { Ok(b) => b, Err(why) => return no(why) };
    if !crate::state::first() { return no(ELSEWHERE.into()); }
    if crate::state::paused() { return no("this machine's owner paused the node".into()); }
    let Ok(_one) = QUEUE.try_lock() else { return no("another update is already waiting or running here".into()) };
    if !alone(crate::selfupdate::level().0, &u.items) {
        if !cfg!(any(target_os = "macos", windows)) { return no("nobody can be asked at this computer. Its administrator lets updates through with `updates: all` in its limits".into()); }
        say(out, &id, "waiting", json!({}));
        match platform_ask(&question(&u.items, &by, now_ms() / 1000)).await {
            Ok(Decision::Allow) => {}
            Ok(Decision::Deny) => return no("the person at the computer said no".into()),
            Ok(Decision::NoAnswer) => { history.add(json!({ "at": now_ms(), "act": id, "status": "expired" })); say(out, &id, "expired", json!({ "note": "nobody answered at the computer" })); return; }
            Err(e) => return no(format!("the question couldn't be shown there: {e}")),
        }
    }
    say(out, &id, "running", json!({}));
    let mut done: Vec<Value> = vec![];
    // This node last: it starts again after its own update.
    for i in u.items.iter().filter(|i| i.item != "pavilion-node") { done.push(one(i).await); }
    if let Some(i) = u.items.iter().find(|i| i.item == "pavilion-node") {
        let (id2, out2, d2, to) = (id.clone(), out.clone(), done.clone(), i.to.clone());
        // Written before the new version starts; `again` says how it went once it is up.
        let e = crate::selfupdate::install_asked(&i.to, move || say(&out2, &id2, "running", json!({ "items": d2, "node_to": to }))).await;
        done.push(json!({ "item": "pavilion-node", "ok": false, "note": e }));
    }
    let ok = done.iter().all(|d| d["ok"] == true);
    history.add(json!({ "at": now_ms(), "act": id, "by": by, "status": if ok { "done" } else { "failed" }, "items": done }));
    say(out, &id, if ok { "done" } else { "failed" }, json!({ "items": done }));
}
/// What was said last, again, on a new connection: a result the old one may not have carried, how this node's own update
/// went, or that a question or an install was cut by a restart.
pub fn again(out: &tokio::sync::mpsc::UnboundedSender<Value>) {
    let Some(v) = std::fs::read(last_path()).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return };
    if v["at"].as_u64().is_none_or(|t| now_ms() > t + 86_400_000) { return; }
    let busy = QUEUE.try_lock().is_err();
    if let Some(m) = after(&v["said"], env!("CARGO_PKG_VERSION"), busy) { if m != v["said"] { say(out, m["id"].as_str().unwrap_or_default(), m["status"].as_str().unwrap_or_default(), m.clone()); } else { let _ = out.send(m); } }
}
/// `busy`: this very process is still on it. Otherwise one left waiting or running was cut by a restart.
fn after(said: &Value, now: &str, busy: bool) -> Option<Value> {
    let st = said["status"].as_str()?;
    if !matches!(st, "waiting" | "running") || busy { return Some(said.clone()); }
    let mut m = said.clone();
    if let Some(to) = said["node_to"].as_str() {
        let mut items = said["items"].as_array().cloned().unwrap_or_default();
        items.push(if now == to { json!({ "item": "pavilion-node", "ok": true, "version": now }) } else { json!({ "item": "pavilion-node", "ok": false, "note": format!("it went back to {now}") }) });
        m["status"] = json!(if items.iter().all(|d| d["ok"] == true) { "done" } else { "failed" });
        m["items"] = json!(items);
        m.as_object_mut()?.remove("node_to");
    } else { m["status"] = json!("failed"); m["note"] = json!("the node started again before it ended: send it again"); }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Held;
    use crate::orders::{fields_of, tests::{member, st}, Policy};

    fn it(item: &str, from: &str, to: &str) -> Item { Item { item: item.into(), from: from.into(), to: to.into() } }
    fn env(items: Value) -> Value { json!({ "v": 1, "pavilion": "pav", "machine": "mch_a", "id": "mup_0123456789abcdef0123", "items": items, "by": "Ana", "issuedAt": 1_000, "expiresAt": 100_000 }) }

    #[test]
    fn only_the_list_and_never_a_command() {
        let c = |i: &str, f: &str, t: &str| check(&env(json!([{ "item": i, "from": f, "to": t }])), "pav", "mch_a", 2_000);
        for i in ["pavilion-node", "claude-code", "codex", "gemini-cli"] { assert!(c(i, "1.0", "1.1").is_ok(), "{i}"); }
        for i in ["", "brew:", "brew:openssl@3", "codex --force", "$(id)", "npm:left-pad", "rm -rf /", "PAVILION-NODE"] { assert!(c(i, "1.0", "1.1").is_err(), "{i}"); }
        for v in ["", "-g", "1.0 && id", "1.0/../x", "http://x"] { assert!(c("codex", "1.0", v).is_err(), "{v}"); }
        assert!(c("codex", "1.0", "1.0").is_err(), "nothing to do");
        assert!(check(&env(json!([])), "pav", "mch_a", 2_000).is_err());
        assert!(check(&env(json!([{ "item": "codex", "from": "1", "to": "2" }, { "item": "codex", "from": "1", "to": "3" }])), "pav", "mch_a", 2_000).is_err());
        let good = env(json!([{ "item": "codex", "from": "1", "to": "2" }]));
        for (p, m, now) in [("other", "mch_a", 2_000), ("pav", "mch_b", 2_000), ("pav", "mch_a", 100_000)] { assert!(check(&good, p, m, now).is_err()); }
        let mut long = good.clone(); long["expiresAt"] = json!(1_000 + ORDER_MS + 1);
        assert!(check(&long, "pav", "mch_a", 2_000).is_err(), "good for an hour at most");
    }
    /// The same value as gate/test/machine-updates.test.ts.
    #[test]
    fn the_value_an_order_covers() {
        let (a, b) = (it("codex", "0.150.0", "0.151.0"), it("claude-code", "2.1.300", "2.1.310"));
        assert_eq!(items_value(&[a.clone(), b.clone()]), items_value(&[b.clone(), a.clone()]));
        assert_ne!(items_value(&[a.clone()]), items_value(&[a.clone(), b.clone()]));
        assert_eq!(items_value(&[a, b]), "V743k1XF1o0wGuxLWjAdBCAQ12RXxVuvrMdz_y5ftNI,w4ZdmzDJMG4bYrI63dm9rIR6nN0mFU2GWpfuWVtiEzY");
    }
    /// One real message, as the Gate sent it and an Owner's browser signed it (gate/test/e2e/machine-updates-e2e.mjs with
    /// UPDATE_FIXTURE; the keys lived only in that run). Read by the same functions as a machine's.
    #[test]
    fn a_real_one_from_the_console_and_the_gate_holds() {
        let f: Value = serde_json::from_str(include_str!("../testdata/machine-update.json")).unwrap();
        let g = |k: &str| f[k].as_str().unwrap().to_string();
        assert!(verify_sig(&g("pavilion_key"), &g("payload"), &g("sig")));
        assert!(!verify_sig(&g("pavilion_key"), &g("payload").replacen('e', "f", 1), &g("sig")));
        let env: Value = serde_json::from_slice(&unb64(&g("payload")).unwrap()).unwrap();
        let (pavilion, machine, at) = (env["pavilion"].as_str().unwrap(), env["machine"].as_str().unwrap(), env["issuedAt"].as_u64().unwrap());
        let u = check(&env, pavilion, machine, at + 5_000).unwrap();
        assert_eq!(u.items.len(), 1);
        let st = crate::state::State { pavilion: pavilion.into(), machine: machine.into(), owner_key_id: crate::orders::key_id_of("Ed25519", &g("owner_pub")).unwrap(), owner_alg: "Ed25519".into(), owner_public_key: g("owner_pub"), ..Default::default() };
        let policy = Policy::from_kept(crate::orders::Kept::None, false, &st);
        assert!(signed_by(&policy, &Held::None, &st, &u, &env["order"], at + 5_000, &mut |_, _| true).is_ok());
        let mut more = u.clone(); more.items.push(it("codex", "1", "2"));
        assert!(signed_by(&policy, &Held::None, &st, &more, &env["order"], at + 5_000, &mut |_, _| true).is_err(), "one more program than she signed for");
    }
    #[test]
    fn an_owner_signs_every_one_whatever_the_machine_asks_for() {
        let (k, other) = (member(1), member(2));
        let st = st(&k);
        let policy = Policy::from_kept(crate::orders::Kept::None, false, &st).with_mode(crate::orders::Mode::Legacy);
        let u = Update { id: "mup_0123456789abcdef0123".into(), items: vec![it("codex", "1", "2")], expires_ms: 9_000 };
        let now = 1_800_000_000_000;
        let order = |k: &crate::orders::tests::Member, m: &str, items: &[Item], at: u64| crate::orders::tests::order(k, m, KIND, &fields_of(KIND, &json!({ "items": items_value(items) })), at, "nonce-nonce-nonce-1");
        let ask = |o: &Value| signed_by(&policy, &Held::None, &st, &u, o, now, &mut |_, _| true);
        assert!(ask(&order(&k, "mch_one", &u.items, now)).is_ok());
        assert!(ask(&Value::Null).is_err(), "unsigned, on a machine that takes unsigned commands");
        assert!(ask(&order(&other, "mch_one", &u.items, now)).is_err(), "a key it doesn't know");
        assert!(ask(&order(&k, "*", &u.items, now)).is_err(), "any machine");
        assert!(ask(&order(&k, "mch_one", &[it("codex", "1", "3")], now)).is_err(), "another version");
        assert!(ask(&order(&k, "mch_one", &u.items, now - ORDER_MS - 1)).is_err(), "an old one");
        assert!(signed_by(&policy, &Held::None, &st, &u, &order(&k, "mch_one", &u.items, now), now, &mut |_, _| false).is_err(), "used once already");
        assert!(signed_by(&policy, &Held::Damaged("x".into()), &st, &u, &order(&k, "mch_one", &u.items, now), now, &mut |_, _| true).is_err());
    }
    #[test]
    fn only_the_computers_own_limits_let_it_go_on_alone() {
        let (n, c) = (it("pavilion-node", "0.7.1", "0.8.0"), it("codex", "1", "2"));
        for l in [Level::Notify, Level::NodeOnly, Level::SecurityPackages] { assert!(!alone(l, &[n.clone(), c.clone()])); }
        assert!(alone(Level::All, &[n.clone(), c.clone()])); assert!(alone(Level::NodeOnly, &[n.clone()])); assert!(!alone(Level::Notify, &[n]));
        let q = question(&[c.clone()], "Ana", 0); assert_eq!(q.text, "Update Codex CLI on this computer?"); assert!(q.detail.contains("1 to 2"));
        assert_eq!(question(&[c, it("gemini-cli", "1", "2")], "Ana", 0).text, "Install 2 updates on this computer?");
    }
    #[test]
    fn a_newer_version_than_the_one_signed_is_said() {
        let i = it("claude-code", "2.1.0", "2.1.8");
        assert_eq!(landed(&i, "2.1.8")["note"], Value::Null);
        let l = landed(&i, "2.1.9"); assert_eq!(l["version"], "2.1.9"); assert!(l["note"].as_str().unwrap().contains("not the 2.1.8 that was approved"));
    }
    #[test]
    fn each_program_is_updated_the_way_it_was_installed() {
        let w = |i: &str, p: &str| way_of(i, Path::new(p));
        assert_eq!(argv(&w("codex", "/opt/n/lib/node_modules/@openai/codex/bin/codex.js").unwrap(), "codex", "0.151.0").join(" "), "/opt/n/bin/npm install --global --prefix /opt/n --no-fund --no-audit @openai/codex@0.151.0");
        assert_eq!(argv(&w("codex", "/opt/homebrew/Caskroom/codex/0.150.0/codex").unwrap(), "codex", "0.151.0").join(" "), "/opt/homebrew/bin/brew upgrade --cask codex");
        assert_eq!(w("gemini-cli", "/opt/homebrew/Cellar/gemini-cli/1.0/libexec/x"), None, "a formula: by hand");
        assert_eq!(argv(&w("claude-code", "/Users/a/.local/share/claude/versions/2.1.0").unwrap(), "claude-code", "2").join(" "), "/Users/a/.local/share/claude/versions/2.1.0 update");
        assert_eq!(w("codex", "/usr/local/bin/codex"), None, "another way: by hand");
    }
    #[test]
    fn what_a_restart_leaves_is_said_on_the_next_connection() {
        let said = |s: &str, x: Value| { let mut m = json!({ "t": "machine.update.result", "id": "mup_0123456789abcdef0123", "status": s }); m.as_object_mut().unwrap().extend(x.as_object().unwrap().clone()); m };
        let done = said("done", json!({ "items": [] }));
        assert_eq!(after(&done, "0.7.1", false).unwrap(), done);
        assert_eq!(after(&said("waiting", json!({})), "0.7.1", true).unwrap()["status"], "waiting", "the question is still up");
        assert_eq!(after(&said("waiting", json!({})), "0.7.1", false).unwrap()["status"], "failed");
        let node = said("running", json!({ "node_to": "0.8.0", "items": [{ "item": "codex", "ok": true }] }));
        assert_eq!(after(&node, "0.8.0", false).unwrap()["status"], "done");
        let back = after(&node, "0.7.1", false).unwrap(); assert_eq!(back["status"], "failed"); assert_eq!(back["items"][1]["note"], "it went back to 0.7.1");
    }
}
