//! Account slots (docs/WORK-ROUTING.md §9, step 3; docs/MACHINES.md §6 Tier 3): your own model plans, signed in on
//! this machine by you, inside each provider's own flow, and kept here. The pavilion never sees a credential: it learns
//! only that this machine has named slots, which provider each is, and what state each is in. Plan logins stay on your
//! machine; the pavilion's vault holds API keys only.
//!
//!   pavilion-node accounts                       the slots on this machine and their states
//!   pavilion-node accounts found                 the AI tools on this computer, and whether each says it is signed in
//!   pavilion-node accounts add claude|codex <label>   the provider's own sign-in, in the slot's own VM (plan_box.rs)
//!   pavilion-node accounts disable|enable|remove [claude|codex|gemini|grok] <label>
//!   pavilion-node accounts key anthropic|openai|google <label>   your own API key (read from stdin), kept here as a slot
//!   pavilion-node accounts key openrouter|overblast|custom <label> --model=…   a key for a service with many models
//!   pavilion-node accounts key prson <label>                      a key your own work's calls to that service get, not a model
//!   pavilion-node accounts person [sign-in|sign-out]              you, on this computer, for your order (accounts_app.rs)
//!   pavilion-node accounts order [set]                            your order across your accounts, read or set (signed by you)
//!   …and `--json` / `--app` forms of each for the accounts app (accounts_app.rs, docs/ACCOUNTS-APP.md).
//!
//! A slot is `{ slot: "slt_…", harness: "claude-code" | "codex" | "gemini-cli", label: "work" }` plus its state: `ready`,
//! `in-use` (an agent job of the pavilion holds it), `limited` (until a time the provider stated, else a 5-minute
//! back-off), `signed-out` (the provider refused the sign-in: sign in again here) or `disabled` (you turned it off
//! here). The report carries the label you typed and nothing derived from the credential: no email, no plan, no id.
//!
//! An agent job on a plan runs the provider's own tool in the slot's own VM, which holds the login (plan_box.rs,
//! docs/SUBSCRIPTIONS.md). On the person's own API key, the job's VM gets a placeholder and its broker adds the key on the
//! way to the provider (slot_auth.rs). One job per slot at a time, checked here as well as by the pavilion's lease.
//!
//! Token budgets (WORK-ROUTING §12): the pavilion may give a slot a per-turn and a per-day (UTC) budget, carried in
//! each envelope. The broker counts the tokens of every call it makes on the slot from the provider's own `usage`, as
//! the answer passes: at 80% it warns the pavilion, at a turn's budget it refuses the turn's next call and the pavilion
//! stops the job, at the day's budget the slot rests until midnight UTC. Today's count is in the slot's report
//! (`used_today`, `used_day`), and so is the plan's own usage as the provider's answers said it (`plan`, plan_usage.rs:
//! percentages and reset times); about the account itself the pavilion still learns only the label and the state.
//!
//! API keys are kept in `accounts.json` beside the node's key, readable only by this user, as the key is. A key of another
//! service (OpenRouter, Overblast, custom, Prson) is in `service-keys.json` beside it: a node from before them, put back
//! here, would take one for Anthropic's or OpenAI's own and send it there, or drop what it doesn't know (8 Dec 2026).
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// The name the broker's egress form uses for a Claude job's slot: `http://<broker>/CLAUDE_SLOT/api.anthropic.com/v1/messages`.
/// Each provider's, and the one host its calls go to, are in slot_auth.rs `PROVIDERS`: fixed, so nothing in an envelope
/// or a VM can point a credential anywhere else.
pub const SLOT_SECRET: &str = crate::slot_auth::CLAUDE.secret;
/// A limit with no stated reset parks the slot this long; the pavilion's own back-off (WORK-ROUTING §8) decides when the
/// work tries again.
pub const UNKNOWN_RESET_MS: u64 = 5 * 60_000;
const FILE: &str = "accounts.json";
const KEYS_FILE: &str = "service-keys.json";
const MAX_SLOTS: usize = 12;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Slot {
    pub id: String,
    /// `claude-code`, `codex` or `gemini-cli`.
    pub harness: String,
    /// What the person typed: `work`, `personal`.
    pub label: String,
    /// The person's own API key (`auth: "api-key"`). Never in a report, never sent to the pavilion, never into a VM. A plan
    /// slot has none: its login is in its own VM (plan_box.rs).
    #[serde(default)]
    pub token: String,
    /// A plan slot whose sign-in was made in its own VM: the provider's tool there holds it, the node doesn't.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub boxed: bool,
    /// Where 0.4.0 kept a Codex or Gemini login: passed on as it is until this version has proved itself, so going back to
    /// 0.4.0 finds it (`drop_old_logins`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    folder: bool,
    /// `api-key`: the person's own API key for the provider (Anthropic, OpenAI, Google), kept in `token` like a Claude
    /// plan token and added by the broker on the way to the provider's API host (slot_auth.rs `API_HOSTS`). Empty: a plan
    /// login. The order and the pavilion treat both the same (`{harness, label}`); the report says which (`auth`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth: String,
    /// A general key's service (slot_auth.rs `General`: `openrouter`, `overblast`, `custom`) or a service key's
    /// (`prson`, with `auth` `service-key`). Empty: the harness's own provider (Anthropic, OpenAI, Google).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// A custom service's https address, as checked (slot_auth.rs `base_parts`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base: String,
    /// The API a general key's calls use: `chat`, `messages` or `responses` (slot_auth.rs `api_for`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api: String,
    /// The one model a general key's work uses, as the service names it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub signed_out: bool,
    /// The provider's own limit. The person's daily token budget rests a slot apart from it (`rest_until`).
    #[serde(default)]
    pub limited_until: Option<u64>,
    /// Until when the slot rests because its day's token budget is used; 0: it doesn't. Missing in a file from before 30 Dec
    /// 2026, when `limited_until` held both (`settle`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_until: Option<u64>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
    #[serde(default)]
    pub last_limited_at: Option<u64>,
    #[serde(default)]
    pub added_at: u64,
    /// Whose work may use it (security audit 3 Dec 2026, M5; WORK-ROUTING §9 rule 6): the key of the person who added it
    /// here: the person signed in to the accounts app then, else (no one signed in) the owner who confirmed this
    /// machine. The pavilion names every key of the asker's person (`askers`), so their other devices match. Empty for
    /// a slot from before: it is the confirming owner's (`people_of`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub people: Vec<String>,
    /// Tokens counted on this slot on `tokens_day` (UTC, `2026-11-16`): its day's budget is read against this.
    #[serde(default)]
    pub tokens_today: u64,
    #[serde(default)]
    pub tokens_day: String,
    /// The plan's own usage as the provider's last answer said it (plan_usage.rs): percentages and reset times only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<crate::plan_usage::Reading>,
    /// Which account a plan is signed in to, as a keyed digest (`login_mark`): only to notice the same account under two
    /// labels, or another account under one. Never in a report. `-`: the tool didn't say. Empty: not asked yet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub login: String,
    /// Limit resets the plan has saved, as Codex last said (docs/SUBSCRIPTIONS.md S11). Never in a report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets: Option<crate::plan_usage::Resets>,
    /// The key of a reset asked for whose answer never came: asked again with the same one, so it can't be spent twice.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reset_try: String,
}

/// A slot's token budgets for one job (WORK-ROUTING §12): per turn and per day (UTC); `None` for none.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Budget { pub turn: Option<u64>, pub day: Option<u64> }
/// Budgets by job: an agent job's envelope sets them before its sandbox (and so its broker) starts.
static BUDGETS: Mutex<Option<HashMap<String, Budget>>> = Mutex::new(None);
pub fn set_budget(job: &str, b: Budget) { BUDGETS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(job.to_string(), b); }
pub fn clear_budget(job: &str) { if let Some(m) = BUDGETS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { m.remove(job); } }
fn budget_of(job: &str) -> Budget { BUDGETS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(job).copied()).unwrap_or_default() }
/// Warn the pavilion at this share of a budget.
pub const WARN_AT: f64 = 0.8;
/// `2026-11-16`: the UTC day a time falls on.
pub fn day_of(ms: u64) -> String { iso(ms)[..10].to_string() }
/// Midnight UTC after `ms`: when a day's budget starts again.
pub fn next_day(ms: u64) -> u64 { (ms / 86_400_000 + 1) * 86_400_000 }

/// Slots held by a running job here: slot id → job id.
static IN_USE: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
/// One writer at a time for accounts.json (the broker and the CLI both change it).
static WRITE: Mutex<()> = Mutex::new(());

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// A label as a person types it: a short lower-case name.
pub fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 31 && l.as_bytes()[0].is_ascii_alphanumeric() && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
pub fn slot_id_ok(s: &str) -> bool { s.len() > 4 && s.len() <= 28 && s.starts_with("slt_") && s[4..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) }
/// `claude` (what a person types) → `claude-code` (what the pavilion routes on); `codex`; `gemini` → `gemini-cli`. The
/// harnesses with a plan login, which `accounts add` signs in.
pub fn harness_of(name: &str) -> Option<&'static str> {
    match name { "claude" | "claude-code" => Some("claude-code"), "codex" => Some("codex"), "gemini" | "gemini-cli" => Some("gemini-cli"), "grok" => Some("grok"), _ => None }
}
/// Every kind of slot, for turning one off or removing it: the plan harnesses, Pi (general keys only), Prson (a service key).
pub fn kind_of(name: &str) -> Option<&'static str> {
    harness_of(name).or(match name { "pi" => Some("pi"), "prson" => Some("prson"), _ => None })
}
/// Whether the slot's sign-in is here: a key, or a plan signed in inside its own VM.
fn has_credential(s: &Slot) -> bool { if is_plan(s) { s.boxed } else { !s.token.is_empty() } }
/// Whether a slot is a plan: its login is in its own VM (plan_box.rs).
fn is_plan(s: &Slot) -> bool { !is_key(s) && !is_service(s) }
/// Whether a slot holds an API key rather than a plan login.
pub fn is_key(s: &Slot) -> bool { s.auth == "api-key" }
/// Whether a slot holds a service key (Prson): never a job's model account, only added to that service's calls.
pub fn is_service(s: &Slot) -> bool { s.auth == "service-key" }
/// `plan` or `api-key`, as the report says it.
pub fn auth_word(s: &Slot) -> &'static str { if is_key(s) { "api-key" } else if is_service(s) { "service-key" } else { "plan" } }

/// What a job's VM, its log and the pavilion know a custom service by: its address stays in this process.
pub const CUSTOM_HOST: &str = "custom.invalid";
/// What a job's VM is pointed at for a general key (agent.rs) and what its broker allows. For a custom service `host` is
/// `CUSTOM_HOST` and `base_path` empty; where its calls really go is `SlotDoor.upstream`.
#[derive(Clone, Debug, PartialEq)]
pub struct Route { pub provider: String, pub host: String, pub base_path: String, pub api: String, pub model: String }
fn route_of(s: &Slot) -> Option<Route> {
    if !is_key(s) { return None; }
    let g = crate::slot_auth::general(&s.provider)?;
    let (host, base_path) = if g.id == "custom" { crate::slot_auth::base_parts(&s.base).ok()?; (CUSTOM_HOST.into(), String::new()) } else { crate::slot_auth::base_parts(g.base).ok()? };
    Some(Route { provider: g.id.into(), host, base_path, api: s.api.clone(), model: s.model.clone() })
}
/// Whether the slot with this id holds an API key: its agent runs in the job's VM, on a placeholder. A plan's doesn't.
pub fn slot_is_key(slot: &str) -> bool { load().iter().any(|s| s.id == slot && is_key(s)) }
/// What a job's VM needs to know about its slot: whether it is an API key, and the general key's route.
pub fn key_kind(slot: Option<&str>) -> (bool, Option<Route>) {
    let Some(slot) = slot else { return (false, None) };
    match load().into_iter().find(|s| s.id == slot) { Some(s) => (is_key(&s), route_of(&s)), None => (false, None) }
}
/// Who each running job works for: the people its slot was taken for (`take`) and the owner who confirmed this machine.
/// Only while it holds the slot.
static WORKS_FOR: Mutex<Option<HashMap<String, (Vec<String>, String)>>> = Mutex::new(None);
/// The service key for `service` (Prson) a job may use: one that is on, added here by the person the job works for, and
/// only while that job holds one of this machine's slots for them. None for every other job.
pub fn service_key(service: &str, job: &str) -> Option<Zeroizing<String>> {
    let (askers, owner) = WORKS_FOR.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.get(job)?.clone();
    load().into_iter().find(|s| is_service(s) && s.provider == service && !s.disabled && !s.token.is_empty() && belongs(s, &askers, &owner)).map(|s| Zeroizing::new(s.token))
}

/// What a slot is now, in the pavilion's words.
pub fn state_of(s: &Slot, in_use: bool, now: u64) -> &'static str {
    if s.disabled { "disabled" } else if s.signed_out || !has_credential(s) { "signed-out" } else if s.out_until(now).is_some() { "limited" } else if in_use { "in-use" } else { "ready" }
}

/// What the pavilion may know: the slot, its harness, the label, the state and three times. Never the token.
/// In the order the person set here (then as they were added): "AI › Subscription › this computer" follows it.
/// Service keys (Prson) aren't model accounts and aren't in anyone's order: the pavilion isn't told of them.
pub fn report(slots: &[Slot], in_use: &HashMap<String, String>, now: u64) -> Value {
    let today = day_of(now);
    let order = local_order();
    let mut slots: Vec<&Slot> = slots.iter().filter(|s| !is_service(s)).collect();
    slots.sort_by_key(|s| order.iter().position(|p| matches!(p, Place::Account { harness, label } if *harness == s.harness && *label == s.label)).unwrap_or(usize::MAX));
    Value::Array(slots.into_iter().map(|s| json!({
        "slot": s.id, "harness": s.harness, "label": s.label, "auth": auth_word(s), "state": state_of(s, in_use.contains_key(&s.id), now),
        // A general key's service and model; a custom service's address stays here.
        "provider": Some(s.provider.as_str()).filter(|p| !p.is_empty()), "model": Some(s.model.as_str()).filter(|m| !m.is_empty()),
        "limited_until": s.out_until(now), "last_used_at": s.last_used_at, "last_limited_at": s.last_limited_at,
        "used_today": if s.tokens_day == today { s.tokens_today } else { 0 }, "used_day": today,
        "plan": s.plan.as_ref().map(crate::plan_usage::report),
        // Who signed it in here (their key ids, never a credential): the pavilion lets a person's Steward use only a
        // plan of their own on this machine (9 Dec 2026, roles.rs `own-login`). Empty: from before, the confirming owner's.
        "people": s.people.iter().take(4).collect::<Vec<_>>(),
    })).collect())
}

#[cfg(test)]
static TEST_ADDERS: Mutex<Option<Vec<String>>> = Mutex::new(Some(vec![]));
/// Who is signed in to the accounts app, in tests (never this computer's own person.json).
#[cfg(test)]
static TEST_PERSON: Mutex<Option<String>> = Mutex::new(None);
/// The owner who confirmed this machine, in tests (never this computer's own state.json).
#[cfg(test)]
static TEST_OWNER: Mutex<Option<String>> = Mutex::new(None);
/// Tests keep their slots in a folder of their own, never the real one (and never through the environment).
#[cfg(test)]
static TEST_DIR: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);
fn dir() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = TEST_DIR.lock().unwrap_or_else(|e| e.into_inner()).clone() { return d; }
    crate::state::dir()
}
/// The computer's first folder: the sign-ins another pavilion may be lent are there, and the locks that say one is in use
/// are one for all, or two pavilions could use a subscription at once.
fn root() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = TEST_DIR.lock().unwrap_or_else(|e| e.into_inner()).clone() { return d; }
    crate::state::root()
}
fn path() -> std::path::PathBuf { dir().join(FILE) }
/// A Codex or Gemini slot's own folder.
pub fn home_of(slot: &str) -> std::path::PathBuf { crate::slot_auth::home(&dir(), slot) }
/// The file whose lock says a subscription is in use (plan_box.rs `hold`).
pub fn plan_lock(slot: &str) -> Result<std::path::PathBuf> {
    if !slot_id_ok(slot) { bail!("not a subscription of this computer"); }
    let d = root().join("plan-locks");
    std::fs::create_dir_all(&d)?;
    Ok(d.join(slot))
}
/// Whether a slot is kept in `service-keys.json`: its key is another service's, not the harness's own provider's.
fn apart(s: &Slot) -> bool { !s.provider.is_empty() || is_service(s) }
fn read_slots(p: &std::path::Path) -> Vec<Slot> { std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<Vec<Slot>>(&b).ok()).unwrap_or_default() }
/// The slots this process's pavilion may use: its own, and the subscriptions of the first pavilion's that the person at
/// this computer lends it (pavilions.rs `plans`, off until they say so). Each pavilion after the first has files of its own.
pub fn load() -> Vec<Slot> {
    let mut all = own();
    let lent = lent();
    if !lent.is_empty() { all = with_lent(all, lent, &confirming_owner()); }
    all
}
/// A pavilion's own slots, which only it may add to, turn off or remove.
pub fn own() -> Vec<Slot> { load_in(&dir()) }
fn lent() -> Vec<Slot> {
    if crate::state::first() || !crate::pavilions::allows("plans") { return vec![]; }
    lendable(load_in(&root()), &crate::pavilions::lenders())
}
/// Of the first pavilion's slots, those that may be lent: a subscription of one of `whose` (the people who were at this
/// computer when they said yes). Never a key: a key goes into a pavilion's own hands as the person adds it there.
fn lendable(slots: Vec<Slot>, whose: &[String]) -> Vec<Slot> {
    slots.into_iter().filter(|s| is_plan(s) && s.boxed && !s.disabled && (s.people.is_empty() || s.people.iter().any(|p| whose.contains(p)))).collect()
}
/// Lent ones after the pavilion's own, for the owner who confirmed this computer there and nobody else, with a name of
/// their own when it is taken.
fn with_lent(mut all: Vec<Slot>, lent: Vec<Slot>, owner: &str) -> Vec<Slot> {
    for mut s in lent {
        if owner.is_empty() || all.iter().any(|o| o.id == s.id) { continue; }
        s.people = vec![owner.to_string()];
        if let Some(l) = (1..).map(|n| if n == 1 { s.label.clone() } else { format!("{}-{n}", &s.label[..s.label.len().min(27)]) }).find(|l| !all.iter().any(|o| o.harness == s.harness && o.label == *l)) { s.label = l; }
        all.push(s);
    }
    all
}
/// Where a slot is kept: a lent one's times and usage are written down where it lives, so everyone who uses it sees them.
fn keeper(slot: &str) -> std::path::PathBuf {
    let d = dir();
    if d != root() && !own().iter().any(|s| s.id == slot) && lent().iter().any(|s| s.id == slot) { root() } else { d }
}
/// The first pavilion is left (pavilions.rs): its slots stay the person's. One that named nobody was the confirming
/// owner's, and would be nobody's without the pavilion's file: it names them from now on.
pub fn name_owner() -> Result<()> {
    let owner = confirming_owner();
    if owner.is_empty() || own().iter().all(|s| !s.people.is_empty()) { return Ok(()); }
    change(|v| { for s in v.iter_mut().filter(|s| s.people.is_empty()) { s.people = vec![owner.clone()]; } Ok(()) })
}
/// The slots in one folder, from both files. Missing or damaged reads as none.
fn load_in(d: &std::path::Path) -> Vec<Slot> {
    let (mut all, keys) = (read_slots(&d.join(FILE)), read_slots(&d.join(KEYS_FILE)));
    all.retain(|s| !keys.iter().any(|k| k.id == s.id));
    for mut k in keys {
        // An older node, put back here for a while, may have given the same name to another account: that one keeps it.
        if let Some(l) = (1..).map(|n| if n == 1 { k.label.clone() } else { format!("{}-{n}", &k.label[..k.label.len().min(27)]) }).find(|l| !all.iter().any(|s| s.harness == k.harness && s.label == *l)) { k.label = l; }
        all.push(k);
    }
    all
}
/// Each file is written only when its own slots changed.
fn save_in(d: &std::path::Path, slots: Vec<Slot>) -> Result<()> {
    std::fs::create_dir_all(d)?;
    let (path, keys_path) = (d.join(FILE), d.join(KEYS_FILE));
    let (keys, own): (Vec<Slot>, Vec<Slot>) = slots.into_iter().partition(apart);
    // A slot that moves to the other file is written there first: a crash between the two leaves it in both, never in none.
    let was = read_slots(&keys_path);
    let mut files = [(keys_path, keys), (path, own)];
    if files[1].1.iter().any(|s| was.iter().any(|k| k.id == s.id)) { files.reverse(); }
    for (p, v) in files {
        if v != read_slots(&p) { crate::state::write_private(&p, &Zeroizing::new(serde_json::to_vec_pretty(&v)?))?; }
    }
    Ok(())
}
fn change(f: impl FnOnce(&mut Vec<Slot>) -> Result<()>) -> Result<()> { change_in(&dir(), f) }
/// One slot's own times and counts, wherever it is kept.
fn note(slot: &str, f: impl FnOnce(&mut Slot)) { let _ = change_in(&keeper(slot), |v| { if let Some(s) = v.iter_mut().find(|s| s.id == slot) { f(s); } Ok(()) }); }
fn change_in(d: &std::path::Path, f: impl FnOnce(&mut Vec<Slot>) -> Result<()>) -> Result<()> {
    let _w = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let _ = std::fs::create_dir_all(d);
    let _other = crate::state::file_lock(&d.join("accounts.lock")); // the running node and a command typed beside it
    // Damaged (a disk that filled up): said, never written over, or every sign-in in it would be gone.
    for p in [d.join(FILE), d.join(KEYS_FILE)] {
        if let Ok(b) = std::fs::read(&p) { if serde_json::from_slice::<Vec<Slot>>(&b).is_err() { bail!("{} can't be read as it is; move it away and sign in again", p.display()); } }
    }
    let mut slots = load_in(d);
    f(&mut slots)?;
    save_in(d, slots)
}
/// Held by a job here, or by another process on this computer (a sign-in beside the running node).
fn in_use(slots: &[Slot]) -> HashMap<String, String> {
    let mut m = IN_USE.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default();
    for s in slots.iter().filter(|s| is_plan(s)) { if !m.contains_key(&s.id) && crate::plan_box::held_elsewhere(&s.id) { m.insert(s.id.clone(), String::new()); } }
    m
}

/// For the inventory and the live line.
pub fn current() -> Value { let v = load(); report(&v, &in_use(&v), now_ms()) }

/// Who asked for a job, as its envelope says: `requestedBy.key` and, from a Gate that sends it, `requestedBy.person`
/// (every key of that person: a phone's too). The pavilion signed the envelope, so this is the pavilion's word.
pub fn askers(env: &Value) -> Vec<String> {
    let ok = |k: &&str| !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-:.=+/".contains(&b));
    let rb = &env["requestedBy"];
    let mut v: Vec<String> = rb["key"].as_str().filter(ok).map(String::from).into_iter().collect();
    if let Some(a) = rb["person"].as_array() { v.extend(a.iter().take(64).filter_map(Value::as_str).filter(ok).map(String::from)); }
    v
}
/// The keys a slot works for: those kept when it was added; a slot from before, the owner who confirmed this machine
/// (whom the pavilion already took to be every slot's member: `machines.owner_key`).
pub fn people_of(s: &Slot, owner: &str) -> Vec<String> {
    if !s.people.is_empty() { s.people.clone() } else if owner.is_empty() { vec![] } else { vec![owner.to_string()] }
}
/// The key of whoever adds a slot here now: the person signed in to the accounts app when one is (that person only:
/// the slot is theirs, not the confirming owner's too), else the owner who confirmed this machine (state.json).
fn adders() -> Vec<String> {
    #[cfg(test)]
    if let Some(v) = TEST_ADDERS.lock().unwrap_or_else(|e| e.into_inner()).clone() { return v; }
    adders_from(crate::accounts_app::person_key(), crate::state::load().ok().map(|s| s.owner_key_id))
}
fn adders_from(person: Option<String>, owner: Option<String>) -> Vec<String> {
    person.or(owner).filter(|k| !k.is_empty()).into_iter().collect()
}
/// The key of the owner who confirmed this machine (state.json): whose a slot that names nobody is (`people_of`).
fn confirming_owner() -> String {
    #[cfg(test)]
    return TEST_OWNER.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default();
    #[cfg(not(test))]
    crate::state::load().ok().map(|s| s.owner_key_id).unwrap_or_default()
}
/// Whether whoever adds a slot here now (`adders`) is the person this slot already is (`people_of`): only they sign
/// it in again (review of 9 Dec 2026, H1). Otherwise someone else's login would sit under that person's name, and
/// their Steward would run on it. With nobody to name (no person signed in, no confirming owner), only a slot that
/// names nobody either.
fn adders_own(s: &Slot, adders: &[String], owner: &str) -> bool {
    let p = people_of(s, owner);
    if adders.is_empty() { p.is_empty() } else { adders.iter().any(|a| p.contains(a)) }
}
/// Refused when a sign-in would take another person's slot here.
pub const NOT_YOURS: &str = "that label is someone else's plan here; pick another label";
/// Whether the slot is one of these people's (`people_of`: a slot from before is `owner`'s).
pub fn belongs(s: &Slot, whose: &[String], owner: &str) -> bool { people_of(s, owner).iter().any(|p| whose.contains(p)) }
/// An agent job takes its slot: it must be here, of the harness the job runs, for the person who asked (`askers`, one
/// of the slot's `people_of`), signed in, not turned off, not limited and not held by another job.
pub fn take(slot: &str, job: &str, harness: &str, askers: &[String], owner: &str) -> std::result::Result<(), String> {
    let s = load().into_iter().find(|s| s.id == slot).ok_or_else(|| format!("this machine has no account slot {slot}"))?;
    if s.harness != harness { return Err(format!("the \"{}\" slot is a {} slot, and this job runs {harness}", s.label, s.harness)); }
    let people = people_of(&s, owner);
    // A slot that names nobody and no confirming owner to stand for it: nobody's (review of 9 Dec 2026, L5).
    if people.is_empty() { return Err(format!("the \"{}\" slot names nobody who signed it in here, so it carries no one's work", s.label)); }
    if !people.iter().any(|p| askers.contains(p)) {
        return Err(format!("the \"{}\" slot works only for the person who added it on this machine, and someone else asked for this job (WORK-ROUTING §9 rule 6)", s.label));
    }
    let mut held = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    let map = held.get_or_insert_with(HashMap::new);
    match state_of(&s, map.contains_key(slot) || (is_plan(&s) && crate::plan_box::held_elsewhere(slot)), now_ms()) {
        "ready" => {}
        "in-use" => return Err(format!("the \"{}\" slot is in use by another job or a sign-in: one agent per account at a time", s.label)),
        "limited" => return Err(format!("the \"{}\" slot is limited until {} (ms since 1970)", s.label, s.out_until(now_ms()).unwrap_or(0))),
        st => return Err(format!("the \"{}\" slot is {st} on this machine", s.label)),
    }
    map.insert(slot.to_string(), job.to_string());
    WORKS_FOR.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(job.to_string(), (askers.to_vec(), owner.to_string()));
    Ok(())
}
pub fn release(slot: &str, job: &str) {
    let mut held = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = held.as_mut() { if m.get(slot).is_some_and(|j| j == job) { m.remove(slot); if let Some(w) = WORKS_FOR.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { w.remove(job); } } }
}

/// What a job's broker needs to call the provider with a slot: the token, and the job's budgets with what it has used.
pub struct SlotDoor {
    pub slot: String,
    /// `claude-code`, `codex` or `gemini-cli`: which provider's calls this door carries (slot_auth.rs `allowed`).
    pub harness: String,
    /// The person's own API key; empty for a plan, whose login is in its own VM.
    pub token: Zeroizing<String>,
    /// Where the calls go: the provider's own address, fixed (slot_auth.rs); tests point it at a stand-in.
    pub upstream: String,
    /// The person's own API key rather than a plan login: the broker sends it to the provider's API host, in that
    /// provider's own header (slot_auth.rs `allowed_key`), and nothing is refreshed.
    pub api_key: bool,
    /// A general key's service, API and model (OpenRouter, Overblast, a custom service): its host and base path replace
    /// the provider's, and only its one API's model calls go (slot_auth.rs `general_allowed`).
    pub route: Option<Route>,
    /// For a custom service only: the client that checks where its name leads (slot_auth.rs `public_client`).
    pub http: Option<reqwest::Client>,
    pub budget: Budget,
    /// Tokens this job (one turn) has used on the slot, as counted on the wire.
    pub turn_used: std::sync::atomic::AtomicU64,
    /// Which reports went already: 1 turn warned, 2 turn spent, 4 day warned, 8 day spent.
    pub told: std::sync::atomic::AtomicU8,
}
pub fn door(slot: &str) -> Option<SlotDoor> {
    let s = load().into_iter().find(|s| s.id == slot && has_credential(s))?;
    let key = is_key(&s);
    let route = route_of(&s);
    // A general key whose service can't be read any more goes nowhere, and never to the harness's own provider.
    if key && !s.provider.is_empty() && route.is_none() { return None; }
    let upstream = match &route { Some(r) if r.provider == "custom" => { let (host, path) = crate::slot_auth::base_parts(&s.base).ok()?; format!("https://{host}{path}") } Some(r) => format!("https://{}", r.host), None if key => format!("https://{}", crate::slot_auth::api_host(&s.harness)?), None => String::new() };
    let http = match &route { Some(r) if r.provider == "custom" => Some(crate::slot_auth::public_client().ok()?), _ => None };
    Some(SlotDoor { slot: s.id, harness: s.harness, token: Zeroizing::new(if key { s.token } else { String::new() }), upstream, api_key: key, route, http, budget: Budget::default(), turn_used: Default::default(), told: Default::default() })
}
/// The door for a job's broker: the slot's, with that job's budgets.
pub fn door_for(slot: &str, job: &str) -> Option<SlotDoor> { door(slot).map(|d| SlotDoor { budget: budget_of(job), ..d }) }

/// Counts a call's tokens from the provider's own `usage`, as the answer passes: SSE `data:` lines (message_start's
/// usage, then message_delta's running output count; Codex's `response.completed`; Gemini's `usageMetadata`) or one
/// JSON body. Input, output and both cache counts.
#[derive(Default)]
pub struct TokenTap { line: String, whole: Vec<u8>, seen: [u64; 4], cached: u64, model: String }
impl TokenTap {
    pub fn feed(&mut self, b: &[u8]) {
        if self.whole.len() < 1 << 20 { self.whole.extend_from_slice(&b[..b.len().min((1 << 20) - self.whole.len())]); }
        self.line.push_str(&String::from_utf8_lossy(b));
        while let Some(i) = self.line.find('\n') {
            let l: String = self.line.drain(..=i).collect();
            if let Some(d) = l.trim_end().strip_prefix("data:") { if let Ok(v) = serde_json::from_str::<Value>(d.trim()) { self.read(&v); } }
        }
        if self.line.len() > 1 << 20 { self.line.clear(); }
    }
    fn read(&mut self, v: &Value) {
        for m in [&v["model"], &v["message"]["model"], &v["response"]["model"], &v["modelVersion"], &v["response"]["modelVersion"]] { if let Some(m) = m.as_str().filter(|m| m.len() <= 80) { self.model = m.into(); } }
        // What the cache already held, said inside the input count: Codex, Chat Completions, Gemini.
        for n in [&v["response"]["usage"]["input_tokens_details"]["cached_tokens"], &v["usage"]["input_tokens_details"]["cached_tokens"], &v["usage"]["prompt_tokens_details"]["cached_tokens"], &v["usageMetadata"]["cachedContentTokenCount"], &v["response"]["usageMetadata"]["cachedContentTokenCount"]] {
            if let Some(n) = n.as_u64() { self.cached = self.cached.max(n); }
        }
        // Anthropic: `usage` (or message_start's `message.usage`). Codex: `response.completed`'s `response.usage`, whose
        // input count already holds its cached tokens.
        for u in [&v["usage"], &v["message"]["usage"], &v["response"]["usage"]] {
            for (i, k) in ["input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"].iter().enumerate() {
                if let Some(n) = u[*k].as_u64() { self.seen[i] = self.seen[i].max(n); }
            }
        }
        // Chat Completions (a general key on Pi): `usage.prompt_tokens` and `completion_tokens`, in the last chunk.
        if let Some(n) = v["usage"]["prompt_tokens"].as_u64() { self.seen[0] = self.seen[0].max(n); }
        if let Some(n) = v["usage"]["completion_tokens"].as_u64() { self.seen[1] = self.seen[1].max(n); }
        // Gemini (Code Assist wraps the answer in `response`): `usageMetadata`, running totals per streamed chunk.
        for u in [&v["usageMetadata"], &v["response"]["usageMetadata"]] {
            if let Some(n) = u["promptTokenCount"].as_u64() { self.seen[0] = self.seen[0].max(n); }
            let out = u["candidatesTokenCount"].as_u64().unwrap_or(0) + u["thoughtsTokenCount"].as_u64().unwrap_or(0);
            if out > 0 { self.seen[1] = self.seen[1].max(out); }
        }
    }
    /// Every token the answer said it used.
    pub fn total(&mut self) -> u64 {
        if let Ok(v) = serde_json::from_slice::<Value>(&self.whole) { self.read(&v); }
        self.seen.iter().sum()
    }
    /// The same by kind (spent.rs), and the model that answered. After `total`.
    pub fn parts(&self) -> (crate::spent::Parts, &str) {
        let [i, o, w, r] = self.seen; let c = self.cached.min(i);
        ([i - c, o, w, r + c], &self.model)
    }
}

/// Adds a call's tokens to the slot's day (a new UTC day starts at 0). Returns today's count.
pub fn add_tokens(slot: &str, n: u64) -> u64 {
    let today = day_of(now_ms());
    let mut total = n;
    note(slot, |s| {
        if s.tokens_day != today { s.tokens_day = today.clone(); s.tokens_today = 0; }
        s.tokens_today = s.tokens_today.saturating_add(n);
        total = s.tokens_today;
    });
    total
}
/// Today's count on a slot.
pub fn tokens_today(slot: &str) -> u64 {
    let today = day_of(now_ms());
    load().into_iter().find(|s| s.id == slot).filter(|s| s.tokens_day == today).map_or(0, |s| s.tokens_today)
}

/// What the broker does before a call on a slot: go on, or refuse because a budget is spent (and say which).
pub fn over_budget(d: &SlotDoor) -> Option<(&'static str, u64, u64)> { over_budget_with(d, 0) }
/// The same with tokens that are used but not counted yet.
pub fn over_budget_with(d: &SlotDoor, more: u64) -> Option<(&'static str, u64, u64)> {
    use std::sync::atomic::Ordering::Relaxed;
    if let Some(t) = d.budget.turn { let u = d.turn_used.load(Relaxed) + more; if u >= t { return Some(("turn", u, t)); } }
    if let Some(t) = d.budget.day { let u = tokens_today(&d.slot) + more; if u >= t { return Some(("day", u, t)); } }
    None
}
/// After a call: its tokens counted, and the reports due — `{"t":"budget", slot, scope, used, limit, warn?}` — each once
/// per job (a day's warning once per job too; the pavilion keeps the latest). A spent day rests the slot until midnight UTC.
pub fn count(d: &SlotDoor, n: u64) -> Vec<Value> {
    use std::sync::atomic::Ordering::Relaxed;
    let turn = d.turn_used.fetch_add(n, Relaxed) + n;
    let day = add_tokens(&d.slot, n);
    let mut out = vec![];
    let mut once = |bit: u8, v: Value| { if d.told.fetch_or(bit, Relaxed) & bit == 0 { out.push(v); } };
    for (scope, used, limit, warn_bit, spent_bit) in [("turn", turn, d.budget.turn, 1u8, 2u8), ("day", day, d.budget.day, 4, 8)] {
        let Some(limit) = limit else { continue };
        if used >= limit {
            if scope == "day" { rested(&d.slot); }
            once(spent_bit, json!({ "t": "budget", "slot": d.slot, "scope": scope, "used": used, "limit": limit }));
        } else if used as f64 >= limit as f64 * WARN_AT {
            once(warn_bit, json!({ "t": "budget", "slot": d.slot, "scope": scope, "used": used, "limit": limit, "warn": true }));
        }
    }
    out
}

/// The provider said the slot is spent: parked until the stated reset; with none stated, until the reset its own usage
/// meters gave (a window at 100 %, plan_usage.rs), else a short back-off. Returns the reset taken from the meters, if
/// that is what set it, so the pavilion hears a real time and work comes back at it by itself (WORK-ROUTING §21d).
pub fn limited(slot: &str, until_ms: Option<u64>) -> Option<u64> {
    let now = now_ms();
    let mut from_meters = None;
    note(slot, |s| {
        settle(s);
        let stated = until_ms.filter(|u| *u > now);
        if stated.is_none() { from_meters = s.plan.as_ref().and_then(|p| full_window_reset(p, now)); }
        s.limited_until = Some(stated.or(from_meters).unwrap_or(now + UNKNOWN_RESET_MS));
        s.last_limited_at = Some(now);
    });
    from_meters
}
/// The slot's day of tokens is used (WORK-ROUTING §12): it rests until midnight UTC, whatever its provider's limit does.
pub fn rested(slot: &str) {
    let now = now_ms();
    note(slot, |s| { settle(s); s.rest_until = Some(next_day(now)); s.last_limited_at = Some(now); });
}
/// A file from before says one time for both. A budget's rest always ended at midnight UTC sharp, so one that does may be
/// it, and is kept as the rest it may be: nobody's budget is lifted by a guess.
fn settle(s: &mut Slot) { if s.rest_until.is_none() { s.rest_until = Some(s.limited_until.filter(|u| u % 86_400_000 == 0).unwrap_or(0)); } }
impl Slot {
    /// When it can work again: its provider's limit or its budget's rest, whichever ends last. None: neither holds it now.
    pub fn out_until(&self, now: u64) -> Option<u64> { self.limited_until.max(self.rest_until).filter(|u| *u > now) }
}
/// When a plan is back, by its own meters: the latest reset among windows read as full (99.5 % or more) that is still
/// ahead, at most 8 days away. None when no window is full (the limit isn't one these meters show).
pub fn full_window_reset(p: &crate::plan_usage::Reading, now: u64) -> Option<u64> {
    p.windows.iter().filter(|w| w.used_pct >= 99.5).filter_map(|w| w.resets_at).filter(|r| *r > now && *r < now + 8 * 86_400_000).max()
}

/* ---------------------------------------------------------------- pavilion credits on this machine */

const CREDITS_FILE: &str = "credits.json";
/// Whether this machine lets the person's own work fall to pavilion credits when their order says so (WORK-ROUTING
/// §21e, the owner's rule of 2 Dec 2026): off unless the person turned it on here. The pavilion's own Steward and
/// orchestrators hosted here are not this setting's: they use the pavilion's model accounts as before.
pub fn credits_on() -> bool {
    std::fs::read(dir().join(CREDITS_FILE)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).is_some_and(|v| v["order"] == true)
}
pub fn set_credits(on: bool) -> Result<()> {
    std::fs::create_dir_all(dir())?;
    crate::state::write_private(&dir().join(CREDITS_FILE), &serde_json::to_vec(&json!({ "order": on, "at": now_ms() }))?)
}
/// A call went through: used now, and no longer limited.
pub fn used(slot: &str) {
    let now = now_ms();
    note(slot, |s| { s.last_used_at = Some(now); if s.limited_until.is_some_and(|u| u <= now) { s.limited_until = None; } });
}
/// The provider's answer said how much of the plan is used (plan_usage.rs): kept as the slot's latest reading.
pub fn plan_read(slot: &str, r: crate::plan_usage::Reading) {
    note(slot, |s| s.plan = Some(crate::plan_usage::merge(s.plan.as_ref(), r)));
}
/// The saved resets its tool just told of (None: it told of none).
pub fn resets_read(slot: &str, r: Option<crate::plan_usage::Resets>) { note(slot, |s| s.resets = r); }
/// A plan whose saved resets can be spent here, by its provider's own tool: Codex only. Claude Code offers no command for
/// it, and asking Anthropic without it would take the login out of its VM, which this node never does.
fn can_reset(s: &Slot) -> bool { s.harness == "codex" && is_plan(s) && !s.signed_out }
/// The saved resets to show with a slot: only where a press can spend one, so never on a plan another pavilion lends this
/// one (`own`: this pavilion's own slots). It is spent where the plan was signed in.
pub fn resets_to_use<'a>(s: &'a Slot, own: &[Slot]) -> Option<&'a crate::plan_usage::Resets> { s.resets.as_ref().filter(|r| r.left > 0 && can_reset(s) && own.iter().any(|o| o.id == s.id)) }
/// The key for the next attempt: the one still open, else a new one, kept before it is used.
fn reset_key(slot: &str) -> Result<String> {
    let mut key = String::new();
    change_in(&keeper(slot), |v| {
        let s = v.iter_mut().find(|s| s.id == slot).ok_or_else(|| anyhow!("no such subscription on this computer"))?;
        if s.reset_try.is_empty() {
            let mut b: [u8; 16] = rand::random();
            b[6] = b[6] & 0x0f | 0x40; b[8] = b[8] & 0x3f | 0x80;
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            s.reset_try = format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
        }
        key = s.reset_try.clone(); Ok(())
    })?;
    Ok(key)
}
/// How an attempt went, kept. A reset ends the provider's limit at once: it counts as used now, which is what tells the pavilion its
/// limit is over (gate/src/work-store.ts parks a plan until its reset, or until it was used after the limit). A day's token
/// budget is the person's own, no limit of the provider's: its rest stays, and the slot stays `limited` until it ends.
///
/// `alreadyRedeemed` answers the key of an attempt whose own answer never came. The reset may be from days ago and its
/// limits full again, so the plan is freed only when its meters, read just now, show room (`room`).
fn reset_kept(slot: &str, outcome: &str, room: bool) {
    let now = now_ms();
    note(slot, |s| {
        settle(s);
        s.reset_try.clear();
        match outcome {
            "reset" | "alreadyRedeemed" => {
                if outcome == "reset" || room { s.limited_until = None; s.last_used_at = Some(now); s.plan = None; }
                if let Some(r) = s.resets.as_mut() { r.left = r.left.saturating_sub(1); }
            }
            "noCredit" => s.resets = None,
            _ => {}
        }
    });
}
/// Whether a reading shows a plan that can work now: it has windows, and none of them is full.
fn has_room(r: &crate::plan_usage::Reading) -> bool { !r.windows.is_empty() && r.windows.iter().all(|w| w.used_pct < 99.5) }
/// Spends one saved reset of a plan here: only ever because the person at this computer pressed for it. What came of it.
pub async fn spend_reset(harness: &str, label: &str) -> Result<&'static str> {
    let s = own().into_iter().find(|s| s.harness == harness && s.label == label).ok_or_else(|| anyhow!("no such subscription on this computer"))?;
    if !can_reset(&s) { bail!("only a Codex plan signed in here can use a saved reset"); }
    let b = crate::plan_box::LoginBox::start(&s.id, "codex", None, 180).await?;
    let went: Result<&'static str> = async {
        let key = reset_key(&s.id)?;
        let o = b.spend_reset(&key).await.ok_or_else(|| anyhow!("Codex didn't confirm the reset. Try again: the same reset is asked for, never a second one."))?;
        let read = b.codex_limits().await;
        let room = read.as_ref().is_some_and(|(r, _)| has_room(r));
        reset_kept(&s.id, o, room);
        if let Some((r, saved)) = read { plan_read(&s.id, r); resets_read(&s.id, saved); }
        Ok(if o == "alreadyRedeemed" && room { "reset" } else { o })
    }.await;
    b.close().await;
    went
}
/// The provider refused the token (401): signed out until the person signs in again here.
pub fn signed_out(slot: &str) {
    note(slot, |s| s.signed_out = true);
}

fn new_id() -> String { format!("slt_{}", crate::signing::random_b64(9).to_ascii_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).take(10).collect::<String>()) }

/// A login to delete: written down before its record goes (or before a new sign-in starts), so it is deleted however that ends.
fn erase_mark(id: &str) -> std::path::PathBuf { dir().join("to-erase").join(id) }
fn mark(id: &str) -> Result<()> { std::fs::create_dir_all(dir().join("to-erase"))?; crate::state::write_private(&erase_mark(id), b"") }
pub fn unmark(id: &str) { let _ = std::fs::remove_file(erase_mark(id)); if root() != dir() { let _ = std::fs::remove_file(root().join("to-erase").join(id)); } }
/// In the folder it is kept in: one that was lent and is removed meanwhile goes when its last turn ends.
pub fn to_erase(id: &str) -> bool { [dir(), root()].iter().any(|d| d.join("to-erase").join(id).exists() && !load_in(d).iter().any(|s| s.id == id)) }
/// Deletes a login that has no slot any more, its VM and volume with it.
async fn forget_login(id: &str) -> Result<()> {
    if !cfg!(test) { crate::plan_box::erase(id).await?; }
    unmark(id);
    Ok(())
}
/// The logins an earlier removal or sign-in couldn't delete (it was in use, or the computer went off). One whose slot is
/// still here stays.
pub async fn erase_left() {
    for id in std::fs::read_dir(dir().join("to-erase")).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|i| slot_id_ok(i)) {
        if to_erase(&id) { if let Err(e) = forget_login(&id).await { eprintln!("accounts: a removed login is still on this computer: {e}"); } }
    }
}
/// Before a sign-in in the slot's VM: a new one is deleted again unless `put_plan` keeps it.
pub async fn before_sign_in(id: &str) -> Result<()> {
    erase_left().await;
    if own().iter().any(|s| s.id == id) { Ok(()) } else { mark(id) }
}

/// The id a plan sign-in is made for: the slot with this label, or a new one that `put_plan` keeps once it is signed in.
pub fn plan_id(harness: &str, label: &str) -> Result<String> {
    if !label_ok(label) { bail!("a label is a short lower-case name like work or personal"); }
    let v = own();
    match v.iter().find(|s| s.harness == harness && s.label == label) {
        Some(s) if is_key(s) => bail!("\"{label}\" is an API key here; remove it first or use another label"),
        Some(s) if !adders_own(s, &adders(), &confirming_owner()) => bail!("{NOT_YOURS}"),
        Some(s) => Ok(s.id.clone()),
        None if v.len() >= MAX_SLOTS => bail!("at most {MAX_SLOTS} slots on one machine"),
        None => Ok(new_id()),
    }
}
/// The label a sign-in from the checkboxes gets: a signed-out slot of this provider that is the adder's own, else a free
/// name (never someone else's signed-out slot: review of 9 Dec 2026, H1).
pub fn label_for(harness: &str) -> String {
    let v = own();
    let (who, owner) = (adders(), confirming_owner());
    if let Some(s) = v.iter().find(|s| s.harness == harness && is_plan(s) && (s.signed_out || !has_credential(s)) && adders_own(s, &who, &owner)) { return s.label.clone(); }
    (1..).map(|n| if n == 1 { "personal".to_string() } else { format!("personal-{n}") }).find(|l| !v.iter().any(|s| s.harness == harness && &s.label == l)).expect("there is always a next one")
}
/// Keeps a plan slot whose sign-in its own VM now holds (plan_box.rs). Nothing of the login passes here.
pub fn put_plan(id: &str, harness: &str, label: &str) -> Result<()> {
    if !label_ok(label) || !slot_id_ok(id) { bail!("a label is a short lower-case name like work or personal"); }
    let (who, owner) = (adders(), confirming_owner());
    change(|v| {
        if let Some(i) = v.iter().position(|s| s.id == id) {
            // Only the person it is signs it in again; then it names them as they are now (review of 9 Dec 2026, H1).
            if !adders_own(&v[i], &who, &owner) { bail!("{NOT_YOURS}"); }
            // One that was signed out goes last, so plans signed in one after the other are used in that order.
            let was_out = v[i].signed_out || !has_credential(&v[i]);
            let mut s = v.remove(i);
            settle(&mut s); // `reset_try` stays: maybe the same account (`note_login`)
            s.boxed = true; s.signed_out = false; s.limited_until = None; s.resets = None;
            if !who.is_empty() { s.people = who.clone(); }
            v.insert(if was_out { v.len() } else { i }, s);
            return Ok(());
        }
        if v.len() >= MAX_SLOTS { bail!("at most {MAX_SLOTS} slots on one machine"); }
        if v.iter().any(|s| s.harness == harness && s.label == label) { bail!("\"{label}\" was added meanwhile"); }
        v.push(Slot { id: id.into(), harness: harness.into(), label: label.into(), boxed: true, added_at: now_ms(), people: who.clone(), ..Default::default() });
        Ok(())
    })?;
    unmark(id);
    Ok(())
}
/// The provider's tool says it is signed in: the slot is kept, and the account it named is compared with the other plans
/// here. Returns one that is the same account: the person is told, and nothing else changes (SUBSCRIPTIONS S10).
pub async fn keep_plan(b: &crate::plan_box::LoginBox, id: &str, harness: &str, label: &str) -> Result<Option<Same>> {
    if !b.signed_in(harness).await { bail!("the sign-in didn't finish; nothing was kept"); }
    put_plan(id, harness, label)?;
    note_login(id, b.account(harness).await.as_ref());
    Ok(same_login(&load(), id))
}
const LOGIN_KEY: &str = "login-key";
/// A keyed digest of an account's name, with a key made on this computer: it can't be matched anywhere else, or guessed
/// from an email without that key. None when the key can't be read or kept.
fn login_mark(harness: &str, account: &str) -> Option<String> {
    use base64::Engine;
    use hmac::Mac;
    let p = root().join(LOGIN_KEY);
    let key = match std::fs::read(&p) {
        Ok(k) if k.len() == 32 => k,
        _ => { let k: [u8; 32] = rand::random(); std::fs::create_dir_all(root()).ok()?; crate::state::write_private(&p, &k).ok()?; k.to_vec() }
    };
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).ok()?;
    m.update(harness.as_bytes()); m.update(b"\0"); m.update(account.as_bytes());
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes()))
}
/// The account a provider's tool named: whose (an email), which plan of theirs, and whether the two are sure to be one
/// account. Nothing of it is kept, only digests.
#[derive(Clone, Debug, PartialEq)]
pub struct Account { pub who: String, pub part: String, pub sure: bool }
/// Writes down which account the slot is signed in to, as `<digest of whose>.<digest of whose and which plan>`, with `?`
/// after it when another account could have the same; none when the tool didn't say, so an old one never stays.
///
/// An unanswered reset's key goes only when this is known to be somebody else's account. The same person's, on another plan
/// maybe, or one nobody named, may be the one it was asked of: asked again with a new key, a second reset could be spent.
pub fn note_login(slot: &str, account: Option<&Account>) {
    let Some(harness) = load().into_iter().find(|s| s.id == slot).map(|s| s.harness) else { return };
    let mark = account.and_then(|a| Some(format!("{}.{}{}", login_mark(&harness, &a.who)?, login_mark(&harness, &format!("{} {}", a.who, a.part))?, if a.sure { "" } else { "?" }))).unwrap_or_else(|| "-".into());
    let who = |m: &str| m.split_once('.').map(|(w, _)| w.to_string());
    note(slot, |s| {
        if let (Some(was), Some(is)) = (who(&s.login), who(&mark)) { if was != is { s.reset_try.clear(); } }
        s.login = mark;
    });
}
/// Whether a plan's account hasn't been asked for yet: one signed in before this version.
pub fn login_unknown(slot: &str) -> bool { load().iter().any(|s| s.id == slot && is_plan(s) && s.login.is_empty()) }
/// Another plan here that is signed in to the same account; not `sure` when it may be another one of the same person's.
#[derive(Clone, Debug, PartialEq)]
pub struct Same { pub label: String, pub sure: bool }
pub fn same_login(slots: &[Slot], id: &str) -> Option<Same> {
    let me = slots.iter().find(|s| s.id == id && s.login.len() > 1 && !s.signed_out)?;
    slots.iter().find(|s| s.id != id && s.harness == me.harness && s.login == me.login && !s.signed_out).map(|s| Same { label: s.label.clone(), sure: !s.login.ends_with('?') })
}
/// The same, in words, for a terminal.
pub fn same_words(provider: &str, label: &str, other: &Same) -> String {
    let Same { label: other, sure } = other;
    if !sure { return format!("\"{label}\" may be the same {provider} account as \"{other}\": both are the same person's place in a workspace, and {provider} doesn't say which one. If you meant another account, sign out of this one in your browser (or use a private window), then sign in to \"{label}\" again."); }
    format!("\"{label}\" is the same {provider} account as \"{other}\", so together they have one plan's limits. To add another account, sign out of this one in your browser (or use a private window), then sign in to \"{label}\" again.")
}
/// Plan logins the node itself kept (0.4.0 and before) aren't used any more: deleted, and the slot asks to be signed in again.
/// A Gemini plan slot goes: Google's terms don't allow that login through other software (docs/SUBSCRIPTIONS.md §4).
pub fn drop_old_logins() -> Result<usize> {
    if read_slots(&path()).iter().any(apart) { change(|_| Ok(()))?; } // kept in accounts.json by a build of 2 Dec 2026: moved
    let old = |s: &Slot| is_plan(s) && (!s.token.is_empty() || s.folder || s.harness == "gemini-cli");
    let n = own().iter().filter(|s| old(s)).count();
    // Every folder there, also one whose slot is gone.
    let left = std::fs::read_dir(dir().join("slots")).into_iter().flatten().flatten().filter(|e| !scrubbed(&e.path())).count();
    if n > 0 {
        change(|v| {
            for s in v.iter_mut().filter(|s| old(s)) { s.token = String::new(); s.folder = false; if !s.boxed { s.signed_out = true; } }
            v.retain(|s| !is_plan(s) || s.harness != "gemini-cli");
            Ok(())
        })?;
    }
    if left > 0 { bail!("{left} old sign-in folder(s) couldn't be deleted: {}", dir().join("slots").display()); }
    Ok(n)
}
fn scrubbed(p: &std::path::Path) -> bool { crate::slot_auth::scrub(p); std::fs::symlink_metadata(p).is_err() }

/// Keeps the person's own API key for a provider as the slot `label` (WORK-ROUTING §9, "Your own API keys"). The key is
/// checked for its provider's shape only, never sent anywhere here: the first job on it says whether it works.
pub fn put_key(harness: &str, label: &str, key: &str) -> Result<String> {
    if !label_ok(label) { bail!("a label is a short lower-case name like work or personal"); }
    let key = key.trim();
    if let Err(why) = crate::slot_auth::key_shape(harness, key) { bail!("{why}"); }
    let mut id = String::new();
    change(|v| {
        if let Some(s) = v.iter_mut().find(|s| s.harness == harness && s.label == label) {
            if !is_key(s) { bail!("\"{label}\" is a plan sign-in here; give the key another label, like {label}-key"); }
            // A new key is for the work of whoever adds it, not of whoever had this name before.
            settle(s); s.token = key.to_string(); s.signed_out = false; s.limited_until = None; s.people = adders(); id = s.id.clone();
            // The provider's own key now: whatever service it held before is gone with the old key.
            s.provider.clear(); s.base.clear(); s.api.clear(); s.model.clear();
        } else {
            if v.len() >= MAX_SLOTS { bail!("at most {MAX_SLOTS} slots on one machine"); }
            id = new_id();
            v.push(Slot { id: id.clone(), harness: harness.into(), label: label.into(), token: key.to_string(), auth: "api-key".into(), added_at: now_ms(), people: adders(), ..Default::default() });
        }
        Ok(())
    })?;
    Ok(id)
}

/// Keeps a general key (OpenRouter, Overblast, a custom service) as the slot `label` of the harness the person chose: Pi
/// by default, or Claude Code or Codex. Checked for shape only, never sent anywhere here.
pub fn put_general(provider: &str, harness: &str, label: &str, key: &str, base: Option<&str>, api: Option<&str>, model: &str) -> Result<String> {
    use crate::slot_auth as sa;
    let g = sa::general(provider).ok_or_else(|| anyhow!("the service is openrouter, overblast or custom"))?;
    if !label_ok(label) { bail!("a label is a short lower-case name like work or personal"); }
    if !sa::GENERAL_HARNESSES.contains(&harness) { sa::api_for(harness, api).map_err(|e| anyhow!(e))?; bail!("the harness is pi, claude-code or codex"); }
    let api = sa::api_for(harness, api).map_err(|e| anyhow!(e))?;
    if !g.apis.contains(&api) { bail!("{} doesn't speak that API", g.name); }
    let model = model.trim();
    if !sa::general_model_ok(model) { bail!("name the model as {} calls it, like anthropic/claude-sonnet-4.5 (letters, digits and - . _ : / @; no :online)", g.name); }
    let base = if g.id == "custom" {
        let b = base.ok_or_else(|| anyhow!("a custom service needs its https address, like https://api.example.com/v1"))?;
        let (host, path) = sa::base_parts(b).map_err(|e| anyhow!(e))?;
        format!("https://{host}{path}")
    } else { String::new() };
    let key = key.trim();
    sa::general_key_shape(g, key).map_err(|e| anyhow!(e))?;
    let mut id = String::new();
    change(|v| {
        if let Some(s) = v.iter_mut().find(|s| s.harness == harness && s.label == label) {
            if !is_key(s) { bail!("\"{label}\" is a plan sign-in here; give the key another label, like {label}-key"); }
            s.token = key.to_string(); s.provider = g.id.into(); s.base = base.clone(); s.api = api.into(); s.model = model.into();
            settle(s); s.signed_out = false; s.limited_until = None; s.people = adders(); id = s.id.clone();
        } else {
            if v.len() >= MAX_SLOTS { bail!("at most {MAX_SLOTS} slots on one machine"); }
            id = new_id();
            v.push(Slot { id: id.clone(), harness: harness.into(), label: label.into(), token: key.to_string(), auth: "api-key".into(), provider: g.id.into(), base: base.clone(), api: api.into(), model: model.into(), added_at: now_ms(), people: adders(), ..Default::default() });
        }
        Ok(())
    })?;
    Ok(id)
}
/// Keeps a service key (Prson) as `label`, for the work of whoever adds it. Their first one that is on is used.
pub fn put_service(service: &str, label: &str, key: &str) -> Result<String> {
    let sv = crate::slot_auth::service(service).ok_or_else(|| anyhow!("the service is prson"))?;
    if !label_ok(label) { bail!("a label is a short lower-case name like work or personal"); }
    let key = key.trim();
    crate::slot_auth::service_key_shape(sv, key).map_err(|e| anyhow!(e))?;
    let mut id = String::new();
    change(|v| {
        if let Some(s) = v.iter_mut().find(|s| s.harness == sv.id && s.label == label) {
            s.token = key.to_string(); s.signed_out = false; s.people = adders(); id = s.id.clone();
        } else {
            if v.len() >= MAX_SLOTS { bail!("at most {MAX_SLOTS} slots on one machine"); }
            id = new_id();
            v.push(Slot { id: id.clone(), harness: sv.id.into(), label: label.into(), token: key.to_string(), auth: "service-key".into(), provider: sv.id.into(), added_at: now_ms(), people: adders(), ..Default::default() });
        }
        Ok(())
    })?;
    Ok(id)
}

/// Removes the slots `hit` picks, each with its login: the VM and volume, and what 0.4.0 kept. Returns how many. A login that
/// can't be deleted now (a job is using it) is an error in words, and is deleted when that ends or when the node next starts.
fn remove_where(hit: impl Fn(&Slot) -> bool) -> Result<usize> {
    let gone: Vec<Slot> = own().into_iter().filter(|s| hit(s)).collect();
    for s in gone.iter().filter(|s| is_plan(s)) { mark(&s.id)?; }
    change(|v| { v.retain(|s| !gone.iter().any(|g| g.id == s.id)); Ok(()) })?;
    let mut why = None;
    for s in gone.iter().filter(|s| is_plan(s)) {
        if !scrubbed(&home_of(&s.id)) { why = Some(format!("{} couldn't be deleted", home_of(&s.id).display())); }
        let r = match tokio::runtime::Handle::try_current() { Ok(h) if !cfg!(test) => tokio::task::block_in_place(|| h.block_on(forget_login(&s.id))), _ => { unmark(&s.id); Ok(()) } };
        // A slot that never had a login in a VM, on a computer without VMs: there is nothing to delete.
        if let Err(e) = r { if s.boxed || crate::sandbox::detect().is_ok() { why = Some(format!("{e}")); } else { unmark(&s.id); } }
    }
    if let Some(w) = why { bail!("the slot is removed, but its sign-in is still on this computer ({w}). It is deleted when that ends, or when the node next starts"); }
    Ok(gone.len())
}

/// Removes a slot (and its login) by harness and label. Returns whether one was there.
pub fn remove(harness: &str, label: &str) -> Result<bool> { Ok(remove_where(|s| s.harness == harness && s.label == label)? > 0) }
/// Turns a slot off or on by harness and label. Returns whether one was there.
pub fn set_disabled(harness: &str, label: &str, off: bool) -> Result<bool> {
    let mut hit = false;
    change(|v| { for s in v.iter_mut().filter(|s| s.harness == harness && s.label == label) { s.disabled = off; hit = true; } Ok(()) })?;
    Ok(hit)
}

/* ---------------------------------------------------------------- the person's order, kept here */

/// One place in a person's order as the pavilion keeps it (`GET/PUT /work/order`): an account, or pavilion credits.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(untagged)]
pub enum Place { Account { harness: String, label: String }, Credits { credits: bool } }
const ORDER_FILE: &str = "order.json";
/// The order as last read from or saved to the pavilion by this machine's accounts app (accounts_app.rs). A copy for the
/// node's own use (a person's own Steward on their own machine, `pick_own`); the pavilion's is the one that counts.
pub fn local_order() -> Vec<Place> {
    std::fs::read(dir().join(ORDER_FILE)).ok().and_then(|b| serde_json::from_slice::<Vec<Place>>(&b).ok()).unwrap_or_default()
}
pub fn keep_order(order: &[Place]) -> Result<()> {
    std::fs::create_dir_all(dir())?;
    crate::state::write_private(&dir().join(ORDER_FILE), &serde_json::to_vec_pretty(order)?)
}
/// The slot the machine owner's own work here takes next, of the harness it runs: only a slot of theirs (`whose`, the
/// owner's keys as this machine holds them; a slot from before is `owner`'s), never another member's, and only a ready
/// one (never turned off, limited, signed out or held): the first in their order (`order`, else the copy kept here when
/// it is theirs), then any other (the pavilion's rule 3: least recently limited, then least recently used). None: no
/// slot of theirs is ready (review of 4 Dec 2026, L4). For the owner's own Steward on their own machine (WORK-ROUTING §9
/// rule 6, 2 Dec 2026): the caller checks that it is; this only picks. Never a general key (OpenRouter, Overblast, custom):
/// those are for agent work.
pub fn pick_own(harness: &str, order: Option<&[Place]>, whose: &[String], owner: &str) -> Option<String> {
    let kept; let order = match order { Some(o) => o, None => { kept = owners_order(whose); &kept } };
    let slots = load();
    let (held, now) = (in_use(&slots), now_ms());
    let ready = |s: &&Slot| s.harness == harness && s.provider.is_empty() && belongs(s, whose, owner) && state_of(s, held.contains_key(&s.id), now) == "ready";
    for p in order {
        if let Place::Account { harness: h, label } = p {
            if let Some(s) = slots.iter().filter(ready).find(|s| &s.harness == h && &s.label == label) { return Some(s.id.clone()); }
        }
    }
    let mut rest: Vec<&Slot> = slots.iter().filter(ready).collect();
    rest.sort_by_key(|s| (s.last_limited_at.unwrap_or(0), s.last_used_at.unwrap_or(0), s.label.clone()));
    rest.first().map(|s| s.id.clone())
}

/// The order kept here, when it is the owner's: the person signed in to the accounts app here is one of `whose`.
/// Someone else's order never ranks the owner's slots.
fn owners_order(whose: &[String]) -> Vec<Place> {
    #[cfg(test)]
    let person = TEST_PERSON.lock().unwrap_or_else(|e| e.into_inner()).clone();
    #[cfg(not(test))]
    let person = crate::accounts_app::person_key();
    if person.is_some_and(|k| whose.contains(&k)) { local_order() } else { vec![] }
}

/// Whether the machine owner has a slot of `harness` here (`whose`, as for `pick_own`) that could carry work at all
/// (signed in, not turned off), ready now or not; and, when none is ready, the soonest a limited one frees (ms since
/// 1970). For the owner's own Steward on their own machine (roles.rs): with such a slot the turn runs on it or waits in
/// words, never on pavilion credits. Another member's slot here doesn't count.
pub fn own_usable(harness: &str, whose: &[String], owner: &str) -> (bool, Option<u64>) {
    let now = now_ms();
    let mine: Vec<Slot> = load().into_iter().filter(|s| s.harness == harness && s.provider.is_empty() && belongs(s, whose, owner) && !s.disabled && !s.signed_out && has_credential(s)).collect();
    (!mine.is_empty(), mine.iter().filter_map(|s| s.out_until(now)).min())
}
/// A slot's label, for the turn's report (`account: {harness, label}`): never its token.
pub fn label_of(slot: &str) -> Option<String> { load().into_iter().find(|s| s.id == slot).map(|s| s.label) }

/// The plain line wherever accounts are added (21 Nov 2026, the owner's words).
pub const TERMS_LINE: &str = "Use your own accounts, within each plan's terms.";

/// Whether a plan of this provider may be signed in here.
pub fn can_add(harness: &str) -> Result<()> {
    if harness == "gemini-cli" { bail!("Google doesn't allow its Gemini login through other software: add a Google API key instead (pavilion-node accounts key google <label>)"); }
    if !crate::accounts_app::PLANS.contains(&harness) { bail!("this version can't sign in a {} plan yet", crate::slot_auth::by_harness(harness).map_or(harness, |p| p.name)); }
    Ok(())
}
/// Whose a plan signed in now will be, said before the sign-in (review of 9 Dec 2026, M2): whoever is signed in to
/// Pavilion Accounts on this computer, else the owner who confirmed it. Asked at a terminal; anywhere else only with
/// `--yes`, so a script never binds someone's login to whoever happened to sign in to the app last.
fn confirm_whose(yes: bool) -> Result<()> {
    use std::io::{BufRead, IsTerminal};
    let line = whose_line(crate::accounts_app::person_name());
    eprintln!("\n  {line}");
    if yes { return Ok(()); }
    if !std::io::stdin().is_terminal() { bail!("{line} Run it at a terminal to confirm, or add --yes"); }
    eprint!("  Is that you? Type y to go on: ");
    let mut a = String::new();
    std::io::stdin().lock().read_line(&mut a)?;
    if a.trim().eq_ignore_ascii_case("y") || a.trim().eq_ignore_ascii_case("yes") { Ok(()) } else { bail!("not signed in. Sign in to Pavilion Accounts here as yourself first: pavilion-node accounts person sign-in") }
}
fn whose_line(person: Option<String>) -> String {
    match person {
        Some(n) => format!("This plan will be {n}'s (signed in to Pavilion Accounts here)."),
        None => "This plan will be this computer's owner's (nobody is signed in to Pavilion Accounts here).".into(),
    }
}
/// Signs a plan in with the provider's own tool, in the slot's own VM, on this terminal.
async fn sign_in_here(harness: &'static str, label: &str) -> Result<String> {
    let id = plan_id(harness, label)?;
    if crate::agent::plan_image(harness).await.is_none() { crate::agent_image::ensure(&|l| eprintln!("  {l}")).await?; }
    before_sign_in(&id).await?;
    let b = crate::plan_box::LoginBox::start(&id, harness, None, 1200).await?;
    let (program, args) = b.sign_in(harness)?;
    let status = tokio::process::Command::new(program).args(&args).env("WSL_UTF8", "1").env_remove("WSLENV").stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::inherit()).stderr(std::process::Stdio::inherit()).status().await?;
    let r = if status.success() { keep_plan(&b, &id, harness, label).await } else { Err(anyhow!("the sign-in didn't finish; nothing was kept")) };
    b.close().await; // a new sign-in that wasn't kept is deleted here (`before_sign_in`)
    if let Some(other) = r? { eprintln!("  Note: {}", same_words(crate::slot_auth::by_harness(harness).map_or(harness, |p| p.name), label, &other)); }
    Ok(id)
}

/// The plans found signed in on this computer, offered in a terminal: none is taken unless the person types its number, and
/// they are used in the order typed. Each then signs in inside its own VM. After a join, and with `accounts found`.
pub async fn offer() -> Result<()> {
    use std::io::{BufRead, IsTerminal};
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() { return Ok(()); }
    let found: Vec<&'static str> = crate::accounts_app::found().await.iter().filter(|f| f["signed_in"] == true && f["added"] != true).filter_map(|f| f["harness"].as_str().and_then(harness_of)).collect();
    if found.is_empty() { return Ok(()); }
    let name = |h: &str| crate::slot_auth::by_harness(h).map_or("", |p| p.name);
    eprintln!("\n  Use your AI plans here, for your own work? Found on this computer:\n");
    for (i, h) in found.iter().enumerate() { eprintln!("    {}  {}", i + 1, name(h)); }
    eprint!("\n  Type the numbers in the order to use them, like \"{}\", or press Enter to skip: ", if found.len() > 1 { "2 1" } else { "1" });
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    for h in picked(&line, &found) {
        let label = label_for(h);
        eprintln!("\n  {}: you sign in again, inside a VM on this computer. {TERMS_LINE}\n", name(h));
        match sign_in_here(h, &label).await { Ok(_) => eprintln!("\n  Signed in: {} \"{label}\".", name(h)), Err(e) => eprintln!("\n  {}: {e:#}. Later: pavilion-node accounts found", name(h)) }
    }
    Ok(())
}
/// "2 1" → the second, then the first; anything else typed is nothing.
fn picked(line: &str, found: &[&'static str]) -> Vec<&'static str> {
    let mut out = vec![];
    for n in line.split(|c: char| !c.is_ascii_digit()).filter_map(|w| w.parse::<usize>().ok()) { if let Some(h) = n.checked_sub(1).and_then(|i| found.get(i)) { if !out.contains(h) { out.push(*h); } } }
    out
}

pub async fn cli(args: &[String]) -> Result<()> {
    // The accounts app's own commands (JSON in and out, accounts_app.rs); the words below are for a person at a terminal.
    if crate::accounts_app::is_app_call(args) { return crate::accounts_app::cli(args).await; }
    let label_arg = |i: usize| args.get(i).map(|s| s.trim().to_lowercase()).filter(|l| label_ok(l)).ok_or_else(|| anyhow!("name the slot: a short lower-case label like work"));
    match args.first().map(String::as_str) {
        None | Some("list") => {
            let slots = load();
            if slots.is_empty() { println!("No account slots on this machine. Add one: pavilion-node accounts add claude|codex <label>\n{TERMS_LINE}"); }
            let (now, held) = (now_ms(), in_use(&slots));
            for s in &slots {
                let st = state_of(s, held.contains_key(&s.id), now);
                println!("{:<12} {:<12} {:<11} {}", s.label, s.harness, st, s.out_until(now).map(|u| format!("until {} UTC", iso(u))).unwrap_or_default());
            }
            Ok(())
        }
        Some("found") => offer().await,
        Some("add") => {
            let harness = args.get(1).and_then(|h| harness_of(h)).ok_or_else(|| anyhow!("usage: pavilion-node accounts add claude|codex <label>"))?;
            can_add(harness)?;
            let label = label_arg(2)?;
            let p = crate::slot_auth::by_harness(harness).expect("a known harness");
            confirm_whose(args.iter().any(|a| a == "--yes"))?;
            eprintln!("\n  Your own {} plan. Its own tool signs in inside a VM on this computer, and the login stays in that VM.", p.name);
            eprintln!("  The pavilion sees the label \"{label}\", the provider, its state and how much of the plan is used.");
            eprintln!("  It works only on what you ask for yourself. {TERMS_LINE}\n");
            let id = sign_in_here(harness, &label).await?;
            eprintln!("Signed in: {} slot \"{label}\" ({id}). A running node reports it within a few seconds.", p.name);
            Ok(())
        }
        Some(op @ ("disable" | "enable" | "remove")) => {
            // `<label>`, or `<provider> <label>` when the same label is on two providers.
            let (only, label) = match (args.get(1).and_then(|h| kind_of(h)), args.get(2)) { (Some(h), Some(_)) => (Some(h), label_arg(2)?), _ => (None, label_arg(1)?) };
            let hit = |s: &Slot| s.label == label && only.map_or(true, |h| s.harness == h);
            let n = own().iter().filter(|s| hit(s)).count();
            if n == 0 && lent().iter().any(|s| hit(s)) { bail!("{label} is lent to this pavilion by the first one here: change it there, or stop lending it (pavilion-node pavilions deny <pavilion> plans)"); }
            if n == 0 { bail!("no slot called {label} on this machine"); }
            if n > 1 { bail!("{label} is a slot on {n} providers here: name one, e.g. pavilion-node accounts {op} codex {label}"); }
            if op == "remove" {
                remove_where(hit)?;
                eprintln!("Slot \"{label}\" removed, and its sign-in with it.");
            } else {
                change(|v| { for s in v.iter_mut().filter(|s| hit(s)) { s.disabled = op == "disable"; } Ok(()) })?;
                eprintln!("Slot \"{label}\" {}.", if op == "disable" { "disabled: nothing new starts on it (a job already running finishes)" } else { "enabled" });
            }
            Ok(())
        }
        Some(_) => bail!("usage: pavilion-node accounts [list] | add claude|codex <label> [--yes] | key anthropic|openai|google|openrouter|overblast|custom|prson <label> [--harness=pi|claude-code|codex --model=<model> --api=… --base=https://…] (the key on stdin) | disable|enable|remove [claude|codex|gemini|grok|pi|prson] <label> | person [sign-in|sign-out] | order [set]"),
    }
}

/// ISO 8601 date and time in UTC, to the minute.
pub(crate) fn iso(ms: u64) -> String {
    let s = ms / 1000; let (days, rem) = (s / 86_400, s % 86_400);
    // Civil from days (Howard Hinnant), for 1970 onwards.
    let z = days as i64 + 719_468; let era = z.div_euclid(146_097); let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn only_a_plan_of_the_one_who_said_yes_is_lent_and_only_to_the_owner_there() {
        let s = |id: &str, f: &dyn Fn(&mut Slot)| { let mut s = Slot { id: id.into(), harness: "claude-code".into(), label: "work".into(), boxed: true, people: vec!["key-bruno".into()], ..Default::default() }; f(&mut s); s };
        let all = vec![s("mine", &|_| {}), s("unnamed", &|s| s.people.clear()), s("anas", &|s| s.people = vec!["key-ana".into()]), s("off", &|s| s.disabled = true), s("old", &|s| s.boxed = false),
            s("key", &|s| { s.auth = "api-key".into(); s.token = "sk-ant-x".into(); }), s("service", &|s| { s.auth = "service-key".into(); s.provider = "prson".into(); s.token = "x".into(); })];
        let lent = lendable(all.clone(), &["key-bruno".to_string()]);
        assert_eq!(lent.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["mine", "unnamed"], "never a key, never somebody else's, never one turned off");
        // In the other pavilion it is the one's who confirmed this computer there, and nobody else's.
        let there = with_lent(vec![s("theirs", &|s| s.people = vec!["key-b".into()])], lent.clone(), "key-b");
        assert!(there[1..].iter().all(|s| s.people == ["key-b"]), "{there:?}");
        assert_eq!(there.iter().map(|s| s.label.as_str()).collect::<Vec<_>>(), ["work", "work-2", "work-3"], "each with a name of its own");
        // Nobody confirmed it yet: nothing is lent.
        assert!(with_lent(vec![], lent, "").is_empty());
    }
    /// Tests that touch accounts.json share one folder of their own and take turns.
    pub static HOME: Mutex<()> = Mutex::new(());
    pub fn with_home<T>(f: impl FnOnce() -> T) -> T {
        let _g = HOME.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("pavilion-accounts-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        *TEST_DIR.lock().unwrap() = Some(dir.clone());
        *TEST_OWNER.lock().unwrap() = None;
        *IN_USE.lock().unwrap() = None;
        *WORKS_FOR.lock().unwrap() = None;
        let r = f();
        *TEST_DIR.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
        r
    }
    /// The slot is these people's, as if they had added it here.
    pub fn give(slot: &str, people: &[&str]) {
        change(|v| { for s in v.iter_mut().filter(|s| s.id == slot) { s.people = people.iter().map(|p| p.to_string()).collect(); } Ok(()) }).unwrap();
    }
    /// A signed-in plan slot (signed in again when it is there).
    /// A plan's door, for plan_box.rs's tests.
    pub fn door_of(slot: &str) -> SlotDoor { SlotDoor { slot: slot.into(), harness: String::new(), token: Default::default(), upstream: String::new(), api_key: false, route: None, http: None, budget: Default::default(), turn_used: Default::default(), told: Default::default() } }
    pub fn plan(harness: &str, label: &str) -> String { let id = plan_id(harness, label).unwrap(); put_plan(&id, harness, label).unwrap(); id }
    /// Made up here, never real.
    pub const FAKE: &str = "sk-ant-oat01-fake-slot-token-for-tests-only-0000000000000000";

    #[test]
    fn a_report_names_slots_and_states_and_never_the_token() {
        with_home(|| {
            let work = plan("claude-code", "work");
            let personal = plan("claude-code", "personal");
            assert!(slot_id_ok(&work) && work != personal);
            let r = current();
            let text = r.to_string();
            assert!(!text.contains("sk-ant") && !text.contains("token"), "{text}");
            assert_eq!(r.as_array().unwrap().len(), 2);
            assert_eq!(r[0]["label"], "work"); assert_eq!(r[0]["state"], "ready"); assert_eq!(r[0]["harness"], "claude-code");
            // Signing in again keeps the slot: the same id.
            assert_eq!(plan("claude-code", "work"), work);
            assert!(plan_id("claude-code", "Bad Label").is_err());
            // The file is the owner's alone.
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(path()).unwrap().permissions().mode() & 0o777, 0o600); }
        });
    }

    /// The same account under two labels is noticed, and nothing about the account leaves: not in the pavilion's report,
    /// not in the file, and routing sees two ready slots as before.
    #[test]
    fn a_saved_reset_is_asked_for_once_and_frees_the_plan() {
        with_home(|| {
            let (codex, claude) = (plan("codex", "work"), plan("claude-code", "work"));
            resets_read(&codex, Some(crate::plan_usage::Resets { left: 2, first_ends: None }));
            limited(&codex, Some(now_ms() + 3_600_000));
            let one = |id: &str| load().into_iter().find(|s| s.id == id).unwrap();
            assert!(can_reset(&one(&codex)) && !can_reset(&one(&claude)));
            let key = reset_key(&codex).unwrap();
            assert_eq!((key.len(), &key[14..15]), (36, "4"));
            assert_eq!(reset_key(&codex).unwrap(), key, "no answer came: the same reset is asked for again");
            assert!(!current().to_string().contains("resets\"") && !current().to_string().contains(&key), "the pavilion isn't told");
            reset_kept(&codex, "nothingToReset", true);
            assert_eq!((one(&codex).resets.unwrap().left, one(&codex).limited_until.is_some()), (2, true), "nothing was spent, nothing is freed");
            assert_ne!(reset_key(&codex).unwrap(), key, "settled: the next press is a new one");
            // An attempt from before whose answer never came: with its limits full again, nothing is freed and the next press is new.
            let old = reset_key(&codex).unwrap();
            reset_kept(&codex, "alreadyRedeemed", false);
            assert_eq!((one(&codex).resets.unwrap().left, one(&codex).limited_until.is_some()), (1, true));
            assert_ne!(reset_key(&codex).unwrap(), old);
            let r = |pct: &[f64]| crate::plan_usage::Reading { read_at: now_ms(), status: String::new(), windows: pct.iter().map(|p| crate::plan_usage::Window { used_pct: *p, ..Default::default() }).collect() };
            assert_eq!([has_room(&r(&[3.0, 40.0])), has_room(&r(&[3.0, 100.0])), has_room(&r(&[]))], [true, false, false]);
            resets_read(&codex, Some(crate::plan_usage::Resets { left: 2, first_ends: None }));
            reset_kept(&codex, "reset", false);
            let s = one(&codex);
            assert_eq!((s.resets.unwrap().left, s.limited_until, s.reset_try.as_str()), (1, None, ""));
            assert!(s.last_used_at >= s.last_limited_at);
        });
    }
    /// A saved reset ends the provider's limit; the person's own daily token budget still rests the plan, or the work sent
    /// to it would only fail (plan_box.rs `turn` stops at a used day).
    #[test]
    fn a_saved_reset_never_lifts_a_token_budgets_rest() {
        with_home(|| {
            let id = plan("codex", "work");
            let one = || load().remove(0);
            let day = next_day(now_ms());
            set_budget("job_r", Budget { turn: None, day: Some(100) });
            let d = door_for(&id, "job_r").unwrap();
            count(&d, 100);
            limited(&id, Some(day + 3_600_000));
            assert_eq!(current()[0]["limited_until"].as_u64(), Some(day + 3_600_000), "whichever ends last");
            reset_kept(&id, "reset", true);
            let r = current();
            assert_eq!((r[0]["state"].as_str(), r[0]["limited_until"].as_u64(), one().limited_until), (Some("limited"), Some(day), None));
            assert!(over_budget(&d).is_some() && !r.to_string().contains("rest_until"));
            // Signing in again is no way round it either: the day's count stays with the slot.
            plan("codex", "work");
            assert_eq!(current()[0]["state"], "limited");
            // The rest over, a reset frees the plan as before; and a limit that ends at midnight sharp is a limit.
            change(|v| { v[0].rest_until = Some(1); Ok(()) }).unwrap();
            limited(&id, Some(day));
            reset_kept(&id, "reset", true);
            assert_eq!(current()[0]["state"], "ready");
            clear_budget("job_r");
            // A file from before has one time for both: midnight sharp may be a budget's rest and stays, any other can't be.
            let before = |until: u64| {
                let mut v: Vec<Value> = serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap();
                v[0].as_object_mut().unwrap().remove("rest_until"); v[0]["limited_until"] = json!(until);
                std::fs::write(path(), serde_json::to_vec(&v).unwrap()).unwrap();
                assert_eq!((one().rest_until, current()[0]["state"].as_str()), (None, Some("limited")), "it still loads");
                reset_kept(&id, "reset", true);
                current()[0]["state"].as_str().unwrap().to_string()
            };
            assert_eq!([before(day), before(day + 1000)], ["limited", "ready"]);
        });
    }
    /// S11: the key of an unanswered reset outlives a sign-in, unless that is known to be somebody else's account.
    #[test]
    fn signing_in_again_never_spends_a_second_reset() {
        with_home(|| {
            let id = plan("codex", "work");
            let of = |who: &str, part: &str| Account { who: who.into(), part: part.into(), sure: true };
            let again = |a: Option<&Account>| { plan("codex", "work"); note_login(&id, a); load().remove(0).reset_try };
            // Asked for before the account was known, then the same person's, their plan moved up, one not named, theirs again.
            let key = reset_key(&id).unwrap();
            for a in [Some(&of("ana@example.com", "plus")), Some(&of("ana@example.com", "plus")), Some(&of("ana@example.com", "pro")), None, Some(&of("ana@example.com", "pro"))] { assert_eq!(again(a), key, "{a:?}"); }
            assert_eq!(again(Some(&of("rui@example.com", "pro"))), "", "another account: that reset was never its own");
        });
    }
    /// A plan lent by another pavilion shows no saved resets: `spend_reset` finds this pavilion's own only.
    #[test]
    fn a_lent_plan_offers_no_reset() {
        let s = |id: &str| Slot { id: id.into(), harness: "codex".into(), label: "work".into(), boxed: true, resets: Some(crate::plan_usage::Resets { left: 2, first_ends: None }), ..Default::default() };
        let own = vec![s("mine")];
        let all = with_lent(own.clone(), vec![s("lent")], "key-b");
        assert_eq!(all.iter().map(|s| resets_to_use(s, &own).map(|r| r.left)).collect::<Vec<_>>(), [Some(2), None]);
        let (mut none, mut out) = (s("mine"), s("mine"));
        none.resets = Some(Default::default()); out.signed_out = true;
        assert!(resets_to_use(&none, &own).is_none() && resets_to_use(&out, &own).is_none());
        assert!(include_str!("accounts_app.rs").contains("crate::accounts::resets_to_use(s, &own)"), "the list the app draws goes through it");
    }
    #[test]
    fn the_same_account_twice_is_noticed_and_never_told() {
        with_home(|| {
            let (work, personal, codex) = (plan("claude-code", "work"), plan("claude-code", "personal"), plan("codex", "work"));
            assert!(login_unknown(&work), "signed in before this version");
            assert_eq!(same_login(&load(), &work), None, "two that weren't asked aren't the same");
            let before = current();
            let of = |who: &str, part: &str, sure| Account { who: who.into(), part: part.into(), sure };
            let ana = &of("ana@example.com", "org-1", true);
            for s in [&work, &personal, &codex] { note_login(s, Some(ana)); }
            assert!(!login_unknown(&work));
            let same = |id: &str| same_login(&load(), id).map(|s| (s.label, s.sure));
            assert_eq!(same(&personal), Some(("work".into(), true)));
            assert_eq!(same(&work), Some(("personal".into(), true)));
            assert_eq!(same_login(&load(), &codex), None, "another provider's is another account");
            assert_eq!(current(), before, "the pavilion is told nothing");
            assert!(!std::fs::read_to_string(path()).unwrap().contains("ana@"));
            let took = |s: &str| take(s, "job", "claude-code", &["me".into()], "me");
            give(&work, &["me"]); give(&personal, &["me"]);
            assert!(took(&work).is_ok() && took(&personal).is_ok(), "routing stays as it is");
            release(&work, "job"); release(&personal, "job");
            // Signed in again to another account, or to one the tool doesn't name.
            note_login(&personal, Some(&of("ana@example.com", "org-2", true)));
            assert_eq!(same_login(&load(), &personal), None);
            note_login(&work, None); note_login(&personal, None);
            assert!(same_login(&load(), &work).is_none() && !login_unknown(&work), "asked, and not said");
            // A workspace that isn't named may be another one: said as a maybe, with no word of shared limits.
            let team = &of("ana@example.com", "team", false);
            let codex2 = plan("codex", "second");
            for s in [&codex, &codex2] { note_login(s, Some(team)); }
            assert_eq!(same(&codex2), Some(("work".into(), false)));
            let (maybe, sure) = (same_words("Codex", "second", &Same { label: "work".into(), sure: false }), same_words("Claude", "second", &Same { label: "work".into(), sure: true }));
            assert!(maybe.contains("may be the same Codex account") && !maybe.contains("limits") && sure.contains("one plan's limits"), "{maybe}\n{sure}");
            assert!(!std::fs::read_to_string(path()).unwrap().contains("team"), "no plan name is kept");
            // One that is signed out shares nothing.
            note_login(&work, Some(ana)); note_login(&personal, Some(ana)); signed_out(&work);
            assert_eq!(same_login(&load(), &personal), None);
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(root().join(LOGIN_KEY)).unwrap().permissions().mode() & 0o777, 0o600); }
        });
    }

    /// Review of 9 Dec 2026, H1: signing in again under a label is that slot's own person's alone. The owner has
    /// "personal"; Ana, signed in to the accounts app here, can't sign her login into it (her Steward would never use
    /// it, and the owner's would run on her plan): refused in words, and she picks another label.
    #[test]
    fn signing_in_again_is_the_slots_own_persons_alone() {
        with_home(|| {
            *TEST_OWNER.lock().unwrap() = Some("owner-key".into());
            *TEST_ADDERS.lock().unwrap() = Some(adders_from(None, Some("owner-key".into())));
            let personal = plan("claude-code", "personal");
            assert_eq!(load()[0].people, vec!["owner-key".to_string()]);
            // Ana: `accounts add claude personal` is refused before any sign-in, and keeping one is refused too.
            *TEST_ADDERS.lock().unwrap() = Some(adders_from(Some("ana-app".into()), Some("owner-key".into())));
            assert_eq!(plan_id("claude-code", "personal").unwrap_err().to_string(), NOT_YOURS);
            assert_eq!(put_plan(&personal, "claude-code", "personal").unwrap_err().to_string(), NOT_YOURS);
            assert_eq!(load()[0].people, vec!["owner-key".to_string()], "still the owner's");
            // Her own label works, and is hers; signing it in again keeps it hers.
            let ana = plan("claude-code", "ana");
            assert_eq!(plan("claude-code", "ana"), ana);
            assert_eq!(load().iter().find(|s| s.id == ana).unwrap().people, vec!["ana-app".to_string()]);
            // The checkboxes' label: never the owner's signed-out slot for her, a fresh one instead.
            signed_out(&personal);
            assert_eq!(label_for("claude-code"), "personal-2");
            // The owner signs their own in again: theirs, named as they are now (a slot from before names them too).
            *TEST_ADDERS.lock().unwrap() = Some(adders_from(None, Some("owner-key".into())));
            assert_eq!(label_for("claude-code"), "personal");
            assert_eq!(plan("claude-code", "personal"), personal);
            give(&personal, &[]);
            assert_eq!(plan("claude-code", "personal"), personal);
            assert_eq!(load().iter().find(|s| s.id == personal).unwrap().people, vec!["owner-key".to_string()]);
            // A slot that names nobody, with no confirming owner to stand for it, carries nobody's work.
            *TEST_OWNER.lock().unwrap() = None;
            *TEST_ADDERS.lock().unwrap() = Some(vec![]);
            let nobody = plan("claude-code", "nobody");
            assert!(take(&nobody, "job_n", "claude-code", &["ana-app".to_string()], "").unwrap_err().contains("names nobody"));
            // Whose it becomes is said before any sign-in.
            assert_eq!(whose_line(Some("Ana".into())), "This plan will be Ana's (signed in to Pavilion Accounts here).");
            assert!(whose_line(None).contains("this computer's owner's"));
        });
    }

    #[test]
    fn a_slot_added_with_someone_signed_in_is_theirs_alone() {
        // Signed in to the accounts app: that person only, never the confirming owner as well (review of 3 Dec 2026).
        assert_eq!(adders_from(Some("ana-app".into()), Some("owner-key".into())), vec!["ana-app".to_string()]);
        assert_eq!(adders_from(None, Some("owner-key".into())), vec!["owner-key".to_string()]);
        assert_eq!(adders_from(None, Some(String::new())), Vec::<String>::new());
        assert_eq!(adders_from(None, None), Vec::<String>::new());
        with_home(|| {
            *TEST_ADDERS.lock().unwrap() = Some(adders_from(Some("ana-app".into()), Some("owner-key".into())));
            let id = plan("claude-code", "ana");
            *TEST_ADDERS.lock().unwrap() = Some(vec![]);
            // The pavilion reads whose it is (9 Dec 2026: a person's Steward uses only a plan they signed in here).
            assert_eq!(current()[0]["people"], json!(["ana-app"]));
            let owner = askers(&json!({ "requestedBy": { "key": "owner-key", "name": "O", "person": ["owner-key", "owner-phone"] } }));
            assert!(take(&id, "job_o", "claude-code", &owner, "owner-key").unwrap_err().contains("only for the person who added it"));
            // Ana asking from her browser: the Gate names her accounts-app key among her keys.
            let ana = askers(&json!({ "requestedBy": { "key": "ana-browser", "name": "Ana", "person": ["ana-browser", "ana-app"] } }));
            take(&id, "job_a", "claude-code", &ana, "owner-key").unwrap();
            release(&id, "job_a");
        });
    }

    #[test]
    fn a_slot_works_only_for_the_person_who_added_it() {
        with_home(|| {
            *TEST_ADDERS.lock().unwrap() = Some(vec!["owner-key".into()]);
            let id = plan("claude-code", "work");
            *TEST_ADDERS.lock().unwrap() = Some(vec![]);
            assert_eq!(load()[0].people, vec!["owner-key".to_string()]);
            // Another member's work, routed here by mistake or on purpose: refused, the slot stays free.
            let other = askers(&json!({ "requestedBy": { "key": "member-b", "name": "B" } }));
            assert!(take(&id, "job_x", "claude-code", &other, "owner-key").unwrap_err().contains("only for the person who added it"));
            assert!(take(&id, "job_x", "claude-code", &[], "owner-key").is_err(), "nobody named: refused");
            // The owner asking from their phone: the Gate names every key of that person.
            let phone = askers(&json!({ "requestedBy": { "key": "owner-phone", "name": "O", "person": ["owner-phone", "owner-key"] } }));
            take(&id, "job_y", "claude-code", &phone, "owner-key").unwrap();
            release(&id, "job_y");
            // A slot from before this version (no people kept) is the confirming owner's.
            change(|v| { v[0].people.clear(); Ok(()) }).unwrap();
            assert!(take(&id, "job_z", "claude-code", &other, "owner-key").is_err());
            take(&id, "job_z", "claude-code", &askers(&json!({ "requestedBy": { "key": "owner-key", "name": "O" } })), "owner-key").unwrap();
            release(&id, "job_z");
            // Keys that aren't key-shaped are never compared.
            assert!(askers(&json!({ "requestedBy": { "key": "a b", "person": ["x\ny", 7, "ok-key"] } })) == vec!["ok-key".to_string()]);
        });
    }

    #[test]
    fn one_job_per_slot_and_states_follow_what_the_provider_said() {
        with_home(|| {
            let id = plan("claude-code", "work");
            assert!(take(&id, "job_a", "codex", &["o".to_string()], "o").unwrap_err().contains("claude-code slot"), "a job runs on a slot of its own harness only");
            take(&id, "job_a", "claude-code", &["o".to_string()], "o").unwrap();
            assert_eq!(current()[0]["state"], "in-use");
            assert!(take(&id, "job_b", "claude-code", &["o".to_string()], "o").unwrap_err().contains("in use"), "a second agent never starts on a slot in use");
            release(&id, "job_b"); // not its holder: nothing changes
            assert_eq!(current()[0]["state"], "in-use");
            release(&id, "job_a");
            assert_eq!(current()[0]["state"], "ready");
            let until = now_ms() + 3_600_000;
            limited(&id, Some(until));
            let r = current();
            assert_eq!((r[0]["state"].as_str(), r[0]["limited_until"].as_u64()), (Some("limited"), Some(until)));
            assert!(r[0]["last_limited_at"].as_u64().is_some());
            assert!(take(&id, "job_c", "claude-code", &["o".to_string()], "o").unwrap_err().contains("limited"));
            limited(&id, None);
            let u = current()[0]["limited_until"].as_u64().unwrap();
            assert!(u > now_ms() && u <= now_ms() + UNKNOWN_RESET_MS, "no stated reset: a short back-off");
            change(|v| { v[0].limited_until = Some(1); Ok(()) }).unwrap();
            used(&id);
            assert_eq!(current()[0]["state"], "ready");
            assert!(current()[0]["last_used_at"].as_u64().is_some());
            signed_out(&id);
            assert_eq!(current()[0]["state"], "signed-out");
            assert!(take(&id, "job_d", "claude-code", &["o".to_string()], "o").unwrap_err().contains("signed-out"));
            plan("claude-code", "work");
            assert_eq!(current()[0]["state"], "ready", "signing in again clears it");
            change(|v| { v[0].disabled = true; Ok(()) }).unwrap();
            assert_eq!(current()[0]["state"], "disabled");
            assert!(door(&id).is_some_and(|d| d.token.is_empty() && d.upstream.is_empty() && d.harness == "claude-code"), "a plan has nothing to send from here");
            assert!(door("slt_nothere").is_none());
        });
    }

    /// WORK-ROUTING §12: tokens counted from the provider's own usage, a warning at 80%, a spent turn, a spent day.
    #[test]
    fn token_budgets() {
        with_home(|| {
            // Streamed: message_start's usage, then message_delta's running output count; or one JSON body.
            let mut t = TokenTap::default();
            t.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":900,\"output_tokens\":1}}}\n\nevent: message_delta\nda");
            t.feed(b"ta: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":250}}\n\n");
            assert_eq!(t.total(), 1250);
            assert_eq!(t.parts().0, [100, 250, 0, 900]);
            // Codex's input already holds what its cache did: said apart, the same total.
            let mut t = TokenTap::default();
            t.feed(b"data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5.2-codex\",\"usage\":{\"input_tokens\":1000,\"input_tokens_details\":{\"cached_tokens\":800},\"output_tokens\":30}}}\n\n");
            assert_eq!((t.total(), t.parts()), (1030, ([200, 30, 0, 800], "gpt-5.2-codex")));
            let mut t = TokenTap::default();
            t.feed(br#"{"type":"message","usage":{"input_tokens":40,"output_tokens":2,"cache_creation_input_tokens":8}}"#);
            assert_eq!(t.total(), 50);

            let id = plan("claude-code", "work");
            let d = door_for(&id, "job_x").unwrap();
            assert_eq!(d.budget, Budget::default(), "no budget unless the envelope gave one");
            set_budget("job_x", Budget { turn: Some(1000), day: Some(5000) });
            let d = door_for(&id, "job_x").unwrap();
            assert!(over_budget(&d).is_none());
            assert!(count(&d, 500).is_empty());
            let warn = count(&d, 350);
            assert_eq!(warn, vec![json!({ "t": "budget", "slot": id, "scope": "turn", "used": 850, "limit": 1000, "warn": true })]);
            assert!(count(&d, 10).is_empty(), "a warning goes once");
            let spent = count(&d, 200);
            assert_eq!(spent[0]["scope"], "turn"); assert_eq!(spent[0]["used"], 1060); assert!(spent[0].get("warn").is_none());
            assert_eq!(over_budget(&d), Some(("turn", 1060, 1000)));
            assert_eq!(current()[0]["used_today"], 1060);
            // Another job on the same slot: a new turn, the same day. The day's budget spent rests the slot until midnight UTC.
            set_budget("job_y", Budget { turn: None, day: Some(5000) });
            let d2 = door_for(&id, "job_y").unwrap();
            assert!(over_budget(&d2).is_none());
            let r = count(&d2, 3000);
            assert_eq!((r[0]["scope"].as_str(), r[0]["warn"].as_bool()), (Some("day"), Some(true)));
            let r = count(&d2, 1000);
            assert_eq!((r[0]["scope"].as_str(), r[0]["used"].as_u64()), (Some("day"), Some(5060)));
            assert_eq!(over_budget(&d2).map(|o| o.0), Some("day"));
            let now = current();
            assert_eq!(now[0]["state"], "limited");
            assert_eq!(now[0]["limited_until"].as_u64(), Some(next_day(now_ms())));
            assert!(!now.to_string().contains("sk-ant"));
            clear_budget("job_x"); clear_budget("job_y");
            assert_eq!(door_for(&id, "job_x").unwrap().budget, Budget::default());
            // A new day starts at nothing.
            change(|v| { v[0].tokens_day = "2000-01-01".into(); Ok(()) }).unwrap();
            assert_eq!(tokens_today(&id), 0);
            assert_eq!(add_tokens(&id, 7), 7);
        });
    }

    /// A login that should go is written down first, and one another process uses is left alone.
    #[test]
    fn a_login_to_delete_is_remembered_and_one_in_use_elsewhere_is_busy() {
        with_home(|| {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let id = plan_id("codex", "new").unwrap();
            rt.block_on(before_sign_in(&id)).unwrap();
            assert!(to_erase(&id), "a sign-in that never ends is deleted later");
            put_plan(&id, "codex", "new").unwrap();
            assert!(!to_erase(&id) && !erase_mark(&id).exists());
            mark(&id).unwrap();
            assert!(!to_erase(&id), "its slot is still here");
            // Another process holds it (a lock of its own on the file): busy, and not ours to sweep.
            let other = crate::state::file_lock(&plan_lock(&id).unwrap()).unwrap();
            let name = format!("pav-plan-{}", &id[4..]);
            assert!(current()[0]["state"] == "in-use" && take(&id, "job_a", "codex", &["o".to_string()], "o").is_err() && crate::plan_box::named_elsewhere(&name));
            drop(other);
            assert!(current()[0]["state"] == "ready" && !crate::plan_box::named_elsewhere(&name) && !crate::plan_box::named_elsewhere("pav-job_x"));
            std::fs::create_dir_all(home_of(&id)).unwrap(); std::fs::write(home_of(&id).join("auth.json"), "rt-fake").unwrap();
            assert!(remove("codex", "new").unwrap() && !home_of(&id).exists() && !erase_mark(&id).exists());
            assert!(plan_lock("../x").is_err());
        });
    }

    /// Coming from 0.4.0: a login the node kept is deleted and its slot asks to be signed in again; a Gemini plan slot goes;
    /// API keys, labels, budgets and slots already in their own VM stay as they are.
    #[test]
    fn old_logins_are_deleted_at_start() {
        with_home(|| {
            let (claude, codex, gemini) = (plan("claude-code", "work"), plan("codex", "work"), plan("gemini-cli", "old"));
            let boxed = plan("claude-code", "new");
            let key = put_key("gemini-cli", "key", "AIzaREALKEYREALKEYREALKEY0").unwrap();
            change(|v| { for s in v.iter_mut().filter(|s| s.id != boxed && s.id != key) { s.boxed = false; if s.id == claude { s.token = FAKE.into(); } else { s.folder = true; } } Ok(()) }).unwrap();
            // What another version wrote stays until this one has proved itself: going back finds it.
            add_tokens(&codex, 1);
            assert!(std::fs::read_to_string(path()).unwrap().contains("\"folder\": true") && door(&claude).is_none());
            // Signed in again in its VM before that: the old token goes too, and the slot stays signed in.
            change(|v| { for s in v.iter_mut().filter(|s| s.id == boxed) { s.token = FAKE.into(); } Ok(()) }).unwrap();
            assert!(door(&boxed).unwrap().token.is_empty(), "a plan's door never has a token");
            let orphan = home_of("slt_gone000001"); std::fs::create_dir_all(&orphan).unwrap(); std::fs::write(orphan.join("auth.json"), "rt-fake").unwrap();
            for id in [&codex, &gemini] { std::fs::create_dir_all(home_of(id)).unwrap(); std::fs::write(home_of(id).join("auth.json"), "rt-fake").unwrap(); }
            assert_eq!(drop_old_logins().unwrap(), 4);
            assert!(!orphan.exists() && !home_of(&codex).exists() && !home_of(&gemini).exists());
            assert!(!std::fs::read_to_string(path()).unwrap().contains(FAKE));
            let r = current();
            let got: Vec<(&str, &str)> = r.as_array().unwrap().iter().map(|s| (s["slot"].as_str().unwrap(), s["state"].as_str().unwrap())).collect();
            assert_eq!(got, vec![(claude.as_str(), "signed-out"), (codex.as_str(), "signed-out"), (boxed.as_str(), "ready"), (key.as_str(), "ready")]);
            assert_eq!(drop_old_logins().unwrap(), 0, "once");
            assert_eq!((label_for("codex"), label_for("grok")), ("work".into(), "personal".into()), "the signed-out slot first");
            assert_eq!(plan("codex", "work"), codex, "signed in again: the same slot");
            assert_eq!(current().as_array().unwrap().last().unwrap()["slot"], codex.as_str(), "after the ones signed in before it");
            assert_eq!(picked("2, 1 2 9 x", &["claude-code", "codex"]), ["codex", "claude-code"]);
            assert!(picked("\n", &["claude-code"]).is_empty());
            assert!(can_add("gemini-cli").is_err() && can_add("codex").is_ok());
            assert_eq!(harness_of("gemini"), Some("gemini-cli")); assert_eq!(harness_of("grok"), Some("grok")); assert_eq!(harness_of("gpt"), None);
        });
    }

    /// The person's own work here (their own Steward on their own machine) takes the first ready slot in their order, then
    /// any other ready one; API keys are slots like plans; a limited, turned-off or held slot is passed over.
    #[test]
    fn the_persons_own_work_follows_their_order() {
        with_home(|| {
            let work = plan("claude-code", "work");
            let personal = plan("claude-code", "personal");
            let key = put_key("claude-code", "my-key", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").unwrap();
            let order = vec![Place::Account { harness: "claude-code".into(), label: "my-key".into() }, Place::Account { harness: "codex".into(), label: "work".into() },
                Place::Account { harness: "claude-code".into(), label: "personal".into() }, Place::Credits { credits: true }];
            let me = vec!["owner-key".to_string()];
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), Some(key.clone()));
            limited(&key, None);
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), Some(personal.clone()));
            take(&personal, "job_1", "claude-code", &["o".to_string()], "o").unwrap();
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), Some(work.clone()), "not in the order, but ready: after it");
            set_disabled("claude-code", "work", true).unwrap();
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), None);
            assert_eq!(pick_own("codex", Some(&order), &me, "owner-key"), None, "no Codex slot here");
            // The copy kept here, as the app saved it; credits are a place the node can't take itself.
            keep_order(&order).unwrap();
            assert_eq!(local_order(), order);
            release(&personal, "job_1");
            assert_eq!(pick_own("claude-code", None, &me, "owner-key"), Some(personal));
            // A plan login and a key never share a label on one provider.
            assert!(put_key("claude-code", "work", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").is_err());
            assert!(plan_id("claude-code", "my-key").is_err());
            assert!(remove("claude-code", "my-key").unwrap());
            assert!(!key_kind(Some(&key)).0);
        });
    }

    /// General keys (2 Dec 2026): OpenRouter, Overblast or any compatible service, on Pi by default or on Claude Code or
    /// Codex; the model is the person's; a custom address must be a public https name. Prson is a service key, and
    /// Sponsored Tokens is never kept here.
    #[test]
    fn general_and_service_keys_are_kept_with_their_route() {
        with_home(|| {
            let id = put_general("openrouter", "pi", "router", "sk-or-v1-abcdefghijklmnop", None, None, "anthropic/claude-sonnet-4.5").unwrap();
            let (key, r) = key_kind(Some(&id));
            assert!(key);
            assert_eq!(r.unwrap(), Route { provider: "openrouter".into(), host: "openrouter.ai".into(), base_path: "/api".into(), api: "chat".into(), model: "anthropic/claude-sonnet-4.5".into() });
            let d = door(&id).unwrap();
            assert_eq!((d.harness.as_str(), d.upstream.as_str()), ("pi", "https://openrouter.ai"));
            // Claude Code speaks Messages, Codex Responses, whatever the person asked for; the Gemini CLI can't use one.
            let cc = put_general("custom", "claude-code", "lab", "anything-goes-12345", Some("https://llm.example.org/proxy/v1/"), Some("chat"), "glm-4.6").unwrap();
            let r = key_kind(Some(&cc)).1.unwrap();
            assert_eq!((r.host.as_str(), r.base_path.as_str(), r.api.as_str()), (CUSTOM_HOST, "", "messages"));
            assert_eq!(door(&cc).unwrap().upstream, "https://llm.example.org/proxy");
            assert!(put_general("overblast", "codex", "ob", "ob_live_abcdefghijkl", None, None, "gpt-5").is_ok());
            assert!(put_general("openrouter", "gemini-cli", "g", "sk-or-v1-abcdefghijklmnop", None, None, "x").unwrap_err().to_string().contains("Gemini CLI"));
            // Wrong shapes, models and addresses are refused before anything is kept.
            for (prov, key, base, model) in [("openrouter", "sk-ant-api03-wrongservice", None, "m"), ("overblast", "sk-or-v1-abcdefghijklmnop", None, "m"),
                ("openrouter", "sk-or-v1-abcdefghijklmnop", None, "openai/gpt-5:online"), ("openrouter", "sk-or-v1-abcdefghijklmnop", None, "a b"),
                ("custom", "key-key-key-key", None, "m"), ("custom", "key-key-key-key", Some("http://api.example.org"), "m"),
                ("custom", "key-key-key-key", Some("https://localhost/v1"), "m"), ("custom", "key-key-key-key", Some("https://10.0.0.8/v1"), "m"),
                ("custom", "key-key-key-key", Some("https://api.example.org:8443/v1"), "m"), ("custom", "key-key-key-key", Some("https://user@api.example.org"), "m"),
                ("custom", "key-key-key-key", Some("https://ollama.local/v1"), "m"), ("custom", "key-key-key-key", Some("https://api.example.org/../v1"), "m")] {
                assert!(put_general(prov, "pi", "bad", key, base, None, model).is_err(), "{prov} {key} {base:?} {model}");
            }
            // A provider's own key on that label afterwards drops the service with the old key.
            let again = put_key("claude-code", "lab", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").unwrap();
            assert_eq!(again, cc);
            assert!(key_kind(Some(&cc)).1.is_none() && door(&cc).unwrap().upstream == "https://api.anthropic.com");
            // Prson: a service key, never a job's model slot, and one the report names without its value.
            assert!(put_service("prson", "org", "sk-or-v1-abcdefghijklmnop").is_err());
            put_service("prson", "org", "prs_live_abcdefghijklmnop").unwrap();
            let rep = current().to_string();
            assert!(!rep.contains("prs_live_abcdefghijklmnop") && !rep.contains("sk-or-v1") && !rep.contains("prson") && rep.contains("\"openrouter\""), "{rep}");
            assert!(!rep.contains("llm.example.org"), "a custom address stays here");
            // Old plan logins are deleted at an update; keys and service keys aren't plans.
            assert_eq!(drop_old_logins().unwrap(), 0);
            assert!(load().iter().any(|s| is_service(s) && !s.token.is_empty()) && load().iter().any(|s| s.provider == "openrouter" && !s.token.is_empty()));
            assert!(take(&id, "job_x", "claude-code", &["o".to_string()], "o").is_err() && take(&id, "job_x", "pi", &["o".to_string()], "o").is_ok());
        });
    }

    /// A node from before general keys (0.4.0 to 0.6.0) put back here: it reads `accounts.json` without `provider`, deletes
    /// the token of whatever isn't `api-key`, and writes the rest back. It must find no such key there, and leave them all.
    #[test]
    fn an_older_node_neither_uses_nor_drops_a_services_key() {
        with_home(|| {
            #[derive(Serialize, Deserialize)]
            struct Old { id: String, harness: String, label: String, #[serde(default)] token: String, #[serde(default)] auth: String, #[serde(default)] added_at: u64, #[serde(default)] people: Vec<String> }
            let own = put_key("claude-code", "work", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").unwrap();
            let g = put_general("openrouter", "claude-code", "router", "sk-or-v1-abcdefghijklmnop", None, None, "z-ai/glm-4.6").unwrap();
            let c = put_general("custom", "pi", "lab", "lab-key-12345678", Some("https://llm.example.org"), None, "glm-4.6").unwrap();
            let sv = put_service("prson", "org", "prs_live_abcdefghijklmnop").unwrap();
            let before = load();
            let mut old: Vec<Old> = serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap();
            assert_eq!(old.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), [own.as_str()], "only the provider's own key");
            assert!(!std::fs::read_to_string(path()).unwrap().contains("sk-or-"));
            for s in old.iter_mut().filter(|s| s.auth != "api-key") { s.token.clear(); }
            // It adds an account of its own, with a name one of the kept keys has.
            old.push(Old { id: "slt_old1".into(), harness: "claude-code".into(), label: "router".into(), token: "sk-ant-api03-oldoldoldoldoldoldold".into(), auth: "api-key".into(), added_at: 1, people: vec![] });
            std::fs::write(path(), serde_json::to_vec(&old).unwrap()).unwrap();
            let after = load();
            for id in [&g, &c, &sv] {
                let (a, b) = (after.iter().find(|s| s.id == *id).unwrap(), before.iter().find(|s| s.id == *id).unwrap());
                assert_eq!((&a.token, &a.provider, &a.base, &a.model), (&b.token, &b.provider, &b.base, &b.model));
            }
            let label = |id: &str| after.iter().find(|s| s.id == id).unwrap().label.clone();
            assert_eq!((label("slt_old1"), label(&g)), ("router".into(), "router-2".into()));
            // One a build of 2 Dec 2026 kept in accounts.json is moved out of it.
            std::fs::remove_file(dir().join(KEYS_FILE)).unwrap();
            std::fs::write(path(), serde_json::to_vec(&before).unwrap()).unwrap();
            drop_old_logins().unwrap();
            assert!(!std::fs::read_to_string(path()).unwrap().contains("sk-or-") && load().len() == before.len());
            // A damaged file is said, never written over.
            std::fs::write(dir().join(KEYS_FILE), "{").unwrap();
            assert!(put_key("codex", "x", "sk-proj-abcdefghijklmnopqrstuvwxyz").is_err() && std::fs::read_to_string(dir().join(KEYS_FILE)).unwrap() == "{");
        });
    }

    /// A key put over another's name is for the work of whoever put it there.
    #[test]
    fn a_new_key_is_its_adders() {
        with_home(|| {
            let id = put_key("codex", "work", "sk-proj-abcdefghijklmnopqrstuvwxyz").unwrap();
            give(&id, &["ana-key"]);
            *TEST_ADDERS.lock().unwrap() = Some(vec!["bo-key".into()]);
            let again = put_key("codex", "work", "sk-proj-zyxwvutsrqponmlkjihgfedcba").unwrap();
            *TEST_ADDERS.lock().unwrap() = Some(vec![]);
            assert_eq!((again, load()[0].people.clone()), (id, vec!["bo-key".to_string()]));
        });
    }

    /// A service key goes to a job only while it holds a slot taken for the person who added that key (rule 6, the same as
    /// the slot's own): not another member's job, not a job without a slot, not once the job gave its slot back.
    #[test]
    fn a_service_key_is_for_its_own_persons_jobs_on_a_slot() {
        with_home(|| {
            let keys = |k: &str| vec![k.to_string()];
            let key = |j: &str| service_key("prson", j).map(|k| k.to_string());
            let sv = put_service("prson", "ana", "prs_live_anaanaanaana").unwrap();
            give(&sv, &["ana-key"]);
            let mine = put_key("claude-code", "ana", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").unwrap();
            give(&mine, &["ana-key"]);
            let bo = put_key("codex", "bo", "sk-proj-abcdefghijklmnopqrstuvwxyz").unwrap();
            give(&bo, &["bo-key"]);
            assert!(key("job_a").is_none(), "no slot, no key");
            assert!(take(&mine, "job_a", "claude-code", &keys("bo-key"), "owner-key").is_err());
            assert!(key("job_a").is_none(), "a refused job gets nothing");
            take(&mine, "job_a", "claude-code", &keys("ana-key"), "owner-key").unwrap();
            take(&bo, "job_b", "codex", &keys("bo-key"), "owner-key").unwrap();
            assert_eq!(key("job_a").as_deref(), Some("prs_live_anaanaanaana"));
            assert!(key("job_b").is_none(), "another member's job on the same machine");
            assert!(key("").is_none(), "a role's broker has no job");
            // One from before anyone was signed in is the confirming owner's, not everyone's.
            let old = put_service("prson", "old", "prs_live_oldoldoldold").unwrap();
            give(&old, &[]);
            assert!(key("job_b").is_none());
            release(&bo, "job_b");
            take(&bo, "job_c", "codex", &["bo-key".into(), "owner-key".into()], "owner-key").unwrap();
            assert_eq!(key("job_c").as_deref(), Some("prs_live_oldoldoldold"));
            set_disabled("prson", "ana", true).unwrap();
            assert!(key("job_a").is_none(), "a key turned off isn't used");
            set_disabled("prson", "ana", false).unwrap();
            release(&mine, "job_a");
            assert!(key("job_a").is_none(), "the job ended");
            assert!(take(&sv, "job_d", "claude-code", &keys("ana-key"), "").is_err(), "a service key is never a model account");
        });
    }

    /// The owner's Steward runs on their Claude plan or Anthropic key, never on a general key kept for Claude Code.
    #[test]
    fn the_owners_steward_never_takes_a_general_key() {
        with_home(|| {
            let g = put_general("openrouter", "claude-code", "router", "sk-or-v1-abcdefghijklmnop", None, None, "z-ai/glm-4.6").unwrap();
            give(&g, &["owner-key"]);
            let me = vec!["owner-key".to_string()];
            assert_eq!((own_usable("claude-code", &me, "owner-key"), pick_own("claude-code", None, &me, "owner-key")), ((false, None), None));
        });
    }

    /// The owner's own work picks only the owner's slots (review of 4 Dec 2026, L4): never another member's slot here,
    /// even a ready one first in the order, never a turned-off or limited one; a slot from before is the pinned owner's;
    /// the order kept here counts only when the person signed in to the accounts app is the owner.
    #[test]
    fn the_owners_own_work_picks_only_the_owners_ready_slots() {
        with_home(|| {
            let ana = plan("claude-code", "ana");
            let old = plan("claude-code", "old");
            let mine = plan("claude-code", "mine");
            give(&ana, &["ana-key"]);
            give(&mine, &["owner-phone"]);
            let me = vec!["owner-key".to_string(), "owner-phone".to_string()];
            let order = vec![Place::Account { harness: "claude-code".into(), label: "ana".into() }, Place::Account { harness: "claude-code".into(), label: "mine".into() }];
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), Some(mine.clone()), "Ana's slot is first in the order, and not the owner's");
            assert_eq!(own_usable("claude-code", &me, "owner-key"), (true, None));
            set_disabled("claude-code", "mine", true).unwrap();
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), Some(old.clone()), "the slot from before is the pinned owner's");
            limited(&old, Some(now_ms() + 3_600_000));
            assert_eq!(pick_own("claude-code", Some(&order), &me, "owner-key"), None, "never Ana's, though it is the only ready one");
            assert!(own_usable("claude-code", &me, "owner-key").1.is_some());
            // Only Ana's slot here: the owner has none.
            assert!(remove("claude-code", "old").unwrap() && remove("claude-code", "mine").unwrap());
            assert_eq!(own_usable("claude-code", &me, "owner-key"), (false, None));
            assert_eq!(own_usable("claude-code", &["ana-key".to_string()], "owner-key"), (true, None));
            // The kept order: the owner's when they are signed in to the accounts app here, nobody's otherwise.
            let first = plan("claude-code", "first");
            let second = plan("claude-code", "second");
            keep_order(&[Place::Account { harness: "claude-code".into(), label: "second".into() }]).unwrap();
            *TEST_PERSON.lock().unwrap() = Some("ana-key".into());
            assert_eq!(pick_own("claude-code", None, &me, "owner-key"), Some(first.clone()), "Ana's order doesn't rank the owner's slots");
            *TEST_PERSON.lock().unwrap() = Some("owner-phone".into());
            assert_eq!(pick_own("claude-code", None, &me, "owner-key"), Some(second));
            *TEST_PERSON.lock().unwrap() = None;
        });
    }

    /// A limit with no stated reset: the slot's own meters say when it is back (a full window), so it isn't parked for
    /// a guessed back-off; with no full window, the short back-off as before. Credits here are off until turned on.
    #[test]
    fn a_limit_without_a_reset_takes_it_from_the_meters() {
        with_home(|| {
            let id = plan("claude-code", "work");
            let now = now_ms();
            let w = |pct: f64, r: u64| crate::plan_usage::Window { window: "PT5H".into(), model: String::new(), used_pct: pct, resets_at: Some(r) };
            plan_read(&id, crate::plan_usage::Reading { read_at: now, status: "rejected".into(), windows: vec![w(100.0, now + 7_200_000), w(64.0, now + 90_000_000)] });
            assert_eq!(limited(&id, None), Some(now + 7_200_000));
            assert_eq!(load()[0].limited_until, Some(now + 7_200_000));
            // A stated reset wins, and isn't reported as the meters'.
            assert_eq!(limited(&id, Some(now + 60_000)), None);
            assert_eq!(load()[0].limited_until, Some(now + 60_000));
            // No full window: the back-off.
            let other = plan("claude-code", "other");
            plan_read(&other, crate::plan_usage::Reading { read_at: now, status: String::new(), windows: vec![w(40.0, now + 7_200_000)] });
            assert_eq!(limited(&other, None), None);
            let u = load().into_iter().find(|s| s.id == other).unwrap().limited_until.unwrap();
            assert!(u >= now + UNKNOWN_RESET_MS && u < now + UNKNOWN_RESET_MS + 5_000);
            assert!(full_window_reset(&crate::plan_usage::Reading { read_at: now, status: String::new(), windows: vec![w(100.0, now + 30 * 86_400_000)] }, now).is_none(), "a month away is no answer");
            assert!(!credits_on());
            set_credits(true).unwrap();
            assert!(credits_on());
        });
    }

    #[test]
    fn dates_are_iso_8601() {
        assert_eq!(iso(0), "1970-01-01T00:00");
        assert_eq!(iso(1_763_208_000_000), "2025-11-15T12:00");
    }
}
