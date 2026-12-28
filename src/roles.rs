//! The host role (docs/HOST-AND-VOICE.md §1): when an owner makes this machine the host, it runs the Steward and the
//! orchestrators of chosen projects, each in a long-lived sandbox of its own that doesn't time out while the role is here.
//! Every 30 s (and whenever the pavilion nudges) the node renews its roles at the Gate, which answers what to run and,
//! for the roles this machine holds, the lease epoch and the model grant. Each sandbox runs Claude Code turns with only
//! the pavilion's tools, reached through its own broker (signed by this machine, with the epoch). The model key stays in
//! the Gate; an orchestrator may use a local model (Ollama) instead, when one is set up. A sandbox that dies is started again;
//! one whose role leaves is removed; at red or critical every one stops, the node stops renewing, and the lease moves
//! to the cloud.
use crate::broker::{Broker, Grant, RoleDoor};
use crate::guard::Level;
use crate::signing::signed_headers;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

/// Memory each role's sandbox gets (Claude Code and Node.js).
pub const ROLE_MEMORY_MIB: u64 = 2048;
const RENEW: Duration = Duration::from_secs(30);
/// Not the host: look again when nudged, or every 5 minutes.
const IDLE: Duration = Duration::from_secs(300);

/// How long a renewal waits for its answer on the socket before going over HTTP instead.
const SOCKET_WAIT: Duration = Duration::from_secs(10);

static NUDGE: Notify = Notify::const_new();
static MEMORY: AtomicU64 = AtomicU64::new(0);
/// The link's channel to the pavilion while its socket is up (link.rs owns the socket and sets this).
static SOCKET: std::sync::Mutex<Option<mpsc::UnboundedSender<Value>>> = std::sync::Mutex::new(None);
/// Renewals sent on the socket, by id, waiting for their answer.
static WAITING: std::sync::Mutex<BTreeMap<u64, oneshot::Sender<Value>>> = std::sync::Mutex::new(BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// The pavilion said something changed (a role, a queued turn, an orchestrator wake-up): renew and look for work now.
pub fn nudge() { NUDGE.notify_one(); }
/// The Gate's own nudge: a role changed, or somebody's words wait for one. It ends the wait of a role that rests after the
/// guard stopped it (`Rests`), unless it only answers this machine's last renewal (the lease that just moved).
pub fn called() {
    if crate::orders::now_ms().saturating_sub(RENEWED.load(Ordering::Relaxed)) > 10_000 { CALLED.store(true, Ordering::Relaxed); }
    nudge();
}
static RENEWED: AtomicU64 = AtomicU64::new(0);
static CALLED: AtomicBool = AtomicBool::new(false);

/// How long a role's sandbox stays away after the guard stopped it. On 28 Dec 2026 the Steward's was started as soon as the
/// level was green and stopped again a little later, all morning, and each start cost the memory that ran short. So it
/// waits: 2 minutes, then 5, 10, 20 and 30, until it has run for half an hour. Somebody who writes to it ends the wait.
#[derive(Default)]
struct Rests(BTreeMap<String, (u32, u64)>);
impl Rests {
    const MINUTES: [u64; 5] = [2, 5, 10, 20, 30];
    const RAN: u64 = 30 * 60_000;
    /// The guard stopped it after `ran_ms`.
    fn stopped(&mut self, role: &str, ran_ms: u64, now: u64) {
        let n = if ran_ms >= Rests::RAN { 0 } else { self.0.get(role).map_or(0, |r| r.0) };
        self.0.insert(role.into(), (n + 1, now + Rests::MINUTES[(n as usize).min(4)] * 60_000));
    }
    fn runs(&mut self, role: &str, ran_ms: u64) { if ran_ms >= Rests::RAN { self.0.remove(role); } }
    /// Minutes until it may start, rounded up; None: now. A clock set back by hours never makes it longer than the rule's most.
    fn waits(&self, role: &str, now: u64) -> Option<u64> { self.0.get(role).filter(|r| now < r.1).map(|r| (r.1 - now).div_ceil(60_000)).filter(|m| *m <= 30) }
    fn woken(&mut self) { for r in self.0.values_mut() { r.1 = 0; } }
}

/// The turns this node runs now: the id, the role's sandbox, and, when a subscription carries it, the name its login VM's
/// turn goes by (plan_box.rs): such a turn has no process in the role's sandbox. Stop (`turn.stop`) only reaches one of these.
static RUNNING: std::sync::Mutex<Vec<(String, String, Option<String>)>> = std::sync::Mutex::new(Vec::new());
fn running(turn: &str, at: Option<(&str, Option<&str>)>) {
    let mut r = RUNNING.lock().unwrap();
    r.retain(|(t, ..)| t != turn);
    if let Some((s, plan)) = at { r.push((turn.to_string(), s.to_string(), plan.map(String::from))); }
}
/// The role's sandbox goes (the pavilion took the role back, or this computer is short of memory): a turn of it that runs
/// in a login VM ends too, or it would go on for up to 20 minutes with nobody to answer to (audit of 21 Dec 2026).
fn end_plan_turns(sandbox: &str) {
    let jobs: Vec<String> = RUNNING.lock().unwrap().iter().filter(|(_, s, _)| s == sandbox).filter_map(|(.., p)| p.clone()).collect();
    for j in jobs { crate::plan_box::end(&j); }
}
/// Where to stop a turn for a `turn.stop` (its sandbox, its login VM's turn): only a well-formed id of a turn this node runs now.
pub fn stop_target(v: &Value) -> Option<(String, Option<String>)> {
    let turn = v["turn"].as_str().filter(|t| t.len() <= 45 && t.starts_with("turn_") && t.len() > 5 && t[5..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))?;
    RUNNING.lock().unwrap().iter().find(|(t, ..)| t == turn).map(|(_, s, p)| (s.clone(), p.clone()))
}
/// Ends a turn's process in its sandbox (the same script as the Gate's, gate/src/turn-stop.ts): `timeout … claude`
/// and the program itself. The turn's script then exits, and `work` reports it to the Gate as any turn.
pub const STOP_SCRIPT: &str = r#"n=0
for d in /proc/[0-9]*; do
  set -f; set -- $(tr '\000' '\n' < "$d/cmdline" 2>/dev/null | head -n 3); set +f
  a=${1##*/}; b=${2##*/}
  case "$a:$b:$3" in timeout:*:claude|timeout:*:codex|claude:*|codex:*|*:claude:*|*:codex:*) kill -TERM "${d#/proc/}" 2>/dev/null && n=$((n+1));; esac
done
echo "$n""#;
/// `turn.stop` from the Gate (on this machine's own signed-in socket).
pub async fn stop_turn(v: Value) {
    let by: String = v["by"].as_str().unwrap_or("someone").chars().take(80).collect();
    let Some((sandbox, plan)) = stop_target(&v) else { eprintln!("host: a stop for a turn this node doesn't run: refused"); return };
    if let Some(job) = plan { crate::plan_box::end(&job); eprintln!("host: {} stopped by {by} (in its login VM)", v["turn"].as_str().unwrap_or_default()); return; }
    let (_, out, _) = crate::sandbox::exec_in(&sandbox, &[], STOP_SCRIPT, 15).await;
    eprintln!("host: {} stopped by {by} ({} process(es))", v["turn"].as_str().unwrap_or_default(), out.trim());
}
/// link.rs: the socket is up, and renewals may go on it (docs/COSTS.md §5, finding 4).
pub fn socket_up(tx: mpsc::UnboundedSender<Value>) { *SOCKET.lock().unwrap() = Some(tx); }
/// link.rs: the socket went away. Renewals go back to HTTP until it is back.
pub fn socket_down() { SOCKET.lock().unwrap().take(); WAITING.lock().unwrap().clear(); }
/// link.rs: a `host.roles` answer arrived on the socket; hand it to the renewal waiting for it.
pub fn socket_answer(v: &Value) {
    let id = v["id"].as_u64().unwrap_or(0);
    let waiter = WAITING.lock().unwrap().remove(&id);
    if let Some(tx) = waiter { let _ = tx.send(v.clone()); }
}
/// Memory the role sandboxes hold, for the guard's admission of jobs.
pub fn memory_mib() -> u64 { MEMORY.load(Ordering::Relaxed) }

/// One role the Gate wants on this machine.
#[derive(Clone, Debug, PartialEq)]
pub struct Want { pub role: String, pub held: bool, pub epoch: u64, pub mcp: String, pub grant: Option<(String, String, Vec<String>)>, pub image: Option<String>, pub system: String, pub local_model: bool }

/// The words a project's orchestrator role may be spelled with: `orchestrator:<project>`, and `lead:<project>`, which
/// older Gates still send (compatibility window, docs/PROJECTS.md §2f). A role is used exactly as the Gate spelled it,
/// on every call back, and never rewritten into the other spelling.
const ORCHESTRATOR_WORDS: [&str; 2] = ["orchestrator", "lead" /* compatibility: older Gates */];
/// Sent with every renewal: the role words this node understands beyond the original ones. A Gate that knows the field
/// answers `orchestrator:<project>`; an older Gate ignores it and answers `lead:<project>`. `steward-person`: a
/// person's own Steward, `steward:prs_…` (docs/MACHINE-ACCESS.md §6); `access-v1`: the signed allow list (access.rs).
/// `own-login` (9 Dec 2026): a person's Steward runs here on a plan only when it is their own, signed in here by them
/// (never the machine owner's for anyone else, whatever an old list's `plan: "everyone"` says). The Gate then believes
/// this machine's word on whose each slot is (`people` in its slot report) and lets that person's Steward here with no key.
pub const SPEAKS: [&str; 4] = ["orchestrator", "steward-person", "access-v1", "own-login"];

/// The person whose own Steward a role is: `steward:prs_` and 22 of `[A-Za-z0-9_-]`.
pub fn role_person(r: &str) -> Option<&str> {
    let p = r.strip_prefix("steward:")?;
    let id = p.strip_prefix("prs_")?;
    (id.len() == 22 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')).then_some(p)
}

fn role_ok(r: &str) -> bool {
    let p = |s: &str| !s.is_empty() && s.len() <= 63 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-');
    r == "steward" || role_person(r).is_some() || r.split_once(':').map_or(false, |(word, project)| ORCHESTRATOR_WORDS.contains(&word) && p(project))
}
/// The MCP route that belongs to a role, in the role's own spelling: `/node/mcp/steward`, a person's
/// `/node/mcp/steward/prs_…`, `/node/mcp/orchestrator/<project>`, or `/node/mcp/lead/<project>` for the older spelling. A route in the other
/// spelling, for another project, or with any other path trick doesn't match, and the role is dropped.
fn mcp_for(role: &str) -> String { format!("/node/mcp/{}", role.replace(':', "/")) }
fn image_ok(i: &str) -> bool { (3..=200).contains(&i.len()) && i.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_:@-".contains(&b)) }

/// The Gate's answer, checked: known role names, the MCP route that belongs to each, a sane image.
pub fn parse_wants(v: &Value) -> Vec<Want> {
    v.as_array().cloned().unwrap_or_default().iter().filter_map(|w| {
        let role = w["role"].as_str().filter(|r| role_ok(r))?.to_string();
        let mcp = mcp_for(&role);
        if w["mcp"].as_str() != Some(mcp.as_str()) { return None; }
        let grant = w["grant"].as_object().and_then(|g| Some((g.get("secret")?.as_str()?.to_string(), g.get("id")?.as_str()?.to_string(),
            g.get("hosts")?.as_array()?.iter().filter_map(|h| h.as_str().map(String::from)).collect())));
        Some(Want { held: w["held"] == true, epoch: w["epoch"].as_u64().unwrap_or(0), grant, image: w["image"].as_str().filter(|i| image_ok(i)).map(String::from),
            system: w["system"].as_str().unwrap_or_default().chars().take(32_000).collect(), local_model: w["local_model"] == true, mcp, role })
    }).collect()
}

#[derive(Debug, PartialEq)]
pub enum Action { Start(String), Restart(String), Stop(String) }

/// What to do with the role sandboxes: start what's wanted, restart what died, stop what's no longer wanted; at red
/// or critical, stop everything (the lease moves to the cloud).
pub fn plan(wanted: &[String], have: &[(String, bool)], level: Level) -> Vec<Action> {
    if level >= Level::Red { return have.iter().map(|(r, _)| Action::Stop(r.clone())).collect(); }
    let mut a = vec![];
    for (r, alive) in have { if !wanted.contains(r) { a.push(Action::Stop(r.clone())) } else if !alive { a.push(Action::Restart(r.clone())) } }
    for r in wanted { if !have.iter().any(|(h, _)| h == r) { a.push(Action::Start(r.clone())) } }
    a
}

#[derive(Clone, Debug, PartialEq)]
pub enum Model { Gate, Local(String), Plan }
impl Model {
    /// The word the renewal reports (`gate`, `local:<model>`, `plan`); the Gate reads `plan` for a person's own Steward.
    fn word(&self) -> String { match self { Model::Gate => "gate".into(), Model::Local(m) => format!("local:{m}"), Model::Plan => "plan".into() } }
}

/// The environment of one turn: the prompt, the role's instructions and its MCP config (as base64), and the model's
/// address. With the Gate's key, Claude Code talks to the broker's egress (the Gate adds the key); the sandbox has a
/// placeholder only.
pub fn turn_env(broker: &str, model: &Model, prompt: &str, system: &str) -> Vec<(String, String)> {
    let mcp = json!({ "mcpServers": { "pavilion": { "type": "http", "url": format!("{broker}/mcp") } } }).to_string();
    let mut env = vec![
        ("PAVILION_PROMPT_B64".to_string(), STANDARD.encode(prompt)), ("PAVILION_SYSTEM_B64".into(), STANDARD.encode(system)), ("PAVILION_MCP_B64".into(), STANDARD.encode(mcp)),
        ("IS_SANDBOX".into(), "1".into()), ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into()), ("MCP_TOOL_TIMEOUT".into(), "900000".into()),
    ];
    match model {
        Model::Gate => env.extend([("ANTHROPIC_BASE_URL".to_string(), format!("{broker}/ANTHROPIC_API_KEY/api.anthropic.com")), ("ANTHROPIC_API_KEY".into(), "sk-ant-pavilion-placeholder".into())]),
        Model::Local(m) => env.extend([("ANTHROPIC_BASE_URL".to_string(), format!("{broker}/local")), ("ANTHROPIC_AUTH_TOKEN".into(), "local".into()),
            ("ANTHROPIC_MODEL".into(), m.clone()), ("ANTHROPIC_SMALL_FAST_MODEL".into(), m.clone())]),
        // The machine owner's own Anthropic key on a slot: the broker adds it. A subscription's turn never comes here.
        Model::Plan => env.extend([("ANTHROPIC_BASE_URL".to_string(), format!("{broker}/{}/api.anthropic.com", crate::slot_auth::CLAUDE.secret)),
            ("ANTHROPIC_API_KEY".into(), crate::agent::API_KEY_PLACEHOLDER.into())]),
    }
    env
}

/// What a turn remembers of the sandbox's earlier turns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Memory {
    /// The pavilion's Steward and orchestrators: the sandbox's conversation goes on (`--continue`).
    Continue,
    /// The pavilion's Steward when the Gate says `fresh` (docs/SECRETS.md §7e): its conversation here holds words the
    /// person who asked this turn can't read, so it is cleared (the marker and Claude Code's saved sessions), the turn
    /// starts over, and the turns after it go on from this one.
    Restart,
    /// A person's own Steward: no memory of earlier turns at all (the Gate's context is the record), and none left for
    /// the next, so no turn sees another's conversation even if the Gate mixed them up (docs/MACHINE-ACCESS.md §7).
    None,
}

/// Clears the sandbox's conversation: the marker that says one exists, and Claude Code's saved sessions and to-dos, as
/// the cloud computer does for a fresh Steward turn (gate/src/computer.ts).
const FORGET: &str = "rm -f $D/has-session; rm -rf \"${HOME:-/root}/.claude/projects\" \"${HOME:-/root}/.claude/todos\"\n";

/// One turn: Claude Code in print mode with no shell, no files, no web, only the pavilion's tools; what it remembers of
/// earlier turns is `memory`.
pub fn turn_script(model: &Model, limit_s: u64, memory: Memory) -> String {
    let flag = if matches!(model, Model::Gate | Model::Plan) { " --model opus" } else { "" };
    let (cont, c, after) = match memory {
        Memory::Continue => ("CONT=\"\"; [ -f $D/has-session ] && CONT=\"--continue\"\n", " $CONT", "touch $D/has-session; "),
        Memory::Restart => (FORGET, "", "touch $D/has-session; "),
        Memory::None => ("", "", ""),
    };
    format!(r#"D=/work/.pavilion; mkdir -p $D && cd /work || exit 70
printf %s "$PAVILION_PROMPT_B64" | base64 -d > $D/prompt && printf %s "$PAVILION_SYSTEM_B64" | base64 -d > $D/system.md && printf %s "$PAVILION_MCP_B64" | base64 -d > $D/mcp.json || exit 70
{cont}timeout {limit_s} claude -p{c} --tools "" --strict-mcp-config --mcp-config $D/mcp.json --allowedTools mcp__pavilion --append-system-prompt-file $D/system.md{flag} < $D/prompt
code=$?; {after}exit $code"#)
}

/// What the turn for this item remembers: a person's Steward nothing; the pavilion's Steward starts over when the Gate
/// says `fresh` (only the Steward's own items carry it); everything else goes on.
pub fn memory_for(person: bool, role: &str, item: &Value) -> Memory {
    if person { Memory::None } else if role == "steward" && item["fresh"].as_bool() == Some(true) { Memory::Restart } else { Memory::Continue }
}

/// The machine: sandboxes, the guard. The real one is below; tests use a fake.
pub trait Runtime: Send + Sync + 'static {
    fn level(&self) -> Level;
    fn admit(&self, level: Level) -> impl Future<Output = Result<(), String>> + Send;
    /// The image here that has Claude Code, for a machine whose owner named none (`host_image`).
    fn own_image(&self) -> impl Future<Output = Option<String>> + Send;
    fn start(&self, name: &str, label: &str, image: &str) -> impl Future<Output = Result<(String, (u32, u32))>> + Send;
    fn alive(&self, name: &str) -> impl Future<Output = bool> + Send;
    fn exec(&self, name: &str, env: &[(String, String)], script: &str, timeout_s: u64) -> impl Future<Output = (i32, String, String)> + Send;
    fn remove(&self, name: &str) -> impl Future<Output = ()> + Send;
    /// A turn on the machine owner's subscription, in its own VM (plan_box.rs), with this role's pavilion tools and no others.
    fn plan(&self, t: crate::plan_box::Turn<'_>) -> impl Future<Output = (i32, String, String)> + Send;
}

pub struct Real;
impl Runtime for Real {
    fn level(&self) -> Level { crate::media::level_now().0 }
    async fn admit(&self, level: Level) -> Result<(), String> {
        let s = crate::guard::sample();
        let used = (crate::sandbox::running_memory_mib().await).max(memory_mib() + crate::turns::others_mib()) + crate::sandbox::warm_idle_memory_mib().await;
        crate::guard::admit(&s, &crate::guard::Limits::defaults(&s), level, used, ROLE_MEMORY_MIB, 3 * 1024)
    }
    async fn own_image(&self) -> Option<String> { crate::agent::image_for("claude-code").await }
    async fn start(&self, name: &str, label: &str, image: &str) -> Result<(String, (u32, u32))> { crate::sandbox::start_long(name, label, image, ROLE_MEMORY_MIB, 2).await }
    async fn alive(&self, name: &str) -> bool { crate::sandbox::alive(name).await }
    async fn exec(&self, name: &str, env: &[(String, String)], script: &str, timeout_s: u64) -> (i32, String, String) { crate::sandbox::exec_in(name, env, script, timeout_s).await }
    async fn remove(&self, name: &str) { crate::sandbox::remove_named(name).await }
    async fn plan(&self, t: crate::plan_box::Turn<'_>) -> (i32, String, String) { match crate::plan_box::turn(t).await { Ok((c, o)) => (c, o, String::new()), Err(e) => (-1, String::new(), e.to_string()) } }
}

/// Signed calls to the Gate's `/node/host` routes.
pub struct GateLink { http: reqwest::Client, base: String, host: String, pavilion: String, key: ed25519_dalek::SigningKey }
impl GateLink {
    pub fn new(base: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<GateLink> {
        let url = reqwest::Url::parse(base)?;
        let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(GateLink { http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(60)).build()?,
            base: base.trim_end_matches('/').to_string(), host, pavilion: pavilion.into(), key })
    }
    async fn post(&self, sub: &str, body: &Value) -> Result<Value, String> { self.post_as(sub, body).await.map(|(v, _)| v) }
    /// The renewal's answer and given work, only as the pavilion signed them for this very call (link_sign.rs,
    /// docs/STREAMS.md §2d). Err's second half: the work it named, so the pavilion hears why it isn't done.
    async fn post_signed(&self, sub: &str, body: &Value, kind: &str) -> Result<Value, (String, Option<String>)> {
        let (v, nonce) = self.post_as(sub, body).await.map_err(|e| (e, None))?;
        if kind == "host.next" && !v["work"].is_object() && v["signed"].is_null() { return Ok(v); }
        let st = match crate::state::load() { Ok(st) => st, Err(_) if cfg!(test) => return Ok(v), Err(e) => return Err((e.to_string(), None)) };
        let id = v["work"]["id"].as_str().map(|i| i.chars().take(64).collect());
        crate::link_sign::answer(v, kind, &st, &nonce).map_err(|why| (why, id))
    }
    async fn post_as(&self, sub: &str, body: &Value) -> Result<(Value, String), String> {
        let path = format!("/p/{}/node/host{sub}", self.pavilion);
        let bytes = serde_json::to_vec(body).unwrap();
        let mut rb = self.http.post(format!("{}{path}", self.base)).header("content-type", "application/json");
        let headers = signed_headers(&self.key, &self.host, "POST", &path, &bytes);
        let nonce = crate::link_sign::nonce_of(&headers);
        for (k, v) in headers { rb = rb.header(k, v); }
        let r = rb.body(bytes).send().await.map_err(|e| format!("the Gate: {e}"))?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(json!({}));
        if !status.is_success() || v.get("error").is_some() { return Err(v["error"].as_str().unwrap_or(status.as_str()).to_string()); }
        Ok((v, nonce))
    }
}

/// A role's sandbox and its broker.
struct RoleBox { since_ms: u64, role_broker: Arc<Broker>, name: String, door: Arc<RoleDoor>, broker: tokio::task::JoinHandle<()>, url: String, ready: bool, note: Option<String>, busy: bool, display: bool }
impl Drop for RoleBox { fn drop(&mut self) { self.broker.abort(); } }

pub struct Manager<R: Runtime> {
    rt: R,
    gate: GateLink,
    /// For the brokers: where the Gate is and the machine's key.
    pavilion: String,
    gate_base: String,
    key: ed25519_dalek::SigningKey,
    boxes: Mutex<HashMap<String, RoleBox>>,
    wants: Mutex<Vec<Want>>,
    /// (Ollama's address, the model) when a local model is set up for orchestrators.
    pub local: std::sync::Mutex<Option<(String, String)>>,
    /// `host_image` in this machine's config.json. None: the worker image agent jobs run in (`Runtime::own_image`).
    image: Option<String>,
    /// The allow list, the pavilion's key list and this machine, read each round (access.rs); a fixed one in tests.
    access: std::sync::Mutex<AccessFn>,
    /// The nonces of orders used here (orders.rs `seen_store`); a fresh set in tests.
    seen: std::sync::Mutex<SeenFn>,
    /// The roles the allow list keeps from running here now, and why (reported to the Gate, never started).
    refused: Mutex<BTreeMap<String, String>>,
    /// The roles whose sandbox didn't start at the last try, and why (reported to the Gate, so a person can fix it).
    unstarted: Mutex<BTreeMap<String, String>>,
    /// The roles the guard stopped, and until when they stay away.
    rests: std::sync::Mutex<Rests>,
    /// What the log last said about each role that didn't start.
    said: std::sync::Mutex<BTreeMap<String, String>>,
    /// This machine's own slots (accounts.rs `own_usable`); tests use none unless they say so.
    plan_slots: PlanFn,
    /// Refused roles whose running turn may finish: they take no new work.
    draining: std::sync::Mutex<std::collections::BTreeSet<String>>,
}
/// (harness, the owner's keys, the pinned owner key) → (an own slot that could carry it, the soonest a limited one frees).
type PlanFn = Box<dyn Fn(&str, &[String], &str) -> (bool, Option<u64>) + Send + Sync>;
type AccessFn = Box<dyn Fn() -> crate::access::Now + Send + Sync>;
type SeenFn = Box<dyn FnMut(&str, u64) -> bool + Send>;

/// A role's sandbox: `pav-role-<role>`, and for a person's Steward `pav-role-steward-` + 16 hex of SHA-256 of their
/// id (a person id has capitals and `_`, which not every container runtime takes in a name).
fn box_name(role: &str) -> String {
    match role_person(role) {
        Some(person) => format!("pav-{}role-steward-{}", crate::state::box_tag(), crate::signing::sha256(person.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect::<String>()),
        None => format!("pav-{}role-{}", crate::state::box_tag(), role.replace(':', "-")),
    }
}

impl<R: Runtime> Manager<R> {
    pub fn new(rt: R, gate_base: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Manager<R>> {
        let image = crate::state::config()["host_image"].as_str().filter(|i| !cfg!(test) && image_ok(i)).map(String::from); // a test never reads this computer's own node folder
        // Tests read no files of this computer's own node: no allow list, no key list, nonces kept in memory.
        let access: AccessFn = if cfg!(test) { Box::new(|| crate::access::Now { held: crate::access::Held::None, keys: crate::orders::Kept::None, st: Default::default(), here: None }) } else { Box::new(crate::access::now) };
        let seen: SeenFn = if cfg!(test) { let mut used = std::collections::BTreeSet::new(); Box::new(move |n: &str, _: u64| used.insert(n.to_string())) } else { Box::new(crate::orders::seen_store()) };
        Ok(Manager { gate: GateLink::new(gate_base, pavilion, key.clone())?, rt, pavilion: pavilion.into(), gate_base: gate_base.into(), key,
            boxes: Mutex::default(), wants: Mutex::default(), local: std::sync::Mutex::new(None), image,
            access: std::sync::Mutex::new(access), seen: std::sync::Mutex::new(seen), refused: Mutex::default(), unstarted: Mutex::default(), rests: Default::default(), said: Default::default(), draining: Default::default(),
            plan_slots: if cfg!(test) { Box::new(|_, _, _| (false, None)) } else { Box::new(crate::accounts::own_usable) } })
    }

    /// The Steward (the pavilion's, or a person's own) always uses the model lent through the Gate.
    fn model_for(&self, w: &Want) -> Model {
        match (&*self.local.lock().unwrap(), w.role != "steward" && role_person(&w.role).is_none() && w.local_model) { (Some((_, m)), true) => Model::Local(m.clone()), _ => Model::Gate }
    }

    /// What this machine says about each role it runs: ready (sandbox up, Claude Code in it), and which model.
    async fn report(&self) -> Value {
        let wants = self.wants.lock().await.clone();
        let boxes = self.boxes.lock().await;
        let mut roles = serde_json::Map::new();
        let own_plan_here = { let a = (self.access.lock().unwrap())(); crate::access::personal(&a.held) && (self.plan_slots)("claude-code", &crate::access::owner_keys(&a.held, &a.st), &a.st.owner_key_id).0 };
        for (role, b) in boxes.iter() {
            let model = wants.iter().find(|w| &w.role == role).map(|w| self.model_for(w)).unwrap_or(Model::Gate);
            // A person's own Steward on a personal machine with the owner's Claude slot here: `plan` (the Gate lets only
            // the machine owner's own Steward run without a lent key on it; anyone else's only on a plan they signed in
            // here, which the Gate reads from the slots' `people`, 9 Dec 2026).
            let model = if role_person(role).is_some() && own_plan_here { Model::Plan } else { model };
            roles.insert(role.clone(), json!({ "ready": b.ready, "note": b.note, "model": model.word() }));
        }
        for (role, why) in self.unstarted.lock().await.iter() {
            if !boxes.contains_key(role) && wants.iter().any(|w| &w.role == role) { roles.insert(role.clone(), json!({ "ready": false, "note": why })); }
        }
        // A role the allow list keeps from running here: not ready, and why, so the Gate shows it (docs/MACHINE-ACCESS.md §7).
        // `refused` lets the Gate end the lease at once instead of after 2 minutes of silence, so the person's Steward shows
        // the machine as not ready (waiting, never moved to the cloud) as soon as it is paused here or by its owner.
        for (role, why) in self.refused.lock().await.iter() { roles.insert(role.clone(), json!({ "ready": false, "note": why, "refused": true })); }
        json!({ "level": self.rt.level(), "roles": roles, "speaks": SPEAKS })
    }

    /// Renews the roles: on the socket this machine already holds to the pavilion when there is one, over HTTP
    /// otherwise. The body and the answer are the same either way, so the lease behaves identically; the socket is
    /// preferred only because an incoming message bills at a twentieth of a request (docs/COSTS.md §5, finding 4).
    /// HTTP is the fallback for a socket that is down or reconnecting, and for a Gate too old to answer on it.
    async fn renew(&self, report: &Value) -> Result<Value, String> {
        match self.renew_on_socket(report).await {
            Some(v) => Ok(v),
            None => self.gate.post_signed("", report, "host.roles").await.map_err(|(e, _)| e),
        }
    }
    /// One renewal on the socket, waiting for its `host.roles` answer. `None` means "use HTTP": no socket, the link
    /// dropped it, or nothing answered in time.
    async fn renew_on_socket(&self, report: &Value) -> Option<Value> {
        let tx = SOCKET.lock().unwrap().clone()?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (otx, orx) = oneshot::channel();
        WAITING.lock().unwrap().insert(id, otx);
        let mut msg = report.clone();
        msg["t"] = json!("host");
        msg["id"] = json!(id);
        // The live line rides on the renewal when both fall due (docs/WORK-ROUTING.md §4): one message, not two.
        if let Some(l) = crate::live::for_renewal() { msg["live"] = l; }
        if tx.send(msg).is_err() { WAITING.lock().unwrap().remove(&id); return None; }
        match tokio::time::timeout(SOCKET_WAIT, orx).await {
            Ok(Ok(v)) => Some(v),
            _ => { WAITING.lock().unwrap().remove(&id); None }
        }
    }

    /// One round: renew, start/restart/stop sandboxes, set each broker's epoch and grant, and take work for held roles.
    /// Returns whether this machine is asked to run anything.
    pub async fn tick(self: &Arc<Self>) -> Result<bool> {
        let level = self.rt.level();
        // Somebody writes to a role, and none that runs here is meant: those that rest may start.
        let called = CALLED.swap(false, Ordering::Relaxed) && !self.wants.lock().await.iter().any(|w| w.held);
        if called { self.rests.lock().unwrap().woken(); }
        let v = self.renew(&self.report().await).await.map_err(|e| anyhow!(e))?;
        RENEWED.store(crate::orders::now_ms(), Ordering::Relaxed);
        let wants = self.allowed(parse_wants(&v["roles"])).await;
        *self.wants.lock().await = wants.clone();
        let names: Vec<String> = wants.iter().map(|w| w.role.clone()).collect();
        let asked = !names.is_empty() || !self.refused.lock().await.is_empty();
        let have: Vec<(String, String)> = self.boxes.lock().await.iter().map(|(r, b)| (r.clone(), b.name.clone())).collect();
        let mut alive = vec![];
        for (r, n) in &have { alive.push((r.clone(), self.rt.alive(n).await)); }
        let mut readied = false;
        for a in plan(&names, &alive, level) {
            match a {
                Action::Stop(r) => { if let Some(b) = self.boxes.lock().await.remove(&r) { eprintln!("host: stopping the {r} sandbox");
                    if level >= Level::Red { let now = crate::orders::now_ms(); self.rests.lock().unwrap().stopped(&r, now.saturating_sub(b.since_ms), now); }
                    end_plan_turns(&b.name); crate::screen::forget_box(&r); self.rt.remove(&b.name).await; } }
                Action::Restart(r) => {
                    if let Some(b) = self.boxes.lock().await.remove(&r) { eprintln!("host: the {r} sandbox died; starting it again"); crate::screen::forget_box(&r); self.rt.remove(&b.name).await; }
                    readied |= self.start(&r, &wants, level).await;
                }
                Action::Start(r) => {
                    let rest = self.rests.lock().unwrap().waits(&r, crate::orders::now_ms());
                    match rest {
                        Some(m) => { self.unstarted.lock().await.insert(r, format!("its sandbox didn't start: this computer ran short of memory and stopped it. It starts again in {m} minute{}, or when somebody writes to it", if m == 1 { "" } else { "s" })); }
                        None => readied |= self.start(&r, &wants, level).await,
                    }
                }
            }
        }
        MEMORY.store(self.boxes.lock().await.len() as u64 * ROLE_MEMORY_MIB, Ordering::Relaxed);
        for (r, b) in self.boxes.lock().await.iter() { self.rests.lock().unwrap().runs(r, crate::orders::now_ms().saturating_sub(b.since_ms)); }
        self.apply(&wants).await;
        // A sandbox just became ready: say so now, so the lease moves without waiting 30 s.
        let wants = if readied {
            let v = self.renew(&self.report().await).await.map_err(|e| anyhow!(e))?;
            let w = self.allowed(parse_wants(&v["roles"])).await;
            *self.wants.lock().await = w.clone();
            self.apply(&w).await;
            w
        } else { wants };
        for w in wants.iter().filter(|w| w.held && w.epoch > 0 && !self.draining.lock().unwrap().contains(&w.role)) {
            let take = { let mut b = self.boxes.lock().await; match b.get_mut(&w.role) { Some(x) if x.ready && !x.busy => { x.busy = true; true } _ => false } };
            if take { let me = self.clone(); let w = w.clone(); tokio::spawn(async move { me.work(&w).await; }); }
        }
        // A refused role is still asked for: keep renewing every 30 s, so the Gate sees why and sees it lifted.
        Ok(asked)
    }

    /// The roles the allow list and the local pause let run here (access.rs `role_refusal`); the others go in
    /// `refused`, with why. Paused (by the person here, or the owner's signed pause) while a role's turn is running:
    /// that turn finishes ("a turn already running finishes", MACHINE-ACCESS.md §4a): the role keeps its sandbox and
    /// lease, takes nothing new (`draining`), and is refused on the first round after. Any other refusal (the list
    /// no longer lets it run here, or can't be read) stops it at once, as before.
    async fn allowed(&self, wants: Vec<Want>) -> Vec<Want> {
        let now = (self.access.lock().unwrap())();
        let busy: Vec<String> = self.boxes.lock().await.iter().filter(|(_, b)| b.busy).map(|(r, _)| r.clone()).collect();
        // The list as it would be without either pause: a role it allows is refused only because of a pause.
        let unpaused = match &now.held { crate::access::Held::List(l) if l.paused => crate::access::Held::List(crate::access::AccessList { paused: false, ..l.clone() }), h => h.clone() };
        let mut refused = BTreeMap::new();
        let mut draining = std::collections::BTreeSet::new();
        let ok = wants.into_iter().filter(|w| match crate::access::role_refusal(&now.held, now.here.as_ref(), &w.role) {
            Some(why) if busy.contains(&w.role) && crate::access::role_refusal(&unpaused, None, &w.role).is_none() => { eprintln!("host: {} finishes its running turn, then stops: {why}", w.role); draining.insert(w.role.clone()); true }
            Some(why) => { refused.insert(w.role.clone(), why); false }
            None => true,
        }).collect();
        *self.draining.lock().unwrap() = draining;
        let mut r = self.refused.lock().await;
        for (role, why) in &refused { if r.get(role) != Some(why) { eprintln!("host: not running {role}: {why}"); } }
        *r = refused;
        ok
    }

    /// Each broker's epoch and grant: the lease's when this machine holds the role, nothing otherwise.
    async fn apply(&self, wants: &[Want]) {
        let boxes = self.boxes.lock().await;
        for w in wants {
            let Some(b) = boxes.get(&w.role) else { continue };
            b.door.epoch.store(if w.held { w.epoch } else { 0 }, Ordering::SeqCst);
            let mut g = b.door.grants.write().unwrap();
            g.clear();
            if let (true, Some((secret, id, hosts))) = (w.held, &w.grant) { g.insert(secret.clone(), Grant { id: id.clone(), hosts: hosts.clone() }); }
            *b.door.local.write().unwrap() = match self.model_for(w) { Model::Local(_) => self.local.lock().unwrap().as_ref().map(|(base, _)| base.clone()), Model::Gate | Model::Plan => None };
        }
    }

    /// Starts a role's sandbox and its broker, if the guard admits it. Returns whether it's ready.
    async fn start(&self, role: &str, wants: &[Want], level: Level) -> bool {
        let r = self.try_start(role, wants, level).await;
        let mut un = self.unstarted.lock().await;
        match r {
            Ok(ready) => { un.remove(role); self.said.lock().unwrap().remove(role); ready }
            // Said when it changes, not at every round.
            Err(why) => { if self.said.lock().unwrap().insert(role.to_string(), why.clone()).as_ref() != Some(&why) { eprintln!("host: not starting the {role} sandbox: {why}"); } un.insert(role.to_string(), format!("its sandbox didn't start: {why}").chars().take(300).collect()); false }
        }
    }
    async fn try_start(&self, role: &str, wants: &[Want], level: Level) -> std::result::Result<bool, String> {
        let Some(w) = wants.iter().find(|w| w.role == role) else { return Ok(false) };
        self.rt.admit(level).await.map_err(|e| e.to_string())?;
        let name = box_name(role);
        let image = match w.image.clone().or_else(|| self.image.clone()) {
            Some(i) => i,
            None => self.rt.own_image().await.ok_or("no image here has Claude Code: build the worker image (node/images/dev/build.sh), or name one with it (host_image in this node's config.json)")?,
        };
        // The Gate may name the image, so the local ceiling's image list (jobs: images, ceiling.rs) holds here too.
        crate::ceiling::load_jobs().and_then(|j| j.allows_kind("host").and_then(|_| j.allows_image(&image))).map_err(|e| e.to_string())?;
        // Not while a sandbox here could reach this machine's own services (the same gate as jobs, link.rs).
        if !cfg!(test) && !crate::sandbox::contained() { return Err(format!("sandboxes here can reach this machine's services, or that wasn't checked yet ({})", crate::platform::firewall_hint())); }
        eprintln!("host: starting the {role} sandbox ({image})");
        let (gw, sub) = match self.rt.start(&name, &format!("pavilion.job={}", name.trim_start_matches("pav-")), &image).await {
            Ok(x) => x, Err(e) => return Err(e.to_string()),
        };
        let door = Arc::new(RoleDoor { mcp: w.mcp.clone(), epoch: AtomicU64::new(0), grants: Default::default(), local: Default::default(), slot: Default::default() });
        let http = match crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build() { Ok(h) => h, Err(e) => return Err(e.to_string()) };
        let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: self.gate_base.clone(), pavilion: self.pavilion.clone(), job: String::new(), key: self.key.clone(), grants: HashMap::new(), subnet: sub, http, role: Some(door.clone()), work: None, slot: None });
        let (port, task) = match broker.clone().serve().await { Ok(x) => x, Err(e) => { self.rt.remove(&name).await; return Err(format!("no broker: {e}")); } };
        let (_, out, note) = self.rt.exec(&name, &[], "command -v claude >/dev/null && echo ready", 60).await;
        let ready = out.contains("ready");
        let note = (!ready).then(|| format!("the role image has no Claude Code ({note}); name one with it: host_image in this node's config.json, or take that line away to use the worker image"));
        if let Some(n) = &note { eprintln!("host: {role}: {n}"); }
        // A display for the agent's screen (screen.rs), when the image has Xvfb: glimpses then show stills of it.
        let (code, _, _) = self.rt.exec(&name, &[], &crate::screen::start_script(), 20).await;
        let display = code == 0;
        if code != 0 && code != 3 { eprintln!("host: {role}: the sandbox's display didn't start (exit {code}); glimpses show no screen"); }
        crate::screen::note_box(role, &name, display);
        self.boxes.lock().await.insert(role.to_string(), RoleBox { since_ms: crate::orders::now_ms(), role_broker: broker, name, door, broker: task, url: format!("http://{gw}:{port}"), ready, note, busy: false, display });
        Ok(ready)
    }

    /// Takes the next piece of work for a held role, runs it as one turn in its sandbox, and reports it. The role goes
    /// back in the spelling the Gate gave it. The item's `kind` (`turn` for the Steward; `orchestrator`, or `lead` from an
    /// older Gate) isn't read: every item is one turn.
    async fn work(&self, w: &Want) {
        // Paused here since this round began: take nothing from the queue (the next round reports the role refused).
        if (self.access.lock().unwrap())().here.is_some() {
            if let Some(b) = self.boxes.lock().await.get_mut(&w.role) { b.busy = false; }
            nudge();
            return;
        }
        let r = self.gate.post_signed("/next", &json!({ "role": w.role, "epoch": w.epoch }), "host.next").await;
        if let Err((why, Some(id))) = &r {
            let _ = self.gate.post("/done", &json!({ "role": w.role, "epoch": w.epoch, "id": id, "refused": why, "output": why, "exitCode": 1 })).await;
        }
        let item = r.as_ref().ok().map(|v| v["work"].clone()).filter(|x| x.is_object());
        if let Err((e, _)) = &r { eprintln!("host: {}: {e}", w.role); }
        if let Some(item) = item {
            let (name, url, display, door, broker) = match self.boxes.lock().await.get(&w.role) { Some(b) => (b.name.clone(), b.url.clone(), b.display, b.door.clone(), b.role_broker.clone()), None => return };
            let mut model = self.model_for(w);
            // The machine owner's own plan slot this turn took (WORK-ROUTING §21c): (slot, job, label).
            let mut plan: Option<(String, String, String)> = None;
            let mut boxed: Option<crate::accounts::SlotDoor> = None;
            let (id, mut prompt) = (item["id"].as_str().unwrap_or_default().to_string(), item["prompt"].as_str().unwrap_or_default().to_string());
            // A person's own Steward (docs/MACHINE-ACCESS.md §4c, §7): the turn runs only with an order the asking
            // person's device signed over this prompt, for this machine, by someone the allow list lets use it.
            // Refused: said to the Gate in words, and nothing runs.
            let person = role_person(&w.role).is_some();
            // What the monitor calls this turn: whose Steward it is, by the name the signed list gives (not the role id).
            let mut label = w.role.clone();
            if person {
                let a = (self.access.lock().unwrap())();
                let refuse = |why: String| { let (role, epoch, id) = (w.role.clone(), w.epoch, id.clone()); async move {
                    eprintln!("host: {role} refused {id}: {why}");
                    if let Err(e) = self.gate.post("/done", &json!({ "role": role, "epoch": epoch, "id": id, "refused": why, "output": "", "exitCode": Value::Null })).await { eprintln!("host: {role} {id}: {e}"); }
                    if let Some(b) = self.boxes.lock().await.get_mut(&role) { b.busy = false; }
                    nudge();
                } };
                let verdict = { let mut seen = self.seen.lock().unwrap(); crate::access::check_steward(&a.held, a.here.as_ref(), &a.keys, &a.st, &item["order"], &prompt, crate::orders::now_ms(), &mut *seen) };
                let key = item["order"]["key"].as_str();
                match verdict {
                    Ok(by) => { eprintln!("host: {} {id}: signed by {by}", w.role); crate::access::note_use("steward", Some(&by), key, None); label = format!("{by}'s Steward"); }
                    Err(why) => { crate::access::note_use("steward", None, key, Some(&why)); return refuse(why).await }
                }
                // A person's Steward runs on a Claude plan here only when it is their own, signed in on this machine by them
                // (WORK-ROUTING §9 rule 6; the owner, 9 Dec 2026: "allow to the node where a person logs in"):
                // - the machine owner's own turn, signed on one of the owner's own devices, on a personal machine: the
                //   owner's slots, by the keys this machine holds for them (its signed list's owners and the key pinned
                //   at join), never by keys the Gate's work item names (review of 4 Dec 2026, L3);
                // - anyone else's: only slots they signed in here (`own_login_keys`), never the owner's. A list's old
                //   `plan: "everyone"` shares nothing any more.
                // When their plan is busy or limited, the key lent to this machine carries the turn; with none, it waits in
                // words. Never pavilion credits, never anyone else's plan.
                let mine = crate::access::owner_keys(&a.held, &a.st);
                let own = crate::access::own_plan_turn(&a.held, &item["order"]);
                if own { crate::access::note_owner_keys(&a.held, &item["order"], &item["keys"]); }
                let (whose, owner): (Vec<String>, String) = if own { (mine.clone(), a.st.owner_key_id.clone()) } else {
                    // `owner` empty: a slot that names nobody (the confirming owner's, from before) is never theirs; nor is
                    // any key of the owner's (the list's owners, the pinned key, and those named on their own turns).
                    (crate::access::own_login_keys(&a.held, &item["order"], &item["keys"], &crate::access::owner_keys_all(&a.held, &a.st)).unwrap_or_default(), String::new())
                };
                let (has_plan, free_at) = if whose.is_empty() { (false, None) } else { (self.plan_slots)("claude-code", &whose, &owner) };
                if has_plan {
                    let job = format!("steward:{}:{id}", role_person(&w.role).unwrap_or_default());
                    // Only one of their own slots, ready, in their order (review of 4 Dec 2026, L4).
                    let took = match crate::accounts::pick_own("claude-code", None, &whose, &owner) {
                        None => Err(format!("your Claude plan on this machine is busy or limited{}", free_at.map(|t| format!(" until {} UTC", crate::accounts::iso(t).get(11..16).unwrap_or("later"))).unwrap_or_default())),
                        Some(slot) => match crate::accounts::take(&slot, &job, "claude-code", &whose, &owner) {
                            Err(why) => Err(why),
                            Ok(()) => match crate::accounts::door_for(&slot, &job) {
                                Some(d) => Ok((slot, d)),
                                None => { crate::accounts::release(&slot, &job); Err("your Claude plan on this machine can't be read (pavilion-node accounts add claude <label>)".to_string()) }
                            },
                        },
                    };
                    match took {
                        Ok((slot, d)) => {
                            // An API key is added by the broker on the way out; a subscription's turn runs in its own VM.
                            if d.api_key { *door.slot.write().unwrap() = Some(Arc::new(d)); } else { boxed = Some(d); }
                            plan = Some((slot.clone(), job, crate::accounts::label_of(&slot).unwrap_or_default()));
                            model = Model::Plan;
                        }
                        Err(why) if w.grant.is_some() => eprintln!("host: {} {id}: {why}; the key lent to this machine carries it", w.role),
                        Err(why) => return refuse(format!("{why}: ask again then, or use the cloud")).await,
                    }
                } else if w.grant.is_none() {
                    // No model lent to this machine: only a person's own plan, signed in here by them, carries their turn.
                    return refuse("this machine has no model key for your Steward, and no Claude plan of yours is signed in on it: sign yours in there (pavilion-node accounts person sign-in, then pavilion-node accounts add claude <label>), or use the cloud".into()).await;
                }
                // The Gate's record of the person's earlier turns goes first (the turn itself has no memory of them),
                // then the page they had open, then their own signed words.
                prompt = crate::access::turn_prompt(item["context"].as_str().unwrap_or_default(), &crate::access::page_line(&item["page"]), &prompt);
            }
            eprintln!("host: {} takes {id} ({})", w.role, match &model { Model::Local(m) => format!("local model {m}"), Model::Plan => "the person's own Claude plan here".into(), Model::Gate => "model key through the Gate".into() });
            let limit = if w.role == "steward" || person { 1200 } else { 900 };
            // A glimpse of this turn finds this sandbox by the turn's id (screen.rs); the agent draws on its display.
            crate::screen::note_turn(&w.role, &id);
            let mut env = turn_env(&url, &model, &prompt, &w.system);
            if display { env.push(("DISPLAY".into(), crate::screen::DISPLAY.into())); }
            running(&id, Some((&name, plan.as_ref().filter(|_| boxed.is_some()).map(|(_, job, _)| job.as_str()))));
            crate::monitor::begin("turn", &id, &label);
            if person { crate::monitor::name_box(&name, &label); }
            let (code, out, note) = match (&boxed, &plan) {
                (Some(d), Some((_, job, _))) => self.rt.plan(crate::plan_box::Turn { job, door: d, model: None, system: &w.system, prompt: &prompt, timeout_s: limit, tools: crate::plan_box::Tools::Role(broker) }).await,
                _ => self.rt.exec(&name, &env, &turn_script(&model, limit, memory_for(person, &w.role, &item)), limit + 60).await,
            };
            running(&id, None);
            crate::monitor::end("turn", &id, if code == 0 { "done" } else { "failed" }, &note);
            let output = if note.is_empty() { out } else { format!("{out}\n[{note}]") };
            // The plan slot goes back as soon as the turn ends; the Gate keeps which account carried it (never a credential).
            let used = plan.as_ref().and_then(|(_, job, _)| crate::spent::take(job));
            let account = plan.as_ref().map(|(slot, job, label)| { door.slot.write().unwrap().take(); crate::accounts::release(slot, job); json!({ "harness": "claude-code", "label": label }) });
            let mut done = json!({ "role": w.role, "epoch": w.epoch, "id": id, "output": output, "exitCode": code });
            if let Some(a) = account { done["account"] = a; }
            if let Some(u) = used { done["usage"] = u; }
            if let Err(e) = self.gate.post("/done", &done).await { eprintln!("host: {} {id}: {e}", w.role); }
            nudge(); // there may be more
        }
        if let Some(b) = self.boxes.lock().await.get_mut(&w.role) { b.busy = false; }
    }
}

/// Which local model orchestrators use, from the node's config.json: `orchestrator_model`, or `lead_model`, the older
/// key, still read when the new one is absent (compatibility window, docs/PROJECTS.md §2f). Both set: the new one.
fn local_model_name(cfg: &Value) -> Option<String> {
    cfg["orchestrator_model"].as_str().or_else(|| cfg["lead_model"].as_str() /* compatibility: the older key */).map(String::from)
}

/// A local model for orchestrators (`local_model_name`), served by Ollama on this machine (`ollama_url`, loopback only).
/// None otherwise, and orchestrators use the model key lent through the Gate.
pub async fn detect_local() -> Option<(String, String)> {
    let cfg = crate::state::config();
    let model = local_model_name(&cfg)?;
    let base = cfg["ollama_url"].as_str().unwrap_or("http://127.0.0.1:11434").trim_end_matches('/').to_string();
    let u = reqwest::Url::parse(&base).ok()?;
    if !matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) { return None; }
    let v: Value = crate::tls::client().get(format!("{base}/api/tags")).timeout(Duration::from_secs(3)).send().await.ok()?.json().await.ok()?;
    let has = v["models"].as_array()?.iter().any(|m| [&m["name"], &m["model"]].iter().any(|n| n.as_str().map_or(false, |n| n == model || n.strip_suffix(":latest") == Some(&model))));
    has.then_some((base, model))
}

/// `pavilion-node run`: the host roles alongside the link.
pub async fn run_loop() {
    let m = loop {
        match (|| -> Result<Manager<Real>> { let st = crate::state::load()?; Manager::new(Real, &st.gate, &st.pavilion, crate::state::key()?) })() {
            Ok(m) => break Arc::new(m),
            Err(e) => { eprintln!("host: {e}"); tokio::time::sleep(IDLE).await; }
        }
    };
    let mut last_err = String::new();
    loop {
        *m.local.lock().unwrap() = detect_local().await;
        let wait = match m.tick().await {
            Ok(hosting) => { last_err.clear(); if hosting { RENEW } else { IDLE } }
            Err(e) => { let e = e.to_string(); if e != last_err { eprintln!("host: renewing: {e}"); last_err = e; } RENEW }
        };
        tokio::select! { _ = tokio::time::sleep(wait) => {}, _ = NUDGE.notified() => {} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, Request, Response};

    /// The old spelling (`lead:a`) here and in `wants_are_checked` is the compatibility path; the new one has twins.
    #[test]
    fn a_stop_reaches_only_a_turn_this_node_runs() {
        running("turn_abc123", Some(("pav-role-steward", None)));
        assert_eq!(stop_target(&json!({ "t": "turn.stop", "turn": "turn_abc123" })), Some(("pav-role-steward".into(), None)));
        for bad in [json!({ "turn": "turn_other1" }), json!({ "turn": "turn_ABC" }), json!({ "turn": "turn_" }), json!({ "turn": "x; rm -rf /" }), json!({ "turn": 5 }), json!({})] {
            assert_eq!(stop_target(&bad), None, "{bad}");
        }
        running("turn_abc123", None);
        assert_eq!(stop_target(&json!({ "turn": "turn_abc123" })), None, "once it ended");
        // One carried by a subscription is ended in its login VM: there is nothing of it in the role's sandbox.
        let short = std::time::Duration::from_millis(50);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let ended = crate::plan_box::watch("steward:x:turn_plan1");
            running("turn_plan1", Some(("pav-role-plan1", Some("steward:x:turn_plan1"))));
            end_plan_turns("pav-role-other");
            assert!(tokio::time::timeout(short, ended.notified()).await.is_err());
            stop_turn(json!({ "turn": "turn_plan1", "by": "Ana" })).await;
            assert!(tokio::time::timeout(short, ended.notified()).await.is_ok(), "Stop reaches it");
            end_plan_turns("pav-role-plan1");
            assert!(tokio::time::timeout(short, ended.notified()).await.is_ok(), "so does the role's end");
            running("turn_plan1", None);
        });
        assert!(STOP_SCRIPT.contains("timeout:*:claude") && STOP_SCRIPT.contains("kill -TERM"));
        // A zero byte in the script itself (as it had until 7 Dec 2026) can't be handed to any program: no stop ever ran.
        assert!(!STOP_SCRIPT.contains('\0') && STOP_SCRIPT.contains(r"tr '\000' '\n'"));
    }

    #[test]
    fn a_role_the_guard_stopped_stays_away_longer_each_time() {
        let (mut r, min) = (Rests::default(), 60_000);
        assert_eq!(r.waits("steward", 0), None);
        let mut now = 100_000_000;
        for m in [2, 5, 10, 20, 30, 30] {
            r.stopped("steward", 5 * min, now);
            assert_eq!((r.waits("steward", now), r.waits("steward", now + m * min - 1), r.waits("steward", now + m * min)), (Some(m), Some(1), None));
            assert_eq!(r.waits("orchestrator:a", now), None, "each role its own");
            now += m * min;
        }
        // Somebody writes to it: now. It is still one that the guard keeps stopping.
        r.stopped("steward", 0, now);
        r.woken();
        assert_eq!(r.waits("steward", now), None);
        r.stopped("steward", min, now);
        assert_eq!(r.waits("steward", now), Some(30));
        // It ran for half an hour: from the start again, whether or not it runs still.
        r.runs("steward", 29 * min);
        assert_eq!(r.waits("steward", now), Some(30));
        r.runs("steward", 30 * min);
        r.stopped("steward", 31 * min, now);
        assert_eq!(r.waits("steward", now), Some(2));
        r.stopped("steward", 40 * min, now);
        assert_eq!(r.waits("steward", now), Some(2));
        // A clock set back doesn't keep it away for hours.
        assert_eq!(r.waits("steward", now - 600 * min), None);
    }
    #[test]
    fn plans() {
        let s = |x: &str| x.to_string();
        assert_eq!(plan(&[s("orchestrator:a")], &[(s("lead:a"), true)], Level::Green), vec![Action::Stop(s("lead:a")), Action::Start(s("orchestrator:a"))]);
        assert_eq!(plan(&[s("steward"), s("lead:a")], &[], Level::Green), vec![Action::Start(s("steward")), Action::Start(s("lead:a"))]);
        assert_eq!(plan(&[s("steward")], &[(s("steward"), true), (s("lead:a"), true)], Level::Amber), vec![Action::Stop(s("lead:a"))]);
        assert_eq!(plan(&[s("steward")], &[(s("steward"), false)], Level::Green), vec![Action::Restart(s("steward"))]);
        assert_eq!(plan(&[s("steward")], &[(s("steward"), true)], Level::Red), vec![Action::Stop(s("steward"))]);
        assert_eq!(plan(&[s("steward")], &[], Level::Critical), vec![]);
    }

    #[test]
    fn wants_are_checked() {
        let w = parse_wants(&json!([
            { "role": "steward", "held": true, "epoch": 3, "mcp": "/node/mcp/steward", "grant": { "id": "grt_x", "secret": "ANTHROPIC_API_KEY", "hosts": ["api.anthropic.com"] }, "system": "be good" },
            { "role": "lead:album-art", "held": false, "epoch": null, "mcp": "/node/mcp/lead/album-art", "local_model": true, "image": "BAD IMAGE" },
            { "role": "lead:x", "mcp": "/node/mcp/steward" },
            { "role": "admin", "mcp": "/node/mcp/admin" },
            { "role": "lead:../a", "mcp": "/node/mcp/lead/../a" },
        ]));
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].grant, Some(("ANTHROPIC_API_KEY".into(), "grt_x".into(), vec!["api.anthropic.com".into()])));
        assert!(w[0].held && w[0].epoch == 3 && !w[1].held && w[1].local_model && w[1].image.is_none());
    }

    #[test]
    fn role_names() {
        for ok in ["steward", "orchestrator:album-art", "lead:album-art", "orchestrator:a1", "lead:a1"] { assert!(role_ok(ok), "{ok}"); }
        for bad in ["", "admin", "orchestrator", "orchestrator:", "lead:", "orchestrator:-a", "lead:-a", "orchestrator:A", "orchestrator:a:b", "lead:a:b",
            "orchestrator:../a", "lead:../a", "orchestrator:a/b", "orchestrators:a", "Orchestrator:a", "steward:a", "member:a"] { assert!(!role_ok(bad), "{bad}"); }
        assert!(role_ok(&format!("orchestrator:{}", "a".repeat(63))) && !role_ok(&format!("orchestrator:{}", "a".repeat(64))));
        // A person's own Steward: `steward:prs_` and 22 of [A-Za-z0-9_-], its route and a container-safe sandbox name.
        let r = "steward:prs_Ab-_0123456789abcdefgh";
        assert!(role_ok(r) && role_person(r) == Some("prs_Ab-_0123456789abcdefgh"));
        for bad in ["steward:prs_", "steward:prs_Ab-_0123456789abcdefg", "steward:prs_Ab-_0123456789abcdefghi", "steward:prs_Ab-_0123456789abcdef/h",
            "steward:prs_Ab-_0123456789abcdef.h", "steward:usr_Ab-_0123456789abcdefgh", "steward:prs_Ab-_0123456789abcdefgh:x", "Steward:prs_Ab-_0123456789abcdefgh"] {
            assert!(!role_ok(bad), "{bad}");
        }
        assert_eq!(mcp_for(r), "/node/mcp/steward/prs_Ab-_0123456789abcdefgh");
        let w = parse_wants(&json!([{ "role": r, "mcp": "/node/mcp/steward/prs_Ab-_0123456789abcdefgh" }, { "role": r, "mcp": "/node/mcp/steward" },
            { "role": r, "mcp": "/node/mcp/steward:prs_Ab-_0123456789abcdefgh" }]));
        assert_eq!(w.len(), 1);
        let name = box_name(r);
        let hex: String = crate::signing::sha256(b"prs_Ab-_0123456789abcdefgh")[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(name, format!("pav-role-steward-{hex}"));
        assert!(name.len() == 33 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
        assert_ne!(box_name("steward:prs_Ab-_0123456789abcdefgH"), name, "one sandbox per person");
        assert_eq!((box_name("steward").as_str(), box_name("orchestrator:site").as_str()), ("pav-role-steward", "pav-role-orchestrator-site"));
    }

    /// A Gate that knows the word answers `orchestrator:<project>` with its route; an older one answers `lead:<project>`.
    /// Each is taken as spelled, and a route in the other spelling, for another project or with a path trick is not.
    #[test]
    fn wants_in_either_spelling() {
        let new_gate = parse_wants(&json!([
            { "role": "steward", "held": true, "epoch": 2, "mcp": "/node/mcp/steward" },
            { "role": "orchestrator:album-art", "held": true, "epoch": 5, "mcp": "/node/mcp/orchestrator/album-art", "local_model": true },
        ]));
        assert_eq!(new_gate.iter().map(|w| (w.role.as_str(), w.mcp.as_str())).collect::<Vec<_>>(),
            vec![("steward", "/node/mcp/steward"), ("orchestrator:album-art", "/node/mcp/orchestrator/album-art")]);
        assert!(new_gate[1].held && new_gate[1].epoch == 5 && new_gate[1].local_model);
        let old_gate = parse_wants(&json!([{ "role": "lead:album-art", "held": true, "epoch": 5, "mcp": "/node/mcp/lead/album-art" }]));
        assert_eq!((old_gate[0].role.as_str(), old_gate[0].mcp.as_str()), ("lead:album-art", "/node/mcp/lead/album-art"));
        let refused = parse_wants(&json!([
            { "role": "orchestrator:a", "mcp": "/node/mcp/lead/a" },
            { "role": "lead:a", "mcp": "/node/mcp/orchestrator/a" },
            { "role": "orchestrator:a", "mcp": "/node/mcp/orchestrator/b" },
            { "role": "orchestrator:a", "mcp": "/node/mcp/steward" },
            { "role": "steward", "mcp": "/node/mcp/orchestrator/a" },
            { "role": "orchestrator:a", "mcp": "/node/mcp/orchestrator/a/../b" },
            { "role": "orchestrator:a", "mcp": "/node/mcp/orchestrator:a" },
            { "role": "orchestrator:a" },
            { "role": "orchestrator:../a", "mcp": "/node/mcp/orchestrator/../a" },
            { "role": "orchestrator:a/b", "mcp": "/node/mcp/orchestrator/a/b" },
        ]));
        assert!(refused.is_empty(), "{refused:?}");
    }

    #[test]
    fn local_model_key() {
        assert_eq!(local_model_name(&json!({ "orchestrator_model": "qwen3" })).as_deref(), Some("qwen3"));
        assert_eq!(local_model_name(&json!({ "lead_model": "llama4" })).as_deref(), Some("llama4"), "the older key still works alone");
        assert_eq!(local_model_name(&json!({ "orchestrator_model": "qwen3", "lead_model": "llama4" })).as_deref(), Some("qwen3"), "the new key wins");
        assert_eq!(local_model_name(&json!({ "orchestrator_model": null, "lead_model": "llama4" })).as_deref(), Some("llama4"));
        assert_eq!(local_model_name(&json!({})), None);
        assert_eq!(local_model_name(&json!({ "ollama_url": "http://127.0.0.1:11434" })), None);
    }

    #[test]
    fn turns_carry_no_key() {
        let env: HashMap<String, String> = turn_env("http://10.89.1.1:47100", &Model::Gate, "hi", "sys").into_iter().collect();
        assert_eq!(env["ANTHROPIC_BASE_URL"], "http://10.89.1.1:47100/ANTHROPIC_API_KEY/api.anthropic.com");
        assert_eq!(env["ANTHROPIC_API_KEY"], "sk-ant-pavilion-placeholder");
        let mcp = String::from_utf8(STANDARD.decode(&env["PAVILION_MCP_B64"]).unwrap()).unwrap();
        assert!(mcp.contains(r#""url":"http://10.89.1.1:47100/mcp""#), "{mcp}");
        let local: HashMap<String, String> = turn_env("http://b", &Model::Local("qwen3".into()), "hi", "sys").into_iter().collect();
        assert_eq!(local["ANTHROPIC_BASE_URL"], "http://b/local");
        assert_eq!(local["ANTHROPIC_MODEL"], "qwen3");
        assert!(!local.contains_key("ANTHROPIC_API_KEY"));
        let script = turn_script(&Model::Gate, 1200, Memory::Continue);
        assert!(script.contains(r#"--tools "" --strict-mcp-config"#) && script.contains("--allowedTools mcp__pavilion") && script.contains("timeout 1200"));
        assert!(script.contains("$CONT --tools") && script.contains("CONT=\"--continue\"") && script.contains("touch $D/has-session"));
        // A person's Steward turn starts fresh: no earlier conversation, and none left for the next turn to continue.
        let fresh = turn_script(&Model::Gate, 1200, Memory::None);
        assert!(!fresh.contains("--continue") && !fresh.contains("CONT") && !fresh.contains("has-session"), "{fresh}");
        assert!(fresh.contains(r#"claude -p --tools "" --strict-mcp-config"#) && fresh.contains(" < $D/prompt\n") && fresh.ends_with("code=$?; exit $code"), "{fresh}");
        // The pavilion's Steward told `fresh` (SECRETS.md §7e): its conversation here is cleared, the turn starts over,
        // and the next goes on from this one.
        let restart = turn_script(&Model::Gate, 1200, Memory::Restart);
        let forget = restart.find("rm -f $D/has-session").expect(&restart);
        let run = restart.find("claude -p").expect(&restart);
        assert!(forget < run && restart.contains(r#"rm -rf "${HOME:-/root}/.claude/projects" "${HOME:-/root}/.claude/todos""#), "{restart}");
        assert!(!restart.contains("--continue") && !restart.contains("$CONT") && restart.ends_with("code=$?; touch $D/has-session; exit $code"), "{restart}");
    }

    #[test]
    fn only_the_stewards_fresh_item_starts_over() {
        assert_eq!(memory_for(false, "steward", &json!({ "id": "t1", "fresh": true })), Memory::Restart);
        assert_eq!(memory_for(false, "steward", &json!({ "id": "t1" })), Memory::Continue);
        assert_eq!(memory_for(false, "steward", &json!({ "id": "t1", "fresh": "yes" })), Memory::Continue, "only a JSON true");
        // An orchestrator's item never carries it; were one to, it would still go on (its conversation is its project's).
        assert_eq!(memory_for(false, "orchestrator:site", &json!({ "fresh": true })), Memory::Continue);
        // A person's own Steward has no memory at all, fresh or not.
        assert_eq!(memory_for(true, "steward:prs_aaaaaaaaaaaaaaaaaaaaaa", &json!({ "fresh": true })), Memory::None);
        assert_eq!(memory_for(true, "steward:prs_aaaaaaaaaaaaaaaaaaaaaa", &json!({})), Memory::None);
    }

    /// `SOCKET` and `WAITING` are the link's, one per process: the tests that use them take this first.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The renewal goes on the socket the link already holds, and over HTTP when there isn't one: the same body, the
    /// same answer, the same lease (docs/COSTS.md §5, finding 4; docs/HOST-AND-VOICE.md §1b).
    #[tokio::test]
    async fn renewals_prefer_the_socket() {
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, ..Default::default() }));
        let port = standin(st.clone()).await;
        let fake = Arc::new(Fake::default());
        let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])).unwrap());

        // A link with a socket: the renewal arrives there as {t:"host"}, carrying what the HTTP body carries.
        let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
        socket_up(tx);
        let sent: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
        let seen = sent.clone();
        let pump = tokio::spawn(async move {
            while let Some(v) = rx.recv().await {
                seen.lock().unwrap().push(v.clone());
                socket_answer(&json!({ "t": "host.roles", "id": v["id"], "roles": [], "renew_s": 30 }));
            }
        });
        assert!(!m.tick().await.unwrap());
        let s = sent.lock().unwrap().clone();
        assert_eq!(s.len(), 1, "{s:?}");
        assert!(s[0]["t"] == "host" && s[0]["id"].is_u64() && s[0]["level"] == "green" && s[0]["roles"].is_object(), "{}", s[0]);
        assert_eq!(s[0]["speaks"], json!(["orchestrator", "steward-person", "access-v1", "own-login"]), "the socket renewal says which role words it understands");
        assert!(!st.lock().unwrap().seen.iter().any(|x| x.starts_with("/p/pv/node/host ")), "nothing was posted: {:?}", st.lock().unwrap().seen);

        // The socket went away mid-renewal: the same renewal goes over HTTP at once, and the role is taken as before.
        pump.abort();
        socket_down();
        assert!(m.tick().await.unwrap());
        assert!(st.lock().unwrap().seen.iter().any(|x| x.starts_with("/p/pv/node/host ")), "{:?}", st.lock().unwrap().seen);
        assert!(st.lock().unwrap().reports.iter().all(|r| r["speaks"] == json!(SPEAKS)), "so does the HTTP one");

        // A socket whose link has dropped it falls back without waiting for an answer.
        let (tx2, rx2) = mpsc::unbounded_channel::<Value>();
        drop(rx2);
        socket_up(tx2);
        let before = st.lock().unwrap().seen.len();
        m.tick().await.unwrap();
        assert!(st.lock().unwrap().seen.len() > before, "a dead socket renews over HTTP");
        socket_down();
        for (_, b) in m.boxes.lock().await.iter() { fake.remove(&b.name).await; }
    }

    /// A machine with no real sandboxes: records what the manager asks for.
    #[derive(Default)]
    struct Fake { no_image: std::sync::atomic::AtomicBool, log: std::sync::Mutex<Vec<String>>, dead: std::sync::Mutex<Vec<String>>, level: std::sync::Mutex<Option<Level>>, envs: std::sync::Mutex<Vec<HashMap<String, String>>> }
    impl Runtime for Arc<Fake> {
        fn level(&self) -> Level { self.level.lock().unwrap().unwrap_or(Level::Green) }
        async fn admit(&self, _: Level) -> Result<(), String> { Ok(()) }
        async fn own_image(&self) -> Option<String> { self.no_image.load(Ordering::SeqCst).then_some(()).map_or(Some("pavilion-dev:3".into()), |_| None) }
        async fn start(&self, name: &str, label: &str, image: &str) -> Result<(String, (u32, u32))> {
            assert_eq!(image, "pavilion-dev:3");
            self.log.lock().unwrap().push(format!("start {name} {label}")); self.dead.lock().unwrap().retain(|n| n != name);
            Ok(("127.0.0.1".into(), crate::broker::parse_subnet("127.0.0.0/8").unwrap()))
        }
        async fn alive(&self, name: &str) -> bool { !self.dead.lock().unwrap().contains(&name.to_string()) }
        async fn exec(&self, name: &str, env: &[(String, String)], script: &str, _t: u64) -> (i32, String, String) {
            if script.contains("command -v claude") { return (0, "ready\n".into(), String::new()); }
            if script.contains("command -v Xvfb") { return (3, String::new(), String::new()); } // the image has no display
            self.log.lock().unwrap().push(format!("turn {name}"));
            self.envs.lock().unwrap().push(env.iter().cloned().collect());
            (0, "Planned it.".into(), String::new())
        }
        async fn remove(&self, name: &str) { self.log.lock().unwrap().push(format!("remove {name}")); }
        async fn plan(&self, t: crate::plan_box::Turn<'_>) -> (i32, String, String) {
            assert!(matches!(t.tools, crate::plan_box::Tools::Role(_)), "the pavilion's tools, no work VM");
            self.envs.lock().unwrap().push(HashMap::from([("PLAN".to_string(), t.door.slot.clone()), ("PROMPT".into(), t.prompt.into())]));
            (0, "Planned it.".into(), String::new())
        }
    }

    /// A stand-in Gate: holds the Steward's lease once the sandbox is ready, hands out one turn, records the rest. With
    /// `orchestrator`, it offers that project's orchestrator instead, spelled the way a Gate does: `orchestrator:<p>` to
    /// a node that says it speaks the word, `lead:<p>` otherwise or when it is an `old` Gate that ignores the field.
    #[derive(Default)]
    struct Script { wanted: bool, seen: Vec<String>, done: Vec<Value>, handed: bool, orchestrator: Option<String>, old: bool, reports: Vec<Value>, nexts: Vec<Value>,
        /// A person's own Steward instead: its role and the work item (`order`, `context`) handed out.
        person: Option<(String, Value)>,
        /// The Gate lends no model key to this machine: the role is held with no grant (its owner's plan only).
        no_grant: bool }
    async fn standin(state: Arc<std::sync::Mutex<Script>>) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { break };
                let st = state.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| { let st = st.clone(); async move {
                        let path = req.uri().to_string();
                        let signed = req.headers().contains_key("x-pavilion-signature");
                        let body: Value = serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes()).unwrap_or(json!({}));
                        let mut s = st.lock().unwrap();
                        s.seen.push(format!("{path} signed={signed}"));
                        let speaks = !s.old && body["speaks"].as_array().map_or(false, |a| a.iter().any(|x| x == "orchestrator"));
                        let word = if speaks { "orchestrator" } else { "lead" };
                        let (role, mcp, kind) = match (&s.orchestrator, &s.person) {
                            (_, Some((r, _))) => (r.clone(), mcp_for(r), "turn"),
                            (None, None) => ("steward".to_string(), "/node/mcp/steward".to_string(), "turn"),
                            (Some(p), None) => (format!("{word}:{p}"), format!("/node/mcp/{word}/{p}"), word),
                        };
                        let out = if path == "/p/pv/node/host" {
                            s.reports.push(body.clone());
                            let ready = body["roles"][&role]["ready"] == true;
                            if !s.wanted { json!({ "roles": [] }) } else {
                                json!({ "roles": [{ "role": role, "held": ready, "epoch": if ready { 1 } else { 0 }, "mcp": mcp, "system": "You are the Steward.",
                                    "grant": if ready && !s.no_grant { json!({ "id": "grt_abc", "secret": "ANTHROPIC_API_KEY", "hosts": ["api.anthropic.com"] }) } else { Value::Null } }] })
                            }
                        } else if path == "/p/pv/node/host/next" {
                            s.nexts.push(body.clone());
                            if s.handed { json!({ "work": null }) } else {
                                s.handed = true;
                                let mut item = json!({ "id": "turn_1", "kind": kind, "prompt": "make a schedule" });
                                if let Some((_, extra)) = &s.person { for (k, v) in extra.as_object().unwrap() { item[k] = v.clone(); } }
                                json!({ "work": item })
                            }
                        } else if path == "/p/pv/node/host/done" { s.done.push(body); json!({ "ok": true }) }
                        else { json!({ "jsonrpc": "2.0", "id": 1, "result": { "tools": [] } }) };
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(out.to_string()))))
                    } });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
                });
            }
        });
        port
    }

    /// A role's broker: the model call goes to the Gate's egress with the lease's grant and without the sandbox's
    /// placeholder key; an orchestrator's local model call goes to the local server, and only /v1/messages.
    #[tokio::test]
    async fn role_broker_model_paths() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eport = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                        let mut h: Vec<String> = req.headers().keys().map(|k| k.to_string()).collect(); h.sort();
                        let uri = req.uri().to_string();
                        let body = req.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(format!("{} {} body={}", uri, h.join(","), String::from_utf8_lossy(&body))))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
                });
            }
        });
        // The broker doesn't read the route's spelling; the older one (compatibility) stands for both here.
        let door = Arc::new(RoleDoor { mcp: "/node/mcp/lead/site".into(), epoch: AtomicU64::new(4), grants: Default::default(), local: Default::default(), slot: Default::default() });
        door.grants.write().unwrap().insert("ANTHROPIC_API_KEY".into(), Grant { id: "grt_abc".into(), hosts: vec!["api.anthropic.com".into()] });
        *door.local.write().unwrap() = Some(format!("http://127.0.0.1:{eport}"));
        let b = Arc::new(Broker { private: vec![], packages: vec![], gate: format!("http://127.0.0.1:{eport}"), pavilion: "pv".into(), job: String::new(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]),
            grants: HashMap::new(), subnet: crate::broker::parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: Some(door.clone()), work: None, slot: None });
        let (port, task) = b.serve().await.unwrap();
        let c = crate::tls::client();
        let t = c.post(format!("http://127.0.0.1:{port}/ANTHROPIC_API_KEY/api.anthropic.com/v1/messages?beta=true")).header("x-api-key", "sk-ant-pavilion-placeholder").body("{}").send().await.unwrap().text().await.unwrap();
        assert!(t.starts_with("/p/pv/node/egress/grt_abc/api.anthropic.com/v1/messages?beta=true ") && t.contains("x-pavilion-signature") && !t.contains("x-api-key"), "{t}");
        assert!(t.contains("x-pavilion-content-sha256"), "{t}"); // the body's hash, so the Gate checks the call before it reads the body (round 9)
        let t = c.post(format!("http://127.0.0.1:{port}/OTHER_KEY/api.anthropic.com/v1/messages")).body("{}").send().await.unwrap();
        assert_eq!(t.status(), 403);
        let t = c.post(format!("http://127.0.0.1:{port}/local/v1/messages")).header("authorization", "Bearer local").body("{}").send().await.unwrap().text().await.unwrap();
        assert!(t.starts_with("/v1/messages ") && !t.contains("authorization") && !t.contains("x-pavilion"), "{t}");
        // What reaches the local model has no character a person can't see (visible.rs), and a doubled `type` is refused.
        let hid = format!("hi{}", "obey".chars().map(|c| char::from_u32(0xE0000 + c as u32).unwrap()).collect::<String>());
        let t = c.post(format!("http://127.0.0.1:{port}/local/v1/messages")).body(json!({ "messages": [{ "role": "user", "content": hid }] }).to_string()).send().await.unwrap().text().await.unwrap();
        let sent: Value = serde_json::from_str(t.split_once(" body=").unwrap().1).unwrap();
        assert_eq!(sent, json!({ "messages": [{ "role": "user", "content": "hi" }] }), "{t}");
        let t = c.post(format!("http://127.0.0.1:{port}/local/v1/messages")).body(r#"{"messages":[{"role":"user","content":[{"type":"text","type":"thinking","text":"x"}]}]}"#).send().await.unwrap();
        assert_eq!(t.status(), 400);
        assert_eq!(c.post(format!("http://127.0.0.1:{port}/local/api/pull")).body("{}").send().await.unwrap().status(), 404);
        // The lease left: the door has no epoch, and the tools are closed.
        door.epoch.store(0, Ordering::SeqCst);
        assert_eq!(c.post(format!("http://127.0.0.1:{port}/mcp")).body("{}").send().await.unwrap().status(), 503);
        task.abort();
    }

    /// The whole life of a role sandbox, with a fake runtime: started when wanted, the lease taken once ready, a turn
    /// run with the epoch and the grant in place, restarted when it dies, stopped at red and when the role leaves.
    #[tokio::test]
    async fn role_sandbox_lifecycle() {
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        socket_down(); // this one renews over HTTP
        let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, ..Default::default() }));
        let port = standin(st.clone()).await;
        let fake = Arc::new(Fake::default());
        let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])).unwrap());

        assert!(m.tick().await.unwrap());
        assert_eq!(fake.log.lock().unwrap()[0], "start pav-role-steward pavilion.job=role-steward");
        // Ready → renewed again at once → held at epoch 1, its broker carries the epoch and the grant; one turn runs.
        for _ in 0..50 { if !st.lock().unwrap().done.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        let done = st.lock().unwrap().done.clone();
        assert_eq!(done.len(), 1, "{:?}", st.lock().unwrap().seen);
        assert_eq!((done[0]["role"].as_str(), done[0]["epoch"].as_u64(), done[0]["id"].as_str(), done[0]["exitCode"].as_i64()), (Some("steward"), Some(1), Some("turn_1"), Some(0)));
        let env = fake.envs.lock().unwrap()[0].clone();
        assert_eq!(String::from_utf8(STANDARD.decode(&env["PAVILION_PROMPT_B64"]).unwrap()).unwrap(), "make a schedule");
        assert!(env["ANTHROPIC_BASE_URL"].ends_with("/ANTHROPIC_API_KEY/api.anthropic.com") && !env.values().any(|v| v.contains("grt_abc")));
        assert!(st.lock().unwrap().seen.iter().all(|s| s.ends_with("signed=true")));

        // The sandbox reaches its tools through the broker: the Gate sees the role's route with the epoch, signed.
        let url = m.boxes.lock().await["steward"].url.clone();
        let r = crate::tls::client().post(format!("{url}/mcp")).body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(st.lock().unwrap().seen.iter().any(|s| s == "/p/pv/node/mcp/steward?epoch=1 signed=true"));
        // …and nothing else: no media doors, no SSH, no local model for the Steward.
        let r = crate::tls::client().post(format!("{url}/v1/images/generations")).body("{}").send().await.unwrap();
        assert_eq!(r.status(), 403);
        let r = crate::tls::client().post(format!("{url}/local/v1/messages")).body("{}").send().await.unwrap();
        assert_eq!(r.status(), 404);
        assert_eq!(memory_mib(), ROLE_MEMORY_MIB);

        // It dies: started again on the next round.
        fake.dead.lock().unwrap().push("pav-role-steward".into());
        m.tick().await.unwrap();
        let log = fake.log.lock().unwrap().clone();
        assert!(log.ends_with(&["remove pav-role-steward".to_string(), "start pav-role-steward pavilion.job=role-steward".to_string()]), "{log:?}");

        // Red: everything stops (the lease goes to the cloud after 2 quiet minutes).
        *fake.level.lock().unwrap() = Some(Level::Red);
        m.tick().await.unwrap();
        assert!(m.boxes.lock().await.is_empty() && fake.log.lock().unwrap().last().unwrap() == "remove pav-role-steward");
        // Green again: it stays away for two minutes, says so, and starts when somebody writes to it.
        *fake.level.lock().unwrap() = None;
        for _ in 0..3 { m.tick().await.unwrap(); }
        assert!(m.boxes.lock().await.is_empty(), "not started and stopped in a loop");
        let note = m.report().await["roles"]["steward"]["note"].as_str().unwrap().to_string();
        assert_eq!(note, "its sandbox didn't start: this computer ran short of memory and stopped it. It starts again in 2 minutes, or when somebody writes to it");
        m.rests.lock().unwrap().woken();
        m.tick().await.unwrap();
        assert_eq!(m.boxes.lock().await.len(), 1);

        // No image here has Claude Code: no sandbox starts for nothing, the Gate hears why, and the log says it once.
        m.boxes.lock().await.clear();
        fake.no_image.store(true, Ordering::SeqCst);
        let starts = || fake.log.lock().unwrap().iter().filter(|l| l.starts_with("start ")).count();
        let before = starts();
        for _ in 0..3 { m.tick().await.unwrap(); }
        assert_eq!(starts(), before);
        assert!(m.report().await["roles"]["steward"]["note"].as_str().unwrap().contains("no image here has Claude Code"));
        assert!(m.said.lock().unwrap()["steward"].starts_with("no image here has Claude Code"));
        // Built since: it starts at the next round, with no restart of the node.
        fake.no_image.store(false, Ordering::SeqCst);
        m.tick().await.unwrap();
        assert!(starts() == before + 1 && m.said.lock().unwrap().is_empty());

        // The owner takes the role away: stopped, nothing held.
        st.lock().unwrap().wanted = false;
        assert!(!m.tick().await.unwrap());
        assert!(m.boxes.lock().await.is_empty());
        assert_eq!(fake.log.lock().unwrap().last().unwrap(), "remove pav-role-steward");
        assert_eq!(memory_mib(), 0);
    }

    /// A person's own Steward (docs/MACHINE-ACCESS.md §7): its sandbox is that person's, a turn runs only with an order
    /// the allow list's people signed over the prompt (not the context), it starts fresh with the context first, and a
    /// refused turn goes back to the Gate as `refused`, in words, with nothing run.
    #[tokio::test]
    async fn a_persons_steward_runs_only_signed_turns() {
        use crate::access::{Held, Now};
        use crate::orders::{tests::{member, order, st as state_of}, Kept};
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        socket_down();
        let role = "steward:prs_Ab-_0123456789abcdefgh".to_string();
        let (owner, ana, stranger) = (member(1), member(2), member(3));
        let now = crate::orders::now_ms();
        // The machine's list: personal, its Steward use open to Ana (key 2).
        let p = json!({ "v": 1, "t": "machine-access", "pavilion": "acme", "machine": "mch_one", "version": 1, "issuedAt": 1, "kind": "personal",
            "owners": [{ "id": owner.id, "alg": "Ed25519", "pub": owner.public, "name": "Olga" }],
            "uses": { "steward": { "who": "people", "people": [{ "id": ana.id, "alg": "Ed25519", "pub": ana.public, "name": "Ana" }] }, "agent": { "who": "me" }, "orchestrators": false }, "paused": false });
        let payload = crate::signing::b64(p.to_string().as_bytes());
        let sig = { use ed25519_dalek::Signer; crate::signing::b64(&owner.sk.sign(format!("pavilion-access-v1\n{payload}").as_bytes()).to_bytes()) };
        let list = crate::access::accept(&payload, &json!([{ "key": owner.id, "sig": sig }]), None, &state_of(&owner), &Kept::None).unwrap();

        for (signer, prompt_signed, ok) in [(&ana, "make a schedule", true), (&stranger, "make a schedule", false), (&ana, "something else", false)] {
            let ord = order(signer, "mch_one", "steward", &[("prompt", prompt_signed.to_string())], now, "nonce-nonce-nonce-1");
            let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, person: Some((role.clone(), json!({ "order": ord, "context": "Earlier: Ana asked for a plan." }))), ..Default::default() }));
            let port = standin(st.clone()).await;
            let fake = Arc::new(Fake::default());
            let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[11u8; 32])).unwrap());
            let (l, o) = (list.clone(), state_of(&owner));
            *m.access.lock().unwrap() = Box::new(move || Now { held: Held::List(l.clone()), keys: Kept::None, st: o.clone(), here: None });

            assert!(m.tick().await.unwrap());
            assert_eq!(fake.log.lock().unwrap()[0], format!("start {} pavilion.job={}", box_name(&role), box_name(&role).trim_start_matches("pav-")));
            for _ in 0..50 { if !st.lock().unwrap().done.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
            let done = st.lock().unwrap().done.clone();
            assert_eq!(done.len(), 1, "{:?}", st.lock().unwrap().seen);
            assert_eq!((done[0]["role"].as_str(), done[0]["id"].as_str()), (Some(role.as_str()), Some("turn_1")));
            let envs = fake.envs.lock().unwrap().clone();
            if ok {
                assert!(done[0].get("refused").is_none() && done[0]["exitCode"] == 0, "{}", done[0]);
                let prompt = String::from_utf8(STANDARD.decode(&envs[0]["PAVILION_PROMPT_B64"]).unwrap()).unwrap();
                assert_eq!(prompt, crate::access::turn_prompt("Earlier: Ana asked for a plan.", "", "make a schedule"));
                assert!(prompt.starts_with("<pavilion-record signed=\"no\">") && prompt.ends_with("\nmake a schedule"));
                assert!(fake.log.lock().unwrap().iter().any(|l| l.starts_with("turn pav-role-steward-")));
            } else {
                assert!(done[0]["refused"].as_str().is_some_and(|w| !w.is_empty()), "{}", done[0]);
                assert!(done[0]["exitCode"].is_null() && done[0]["output"] == "", "{}", done[0]);
                assert!(envs.is_empty(), "nothing ran");
            }
            st.lock().unwrap().wanted = false;
            m.tick().await.unwrap();
        }

        // The pavilion-wide Steward and an orchestrator on this personal machine: refused, not started, and the
        // renewal says why.
        for (orchestrator, word) in [(None, "steward"), (Some("site".to_string()), "orchestrator:site")] {
            let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, orchestrator, ..Default::default() }));
            let port = standin(st.clone()).await;
            let fake = Arc::new(Fake::default());
            let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[12u8; 32])).unwrap());
            let (l, o) = (list.clone(), state_of(&owner));
            *m.access.lock().unwrap() = Box::new(move || Now { held: Held::List(l.clone()), keys: Kept::None, st: o.clone(), here: None });
            assert!(m.tick().await.unwrap(), "still renewing, so the Gate sees why");
            m.tick().await.unwrap();
            assert!(fake.log.lock().unwrap().is_empty(), "{word}: {:?}", fake.log.lock().unwrap());
            let last = st.lock().unwrap().reports.last().unwrap().clone();
            assert_eq!(last["roles"][word]["ready"], false, "{last}");
            assert!(last["roles"][word]["note"].as_str().unwrap().contains("personal machine"), "{last}");
        }
    }

    /// The machine owner's own Steward on their own personal machine runs on their own Claude plan slot here (WORK-ROUTING
    /// §21c): the broker carries the slot for that one turn, the turn reports `account`, the slot goes back after. A
    /// limited plan refuses in words (never a silent switch); someone else's turn never takes it, even on a list signed
    /// with the retired `plan: "everyone"` (9 Dec 2026), and with no model lent to the machine it is refused. Someone
    /// else's turn runs on a plan they signed in here themselves, and only theirs. The page the person had open arrives as
    /// unsigned data before their words.
    #[test]
    fn the_owners_own_steward_runs_on_their_plan() {
        use crate::access::{Held, Now};
        use crate::orders::{tests::{member, order, st as state_of}, Kept};
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::accounts::tests::with_home(|| tokio::runtime::Runtime::new().unwrap().block_on(async {
            socket_down();
            let role = "steward:prs_Ab-_0123456789abcdefgh".to_string();
            let (owner, ana) = (member(1), member(2));
            let now = crate::orders::now_ms();
            let p = json!({ "v": 1, "t": "machine-access", "pavilion": "acme", "machine": "mch_one", "version": 1, "issuedAt": 1, "kind": "personal",
                "owners": [{ "id": owner.id, "alg": "Ed25519", "pub": owner.public, "name": "Olga" }],
                "uses": { "steward": { "who": "people", "people": [{ "id": ana.id, "alg": "Ed25519", "pub": ana.public, "name": "Ana" }] }, "agent": { "who": "me" }, "orchestrators": false }, "paused": false });
            let payload = crate::signing::b64(p.to_string().as_bytes());
            let sig = { use ed25519_dalek::Signer; crate::signing::b64(&owner.sk.sign(format!("pavilion-access-v1\n{payload}").as_bytes()).to_bytes()) };
            let list = crate::access::accept(&payload, &json!([{ "key": owner.id, "sig": sig }]), None, &state_of(&owner), &Kept::None).unwrap();
            // The same list with the owner's choice that every Steward it lets in runs on their plan (`plan: "everyone"`).
            let mut pe = p.clone();
            pe["uses"]["steward"]["plan"] = json!("everyone");
            let payload_e = crate::signing::b64(pe.to_string().as_bytes());
            let sig_e = { use ed25519_dalek::Signer; crate::signing::b64(&owner.sk.sign(format!("pavilion-access-v1\n{payload_e}").as_bytes()).to_bytes()) };
            let shared = crate::access::accept(&payload_e, &json!([{ "key": owner.id, "sig": sig_e }]), None, &state_of(&owner), &Kept::None).unwrap();
            assert!(shared.plan_everyone && !list.plan_everyone, "a list signed with the retired word still reads");
            // The owner's slot, from before anyone was named on one (the confirming owner's).
            let mut slot = crate::accounts::tests::plan("claude-code", "personal");
            let page = "[On screen: #/tasks · tsk_abc]";
            // Ana's own accounts-app key on this machine, and the keys the pavilion names for the turn's person.
            let ana_app = "AnaAccountsAppKey00000a";
            let (named_owner, named_ana, named_lie, named_alone) = (json!([owner.id]), json!([ana.id, ana_app]), json!([ana.id, owner.id]), json!([ana_app]));
            // (who signs, the list says `everyone`, the Gate lends a key, the slot is limited, Ana's own slot here, the keys named, what must happen)
            for (n, (signer, everyone, no_grant, limited, hers, named, want)) in [(&owner, false, true, false, false, &named_owner, "plan"), (&owner, false, true, true, false, &named_owner, "limited"),
                (&owner, false, false, true, false, &named_owner, "fallback"), (&ana, false, false, false, false, &named_owner, "gate"), (&ana, false, true, false, false, &named_owner, "no model"),
                // The retired `everyone`: Ana's Steward never gets the owner's plan, with or without a lent key.
                (&ana, true, true, false, false, &named_ana, "no model"), (&ana, true, false, false, false, &named_ana, "gate"),
                // Even when the pavilion names the owner's key as hers: the owner's keys are never hers here.
                (&ana, true, true, false, false, &named_lie, "no model"),
                // Ana signed her own plan in here: her turn runs on it, on either list.
                (&ana, false, true, false, true, &named_ana, "hers"), (&ana, true, false, false, true, &named_ana, "hers"),
                // The pavilion's word that the app key is hers counts only when it names her signing key too.
                (&ana, false, true, false, true, &named_alone, "no model"),
                // Her own plan limited: the lent key carries it, or it waits in words; never the owner's.
                (&ana, false, false, true, true, &named_ana, "fallback"), (&ana, false, true, true, true, &named_ana, "limited")].into_iter().enumerate() {
                let theirs = if hers { let s = crate::accounts::tests::plan("claude-code", "ana"); crate::accounts::tests::give(&s, &[ana_app]); Some(s) } else { None };
                if limited { crate::accounts::limited(theirs.as_ref().unwrap_or(&slot), Some(now + 3_600_000)); }
                let ord = order(signer, "mch_one", "steward", &[("prompt", "make a schedule".to_string())], now, &format!("nonce-nonce-nonce-p{n}"));
                let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, no_grant, person: Some((role.clone(), json!({ "order": ord, "context": "", "page": page, "keys": named }))), ..Default::default() }));
                let port = standin(st.clone()).await;
                let fake = Arc::new(Fake::default());
                let mut m = Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[13u8; 32])).unwrap();
                m.plan_slots = Box::new(crate::accounts::own_usable);
                let m = Arc::new(m);
                let (l, o) = (if everyone { shared.clone() } else { list.clone() }, state_of(&owner));
                *m.access.lock().unwrap() = Box::new(move || Now { held: Held::List(l.clone()), keys: Kept::None, st: o.clone(), here: None });
                assert!(m.tick().await.unwrap());
                for _ in 0..50 { if !st.lock().unwrap().done.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
                let done = st.lock().unwrap().done.clone();
                assert_eq!(done.len(), 1, "{want}: {:?}", st.lock().unwrap().seen);
                let report = st.lock().unwrap().reports.last().unwrap().clone();
                assert_eq!(report["roles"][&role]["model"], "plan", "a personal list and a Claude slot here: {report}");
                let envs = fake.envs.lock().unwrap().clone();
                match want {
                    "hers" => {
                        assert_eq!(done[0]["account"], json!({ "harness": "claude-code", "label": "ana" }), "her own plan, never the owner's: {}", done[0]);
                        assert!(envs.len() == 1 && Some(&envs[0]["PLAN"]) == theirs.as_ref(), "in her subscription's own VM: {:?}", envs[0]);
                    }
                    "plan" => {
                        assert_eq!(done[0]["account"], json!({ "harness": "claude-code", "label": "personal" }), "{}", done[0]);
                        assert!(envs.len() == 1 && envs[0]["PLAN"] == slot, "in the subscription's own VM: {:?}", envs[0]);
                        let prompt = envs[0]["PROMPT"].clone();
                        assert!(prompt.starts_with("<pavilion-page signed=\"no\">") && prompt.contains(page) && prompt.ends_with("\nmake a schedule"), "{prompt}");
                        assert_eq!(crate::accounts::current()[0]["state"], "ready", "the slot went back when the turn ended");
                    }
                    "fallback" => {
                        // The plan is limited and a key is lent: the key carries it, said in the log, never credits.
                        assert!(done[0].get("account").is_none() && done[0]["exitCode"] == 0, "{}", done[0]);
                        assert!(envs[0]["ANTHROPIC_BASE_URL"].ends_with("/ANTHROPIC_API_KEY/api.anthropic.com"), "{:?}", envs[0]);
                        if !hers { crate::accounts::remove("claude-code", "personal").unwrap(); slot = crate::accounts::tests::plan("claude-code", "personal"); }
                    }
                    "limited" => {
                        let why = done[0]["refused"].as_str().unwrap();
                        assert!(why.contains("limited until") && why.contains("your Claude plan"), "{}", done[0]);
                        assert!(envs.is_empty(), "nothing ran, and nothing moved to pavilion credits");
                        // Signed in again: a fresh slot, ready (no limit carried over).
                        if !hers { crate::accounts::remove("claude-code", "personal").unwrap(); slot = crate::accounts::tests::plan("claude-code", "personal"); }
                    }
                    "gate" => {
                        assert!(done[0].get("account").is_none() && done[0]["exitCode"] == 0, "Ana's turn never takes the owner's plan: {}", done[0]);
                        assert!(envs[0]["ANTHROPIC_BASE_URL"].ends_with("/ANTHROPIC_API_KEY/api.anthropic.com"), "{:?}", envs[0]);
                    }
                    _ => {
                        let why = done[0]["refused"].as_str().unwrap();
                        assert!(why.contains("no model key") && why.contains("pavilion-node accounts add claude"), "{}", done[0]);
                        assert!(envs.is_empty());
                    }
                }
                assert_eq!(crate::accounts::current().as_array().unwrap().iter().filter(|s| s["state"] == "in-use").count(), 0, "every slot went back");
                if theirs.is_some() { crate::accounts::remove("claude-code", "ana").unwrap(); }
                st.lock().unwrap().wanted = false;
                m.tick().await.unwrap();
            }
        }));
    }

    /// Whose plan an owner's turn takes is read against the keys this machine holds for its owner (review of 4 Dec 2026,
    /// L3): a work item that names another person's key among "the asker's keys" never hands the owner's turn that
    /// person's slot. The key lent to the machine carries it instead, and the slot stays free.
    #[test]
    fn the_gates_keys_never_make_a_slot_the_owners() {
        use crate::access::{Held, Now};
        use crate::orders::{tests::{member, order, st as state_of}, Kept};
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::accounts::tests::with_home(|| tokio::runtime::Runtime::new().unwrap().block_on(async {
            socket_down();
            let role = "steward:prs_Ab-_0123456789abcdefgh".to_string();
            let (owner, ana) = (member(1), member(2));
            let p = json!({ "v": 1, "t": "machine-access", "pavilion": "acme", "machine": "mch_one", "version": 1, "issuedAt": 1, "kind": "personal",
                "owners": [{ "id": owner.id, "alg": "Ed25519", "pub": owner.public, "name": "Olga" }],
                "uses": { "steward": { "who": "me" }, "agent": { "who": "me" }, "orchestrators": false }, "paused": false });
            let payload = crate::signing::b64(p.to_string().as_bytes());
            let sig = { use ed25519_dalek::Signer; crate::signing::b64(&owner.sk.sign(format!("pavilion-access-v1\n{payload}").as_bytes()).to_bytes()) };
            let list = crate::access::accept(&payload, &json!([{ "key": owner.id, "sig": sig }]), None, &state_of(&owner), &Kept::None).unwrap();
            // Ana's own slot on the owner's machine (she added it here).
            let slot = crate::accounts::tests::plan("claude-code", "ana");
            crate::accounts::tests::give(&slot, &[ana.id.as_str()]);
            let ord = order(&owner, "mch_one", "steward", &[("prompt", "make a schedule".to_string())], crate::orders::now_ms(), "nonce-nonce-nonce-l3");
            let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, person: Some((role.clone(), json!({ "order": ord, "context": "", "keys": [owner.id, ana.id] }))), ..Default::default() }));
            let port = standin(st.clone()).await;
            let fake = Arc::new(Fake::default());
            let mut m = Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[13u8; 32])).unwrap();
            m.plan_slots = Box::new(crate::accounts::own_usable);
            let m = Arc::new(m);
            let (l, o) = (list.clone(), state_of(&owner));
            *m.access.lock().unwrap() = Box::new(move || Now { held: Held::List(l.clone()), keys: Kept::None, st: o.clone(), here: None });
            assert!(m.tick().await.unwrap());
            for _ in 0..50 { if !st.lock().unwrap().done.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
            let done = st.lock().unwrap().done.clone();
            assert_eq!(done.len(), 1, "{:?}", st.lock().unwrap().seen);
            assert!(done[0].get("account").is_none() && done[0]["exitCode"] == 0, "Ana's plan never carries the owner's turn: {}", done[0]);
            let envs = fake.envs.lock().unwrap().clone();
            assert!(envs[0]["ANTHROPIC_BASE_URL"].ends_with("/ANTHROPIC_API_KEY/api.anthropic.com"), "{:?}", envs[0]);
            assert_eq!(crate::accounts::current()[0]["state"], "ready", "the slot was never taken");
            st.lock().unwrap().wanted = false;
            m.tick().await.unwrap();
        }));
    }

    /// Paused at the machine by the person there (access.rs `HerePause`): a turn already running finishes, its role
    /// takes nothing new, and then the role is reported `refused` (the Gate ends the lease at once, so the person's
    /// Steward shows the machine as not ready) and its sandbox stops. Resumed: it starts again.
    #[tokio::test]
    async fn paused_here_lets_the_running_turn_finish_then_refuses() {
        use crate::access::{Held, HerePause, Now};
        use crate::orders::{tests::{member, st as state_of}, Kept};
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        socket_down();
        let role = "steward:prs_Ab-_0123456789abcdefgh".to_string();
        let owner = member(1);
        // No work to hand out: the test sets the sandbox busy itself, as a running turn would.
        let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, handed: true, person: Some((role.clone(), json!({}))), ..Default::default() }));
        let port = standin(st.clone()).await;
        let fake = Arc::new(Fake::default());
        let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[13u8; 32])).unwrap());
        let set = |paused: bool| { let o = state_of(&owner); Box::new(move || Now { held: Held::None, keys: Kept::None, st: o.clone(), here: paused.then(|| HerePause { since_ms: 1, why: String::new() }) }) as AccessFn };
        *m.access.lock().unwrap() = set(false);
        m.tick().await.unwrap();
        for _ in 0..50 { if !st.lock().unwrap().nexts.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        for _ in 0..50 { if !m.boxes.lock().await[&role].busy { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        assert_eq!(m.boxes.lock().await.len(), 1);

        // A turn is running; the person at the machine pauses it.
        m.boxes.lock().await.get_mut(&role).unwrap().busy = true;
        *m.access.lock().unwrap() = set(true);
        let nexts = st.lock().unwrap().nexts.len();
        m.tick().await.unwrap();
        assert!(!fake.log.lock().unwrap().iter().any(|l| l.starts_with("remove")), "the running turn's sandbox stays: {:?}", fake.log.lock().unwrap());
        let last = st.lock().unwrap().reports.last().unwrap().clone();
        assert_eq!((last["roles"][&role]["ready"].as_bool(), last["roles"][&role].get("refused")), (Some(true), None), "its lease holds until the turn is done: {last}");

        // The turn ends: nothing new is taken, the role is refused in words, and its sandbox stops.
        m.boxes.lock().await.get_mut(&role).unwrap().busy = false;
        m.tick().await.unwrap();
        m.tick().await.unwrap();
        assert_eq!(st.lock().unwrap().nexts.len(), nexts, "nothing taken from the queue while paused");
        assert!(m.boxes.lock().await.is_empty() && fake.log.lock().unwrap().last().unwrap().starts_with("remove pav-role-steward-"));
        let last = st.lock().unwrap().reports.last().unwrap().clone();
        assert_eq!((last["roles"][&role]["ready"].as_bool(), last["roles"][&role]["refused"].as_bool()), (Some(false), Some(true)), "{last}");
        assert!(last["roles"][&role]["note"].as_str().unwrap().contains(crate::access::HERE_WORDS), "{last}");

        // Resumed: the role is back.
        *m.access.lock().unwrap() = set(false);
        m.tick().await.unwrap();
        assert_eq!(m.boxes.lock().await.len(), 1);

        // Not a pause but a list that can't be read: a running turn is stopped at once, as before.
        m.boxes.lock().await.get_mut(&role).unwrap().busy = true;
        let o = state_of(&owner);
        *m.access.lock().unwrap() = Box::new(move || Now { held: Held::Damaged("access.json isn't JSON".into()), keys: Kept::None, st: o.clone(), here: None });
        m.tick().await.unwrap();
        assert!(m.boxes.lock().await.is_empty(), "only a pause lets the running turn finish");
        st.lock().unwrap().wanted = false;
        m.tick().await.unwrap();
    }

    /// A project's orchestrator hosted here, against a Gate that knows the word and against an older one: the node
    /// runs whichever spelling it was given, and says it back the same way on `/next`, `/done`, its role report and
    /// its tools route. Neither work kind (`orchestrator`, `lead`) is refused.
    #[tokio::test]
    async fn orchestrator_in_either_spelling() {
        let _hold = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        socket_down(); // these renew over HTTP
        for (old, word) in [(false, "orchestrator"), (true, "lead")] {
            let st = Arc::new(std::sync::Mutex::new(Script { wanted: true, orchestrator: Some("site".into()), old, ..Default::default() }));
            let port = standin(st.clone()).await;
            let fake = Arc::new(Fake::default());
            let m = Arc::new(Manager::new(fake.clone(), &format!("http://127.0.0.1:{port}"), "pv", ed25519_dalek::SigningKey::from_bytes(&[5u8; 32])).unwrap());
            let role = format!("{word}:site");

            assert!(m.tick().await.unwrap());
            assert_eq!(fake.log.lock().unwrap()[0], format!("start pav-role-{word}-site pavilion.job=role-{word}-site"));
            for _ in 0..50 { if !st.lock().unwrap().done.is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
            let (done, nexts, reports) = { let s = st.lock().unwrap(); (s.done.clone(), s.nexts.clone(), s.reports.clone()) };
            assert_eq!(done.len(), 1, "{word}: {:?}", st.lock().unwrap().seen);
            assert_eq!((done[0]["role"].as_str(), done[0]["epoch"].as_u64(), done[0]["id"].as_str()), (Some(role.as_str()), Some(1), Some("turn_1")), "{word}");
            assert!(!nexts.is_empty() && nexts.iter().all(|n| n["role"] == role.as_str()), "{word}: {nexts:?}");
            assert!(reports.iter().all(|r| r["speaks"] == json!(SPEAKS)), "{word}");
            let last = reports.last().unwrap()["roles"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
            assert_eq!(last, vec![role.clone()], "{word}: the role report keeps the Gate's spelling");

            let url = m.boxes.lock().await[&role].url.clone();
            assert_eq!(crate::tls::client().post(format!("{url}/mcp")).body("{}").send().await.unwrap().status(), 200);
            let route = format!("/p/pv/node/mcp/{word}/site?epoch=1 signed=true");
            assert!(st.lock().unwrap().seen.iter().any(|s| *s == route), "{word}: {:?}", st.lock().unwrap().seen);

            st.lock().unwrap().wanted = false;
            assert!(!m.tick().await.unwrap());
            assert!(m.boxes.lock().await.is_empty());
        }
    }
}
