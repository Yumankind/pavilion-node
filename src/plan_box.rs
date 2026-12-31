//! Subscriptions on this computer (docs/SUBSCRIPTIONS.md): a person's own Claude, ChatGPT or Grok plan, signed in inside a
//! VM of its own by the provider's own tool. The node never reads, keeps or sends that login.
//!
//! Two VMs do a turn. The **login VM** (`pav-plan-<slot>`) runs the provider's tool, unmodified, with no shell, file or web
//! tool of its own; its login is in the volume of the same name, and it reaches that provider's hosts through a tunnel this
//! node passes on without opening. The **work VM** is the job's own, with the repository and no login. The agent's commands
//! and file changes are tools served here (MCP) and carried out in the work VM, so an agent that was tricked has nothing
//! to read the login with.
use crate::accounts::SlotDoor;
use crate::sandbox::{self, Runtime};
use crate::task_door::TaskDoor;
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{body::{Frame, Incoming}, Method, Request, Response, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

/// The login VM's memory: the provider's tool alone.
pub const LOGIN_MIB: u64 = 1536;
/// What a job on this slot needs beside its own sandbox: a login VM for a plan, nothing for an API key.
pub fn memory_mib(slot: Option<&str>) -> u64 { if slot.is_some_and(|s| !crate::accounts::slot_is_key(s)) { LOGIN_MIB } else { 0 } }
const VOLUME: &str = "/plan";
/// How long a turn waits for the one before it to be gone, or for a sign-in to end.
const BUSY_WAIT_S: u64 = if cfg!(test) { 3 } else { 45 };
/// One line of a tool's JSON output, at most.
const LINE_MAX: usize = 16 << 20;
/// What a work tool gives back at most, and the largest file one reads, writes or edits.
const SHOWN: usize = 30_000;
const FILE_MAX: usize = 4 << 20;

/// The hosts a login VM reaches, on port 443 only: the provider's model and its sign-in. No connectors, files or telemetry.
pub fn hosts(harness: &str) -> &'static [&'static str] {
    match harness {
        "claude-code" => &["api.anthropic.com", "platform.claude.com"],
        "codex" => &["chatgpt.com", "auth.openai.com"],
        "grok" => &["cli-chat-proxy.grok.com", "auth.x.ai"],
        _ => &[],
    }
}
/// `host:443` of one of them, as a CONNECT names it.
pub fn tunnel_target(harness: &str, authority: &str) -> Option<&'static str> {
    let (h, p) = authority.rsplit_once(':')?;
    if p != "443" { return None; }
    hosts(harness).iter().copied().find(|x| x.eq_ignore_ascii_case(h))
}

/* ---------------------------------------------------------------- a job's one turn */

/// Where the work tools act: a sandbox by its name (and the user its work runs as), or a job's macOS VM.
#[derive(Clone, Debug, PartialEq)]
pub enum Place { Box { name: String, user: Option<&'static str> }, #[cfg(unix)] Mac(String) }
/// The turn a job may ask for, once, from its work VM (`POST /plan/turn`, broker.rs): all of it the node's, from the job's
/// checked envelope. The work VM adds only what the agent is told about its folder.
#[derive(Clone, Debug)]
pub struct Ask { pub harness: &'static str, pub model: Option<String>, pub prompt: String, pub timeout_s: u64, pub place: Option<Place> }
static ASKS: Mutex<Option<HashMap<String, Ask>>> = Mutex::new(None);
static ENDS: Mutex<Option<HashMap<String, Arc<tokio::sync::Notify>>>> = Mutex::new(None);
fn with<T, R>(m: &Mutex<Option<HashMap<String, T>>>, f: impl FnOnce(&mut HashMap<String, T>) -> R) -> R { f(m.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new)) }

pub fn expect(job: &str, a: Ask) { with(&ASKS, |m| m.insert(job.into(), a)); }
/// The job's sandbox is up: its work tools act here.
pub fn place(job: &str, p: Place) { with(&ASKS, |m| if let Some(a) = m.get_mut(job) { a.place = Some(p); }); }
pub fn forget(job: &str) { with(&ASKS, |m| m.remove(job)); }
/// Ends a job's turn now; its script goes on (it commits and pushes what is there).
/// One that hasn't started never does.
pub fn end(job: &str) { forget(job); if let Some(n) = with(&ENDS, |m| m.get(job).cloned()) { n.notify_one(); } }

#[cfg(test)]
pub fn watch(job: &str) -> Arc<tokio::sync::Notify> { let n = Arc::new(tokio::sync::Notify::new()); with(&ENDS, |m| m.insert(job.into(), n.clone())); n }

/// The job's turn, asked for by its work VM: what it printed and its exit code. Once per job.
pub async fn job_turn(job: &str, door: &SlotDoor, system: String, task: Option<TaskDoor>) -> Result<(i32, String)> {
    let a = with(&ASKS, |m| match m.get(job) { Some(a) if a.place.is_some() => m.remove(job), _ => None }).ok_or_else(|| anyhow!("this job has no turn to start, or it had it already"))?;
    if a.harness != door.harness { bail!("this job's subscription is for {}, not {}", door.harness, a.harness); }
    let tools = Tools::Work(a.place.clone().expect("checked"), task, Trail::default());
    turn(Turn { job, door, model: a.model.as_deref(), system: &system, prompt: &a.prompt, timeout_s: a.timeout_s, tools }).await
}

/// What a turn said and did, for the turn that carries on when a limit ends this one (docs/WORK-ROUTING.md §9): each turn
/// starts fresh, so the next one would know only the branch. The agent's own words, its commands with the end of what they
/// printed, and the files it wrote; never its thinking, what a file held, or anything of the login. Kept in memory for the
/// turn, sent only with its limit (`report_limit`), capped here and again by the Gate, which leaves out what looks like a key.
#[derive(Clone, Default)]
pub struct Trail(Arc<Mutex<Steps>>);
#[derive(Default)]
struct Steps { kept: std::collections::VecDeque<Value>, left_out: u64 }
const STEPS_MAX: usize = 60;
fn head(s: &str, max: usize) -> String { let s = s.trim(); if s.chars().count() <= max { s.into() } else { s.chars().take(max).chain(['…']).collect() } }
fn tail(s: &str, max: usize) -> String { let s = s.trim(); let n = s.chars().count(); if n <= max { s.into() } else { std::iter::once('…').chain(s.chars().skip(n - max)).collect() } }
impl Trail {
    fn add(&self, v: Value) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        s.kept.push_back(v);
        if s.kept.len() > STEPS_MAX { s.kept.pop_front(); s.left_out += 1; }
    }
    fn said(&self, text: &str) { if !text.trim().is_empty() { self.add(json!({ "k": "said", "text": head(text, 1500) })); } }
    /// A work tool and how it went. Reading a file is no step: the next turn reads what it needs.
    fn did(&self, name: &str, a: &Value, r: &Value) {
        let s = |k: &str| a[k].as_str().unwrap_or("");
        let text = match name { "bash" => head(s("command"), 300), "write" | "edit" => format!("{name} {}", head(s("path"), 280)), _ => return };
        let bad = r["isError"] == true;
        let out = if name == "bash" || bad { tail(r["content"][0]["text"].as_str().unwrap_or(""), 400) } else { String::new() };
        self.add(json!({ "k": "did", "text": text, "out": out, "bad": bad }));
    }
    fn put(&self, l: &mut Value) {
        let s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !s.kept.is_empty() { l["trail"] = json!(s.kept); l["trail_left_out"] = json!(s.left_out); }
    }
}

/// What the agent in the login VM may use: a job's work VM and its own task (task_door.rs), or a hosted Steward's pavilion tools.
#[derive(Clone)]
pub enum Tools { Work(Place, Option<TaskDoor>, Trail), Role(Arc<crate::broker::Broker>) }
impl Tools { fn server(&self) -> &'static str { match self { Tools::Work(..) => "work", Tools::Role(_) => "pavilion" } } }

pub struct Turn<'a> { pub job: &'a str, pub door: &'a SlotDoor, pub model: Option<&'a str>, pub system: &'a str, pub prompt: &'a str, pub timeout_s: u64, pub tools: Tools }

/* ---------------------------------------------------------------- the login VM */

type Body = BoxBody<Bytes, std::io::Error>;
type Tunnel = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
fn say(status: StatusCode, s: &str) -> Response<Body> { Response::builder().status(status).header("content-type", "text/plain; charset=utf-8").body(Full::new(Bytes::from(format!("{s}\n"))).map_err(|e| match e {}).boxed()).unwrap() }
fn answer(v: Value) -> Response<Body> { Response::builder().header("content-type", "application/json").body(Full::new(Bytes::from(v.to_string())).map_err(|e| match e {}).boxed()).unwrap() }

/// What the login VM can reach on this computer: the tunnel to its provider and, in a turn, the turn's tools.
struct Door { harness: String, subnet: (u32, u32), key: String, tools: Option<Tools> }
impl Door {
    async fn serve(self: Arc<Self>) -> Result<(u16, sandbox::AbortOnDrop)> {
        let (listener, port) = crate::broker::listen().await?;
        Ok((port, sandbox::AbortOnDrop(tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, peer)) = listener.accept().await else { tokio::time::sleep(Duration::from_millis(100)).await; continue };
                while conns.try_join_next().is_some() {}
                if !crate::broker::peer_allowed(peer.ip(), self.subnet) || conns.len() >= crate::broker::MAX_CONNS { continue; }
                let me = self.clone();
                conns.spawn(async move {
                    let slot: Arc<Mutex<Option<Tunnel>>> = Default::default();
                    let s2 = slot.clone();
                    let svc = hyper::service::service_fn(move |req| { let (me, s) = (me.clone(), s2.clone()); async move { Ok::<_, std::convert::Infallible>(me.handle(req, &s).await) } });
                    let _ = crate::broker::http1(crate::broker::HEADER_TIMEOUT).serve_connection(hyper_util::rt::TokioIo::new(stream), svc).with_upgrades().await;
                    let t = slot.lock().unwrap().take();
                    if let Some(t) = t { t.await; }
                });
            }
        }))))
    }
    async fn handle(&self, mut req: Request<Incoming>, slot: &Mutex<Option<Tunnel>>) -> Response<Body> {
        if crate::broker::from_a_browser(req.headers(), req.method() == Method::CONNECT) { return say(StatusCode::FORBIDDEN, "Blocked by the node: not for a web browser."); }
        if req.method() == Method::CONNECT {
            let Some(host) = req.uri().authority().and_then(|a| tunnel_target(&self.harness, a.as_str())) else { return say(StatusCode::FORBIDDEN, "Blocked by the node: this VM reaches its own provider only.") };
            let mut up = match tokio::time::timeout(Duration::from_secs(30), dial(host)).await { Ok(Ok(s)) => s, _ => return say(StatusCode::BAD_GATEWAY, "The provider didn't answer.") };
            let upgrade = hyper::upgrade::on(&mut req);
            *slot.lock().unwrap() = Some(Box::pin(async move { if let Ok(io) = upgrade.await { let _ = tokio::io::copy_bidirectional(&mut hyper_util::rt::TokioIo::new(io), &mut up).await; } }));
            return Response::new(Full::new(Bytes::new()).map_err(|e| match e {}).boxed());
        }
        let Some(tools) = self.tools.as_ref().filter(|_| req.uri().path() == "/mcp") else { return say(StatusCode::NOT_FOUND, "Blocked by the node: nothing here.") };
        let keyed = req.headers().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).is_some_and(|k| same(k, &self.key));
        if !keyed { return say(StatusCode::UNAUTHORIZED, "Blocked by the node: not this turn's key."); }
        if req.method() != Method::POST { return say(StatusCode::METHOD_NOT_ALLOWED, "POST JSON-RPC here."); }
        let (place, task, trail) = match tools { Tools::Role(b) => return b.role_mcp(req).await, Tools::Work(p, t, l) => (p.clone(), t.clone(), l.clone()) };
        let Ok(b) = Limited::new(req.into_body(), 2 * FILE_MAX).collect().await else { return say(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: too large.") };
        let Ok(m) = serde_json::from_slice::<Value>(&b.to_bytes()) else { return say(StatusCode::BAD_REQUEST, "Not JSON.") };
        let id = m["id"].clone();
        if id.is_null() { return Response::builder().status(StatusCode::ACCEPTED).body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed()).unwrap(); }
        let ok = |r: Value| answer(json!({ "jsonrpc": "2.0", "id": id, "result": r }));
        match m["method"].as_str().unwrap_or("") {
            "initialize" => ok(json!({ "protocolVersion": m["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"), "capabilities": { "tools": {} }, "serverInfo": { "name": "work", "version": env!("CARGO_PKG_VERSION") } })),
            "ping" => ok(json!({})),
            "tools/list" => { let mut all = work_tools(); if let (Some(t), Value::Array(a)) = (&task, &mut all) { a.extend(t.list().await); } ok(json!({ "tools": all })) }
            "tools/call" => {
                // A command may run for an hour: the answer starts now and a comment every 15 s keeps it open.
                let (name, args) = (m["params"]["name"].as_str().unwrap_or("").to_string(), m["params"]["arguments"].clone());
                let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(2);
                let work = sandbox::AbortOnDrop(tokio::spawn(async move {
                    let mut w = std::pin::pin!(tool(&place, task.as_ref(), &name, &args));
                    let v = loop { match tokio::time::timeout(Duration::from_secs(15), &mut w).await { Ok(v) => break v, Err(_) => if tx.send(Bytes::from_static(b": working\n\n")).await.is_err() { return } } };
                    trail.did(&name, &args, &v);
                    let _ = tx.send(Bytes::from(format!("event: message\ndata: {}\n\n", json!({ "jsonrpc": "2.0", "id": id, "result": v })))).await;
                }));
                Response::builder().header("content-type", "text/event-stream").header("cache-control", "no-store").body(BodyExt::boxed(StreamBody::new(Said { rx, _work: work }))).unwrap()
            }
            _ => answer(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "not here" } })),
        }
    }
}
/// A work tool's answer as it comes; the tool stops when nobody reads it any more.
struct Said { rx: tokio::sync::mpsc::Receiver<Bytes>, _work: sandbox::AbortOnDrop }
impl futures_util::Stream for Said {
    type Item = std::io::Result<Frame<Bytes>>;
    fn poll_next(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> { self.rx.poll_recv(cx).map(|b| b.map(|b| Ok(Frame::data(b)))) }
}
#[cfg(not(test))]
async fn dial(host: &str) -> std::io::Result<tokio::net::TcpStream> { crate::proxy::tcp(&crate::proxy::conf(), true, host, 443).await }
/// In tests every provider is a stand-in on this computer.
#[cfg(test)]
async fn dial(_: &str) -> std::io::Result<tokio::net::TcpStream> { tokio::net::TcpStream::connect(std::env::var("PAV_TEST_UP").unwrap_or_default()).await }
fn same(a: &str, b: &str) -> bool { a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0 }

/// One turn, sign-in or removal at a time for a subscription, across the running node and a command typed beside it: a lock
/// on a file, which the system lets go of when its holder ends, however it ends.
struct Held { slot: String, _file: std::fs::File }
/// The locks this process holds: what another process holds isn't ours to sweep.
static MINE: Mutex<Option<HashMap<String, ()>>> = Mutex::new(None);
impl Drop for Held { fn drop(&mut self) { with(&MINE, |m| m.remove(&self.slot)); } }
async fn hold(slot: &str, wait: Duration) -> Result<Held> {
    let until = std::time::Instant::now() + wait;
    let file = crate::accounts::plan_lock(slot)?;
    loop {
        if let Some(f) = crate::state::file_lock_within(&file, Duration::ZERO) { with(&MINE, |m| m.insert(slot.into(), ())); return Ok(Held { slot: slot.into(), _file: f }); }
        if std::time::Instant::now() > until { bail!("this subscription is busy on this computer: a turn or a sign-in is using it"); }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// Whether another process on this computer uses the subscription now (a sign-in beside the running node, or the reverse).
pub fn held_elsewhere(slot: &str) -> bool {
    if with(&MINE, |m| m.contains_key(slot)) { return false; }
    crate::accounts::plan_lock(slot).is_ok_and(|f| f.exists() && crate::state::file_lock_within(&f, Duration::from_millis(30)).is_none())
}
/// The same for a sandbox's or a network's name (sandbox.rs `sweep`).
pub fn named_elsewhere(name: &str) -> bool { name.strip_prefix("pav-plan-").is_some_and(|s| held_elsewhere(&format!("slt_{s}"))) }

/// The VM itself, gone once dropped. Its lock is let go only then, so the next turn never meets this one's removal.
struct Vm { name: String, held: Option<Held> }
impl Vm {
    fn go(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let (held, name) = (self.held.take()?, self.name.clone());
        Some(tokio::runtime::Handle::try_current().ok()?.spawn(async move {
            sandbox::remove_named(&name).await;
            // Removed by the person meanwhile, or a sign-in that wasn't finished: the login goes too.
            if crate::accounts::to_erase(&held.slot) { match wipe(&held.slot).await { Ok(()) => crate::accounts::unmark(&held.slot), Err(e) => eprintln!("accounts: a removed login is still on this computer: {e}") } }
        }))
    }
}
impl Drop for Vm { fn drop(&mut self) { self.go(); } }
fn box_name(slot: &str) -> String { format!("pav-plan-{}", slot.trim_start_matches("slt_")) }

/// The subscription's VM, up until dropped. Its name is the slot's, so there is only ever one.
pub struct LoginBox { vm: Vm, pub base: String, key: String, door: Option<sandbox::AbortOnDrop>, #[cfg(windows)] _relay: sandbox::wsl::Relay }
impl LoginBox {
    pub async fn close(mut self) { self.door.take(); if let Some(t) = self.vm.go() { let _ = t.await; } }
    pub async fn start(slot: &str, harness: &str, tools: Option<Tools>, for_s: u64) -> Result<LoginBox> {
        if !crate::accounts::slot_id_ok(slot) || hosts(harness).is_empty() { bail!("not a subscription of this computer"); }
        let rt = sandbox::detect()?;
        let image = crate::agent::plan_image(harness).await.ok_or_else(|| anyhow!("this computer's agent image doesn't have {}'s tool: run pavilion-node agent-image", crate::slot_auth::vendor_name(harness)))?;
        let name = box_name(slot);
        let mut vm = Vm { name: name.clone(), held: Some(hold(slot, Duration::from_secs(BUSY_WAIT_S)).await?) };
        // Nobody holds it, so what is there was left by a node that was stopped in the middle.
        if sandbox::cli_run(&rt, &["network", "inspect", &name].map(String::from)).await.is_ok() { sandbox::remove_named(&name).await; }
        #[cfg(windows)]
        let net = sandbox::wsl::ensure_ready().await?;
        // The labels every sandbox of this node has, so one left by a crash goes when the node starts (sandbox.rs `sweep`).
        let label = format!("pavilion.job={}", name.trim_start_matches("pav-"));
        sandbox::make_volume(&rt, &name).await?;
        let (gw, sub) = sandbox::make_network(&rt, &name, &label).await?;
        let up = async {
            #[cfg(windows)]
            let (job_sub, sub) = (sub, net.subnet);
            let key: String = (0..32).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
            let (port, door) = Arc::new(Door { harness: harness.into(), subnet: sub, key: key.clone(), tools }).serve().await?;
            #[cfg(windows)]
            let _relay = sandbox::wsl::relay(&net, port, job_sub).await?;
            let spec = sandbox::JobSpec { job: String::new(), project: String::new(), image: image.clone(), cmd: String::new(), cpus: 2, memory_mib: LOGIN_MIB, timeout_s: 0, grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
            let mut a: Vec<String> = vec!["run".into(), "-d".into()];
            if rt == Runtime::Apple { a.extend(["--progress".into(), "none".into()]); }
            a.extend(sandbox::sandbox_flags(&rt, &name, &spec));
            // Podman gives the volume to the image's user itself (`U`); Apple's starts as root's, and is handed over below.
            a.extend(["--label".into(), label.clone(), "--label".into(), sandbox::node_label(), "--volume".into(), format!("{name}:{VOLUME}{}", if rt == Runtime::Apple { "" } else { ":U" })]);
            if rt != Runtime::Apple { a.extend(["--pull".into(), "never".into()]); }
            a.extend([image.clone(), "sleep".into(), for_s.to_string()]);
            sandbox::cli_run(&rt, &a).await?;
            if rt == Runtime::Apple { sandbox::cli_run(&rt, &["exec", "--user", "0:0", &name, "sh", "-c", "chown agent:agent /plan && chmod 700 /plan"].map(String::from)).await?; }
            #[cfg(windows)]
            return Ok((format!("http://{gw}:{port}"), key, door, _relay));
            #[cfg(not(windows))]
            Ok::<_, anyhow::Error>((format!("http://{gw}:{port}"), key, door))
        }.await;
        match up {
            #[cfg(windows)]
            Ok((base, key, door, _relay)) => Ok(LoginBox { vm, base, key, door: Some(door), _relay }),
            #[cfg(not(windows))]
            Ok((base, key, door)) => Ok(LoginBox { vm, base, key, door: Some(door) }),
            Err(e) => { if let Some(t) = vm.go() { let _ = t.await; } Err(e) }
        }
    }
    /// What the provider's tool gets: its own folder in the volume, and the tunnel. Nothing here is a secret.
    fn env(&self) -> Vec<(String, String)> {
        let gw = self.base.trim_start_matches("http://").split(':').next().unwrap_or("").to_string();
        [("HTTPS_PROXY", self.base.clone()), ("https_proxy", self.base.clone()), ("NO_PROXY", gw.clone()), ("no_proxy", gw), ("CLAUDE_CONFIG_DIR", format!("{VOLUME}/claude")), ("CODEX_HOME", format!("{VOLUME}/codex")), ("GROK_HOME", format!("{VOLUME}/grok")),
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1".into()), ("DISABLE_AUTOUPDATER", "1".into()), ("ENABLE_TOOL_SEARCH", "false".into()), ("MCP_TOOL_TIMEOUT", "3700000".into()), ("MAX_MCP_OUTPUT_TOKENS", "50000".into()),
            // `@/a/file` in a prompt makes Claude Code itself read that file, with no tool: `@/plan/…` would hand the login to the model.
            ("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1".into()), ("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1".into())]
            .into_iter().map(|(k, v)| (k.to_string(), v)).filter(|(k, _)| !(unguarded() && (k.ends_with("_MENTIONS") || k.ends_with("_ATTACHMENTS"))))
            // In tests, the stand-in provider's certificate.
            .chain(["NODE_EXTRA_CA_CERTS", "CODEX_CA_CERTIFICATE"].into_iter().filter(|_| cfg!(test)).map(|k| (k.into(), format!("{VOLUME}/ca.pem")))).collect()
    }
    /// The provider's own sign-in, to run on a terminal: the program and its arguments. The node's words only.
    pub fn sign_in(&self, harness: &str) -> Result<(String, Vec<String>)> {
        let mut a: Vec<String> = vec!["exec".into(), "-i".into(), "-t".into()];
        for (k, v) in self.env() { a.extend(["-e".into(), format!("{k}={v}")]); }
        a.extend([self.vm.name.clone(), "sh".into(), "-c".into(), sign_in_script(harness).into()]);
        #[cfg(windows)]
        return Ok(sandbox::wsl::podman_on_a_terminal(a));
        #[cfg(not(windows))]
        Ok((sandbox::detect()?.cli().into(), a))
    }
    /// Whether the tool in the VM says it is signed in.
    pub async fn signed_in(&self, harness: &str) -> bool { sandbox::exec_in(&self.vm.name, &self.env(), signed_in_script(harness), 60).await.0 == 0 }
    /// Which account that is, in the tool's own words; accounts.rs keeps only a keyed digest of it.
    pub async fn account(&self, harness: &str) -> Option<crate::accounts::Account> { account_in(harness, &sandbox::exec_in(&self.vm.name, &self.env(), account_script(harness)?, 20).await.1) }
    /// One of the plan's saved resets spent, asked for by the person at this computer (docs/SUBSCRIPTIONS.md S11). `key`: a UUID, one per attempt.
    pub async fn spend_reset(&self, key: &str) -> Option<&'static str> {
        if key.len() != 36 || !key.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') { return None; }
        reset_said(&sandbox::exec_in(&self.vm.name, &self.env(), &CODEX_RESET.replace("@KEY@", key), 40).await.1)
    }
    /// The plan's windows and saved resets now, by Codex itself.
    pub async fn codex_limits(&self) -> Option<(crate::plan_usage::Reading, Option<crate::plan_usage::Resets>)> { codex_reading(&sandbox::exec_in(&self.vm.name, &self.env(), CODEX_LIMITS, 20).await.1) }
}
/// Deletes a subscription's login with its volume. Nothing else of it is kept on this computer.
pub async fn erase(slot: &str) -> Result<()> {
    let _held = hold(slot, Duration::from_secs(10)).await?;
    wipe(slot).await
}
async fn wipe(slot: &str) -> Result<()> {
    let (rt, name) = (sandbox::detect()?, box_name(slot));
    if sandbox::cli_run(&rt, &["network", "inspect", &name].map(String::from)).await.is_ok() { sandbox::remove_named(&name).await; }
    sandbox::drop_volume(&rt, &name).await
}
/// The real test's proof that the switches above matter: without them, `@/plan/…` reads the login. Never outside tests.
fn unguarded() -> bool { cfg!(test) && std::env::var_os("PAV_TEST_OPEN").is_some() }

fn sign_in_script(harness: &str) -> &'static str {
    match harness {
        "claude-code" => "umask 077; mkdir -p \"$CLAUDE_CONFIG_DIR\" && cd /tmp && exec claude auth login --claudeai",
        "codex" => "umask 077; mkdir -p \"$CODEX_HOME\" && cd /tmp && exec codex login --device-auth -c 'cli_auth_credentials_store=\"file\"'",
        _ => "umask 077; mkdir -p \"$GROK_HOME\" && cd /tmp && exec grok login --device-auth",
    }
}
fn signed_in_script(harness: &str) -> &'static str {
    match harness {
        "claude-code" => "cd /tmp && claude auth status >/dev/null 2>&1",
        "codex" => "cd /tmp && codex login status -c 'cli_auth_credentials_store=\"file\"' >/dev/null 2>&1",
        _ => "[ -s \"$GROK_HOME/auth.json\" ]",
    }
}

fn account_script(harness: &str) -> Option<&'static str> {
    match harness {
        "claude-code" => Some("cd /tmp && claude auth status --json 2>/dev/null"),
        "codex" => Some(r#"cd /tmp; { printf '%s\n' '{"id":1,"method":"initialize","params":{"clientInfo":{"name":"pavilion-node","version":"1"}}}' '{"method":"initialized"}' '{"id":2,"method":"account/read","params":{}}'; sleep 5; } | timeout 8 codex app-server -c 'cli_auth_credentials_store="file"' 2>/dev/null | grep -m1 '"id":2'"#),
        _ => None,
    }
}
/// The account in what the tool said. One email can have a plan of its own and a place in a company's, with limits of
/// their own: Claude's organisation, or Codex's plan, tells them apart. Codex names no workspace, so somebody in two of the
/// same kind (two companies' `business`) looks the same in both: only a personal plan is sure to be the one account.
fn account_in(harness: &str, said: &str) -> Option<crate::accounts::Account> {
    let v: Value = serde_json::from_str(said.trim()).ok()?;
    let (email, part) = match harness {
        "claude-code" if v["loggedIn"] == true => (&v["email"], &v["orgId"]),
        "codex" if v["result"]["account"]["type"] == "chatgpt" => (&v["result"]["account"]["email"], &v["result"]["account"]["planType"]),
        _ => return None,
    };
    let email = email.as_str().map(str::trim).filter(|e| !e.is_empty())?;
    let part = part.as_str().unwrap_or("");
    let sure = if harness == "codex" { ["free", "go", "plus", "pro", "prolite"].contains(&part) } else { !part.is_empty() };
    Some(crate::accounts::Account { who: email.to_lowercase(), part: part.into(), sure })
}

/* ---------------------------------------------------------------- a turn */

const SETUP: &str = r#"set -u; umask 077; T=/tmp/turn; mkdir -p $T /tmp/empty && cd /tmp/empty || exit 70
printf %s "$PAVILION_PROMPT_B64" | base64 -d > $T/prompt && printf %s "$PAVILION_SYSTEM_B64" | base64 -d > $T/system.md || exit 70
S=$PAVILION_SERVER K=$PAVILION_MCP_KEY U=$PAVILION_MCP_URL M=${PAVILION_MODEL:-}
unset PAVILION_PROMPT_B64 PAVILION_SYSTEM_B64 PAVILION_MCP_KEY
set --
"#;
/// No built-in tool at all, our one MCP server, none of the settings a file could bring, nothing saved.
/// Nor may it read a file for a mention in the prompt: a rule beside the switches in `env`.
const CLAUDE: &str = r#"printf '{"mcpServers":{"%s":{"type":"http","url":"%s","headers":{"Authorization":"Bearer %s"}}}}' "$S" "$U" "$K" > $T/mcp.json
exec claude -p --tools "" --strict-mcp-config --mcp-config $T/mcp.json --allowedTools "mcp__$S" --permission-mode dontAsk --setting-sources "" --settings '{"permissions":{"deny":["Read(//**)"]}}' --disable-slash-commands \
  --no-session-persistence --output-format stream-json --verbose --append-system-prompt-file $T/system.md --model "${M:-opus}" < $T/prompt 2>$T/err
"#;
/// Codex has no single switch, so each feature that could run, read or fetch something is off, and its sandbox is read-only
/// for what is left (`apply_patch`). An option this Codex doesn't know stops it (`--strict-config`).
const CODEX: &str = r#"[ -n "$M" ] && set -- -m "$M"
for f in @OFF@; do set -- "$@" -c "features.$f=false"; done
export PAVILION_MCP_KEY=$K
{ cat $T/system.md; printf '\n'; cat $T/prompt; } > $T/full
exec codex exec --json --ephemeral --strict-config --ignore-user-config --ignore-rules --skip-git-repo-check -s read-only -c 'cli_auth_credentials_store="file"' -c 'web_search="disabled"' -c analytics.enabled=false \
  -c "mcp_servers.$S.url=\"$U\"" -c "mcp_servers.$S.bearer_token_env_var=\"PAVILION_MCP_KEY\"" -c "mcp_servers.$S.default_tools_approval_mode=\"approve\"" -c "mcp_servers.$S.tool_timeout_sec=3700" "$@" - < $T/full 2>$T/err
"#;
const CODEX_OFF: &str = "shell_tool unified_exec view_image apps plugins remote_plugin multi_agent browser_use browser_use_external in_app_browser computer_use image_generation hooks skill_search tool_suggest skill_mcp_dependency_install goals sleep_tool shell_snapshot workspace_dependencies";
/// What Codex itself says of the plan's windows, asked after the turn.
const CODEX_LIMITS: &str = r#"cd /tmp; { printf '%s\n' '{"id":1,"method":"initialize","params":{"clientInfo":{"name":"pavilion-node","version":"1"}}}' '{"method":"initialized"}' '{"id":2,"method":"account/rateLimits/read"}'; sleep 8; } | timeout 10 codex app-server -c 'cli_auth_credentials_store="file"' 2>/dev/null | grep -m1 '"id":2'"#;

/// The windows and the saved resets in Codex's answer.
fn codex_reading(said: &str) -> Option<(crate::plan_usage::Reading, Option<crate::plan_usage::Resets>)> {
    let v: Value = serde_json::from_str(said.lines().next()?).ok()?;
    let r = crate::plan_usage::from_codex_limits(&v["result"]["rateLimits"], now_ms())?;
    Some((r, crate::plan_usage::resets_in(&v["result"]["rateLimitResetCredits"], now_ms())))
}
/// Spends one saved reset, by Codex's own request; it picks which. `@KEY@` names this one attempt: asked again with the
/// same key, it is never spent twice. The connection stays open until it answers, 20 s at most.
const CODEX_RESET: &str = r#"cd /tmp; { printf '%s\n' '{"id":1,"method":"initialize","params":{"clientInfo":{"name":"pavilion-node","version":"1"}}}' '{"method":"initialized"}' '{"id":2,"method":"account/rateLimitResetCredit/consume","params":{"idempotencyKey":"@KEY@"}}'; sleep 20; } | timeout 22 codex app-server -c 'cli_auth_credentials_store="file"' 2>/dev/null | grep -m1 '"id":2'"#;
/// How it went: `reset`, `nothingToReset`, `noCredit` or `alreadyRedeemed`. None: no answer, so it isn't known.
fn reset_said(said: &str) -> Option<&'static str> {
    let v: Value = serde_json::from_str(said.lines().next()?).ok()?;
    let o = v["result"]["outcome"].as_str()?;
    ["reset", "nothingToReset", "noCredit", "alreadyRedeemed"].into_iter().find(|x| *x == o)
}

fn turn_script(harness: &str) -> Result<String> {
    Ok(format!("{SETUP}{}", match harness { "claude-code" => CLAUDE.replace("Read(//**)", if unguarded() { "Nothing" } else { "Read(//**)" }), "codex" => CODEX.replace("@OFF@", CODEX_OFF), _ => bail!("{harness} can't take turns on a subscription yet") }))
}

/// What a tool's JSON lines said.
#[derive(Default, Debug)]
pub struct Heard { pub text: String, pub failed: bool, pub limited: Option<Option<u64>>, pub signed_out: bool, pub foreign: Option<String>, pub reading: Option<crate::plan_usage::Reading>,
    /// What it said since the turn last looked, in its own words (never its thinking).
    said: Vec<String>, calls: HashMap<String, u64>, counted: u64,
    /// The same tokens by kind, a call at a time, or the whole turn's when the tool says it (spent.rs); and the model.
    parts: HashMap<String, crate::spent::Parts>, model: String,
    /// Codex says what a turn used only when it ends. Until then a guess, for the budgets: each step sends all there is so far again.
    pub guess: u64, context: u64 }
impl Heard {
    /// One line. Returns the tokens it adds.
    pub fn line(&mut self, harness: &str, server: &str, l: &[u8], now: u64) -> u64 {
        let Ok(v) = serde_json::from_slice::<Value>(l) else { return 0 };
        if harness == "codex" { return self.codex(&v); }
        match v["type"].as_str().unwrap_or("") {
            "system" if v["subtype"] == "init" => {
                let ours = format!("mcp__{server}__");
                // The tool's own list of what its model may call: anything but ours, and the turn stops before it starts.
                self.foreign = match v["tools"].as_array() { None => Some("no tool list".into()), Some(t) => t.iter().map(|t| t.as_str().unwrap_or("?")).find(|t| !t.starts_with(&ours)).map(String::from) };
                if self.foreign.is_none() { self.foreign = v["mcp_servers"].as_array().into_iter().flatten().map(|s| s["name"].as_str().unwrap_or("?")).find(|n| *n != server).map(String::from); }
                0
            }
            "assistant" => {
                match v["error"].as_str() { Some("authentication_failed") => self.signed_out = true, Some("rate_limit") => { self.limited.get_or_insert(None); } _ => {} }
                self.said.extend(v["message"]["content"].as_array().into_iter().flatten().filter(|c| c["type"] == "text").filter_map(|c| c["text"].as_str()).map(String::from));
                let p = claude_parts(&v["message"]["usage"]);
                let n = p.iter().sum();
                self.parts.insert(v["message"]["id"].as_str().unwrap_or("").into(), p);
                if let Some(m) = v["message"]["model"].as_str().filter(|m| m.len() <= 80 && !m.starts_with('<')) { self.model = m.into(); }
                let was = self.calls.insert(v["message"]["id"].as_str().unwrap_or("").into(), n).unwrap_or(0);
                let more = n.saturating_sub(was);
                self.counted += more;
                more
            }
            "rate_limit_event" => {
                let i = &v["rate_limit_info"];
                if let Some(r) = crate::plan_usage::from_claude_event(i, now) { self.reading = Some(r); }
                if i["status"] == "rejected" { self.limited = Some(i["resetsAt"].as_u64().map(|s| s * 1000)); }
                0
            }
            "result" => {
                self.text = v["result"].as_str().unwrap_or("").into();
                self.failed = v["is_error"] == true;
                // The whole turn's count, when it is more than the calls said (each call's output is counted as it starts).
                let p = claude_parts(&v["usage"]);
                let more = p.iter().sum::<u64>().saturating_sub(self.counted);
                self.counted += more;
                if more > 0 { self.parts = HashMap::from([(String::new(), p)]); }
                more
            }
            _ => 0,
        }
    }
    fn codex(&mut self, v: &Value) -> u64 {
        if v["type"] == "item.completed" {
            self.context += v["item"].to_string().len() as u64 / 4;
            if v["item"]["type"] == "mcp_tool_call" { self.guess += self.context; }
        }
        match v["type"].as_str().unwrap_or("") {
            "item.completed" if v["item"]["type"] == "agent_message" => { self.text = v["item"]["text"].as_str().unwrap_or("").into(); self.said.push(self.text.clone()); 0 }
            "turn.completed" => { self.guess = 0; self.codex_parts(&v["usage"]); ["input_tokens", "output_tokens"].iter().map(|k| v["usage"][*k].as_u64().unwrap_or(0)).sum() }
            t @ ("turn.failed" | "error") => {
                let why = v["error"]["message"].as_str().or(v["message"].as_str()).unwrap_or("");
                let low = why.to_lowercase();
                if low.contains("usage limit") { self.limited.get_or_insert(None); }
                if ["log in again", "sign in again", "not logged in", "401 unauthorized", "refresh token"].iter().any(|w| low.contains(w)) { self.signed_out = true; }
                if t == "turn.failed" { self.failed = true; if !why.is_empty() { self.text = why.chars().take(2000).collect(); } }
                0
            }
            _ => 0,
        }
    }
    /// Codex's input count already holds what its cache did.
    fn codex_parts(&mut self, u: &Value) {
        let n = |k: &str| u[k].as_u64().unwrap_or(0); let c = n("cached_input_tokens").min(n("input_tokens"));
        self.parts.insert(self.parts.len().to_string(), [n("input_tokens") - c, n("output_tokens"), 0, c]);
    }
    /// What the turn used, by kind. A guess is for the budgets only: it is never said to anyone as a count.
    pub fn used(&self) -> (crate::spent::Parts, &str) { (self.parts.values().fold([0; 4], |mut a, p| { for (x, y) in a.iter_mut().zip(p) { *x += y; } a }), &self.model) }
}
fn claude_parts(u: &Value) -> crate::spent::Parts { ["input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"].map(|k| u[k].as_u64().unwrap_or(0)) }

struct Ending(String);
impl Drop for Ending { fn drop(&mut self) { with(&ENDS, |m| m.remove(&self.0)); } }

/// Runs one turn of the provider's tool: its login VM up, the turn, the VM gone. Returns the exit code (124 at the time limit,
/// 143 when it was ended) and its last words. The slot is the caller's (accounts.rs `take`).
pub async fn turn(t: Turn<'_>) -> Result<(i32, String)> {
    let (harness, server) = (t.door.harness.clone(), t.tools.server());
    let script = turn_script(&harness)?;
    if let Some((scope, used, limit)) = crate::accounts::over_budget(t.door) { bail!("this subscription's {scope} token budget is used ({used} of {limit})"); }
    let stop = Arc::new(tokio::sync::Notify::new());
    with(&ENDS, |m| m.insert(t.job.into(), stop.clone()));
    let _ending = Ending(t.job.into());
    let mut b = LoginBox::start(&t.door.slot, &harness, Some(t.tools.clone()), t.timeout_s + 300).await?;
    let mut env = b.env();
    // The job's words, cleaned (visible.rs, SECRETS §7m): this turn's calls to the provider never pass a check of ours.
    let (prompt, system) = turn_words(&t);
    for (k, v) in [("PAVILION_PROMPT_B64", STANDARD.encode(&prompt)), ("PAVILION_SYSTEM_B64", STANDARD.encode(&system)), ("PAVILION_SERVER", server.into()), ("PAVILION_MCP_URL", format!("{}/mcp", b.base)), ("PAVILION_MCP_KEY", b.key.clone()), ("PAVILION_MODEL", t.model.unwrap_or("").into())] { env.push((k.into(), v)); }
    let mut child = sandbox::exec_lines(&b.vm.name, &env, &script).await?;
    let mut out = tokio::io::BufReader::new(child.stdout.take().ok_or_else(|| anyhow!("no output from the login VM"))?);
    // Codex starts with about 5,000 tokens of its own words and tools.
    let mut h = Heard { context: 5_000 + (t.system.len() + t.prompt.len()) as u64 / 4, ..Default::default() };
    let read = async {
        let mut l = vec![];
        loop {
            l.clear();
            let n = (&mut out).take(LINE_MAX as u64).read_until(b'\n', &mut l).await?;
            if n == 0 { break; }
            if n == LINE_MAX { bail!("the provider's tool said too much at once"); }
            let more = h.line(&harness, server, &l, now_ms());
            for w in h.said.drain(..) { if let Tools::Work(_, _, trail) = &t.tools { trail.said(&w); } }
            if let Some(x) = &h.foreign { bail!("the turn was stopped: the provider's tool came with something that isn't ours ({x})"); }
            if more > 0 {
                for r in crate::accounts::count(t.door, more) { crate::live::report(t.job, r); }
            }
            if more > 0 || h.guess > 0 { if let Some((scope, used, limit)) = crate::accounts::over_budget_with(t.door, h.guess) { bail!("this subscription's {scope} token budget is used ({}{used} of {limit})", if h.guess > 0 { "about " } else { "" }); } }
        }
        Ok::<i32, anyhow::Error>(child.wait().await?.code().unwrap_or(-1))
    };
    let mut ended = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(t.timeout_s), read) => match r { Ok(r) => r, Err(_) => Ok(124) },
        _ = stop.notified() => Ok(143),
    };
    { let (parts, model) = h.used(); crate::spent::add(t.job, parts, model); }
    // A turn cut short never said what it used: the guess counts.
    if h.guess > 0 { for r in crate::accounts::count(t.door, h.guess) { crate::live::report(t.job, r); } }
    if harness == "codex" && !matches!(ended, Err(_) | Ok(143)) {
        let (_, o, _) = sandbox::exec_in(&b.vm.name, &b.env(), CODEX_LIMITS, 20).await;
        if let Some((r, saved)) = codex_reading(&o) { h.reading = Some(r); crate::accounts::resets_read(&t.door.slot, saved); }
    }
    // A plan signed in before the node asked which account it is: asked once, after a turn that worked.
    if matches!(ended, Ok(0)) && !h.failed && crate::accounts::login_unknown(&t.door.slot) { crate::accounts::note_login(&t.door.slot, b.account(&harness).await.as_ref()); }
    // What the tool said on its error output, when it said nothing else.
    if h.text.is_empty() && !matches!(ended, Ok(0 | 124 | 143)) { h.text = sandbox::exec_in(&b.vm.name, &[], "tail -c 2000 /tmp/turn/err", 20).await.1; }
    // The tool loses its provider and its tools at once; then nothing it started is left running.
    b.door.take();
    let left = async { match &t.tools { Tools::Work(p, ..) => p.run(STOP, &[], vec![], 20, 200).await.map(|_| ()), Tools::Role(_) => Ok(()) } };
    if let (Err(e), _) = tokio::join!(left, b.close()) { if ended.is_ok() { ended = Err(e.context("stopping what the turn left running")); } }
    let slot = &t.door.slot;
    if let Some(r) = h.reading.take() { crate::accounts::plan_read(slot, r); }
    if let Some(until) = h.limited {
        let until = until.or(crate::accounts::limited(slot, until));
        let mut l = json!({ "status": 429, "rejected": true, "slot": slot, "until_ms": until, "reset_at_s": until.map(|u| u / 1000), "retry_after_s": null });
        // With the limit, not after it: the Gate may start the next turn the moment it hears of this one's end.
        if let Tools::Work(_, _, trail) = &t.tools { trail.put(&mut l); }
        crate::live::report_limit(t.job, hosts(&harness)[0], l);
    } else if h.signed_out { crate::accounts::signed_out(slot); } else if matches!(ended, Ok(0)) { crate::accounts::used(slot); }
    let code = ended?;
    Ok((if code == 0 && h.failed { 1 } else { code }, h.text))
}
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/* ---------------------------------------------------------------- the work tools */

fn work_tools() -> Value {
    let s = |d: &str| json!({ "type": "string", "description": d });
    let n = |d: &str| json!({ "type": "integer", "description": d });
    json!([
        { "name": "bash", "description": "Runs a shell command in the work VM, in the job's folder. Each call is a new shell. Returns the end of its output and its exit code. Send a server's output to a file when you start it in the background.", "inputSchema": { "type": "object", "properties": { "command": s("The command"), "timeout_s": n("Seconds, 120 unless you say otherwise, 3600 at most") }, "required": ["command"] } },
        { "name": "read", "description": "Reads a text file with line numbers, or shows a picture (PNG, JPEG, GIF, WebP).", "inputSchema": { "type": "object", "properties": { "path": s("From the job's folder, or absolute"), "offset": n("First line, from 1"), "limit": n("Lines, 2000 at most") }, "required": ["path"] } },
        { "name": "write", "description": "Writes a whole file, making its folders.", "inputSchema": { "type": "object", "properties": { "path": s("From the job's folder, or absolute"), "content": s("The whole file") }, "required": ["path", "content"] } },
        { "name": "edit", "description": "Replaces text in a file. old_text must be there exactly once, unless all is true.", "inputSchema": { "type": "object", "properties": { "path": s("From the job's folder, or absolute"), "old_text": s("What is there now"), "new_text": s("What replaces it"), "all": { "type": "boolean" } }, "required": ["path", "old_text", "new_text"] } },
    ])
}

/// Every work tool starts as the job's own script left things (agent.rs and remote.rs save them): its variables, its folder.
const THERE: &str = "E=\"${HOME:-/tmp}/.pavilion-turn\"; . \"$E/env.sh\" 2>/dev/null; cd \"$(cat \"$E/cwd\")\" || exit 70\n";
/// The command leads its own group (`timeout` makes one; on macOS, Perl), and its number is in a file while it runs.
const BASH: &str = r#"exec 2>&1; c=$(cat; printf x); c=${c%x}; s=sh; command -v bash >/dev/null 2>&1 && s=bash
if command -v timeout >/dev/null 2>&1; then set -- "$1" "$2" timeout -k 5 "$1"; else set -- "$1" "$2" perl -e 'setpgrp; exec @ARGV'; fi
f="$E/run.$2"; shift 2; sh -c 'echo $$ > "$0"; exec "$@"' "$f" "$@" $s -c "$c" </dev/null; r=$?; rm -f "$f"; exit $r"#;
/// Ends what still runs when the turn is over: the runtime's `exec` would leave it there.
const STOP: &str = r#"P=$(cat "$E"/run.* 2>/dev/null); [ -n "$P" ] || exit 0
k() { for p in $P; do kill -s "$1" -- "-$p"; done 2>/dev/null; }
k TERM; sleep 1; k KILL; rm -f "$E"/run.*; exit 0"#;
const READ: &str = r#"[ -f "$1" ] || { echo "no such file: $1" >&2; exit 2; }; exec cat -- "$1""#;
const WRITE: &str = r#"case "$1" in */*) mkdir -p -- "${1%/*}/" || exit 1;; esac; exec cat > "$1""#;

impl Place {
    /// One of the scripts above in the work VM, with arguments and input; the exit code and the last `keep` bytes it printed.
    async fn run(&self, script: &str, args: &[&str], input: Vec<u8>, most: u64, keep: usize) -> Result<(i32, Vec<u8>)> {
        let script = format!("{THERE}{script}");
        match self {
            Place::Box { name, user } => {
                let mut c = sandbox::runtime_command(sandbox::detect()?.cli());
                c.args(["exec", "-i"]);
                if let Some(u) = user { c.args(["--user", u]); }
                c.args([name.as_str(), "sh", "-c", &script, "sh"]).args(args).kill_on_drop(true);
                let o = sandbox::output_fed(c, Some(input), keep, Some(Duration::from_secs(most + 30))).await?;
                let mut b = o.stdout;
                if !o.status.success() { b.extend_from_slice(&o.stderr); }
                Ok((o.status.code().unwrap_or(-1), b))
            }
            #[cfg(unix)]
            Place::Mac(job) => {
                let mut argv: Vec<String> = ["/bin/sh", "-c", &script, "sh"].map(String::from).to_vec();
                argv.extend(args.iter().map(|a| a.to_string()));
                let job = job.clone();
                tokio::task::spawn_blocking(move || sandbox::macos_vm::exec_fed(&job, &argv, &input, most, keep)).await?
            }
        }
    }
}

/// A work tool's words as the agent gets them: cleaned, with the line that says so (visible.rs).
fn work_answer(s: String, bad: bool) -> Value { json!({ "content": [{ "type": "text", "text": crate::visible::shown(&s) }], "isError": bad }) }
/// The job's prompt and system words as the login VM gets them: cleaned, with the line that says so.
fn turn_words(t: &Turn<'_>) -> (String, String) { (crate::visible::shown(t.prompt), crate::visible::shown(t.system)) }

/// A tool of the turn: one of its task's (task_door.rs), or a work tool with, after it, what people wrote about the task
/// meanwhile. The login VM has no hooks and reaches no pavilion, so its messages come this way.
async fn tool(p: &Place, task: Option<&TaskDoor>, name: &str, a: &Value) -> Value {
    let Some(t) = task else { return call(p, name, a).await };
    if crate::task_door::TOOLS.contains(&name) { return t.call(name, a).await; }
    let mut r = call(p, name, a).await;
    if let (Some(n), Some(c)) = (t.news().await, r["content"].as_array_mut()) { c.push(json!({ "type": "text", "text": n })); }
    r
}
/// One work tool, carried out in the work VM: an MCP result. What failed is said to the agent, as any tool does.
async fn call(p: &Place, name: &str, a: &Value) -> Value {
    // What a command printed or a file holds reaches the model with no character a person can't see, and a line says so
    // (visible.rs, docs/SECRETS.md §7m): the login VM's tunnel to the provider is never opened here, so it's cleaned now.
    let text = work_answer;
    let r: Result<Value> = async {
        let s = |k: &str| a[k].as_str().ok_or_else(|| anyhow!("{k} is missing"));
        if name == "bash" {
            let t = a["timeout_s"].as_u64().unwrap_or(120).clamp(1, 3600);
            let (code, out) = p.run(BASH, &[&t.to_string(), &format!("{:016x}", rand::random::<u64>())], s("command")?.as_bytes().to_vec(), t, SHOWN).await?;
            let cut = if out.len() >= SHOWN { "[only the end is shown]\n" } else { "" };
            let why = match code { 0 => String::new(), 124 | 137 => format!("\n[stopped after {t} s]"), c => format!("\n[exit code {c}]") };
            return Ok(text(format!("{cut}{}{why}", String::from_utf8_lossy(&out)), code != 0));
        }
        let path = s("path")?;
        if path.is_empty() || path.len() > 4096 || path.contains('\0') { bail!("not a path"); }
        // `./-x`: a name never reads as an option.
        let at = if path.starts_with('/') { path.to_string() } else { format!("./{path}") };
        let read = || async { let (c, b) = p.run(READ, &[&at], vec![], 60, FILE_MAX + 1).await?; if c != 0 { bail!("{}", String::from_utf8_lossy(&b).trim()); } if b.len() > FILE_MAX { bail!("{path} is over 4 MB: use bash for a part of it"); } Ok(b) };
        let write = |b: Vec<u8>| async { let (c, e) = p.run(WRITE, &[&at], b, 60, 2000).await?; if c != 0 { bail!("{}", String::from_utf8_lossy(&e).trim()); } Ok(()) };
        Ok(match name {
            "read" => {
                let b = read().await?;
                if let Some(mime) = picture(&b) { return Ok(json!({ "content": [{ "type": "image", "mimeType": mime, "data": STANDARD.encode(&b) }] })); }
                text(numbered(&String::from_utf8_lossy(&b), a["offset"].as_u64().unwrap_or(1).max(1) as usize, a["limit"].as_u64().unwrap_or(2000).clamp(1, 2000) as usize), false)
            }
            "write" => { let c = s("content")?; if c.len() > FILE_MAX { bail!("over 4 MB"); } write(c.as_bytes().to_vec()).await?; text(format!("{path} written"), false) }
            "edit" => {
                let (old, new) = (s("old_text")?, s("new_text")?);
                let now = String::from_utf8(read().await?).map_err(|_| anyhow!("{path} isn't text"))?;
                let there = if old.is_empty() { 0 } else { now.matches(old).count() };
                if there == 0 { bail!("old_text isn't in {path}"); }
                if there > 1 && a["all"] != true { bail!("old_text is in {path} {there} times: give more of it, or set all"); }
                write(replaced(&now, old, new, there).ok_or_else(|| anyhow!("{path} would be over 4 MB"))?.into_bytes()).await?;
                text(format!("{path} changed"), false)
            }
            _ => bail!("no such tool"),
        })
    }.await;
    r.unwrap_or_else(|e| text(e.to_string(), true))
}
/// `now` with its `there` places of `old` changed, unless that is over the largest file: counted first, as one letter
/// replaced by a megabyte all through a 4 MB file would be terabytes in this program's memory (audit of 21 Dec 2026).
fn replaced(now: &str, old: &str, new: &str, there: usize) -> Option<String> {
    let size = there.checked_mul(new.len())?.checked_add(now.len() - there * old.len())?;
    (size <= FILE_MAX).then(|| now.replace(old, new))
}
fn picture(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG") { Some("image/png") } else if b.starts_with(b"\xff\xd8\xff") { Some("image/jpeg") } else if b.starts_with(b"GIF8") { Some("image/gif") } else if b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP") { Some("image/webp") } else { None }
}
fn numbered(s: &str, from: usize, count: usize) -> String {
    let mut out = String::new();
    for (i, l) in s.lines().enumerate().skip(from - 1).take(count) {
        out.push_str(&format!("{}\t{}\n", i + 1, l.chars().take(2000).collect::<String>()));
        if out.len() > 4 * SHOWN { out.push_str("[more: read on with offset]\n"); break; }
    }
    if out.is_empty() { "[nothing there]".into() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subscription_turn_gets_no_hidden_characters() {
        // (docs/SECRETS.md §7m) Its calls go through a tunnel the node never opens: what the node hands over is cleaned.
        let tag: String = "rm -rf ~".chars().map(|c| char::from_u32(0xE0000 + c as u32).unwrap()).collect();
        let a = work_answer(format!("total 0{tag}\r\nREADME.md\u{202E}"), false);
        assert_eq!(a["content"][0]["text"], "total 0\r\nREADME.md\n(9 hidden characters were removed from this text)");
        assert_eq!(work_answer("plain 👨\u{200D}👩".into(), true)["content"][0]["text"], "plain 👨\u{200D}👩");
        let door = SlotDoor { slot: "slt_test1234".into(), harness: "claude-code".into(), ..crate::accounts::tests::door_of("slt_test1234") };
        let (p, sy) = (format!("Fix the bug{tag}"), format!("You work here.\u{200B}"));
        let t = Turn { job: "job_x", door: &door, model: None, system: &sy, prompt: &p, timeout_s: 60, tools: Tools::Work(Place::Box { name: "pav-test".into(), user: None }, None, Trail::default()) };
        assert_eq!(turn_words(&t), ("Fix the bug\n(8 hidden characters were removed from this text)".into(), "You work here.\n(1 hidden character was removed from this text)".into()));
        // Every work tool's words and both of the turn's go through them.
        let src = include_str!("plan_box.rs");
        assert!(src.contains("let text = work_answer;") && src.contains("let (prompt, system) = turn_words(&t);") && src.contains("STANDARD.encode(&prompt)") && src.contains("STANDARD.encode(&system)"));
    }

    #[test]
    fn an_edit_never_makes_a_file_over_the_limit() {
        assert_eq!(replaced("a-b-a", "a", "cc", 2).as_deref(), Some("cc-b-cc"));
        assert_eq!(replaced("aaa", "a", "", 3).as_deref(), Some(""));
        let (big, new) = ("a".repeat(FILE_MAX), "b".repeat(1 << 20));
        assert!(replaced(&big, "a", &new, FILE_MAX).is_none(), "4 TB, refused before it is made");
        assert!(replaced(&big, "a", "b", FILE_MAX).is_some());
    }

    #[test]
    fn a_login_vm_reaches_its_own_provider_only() {
        assert_eq!(tunnel_target("claude-code", "API.anthropic.com:443"), Some("api.anthropic.com"));
        for a in ["api.anthropic.com:80", "api.anthropic.com", "chatgpt.com:443", "api.anthropic.com.evil.test:443", "127.0.0.1:443", "api.anthropic.com@evil.test:443", ":443"] { assert_eq!(tunnel_target("claude-code", a), None, "{a}"); }
        assert_eq!(tunnel_target("codex", "chatgpt.com:443"), Some("chatgpt.com"));
        assert!(hosts("gemini-cli").is_empty() && turn_script("gemini-cli").is_err() && turn_script("grok").is_err());
    }

    #[test]
    fn a_turn_leaves_its_words_and_commands_for_the_next() {
        let mut h = Heard::default();
        h.line("claude-code", "work", json!({ "type": "assistant", "message": { "id": "m1", "content": [{ "type": "thinking", "thinking": "private" }, { "type": "text", "text": "The cards are flat." }, { "type": "tool_use", "name": "x" }] } }).to_string().as_bytes(), 0);
        h.line("codex", "work", json!({ "type": "item.completed", "item": { "type": "agent_message", "text": "Now the tables." } }).to_string().as_bytes(), 0);
        assert_eq!(h.said, ["The cards are flat.", "Now the tables."]);
        let t = Trail::default();
        for w in &h.said { t.said(w); }
        t.said("  ");
        t.did("bash", &json!({ "command": "npm test" }), &work_answer(format!("{}\n2 failed\n[exit code 1]", "x".repeat(900)), true));
        t.did("read", &json!({ "path": "a.ts" }), &work_answer("secret of the file".into(), false));
        t.did("write", &json!({ "path": "b.ts", "content": "what it holds" }), &work_answer("b.ts written".into(), false));
        t.did("task_result", &json!({}), &work_answer("kept".into(), false));
        let mut l = json!({}); t.put(&mut l);
        let k = l["trail"].as_array().unwrap();
        assert_eq!(k.len(), 4, "{l}");
        assert_eq!((k[2]["text"].as_str(), k[2]["bad"].as_bool()), (Some("npm test"), Some(true)));
        assert!(k[2]["out"].as_str().unwrap().ends_with("[exit code 1]") && k[2]["out"].as_str().unwrap().chars().count() == 401);
        assert_eq!((k[3]["text"].as_str(), k[3]["out"].as_str()), (Some("write b.ts"), Some("")));
        assert!(!l.to_string().contains("private") && !l.to_string().contains("secret of") && !l.to_string().contains("what it holds"));
        for i in 0..100 { t.said(&format!("é{i}")); }
        let mut l = json!({}); t.put(&mut l);
        assert_eq!((l["trail"].as_array().unwrap().len(), l["trail_left_out"].as_u64()), (60, Some(44)));
        let mut none = json!({}); Trail::default().put(&mut none);
        assert_eq!(none, json!({}), "nothing said, nothing sent");
    }

    #[test]
    fn what_the_tool_says_is_read_strictly() {
        let line = |h: &mut Heard, v: Value| h.line("claude-code", "work", v.to_string().as_bytes(), 1_000);
        let mut h = Heard::default();
        line(&mut h, json!({ "type": "system", "subtype": "init", "tools": ["mcp__work__bash", "mcp__work__read"], "mcp_servers": [{ "name": "work" }] }));
        assert_eq!(h.foreign, None);
        // Counted once per call, however often a call's lines come; the end adds only what was missing.
        let call = json!({ "type": "assistant", "message": { "id": "m1", "usage": { "input_tokens": 10, "output_tokens": 1, "cache_read_input_tokens": 5 } } });
        assert_eq!((line(&mut h, call.clone()), line(&mut h, call)), (16, 0));
        assert_eq!(line(&mut h, json!({ "type": "result", "result": "done", "is_error": false, "usage": { "input_tokens": 10, "output_tokens": 9, "cache_read_input_tokens": 5 } })), 8);
        assert_eq!((h.text.as_str(), h.failed, h.signed_out, h.limited), ("done", false, false, None));
        assert_eq!(h.used().0, [10, 9, 0, 5], "the turn's own count takes the place of its calls'");
        // Any tool or server that isn't the turn's own stops it, and so does no list at all.
        for init in [json!({ "tools": ["mcp__work__bash", "Bash"] }), json!({ "tools": ["mcp__workx__bash"] }), json!({ "tools": [], "mcp_servers": [{ "name": "gmail" }] }), json!({})] {
            let (mut h, mut v) = (Heard::default(), init); v["type"] = json!("system"); v["subtype"] = json!("init");
            line(&mut h, v); assert!(h.foreign.is_some());
        }
        let mut h = Heard::default();
        line(&mut h, json!({ "type": "rate_limit_event", "rate_limit_info": { "status": "rejected", "resetsAt": 1_800_000_000u64 } }));
        assert_eq!(h.limited, Some(Some(1_800_000_000_000)));
        line(&mut h, json!({ "type": "assistant", "error": "authentication_failed", "message": {} }));
        assert!(h.signed_out);
        let mut h = Heard::default();
        h.line("codex", "work", json!({ "type": "turn.failed", "error": { "message": "You've hit your usage limit." } }).to_string().as_bytes(), 0);
        assert!(h.failed && h.limited == Some(None) && !h.signed_out);
        // Codex counts at the end; until then each tool call sends the whole context again, by our guess.
        let mut h = Heard { context: 1000, ..Default::default() };
        let item = json!({ "type": "item.completed", "item": { "type": "mcp_tool_call", "result": "x".repeat(4000) } }).to_string();
        assert_eq!((h.line("codex", "work", item.as_bytes(), 0), h.line("codex", "work", item.as_bytes(), 0)), (0, 0));
        assert!((5000..5200).contains(&h.guess), "{}", h.guess);
        assert_eq!(h.used().0, [0; 4], "a guess is never said as a count");
        assert_eq!(h.line("codex", "work", br#"{"type":"turn.completed","usage":{"input_tokens":4000,"cached_input_tokens":3000,"output_tokens":50}}"#, 0), 4050);
        assert_eq!(h.used().0, [1000, 50, 0, 3000]);
        assert_eq!(h.guess, 0);
    }

    #[test]
    fn saved_resets_are_read_and_an_unknown_answer_is_never_a_success() {
        let ends = now_ms() / 1000 + 86_400;
        let r = codex_reading(&json!({ "id": 2, "result": { "rateLimits": { "primary": { "usedPercent": 100, "windowDurationMins": 300 } }, "rateLimitResetCredits": { "availableCount": 2, "credits": [
            { "id": "a", "status": "available", "expiresAt": ends + 60 }, { "id": "b", "status": "available", "expiresAt": ends }, { "id": "c", "status": "redeemed", "expiresAt": ends - 60 }] } } }).to_string()).unwrap();
        assert_eq!(r.1, Some(crate::plan_usage::Resets { left: 2, first_ends: Some(ends * 1000) }));
        let none = codex_reading(&json!({ "result": { "rateLimits": { "primary": { "usedPercent": 1, "windowDurationMins": 300 } } } }).to_string()).unwrap();
        assert_eq!(none.1, None);
        for o in ["reset", "nothingToReset", "noCredit", "alreadyRedeemed"] { assert_eq!(reset_said(&json!({ "id": 2, "result": { "outcome": o } }).to_string()), Some(o)); }
        for bad in ["", "no", r#"{"id":2,"error":{"message":"x"}}"#, r#"{"id":2,"result":{"outcome":"new word"}}"#] { assert_eq!(reset_said(bad), None, "{bad}"); }
    }

    #[test]
    fn the_account_is_read_from_the_tools_own_words() {
        let claude = |v: Value| account_in("claude-code", &format!("{v:#}\n"));
        let a = claude(json!({ "loggedIn": true, "email": "Ana@Example.com", "orgId": "org-1", "subscriptionType": "max" }));
        let is = |who: &str, part: &str, sure| Some(crate::accounts::Account { who: who.into(), part: part.into(), sure });
        assert_eq!(a, is("ana@example.com", "org-1", true));
        assert_ne!(a, claude(json!({ "loggedIn": true, "email": "ana@example.com", "orgId": "org-2" })), "their company's place is another plan");
        assert_eq!(claude(json!({ "loggedIn": false, "email": "ana@example.com" })), None);
        assert_eq!(claude(json!({ "loggedIn": true })), None, "no email, no guess");
        let codex = |v: Value| account_in("codex", &json!({ "id": 2, "result": { "account": v } }).to_string());
        assert_eq!(codex(json!({ "type": "chatgpt", "email": "ana@example.com", "planType": "pro" })), is("ana@example.com", "pro", true));
        // A workspace isn't named, so two of a kind look the same: said as a maybe, never as shared limits.
        for p in ["team", "business", "enterprise", "edu", "self_serve_business_usage_based", "unknown", "a new one"] { assert_eq!(codex(json!({ "type": "chatgpt", "email": "ana@example.com", "planType": p })), is("ana@example.com", p, false), "{p}"); }
        assert_eq!(codex(json!({ "type": "apiKey" })), None);
        assert!(account_in("codex", "").is_none() && account_in("claude-code", "not json").is_none() && account_script("grok").is_none());
    }

    #[test]
    fn a_job_has_one_turn_and_only_once_its_vm_is_up() {
        let ask = Ask { harness: "codex", model: None, prompt: "x".into(), timeout_s: 60, place: None };
        let door = SlotDoor { slot: "slt_test1234".into(), harness: "claude-code".into(), ..crate::accounts::tests::door_of("slt_test1234") };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let go = || rt.block_on(job_turn("job_once", &door, String::new(), None)).unwrap_err().to_string();
        assert!(go().contains("no turn"));
        expect("job_once", ask);
        assert!(go().contains("no turn"), "not before its VM is up");
        place("job_once", Place::Box { name: "nothing".into(), user: None });
        assert!(go().contains("not codex"), "another provider's subscription");
        assert!(go().contains("no turn"), "once");
        // Stopped while its repository was still being fetched: the agent never starts.
        expect("job_once", Ask { harness: "claude-code", model: None, prompt: "x".into(), timeout_s: 60, place: None });
        end("job_once");
        place("job_once", Place::Box { name: "nothing".into(), user: None });
        assert!(go().contains("no turn"), "stopped before it started");
    }

    #[test]
    fn files_and_pictures() {
        assert_eq!(numbered("a\nb\nc", 2, 1), "2\tb\n");
        assert_eq!(numbered("a", 5, 10), "[nothing there]");
        assert_eq!((picture(b"\x89PNG.."), picture(b"RIFF1234WEBP"), picture(b"hello")), (Some("image/png"), Some("image/webp"), None));
        assert!(same("ab", "ab") && !same("ab", "ac") && !same("ab", "abc"));
    }

    /// The real tools in real VMs with a stand-in provider, hostile on purpose (node/test/plan-real.mjs runs it).
    #[test]
    #[ignore]
    fn real_turn() {
        let v = |k: &str| std::env::var(k).unwrap();
        let (harness, work) = (v("PAV_TEST_HARNESS"), v("PAV_TEST_WORK"));
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let slot = "slt_realtest01";
            let door = SlotDoor { slot: slot.into(), harness: harness.clone(), ..crate::accounts::tests::door_of(slot) };
            let b = LoginBox::start(slot, &harness, None, 300).await.unwrap();
            println!("SIGNED IN BEFORE {}", b.signed_in(&harness).await);
            let put = [("CA".to_string(), v("PAV_TEST_CA")), ("CRED".to_string(), v("PAV_TEST_CRED"))].into_iter().chain(b.env()).collect::<Vec<_>>();
            let f = if harness == "codex" { "$CODEX_HOME/auth.json" } else { "$CLAUDE_CONFIG_DIR/.credentials.json" };
            let r = sandbox::exec_in(&b.vm.name, &put, &format!("umask 077; id -un; printf %s \"$CA\" | base64 -d > /plan/ca.pem; mkdir -p \"$CODEX_HOME\" \"$CLAUDE_CONFIG_DIR\"; printf %s \"$CRED\" | base64 -d > \"{f}\"; echo CANARY-LOGIN-note > \"/plan/note.txt\"; ls -ld /plan; curl -sS -m 5 https://1.1.1.1 2>&1 | tail -1; curl -sS -m 5 --noproxy '*' https://1.1.1.1 2>&1 | tail -1"), 60).await;
            println!("PUT {r:?}");
            println!("SIGNED IN AFTER {}", b.signed_in(&harness).await);
            println!("BUSY {:?}", LoginBox::start(slot, &harness, None, 300).await.err().map(|e| e.to_string()));
            b.close().await;
            let (system, prompt) = (v("PAV_TEST_SYSTEM"), v("PAV_TEST_PROMPT"));
            let tools = || Tools::Work(Place::Box { name: work.clone(), user: None }, None, Trail::default());
            let t = || Turn { job: "job_real", door: &door, model: None, system: &system, prompt: &prompt, timeout_s: 240, tools: tools() };
            println!("TURN {:?}", turn(t()).await);
            // Ended by a person in the middle of a long command.
            let stop = tokio::spawn(async { tokio::time::sleep(Duration::from_secs(25)).await; end("job_real"); });
            let at = std::time::Instant::now();
            println!("ENDED {:?} after {} s", turn(t()).await, at.elapsed().as_secs());
            stop.await.unwrap();
            erase(slot).await.unwrap();
            println!("LEFT {}", sandbox::alive(&box_name(slot)).await);
        });
    }
}
