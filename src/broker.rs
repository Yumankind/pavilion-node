//! The broker for one job (docs/MACHINES.md §5–6). It's the sandbox's only way out: its host-only network reaches this
//! Mac and nothing else. It answers only peers on the job's own subnet, takes the explicit form
//! `http://<broker>/<SECRET>/<host>/<path>`, and forwards to the Gate's `/node/egress/<grant>/<host>/<path>`, signed by
//! this machine's key. The Gate adds the secret and scrubs it from the reply; the value never reaches this machine.
//! It also answers OpenAI-compatible media calls, `http://<broker>/v1/…` (images, speech, transcripts), forwarded to the
//! Gate's `/node/jobs/<job>/v1/…` for this job only: the Gate makes media jobs of the job's project (docs/MEDIA.md §2).
//! And SSH (docs/SECRETS.md §7b): the sandbox's ProxyCommand sends `CONNECT <host>:<port>` here with its throwaway public
//! key; the broker opens a WebSocket, signed by this machine, to the Gate's `/node/jobs/<job>/ssh/<host>/<port>`, which
//! bridges it to the pavilion's SSH proxy. The real keys stay in the Gate; this machine never sees them either.
//! A hosted role's sandbox (roles.rs) gets a broker of its own with a `RoleDoor`: `http://<broker>/mcp` reaches the
//! role's tools at the Gate (`/node/mcp/steward` or `/node/mcp/orchestrator/<project>`, or `/node/mcp/lead/<project>`
//! from an older Gate) with the lease epoch, signed by this machine; its model key is an egress grant like any other;
//! `/local/v1/messages` reaches a local model (Ollama) for an orchestrator. No media doors and no SSH for roles: the same tools as in the cloud, nothing more.
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::TryStreamExt;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, Message};

#[derive(Clone, Debug)]
pub struct Grant { pub id: String, pub hosts: Vec<String> }

pub struct Broker {
    pub gate: String,
    pub pavilion: String,
    /// The job this broker serves; media calls are made for it.
    pub job: String,
    pub key: SigningKey,
    /// secret name → grant, for this job only.
    pub grants: HashMap<String, Grant>,
    /// e.g. 192.168.128.0/24: the job's host-only network.
    pub subnet: (u32, u32),
    pub http: reqwest::Client,
    /// Set for a hosted role's sandbox (roles.rs) instead of a job.
    pub role: Option<Arc<RoleDoor>>,
    /// An agent job on one of this machine's own account slots (accounts.rs): the broker adds the slot's token itself,
    /// on the way to the provider, for the model API only. The token never enters the VM and never goes to the pavilion.
    pub slot: Option<Arc<crate::accounts::SlotDoor>>,
    /// Work a member's own agent sent (remote.rs, docs/MACHINES.md §5e): which doors are open in which of its steps.
    pub work: Option<Arc<WorkDoor>>,
    /// The package door's registries for this job (docs/MACHINES.md §5f), from its signed envelope; empty: no door.
    pub packages: Vec<String>,
    /// The private destinations this job was granted (docs/PRIVATE-NETWORKS.md phase 3): single hosts, each also checked
    /// against the ceiling as it is on disk at every connection. Empty: no private route at all.
    pub private: Vec<crate::private_net::Dest>,
}

/// `/pkg/<registry>/<path>`: the registry and the rest, when the registry is a plain id. Pure, for the tests.
pub fn pkg_target(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/pkg/")?;
    let (reg, tail) = rest.split_once('/').map_or((rest, ""), |(r, t)| (r, t));
    ((1..=40).contains(&reg.len()) && reg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')).then_some((reg, &path[5 + reg.len()..]))
        .map(|(r, t)| (r, if t.is_empty() { "/" } else { t })).filter(|_| tail.len() <= 600)
}
/// Request headers that pass to the Gate's package door, and answer headers that come back. Nothing else either way.
const PKG_UP: [&str; 3] = ["accept", "if-none-match", "if-modified-since"];
const PKG_DOWN: [&str; 6] = ["content-type", "content-length", "etag", "last-modified", "cache-control", "x-pavilion-gate"];

/// The doors of a member's agent's work (remote.rs), by step. Bringing in: its folders, repositories (the Gate's read-only
/// git door) and the project's files, read only. Running: the grants and its slot only, nothing of `/work`. Sending
/// back: its results only, and only with the step's own token (in the environment of that one root process, which the
/// work's own user can't read). Never SSH, never the media doors.
pub struct WorkDoor { pub phase: std::sync::atomic::AtomicU8, pub out_token: String }
pub const WORK_IN: u8 = 0;
pub const WORK_RUN: u8 = 1;
pub const WORK_OUT: u8 = 2;
pub const WORK_DONE: u8 = 3;
/// A result is up to 50 MB (the Gate's own cap, gate/src/remote-work.ts); a git request a few MB of wants and haves.
pub const WORK_OUT_MAX: usize = 50 * 1024 * 1024;
const WORK_GIT_MAX: usize = 4 * 1024 * 1024;

/// Whether a `/work/…` request may pass in this step, and the body it may carry. Pure, for the tests.
pub fn work_request(phase: u8, method: &str, path: &str, query: &str, token_ok: bool) -> Option<usize> {
    let rest = path.strip_prefix("/work/")?;
    let digit = |s: &str| s.len() == 1 && matches!(s.as_bytes()[0], b'0'..=b'3');
    let parts: Vec<&str> = rest.split('/').collect();
    match (phase, method, parts.as_slice()) {
        (WORK_IN, "GET", ["in", n]) if digit(n) && query.is_empty() => Some(0),
        (WORK_IN, "GET", ["git", n, "info", "refs"]) if digit(n) && query == "?service=git-upload-pack" => Some(0),
        (WORK_IN, "POST", ["git", n, "git-upload-pack"]) if digit(n) && query.is_empty() => Some(WORK_GIT_MAX),
        (WORK_OUT, "PUT", ["out", f]) if token_ok && query.is_empty() && f.len() >= 5 && digit(&f[..1]) && (&f[1..] == ".patch" || &f[1..] == ".tgz") => Some(WORK_OUT_MAX),
        _ => None,
    }
}

/// Counts one slot call's tokens when its answer ends (WORK-ROUTING §12), and sends the budget reports that are due.
/// `quota`: the answer is the Gemini CLI's own `retrieveUserQuota`, read for the plan's usage when it ends (plan_usage.rs).
struct Meter { tap: crate::accounts::TokenTap, door: Arc<crate::accounts::SlotDoor>, job: String, quota: bool }
impl Drop for Meter {
    fn drop(&mut self) {
        if self.quota {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
            if let Some(r) = crate::plan_usage::from_gemini_quota(self.tap.body(), now) { crate::accounts::plan_read(&self.door.slot, r); }
            return;
        }
        let n = self.tap.total();
        if n == 0 { return; }
        for m in crate::accounts::count(&self.door, n) { crate::live::report(&self.job, m); }
    }
}

/// What a hosted role's broker adds: its tools at the Gate, the lease epoch they're called with, its model grant (it
/// changes with the epoch), and a local model's address.
pub struct RoleDoor {
    /// `/node/mcp/steward` or `/node/mcp/orchestrator/<project>` (`/node/mcp/lead/<project>` from an older Gate:
    /// compatibility window), as the Gate gave it.
    pub mcp: String,
    pub epoch: std::sync::atomic::AtomicU64,
    pub grants: std::sync::RwLock<HashMap<String, Grant>>,
    /// e.g. http://127.0.0.1:11434 (Ollama) when an orchestrator runs on a local model.
    pub local: std::sync::RwLock<Option<String>>,
    /// The machine owner's own plan slot for the one turn running now (a person's own Steward on their own personal
    /// machine, WORK-ROUTING §21c, roles.rs): set when the turn takes the slot, cleared when it ends.
    pub slot: std::sync::RwLock<Option<Arc<crate::accounts::SlotDoor>>>,
}

/// MCP messages are small JSON; a megabyte is plenty.
const MCP_MAX: usize = 1024 * 1024;

type Body = BoxBody<Bytes, std::io::Error>;
fn json_res(status: StatusCode, v: serde_json::Value) -> Response<Body> {
    Response::builder().status(status).header("content-type", "application/json").body(BodyExt::boxed(Full::new(Bytes::from(v.to_string())).map_err(|e| match e {}))).unwrap()
}
fn text(status: StatusCode, s: String) -> Response<Body> {
    Response::builder().status(status).header("content-type", "text/plain; charset=utf-8").header("x-pavilion-node", "blocked")
        .body(Full::new(Bytes::from(s)).map_err(|never| match never {}).boxed()).unwrap()
}

pub fn parse_subnet(cidr: &str) -> Option<(u32, u32)> {
    let (ip, bits) = cidr.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let bits: u32 = bits.parse().ok().filter(|b| *b <= 32)?;
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((u32::from(ip) & mask, mask))
}
fn in_subnet(ip: IpAddr, (net, mask): (u32, u32)) -> bool { matches!(ip, IpAddr::V4(v4) if u32::from(v4) & mask == net) }

/// Whether this computer itself holds `ip` (it can bind it): the job network's gateway, or any of the host's own
/// addresses. A process on the host that connects to the gateway arrives *from* the gateway, which is inside the job's
/// subnet, so the subnet alone can't tell it from the sandbox (security audit 23 Nov 2026 #3).
/// Only "no such address here" means it isn't ours: any other failure (no file handles left) proves nothing, and the peer
/// is kept out.
pub fn host_holds(ip: IpAddr) -> bool { holds(std::net::UdpSocket::bind((ip, 0)).map(|_| ())) }
fn holds(bound: std::io::Result<()>) -> bool { !matches!(bound, Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable) }

/// What one job's requests may hold in this computer's memory at once. Each is read whole (up to 32 MB) before it is
/// signed or checked, so 48 connections of one sandbox could otherwise take 1.5 GB here.
const HELD_MAX: usize = 256 << 20;
static HELD: std::sync::Mutex<Option<HashMap<String, usize>>> = std::sync::Mutex::new(None);
/// Bytes counted against a job until the last copy of them is dropped.
struct HeldBytes { job: String, b: Vec<u8>, n: usize }
impl HeldBytes {
    fn grow(&mut self, more: usize) -> bool {
        let mut h = HELD.lock().unwrap_or_else(|e| e.into_inner());
        let used = h.get_or_insert_with(HashMap::new).entry(self.job.clone()).or_default();
        if *used + more > HELD_MAX { return false; }
        *used += more; self.n += more;
        true
    }
}
impl AsRef<[u8]> for HeldBytes { fn as_ref(&self) -> &[u8] { &self.b } }
impl Drop for HeldBytes {
    fn drop(&mut self) {
        let mut h = HELD.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = h.as_mut() else { return };
        if let Some(u) = m.get_mut(&self.job) { *u = u.saturating_sub(self.n); if *u == 0 { m.remove(&self.job); } }
    }
}
/// A request's body, `max` bytes at most, counted against the job. Err: too big, cut off, or the job holds too much.
async fn held_body<B>(job: &str, body: B, max: usize) -> Result<Bytes, ()> where B: hyper::body::Body<Data = Bytes>, B::Error: Into<Box<dyn std::error::Error + Send + Sync>> {
    let mut body = std::pin::pin!(Limited::new(body, max));
    let mut held = HeldBytes { job: job.into(), b: vec![], n: 0 };
    while let Some(f) = body.frame().await {
        let Ok(d) = f.map_err(|_| ())?.into_data() else { continue };
        if !held.grow(d.len()) { return Err(()); }
        held.b.extend_from_slice(&d);
    }
    Ok(Bytes::from_owner(held))
}

/// Who may talk to a job's broker: an address in the job's own network that is not this computer's. Only the job's VM
/// holds such an address. (Tests run brokers over loopback, which the host holds.)
fn peer_allowed(ip: IpAddr, subnet: (u32, u32)) -> bool {
    in_subnet(ip, subnet) && (cfg!(test) && ip.is_loopback() || !host_holds(ip))
}

/// A request a web browser made (a page on this computer reaching the broker by DNS rebinding or a blind cross-site
/// POST): browsers add Origin or Sec-Fetch-*, and a rebinding page's Host is its own name. The sandbox's tools always
/// address the broker by IP (PAVILION_BROKER=http://<gateway>:<port>) and send neither header.
pub fn from_a_browser(headers: &hyper::HeaderMap, connect: bool) -> bool {
    if headers.contains_key("origin") || headers.keys().any(|k| k.as_str().starts_with("sec-fetch-")) { return true; }
    if connect { return false; } // a CONNECT's Host is the SSH target, not the broker
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    let bare = host.rsplit_once(':').map(|(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host }).unwrap_or(host);
    bare.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_err()
}

/// Media door bodies hold images and audio, so they may be larger than egress bodies (the Gate's limit too).
/// After a failed accept (no file handles left, say): without a pause the loop would take a whole processor core.
const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);
const DOOR_MAX: usize = 32 * 1024 * 1024;

/// A door path: `/v1/` and plain segments only. No dot segments or escapes, so it can't become another Gate route.
pub fn door_path(path: &str) -> bool {
    path.starts_with("/v1/") && path.len() <= 200
        && path[1..].split('/').all(|s| !s.is_empty() && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'))
}
/// What the sandbox called this broker, for links it can fetch back (`http://<host>/v1/files/…`).
fn door_base(host: Option<&str>) -> Option<String> {
    let h = host?;
    let (name, port) = h.rsplit_once(':').map_or((h, None), |(n, p)| (n, Some(p)));
    let ok = !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.map_or(true, |p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then(|| format!("http://{h}"))
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") { Some(base) => host.len() > base.len() + 1 && host.ends_with(&format!(".{base}")), None => host == pattern }
}

/* ---------- a live session's agent (live_agent.rs, docs/LIVE.md §11) ---------- */

/// A live session's sandbox: its broker's job is the session's own id.
pub fn is_live_job(job: &str) -> bool { crate::live_agent::session_ok(job) }

#[derive(Debug, PartialEq)]
pub enum LiveDoor { Gate(&'static str), Rtc(&'static str), RtcValidate(&'static str), Realtime, Lane(crate::live_agent::Lane) }
/// Which live door a request is, and the local path for LiveKit's: the Gate's (the job, the transcript, the status,
/// tools during the call over MCP, stills for the model), LiveKit's signalling (only its `/rtc` paths; never `/twirp`,
/// its API), the realtime proxy, and a pipeline session's fast lane to this machine's own runners (LIVE.md §6: typed,
/// loopback only, the session's own models). Nothing else. Pure, for the tests.
pub fn live_door(method: &str, path: &str) -> Option<LiveDoor> {
    use crate::live_agent::Lane;
    Some(match (method, path) {
        ("GET", "/live/job") => LiveDoor::Gate("job"),
        ("POST", "/live/turns") => LiveDoor::Gate("turns"),
        ("POST", "/live/status") => LiveDoor::Gate("status"),
        ("POST", "/live/mcp") => LiveDoor::Gate("mcp"),
        ("POST", "/live/frame") => LiveDoor::Gate("frame"),
        ("POST", "/live/recording") => LiveDoor::Gate("recording"),
        ("POST", "/live/pipeline/stt") => LiveDoor::Lane(Lane::Stt),
        ("POST", "/live/pipeline/tts") => LiveDoor::Lane(Lane::Tts),
        ("POST", "/live/pipeline/chat") => LiveDoor::Lane(Lane::Chat),
        ("GET", "/live/rtc") => LiveDoor::Rtc("/rtc"),
        ("GET", "/live/rtc/v1") => LiveDoor::Rtc("/rtc/v1"),
        ("GET", "/live/rtc/validate") => LiveDoor::RtcValidate("/rtc/validate"),
        ("GET", "/live/rtc/v1/validate") => LiveDoor::RtcValidate("/rtc/v1/validate"),
        ("GET", "/live/realtime") => LiveDoor::Realtime,
        _ => return None,
    })
}

/// Messages both ways between the sandbox's WebSocket and the other side's (LiveKit on loopback, or the Gate). Pings
/// are answered by each side's own library, not carried.
async fn ws_bridge<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: T, other: GateSocket) {
    use futures_util::{SinkExt, StreamExt};
    let mine = tokio_tungstenite::WebSocketStream::from_raw_socket(io, tungstenite::protocol::Role::Server, None).await;
    let (mut a_tx, mut a_rx) = mine.split();
    let (mut b_tx, mut b_rx) = other.split();
    let up = async { while let Some(Ok(m)) = a_rx.next().await { match m { Message::Close(_) => break, Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}, m => if b_tx.send(m).await.is_err() { break } } } let _ = b_tx.close().await; };
    let down = async { while let Some(Ok(m)) = b_rx.next().await { match m { Message::Close(_) => break, Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}, m => if a_tx.send(m).await.is_err() { break } } } let _ = a_tx.close().await; };
    tokio::select! { _ = up => {}, _ = down => {} }
}

/* ---------- SSH from the sandbox (docs/SECRETS.md §7b) ---------- */

/// A CONNECT that was answered 200: what to run on that connection once hyper hands it over.
type Tunnel = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
type Slot = Arc<std::sync::Mutex<Option<Tunnel>>>;
type GateSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// `host:port` from a CONNECT: a lower-case host name with a dot (the Gate refuses IP addresses and local names) and a
/// port. Nothing that could change the Gate path.
pub fn ssh_target(authority: &str) -> Option<(String, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = host.to_ascii_lowercase();
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let ok_host = host.len() <= 253 && host.contains('.') && host.split('.').all(label);
    let port: u16 = if !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) { port.parse().ok()? } else { return None };
    (ok_host && port > 0).then_some((host, port))
}

/// The sandbox's throwaway key, `ssh-ed25519 <base64> [comment]`: its 51-byte public key blob, or None.
pub fn ssh_client_key(line: &str) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut f = line.split_whitespace();
    if f.next()? != "ssh-ed25519" { return None; }
    let blob = STANDARD.decode(f.next()?).ok()?;
    let mut want = vec![0, 0, 0, 11]; want.extend_from_slice(b"ssh-ed25519"); want.extend_from_slice(&[0, 0, 0, 32]);
    (blob.len() == 51 && blob.starts_with(&want)).then_some(blob)
}

/// A key name, as the Gate takes it (`PAVILION_SSH_KEY` picks one when several fit).
pub fn ssh_key_name(k: &str) -> bool {
    !k.is_empty() && k.len() <= 40 && k.as_bytes()[0] != b'.' && k.as_bytes()[0] != b'-' && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// A refusal the ProxyCommand prints as "pavilion: …". The connection closes after it.
fn ssh_refused(status: StatusCode, why: &str) -> Response<Body> {
    let mut r = text(status, format!("{why}\n"));
    r.headers_mut().insert("connection", hyper::header::HeaderValue::from_static("close"));
    r
}

/* ---------- private destinations (docs/PRIVATE-NETWORKS.md phase 3) ---------- */

/// A request through the proxy form is read whole, up to this; anything larger goes by CONNECT.
const PRIVATE_HTTP_MAX: usize = 8 * 1024 * 1024;

/// The destination a CONNECT or a proxy-form request names: one host and port (`http://host/` means port 80).
pub fn private_target<B>(req: &Request<B>) -> Option<crate::private_net::Dest> {
    let a = req.uri().authority()?.as_str();
    if a.contains('@') { return None; }
    let d = if req.method() == hyper::Method::CONNECT { crate::private_net::Dest::parse(&a.to_ascii_lowercase()).ok()? } else {
        if req.uri().scheme_str() != Some("http") { return None; }
        let with_port = if req.uri().port_u16().is_some() { a.to_string() } else { format!("{a}:80") };
        crate::private_net::Dest::parse(&with_port.to_ascii_lowercase()).ok()?
    };
    (!d.is_range()).then_some(d)
}

/// One private connection's counters. Its activity row is sent when it is dropped: when the connection ends, or when
/// the job ends and its broker (and every connection with it) goes.
pub struct Tally { job: String, dest: crate::private_net::Dest, via: &'static str, start: std::time::Instant,
    up: std::sync::atomic::AtomicU64, down: std::sync::atomic::AtomicU64, result: std::sync::Mutex<&'static str> }
impl Tally {
    pub fn new(job: &str, dest: &crate::private_net::Dest, via: &'static str) -> Arc<Tally> {
        Arc::new(Tally { job: job.into(), dest: dest.clone(), via, start: std::time::Instant::now(), up: Default::default(), down: Default::default(), result: std::sync::Mutex::new("ok") })
    }
    pub fn add_up(&self, n: u64) { self.up.fetch_add(n, std::sync::atomic::Ordering::Relaxed); }
    pub fn add_down(&self, n: u64) { self.down.fetch_add(n, std::sync::atomic::Ordering::Relaxed); }
    pub fn set_result(&self, r: &'static str) { *self.result.lock().unwrap() = r; }
}
impl Drop for Tally {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        crate::private_net::report(&self.job, &self.dest, self.via, self.up.load(Relaxed), self.down.load(Relaxed), self.start.elapsed().as_millis() as u64, *self.result.lock().unwrap());
    }
}

/// Bytes both ways between the sandbox and a private destination, counted. Each side's end is passed on as a half-close;
/// it ends when both directions have.
async fn pipe_counted<A: tokio::io::AsyncRead + tokio::io::AsyncWrite, B: tokio::io::AsyncRead + tokio::io::AsyncWrite>(a: A, b: B, t: &Tally) {
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let up = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop { match ar.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => { if bw.write_all(&buf[..n]).await.is_err() { break; } t.add_up(n as u64); } } }
        let _ = bw.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop { match br.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => { if aw.write_all(&buf[..n]).await.is_err() { break; } t.add_down(n as u64); } } }
        let _ = aw.shutdown().await;
    };
    tokio::join!(up, down);
}

/// SSH bytes both ways between the sandbox's connection and the Gate's WebSocket, starting with the proxy's first bytes.
async fn pipe<T: tokio::io::AsyncRead + tokio::io::AsyncWrite>(io: T, ws: GateSocket, first: Vec<u8>) {
    use futures_util::{SinkExt, StreamExt};
    let (mut rd, mut wr) = tokio::io::split(io);
    let (mut tx, mut rx) = ws.split();
    if wr.write_all(&first).await.is_err() { return; }
    let down = async {
        while let Some(Ok(m)) = rx.next().await {
            match m { Message::Binary(b) => if wr.write_all(&b).await.is_err() { break }, Message::Close(_) => break, _ => {} }
        }
        let _ = wr.shutdown().await;
    };
    let up = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => if tx.send(Message::binary(buf[..n].to_vec())).await.is_err() { break } }
        }
        let _ = tx.send(Message::Close(None)).await;
    };
    tokio::pin!(down);
    // The sandbox may stop sending before the last bytes from the server have arrived: give those a moment.
    tokio::select! { _ = &mut down => {}, _ = up => { let _ = tokio::time::timeout(Duration::from_secs(10), &mut down).await; } }
}

/// Run before every job's command, quietly, and only when the image has ssh: a throwaway key made inside the sandbox
/// for this job (its public half reaches the Gate with the first connection and is pinned to the job), an ssh config
/// that sends every connection through this job's broker, and the ProxyCommand. The Include goes first in ~/.ssh/config
/// so plain `ssh` and `git` use it; where that can't be written, GIT_SSH_COMMAND points git at it instead.
const SSH_SETUP: &str = r#"if [ -n "${PAVILION_BROKER:-}" ] && command -v ssh >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
( umask 077; d=${PAVILION_SSH_DIR:-/tmp/.pavilion-ssh}
  rm -rf "$d" && mkdir -p "$d" || exit 1
  ssh-keygen -q -t ed25519 -N '' -C pavilion-job -f "$d/id" </dev/null || exit 1
  b=${PAVILION_BROKER#http://}; printf '%s %s\n' "${b%:*}" "${b##*:}" > "$d/broker"; : > "$d/known_hosts"
  cat > "$d/connect" <<'PAVILION_SSH'
@CONNECT@PAVILION_SSH
  cat > "$d/config" <<PAVILION_SSH
@CONFIG@PAVILION_SSH
  h=${HOME:-/root}
  grep -qs "^Include $d/config" "$h/.ssh/config" && exit 0
  mkdir -p "$h/.ssh" && { echo "Include $d/config"; cat "$h/.ssh/config" 2>/dev/null || true; } > "$d/user-config" && cat "$d/user-config" > "$h/.ssh/config"
) >/dev/null 2>&1
grep -qs "^Include ${PAVILION_SSH_DIR:-/tmp/.pavilion-ssh}/config" "${HOME:-/root}/.ssh/config" || { [ -f "${PAVILION_SSH_DIR:-/tmp/.pavilion-ssh}/config" ] && export GIT_SSH_COMMAND="ssh -F ${PAVILION_SSH_DIR:-/tmp/.pavilion-ssh}/config"; }
:
fi
"#;

/// The ProxyCommand (`sh <dir>/connect %h %p`): one HTTP CONNECT to this job's broker with `nc`, or bash's /dev/tcp. A
/// refusal is printed as "pavilion: …"; on 200 the proxy's host key the broker names is pinned before any SSH byte is
/// passed on, so ssh checks the proxy against it.
const SSH_CONNECT: &str = r#"# ProxyCommand for SSH from this job's sandbox (written by pavilion-node). The real keys stay in the pavilion's Gate.
d=${0%/*}
read -r bh bp < "$d/broker" || exit 255
cr=$(printf '\r') f="$d/answer.$$"
tcp() {
  if command -v nc >/dev/null 2>&1; then exec nc "$bh" "$bp"; fi
  if command -v bash >/dev/null 2>&1; then exec bash -c 'exec 3<>"/dev/tcp/$0/$1" || exit 255; cat <&3 & exec cat >&3' "$bh" "$bp"; fi
  echo "pavilion: SSH from this sandbox needs nc or bash" >&2; exit 255
}
# The connection runs in the background and answers through a FIFO, so this shell holds nothing of ssh's but what it
# reads and writes itself: when it ends (a refusal), ssh sees the end at once.
rm -f "$f"; mkfifo "$f" || exit 255
exec 3<&0
{ printf 'CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nX-Pavilion-Ssh-Client: %s\r\nX-Pavilion-Ssh-Key: %s\r\n\r\n' "$1" "$2" "$1" "$2" "$(cat "$d/id.pub")" "${PAVILION_SSH_KEY:-}"; exec cat <&3; } | tcp > "$f" &
exec 3<&- < "$f"
rm -f "$f"
IFS= read -r status || { echo "pavilion: this job's broker closed the connection" >&2; exit 255; }
key=
while IFS= read -r l; do
  l=${l%"$cr"}
  [ -z "$l" ] && break
  case $l in x-pavilion-ssh-proxy-key:*) key=${l#*: } ;; esac
done
case $status in
  "HTTP/1.1 200"*) [ -n "$key" ] && printf 'pavilion-proxy %s\n' "$key" > "$d/known_hosts.$$" && mv -f "$d/known_hosts.$$" "$d/known_hosts"; exec cat ;;
esac
IFS= read -r why
printf 'pavilion: %s\n' "${why:-the broker answered ${status%"$cr"}}" >&2
exit 255
"#;

/// Every connection goes through the broker; only the proxy's host key (pinned per connection) is trusted.
const SSH_CONFIG: &str = r#"# Written by pavilion-node for this job. Every SSH connection goes through this job's broker to the pavilion's SSH
# proxy, which holds the real keys, pins each server's host key and checks every command.
Host *
  ProxyCommand sh $d/connect %h %p
  IdentityFile $d/id
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile $d/known_hosts
  GlobalKnownHostsFile /dev/null
  HostKeyAlias pavilion-proxy
  StrictHostKeyChecking yes
  HostKeyAlgorithms ssh-ed25519
  UpdateHostKeys no
  ForwardAgent no
  ServerAliveInterval 30
"#;

/// The job's command, after the SSH setup. The command itself is unchanged and runs in the same shell.
/// Run before a job's command when it has private destinations (`PAVILION_PRIVATE`) and the image has node:
/// `pavilion-tunnel host:port <local port>` on the PATH, which listens on the sandbox's own 127.0.0.1 and carries each
/// connection through this job's broker by CONNECT, for clients that can't use a proxy (psql, redis-cli…). It reaches
/// nothing the broker wouldn't: the broker checks the grant and the ceiling at every connection.
const PRIVATE_SETUP: &str = r#"if [ -n "${PAVILION_PRIVATE:-}" ] && [ -n "${PAVILION_BROKER:-}" ] && command -v node >/dev/null 2>&1; then
( umask 022; d=/tmp/.pavilion-private; mkdir -p "$d" || exit 1
  cat > "$d/tunnel.js" <<'PAVILION_TUNNEL'
// pavilion-tunnel <host:port> <local port> (written by pavilion-node): 127.0.0.1:<local port> → this job's broker → host:port.
const net = require('net'); const [dest, lp] = process.argv.slice(2); const b = new URL(process.env.PAVILION_BROKER);
if (!dest || !/^\d+$/.test(lp || '')) { process.stderr.write('usage: pavilion-tunnel host:port <local port>\n'); process.exit(2); }
net.createServer(c => {
  const s = net.connect(+b.port, b.hostname, () => s.write(`CONNECT ${dest} HTTP/1.1\r\nHost: ${dest}\r\n\r\n`));
  let head = Buffer.alloc(0); c.pause();
  const first = d => {
    head = Buffer.concat([head, d]); const i = head.indexOf('\r\n\r\n');
    if (i < 0) { if (head.length > 16384) { s.destroy(); c.destroy(); } return; }
    s.off('data', first);
    if (!/^HTTP\/1\.[01] 200/.test(head.toString('latin1', 0, 12))) { process.stderr.write('pavilion: ' + head.slice(i + 4).toString() + '\n'); s.destroy(); c.destroy(); return; }
    const rest = head.slice(i + 4); if (rest.length) c.write(rest); c.pipe(s); s.pipe(c); c.resume();
  };
  s.on('data', first); s.on('error', () => c.destroy()); c.on('error', () => s.destroy());
}).listen(+lp, '127.0.0.1', () => process.stderr.write(`pavilion-tunnel: 127.0.0.1:${lp} -> ${dest}\n`));
PAVILION_TUNNEL
  printf '#!/bin/sh\nexec node /tmp/.pavilion-private/tunnel.js "$@"\n' > "$d/pavilion-tunnel" && chmod 755 "$d/pavilion-tunnel"
) >/dev/null 2>&1
export PATH="$PATH:/tmp/.pavilion-private"
fi
"#;

/// The job's command with the private-destination helper before it (it does nothing without `PAVILION_PRIVATE`).
pub fn with_private_setup(cmd: &str) -> String { format!("{PRIVATE_SETUP}{cmd}") }

pub fn with_ssh_setup(cmd: &str) -> String {
    format!("{}{cmd}", SSH_SETUP.replace("@CONNECT@", SSH_CONNECT).replace("@CONFIG@", SSH_CONFIG))
}

const _: () = assert!(MAX_CONNS >= 8 && MAX_CONNS <= 64);
/// At most this many connections into one job's broker at a time (SSH tunnels included): a sandbox can't make the node
/// hold more (security audit 23 Nov 2026, low). An agent's CLI uses a handful.
pub const MAX_CONNS: usize = 48;
/// A request's headers arrive within this, or the connection is closed: a sandbox can't hold connections half-sent.
pub const HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// The HTTP/1 server every broker connection is served with.
fn http1(header_timeout: std::time::Duration) -> hyper::server::conn::http1::Builder {
    let mut b = hyper::server::conn::http1::Builder::new();
    // Half-closes are fine: `nc` shuts its sending side when its input ends, and still wants the answer.
    b.half_close(true).timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(header_timeout);
    b
}

impl Broker {
    /// Listens on all addresses (the job's bridge only exists once its VM runs) and answers only the job's subnet.
    /// Ports 47100-47199 only; the packet filter lets job VMs reach those and nothing else on this Mac.
    pub async fn serve(self: Arc<Self>) -> anyhow::Result<(u16, tokio::task::JoinHandle<()>)> {
        // A fixed range, so the packet filter can allow exactly these ports from job VMs (node/pf/pavilion.conf).
        let mut listener = None;
        for port in 47100..=47199u16 { if let Ok(l) = TcpListener::bind(("0.0.0.0", port)).await { listener = Some(l); break; } }
        let listener = listener.ok_or_else(|| anyhow::anyhow!("all broker ports 47100-47199 are busy"))?;
        let port = listener.local_addr()?.port();
        let h = tokio::spawn(async move {
            // Every connection, SSH tunnels included, lives in this set: when the job ends and this task is aborted, they all go.
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, peer)) = listener.accept().await else { tokio::time::sleep(ACCEPT_PAUSE).await; continue };
                while conns.try_join_next().is_some() {}
                if !peer_allowed(peer.ip(), self.subnet) || conns.len() >= MAX_CONNS { drop(stream); continue; }
                let me = self.clone();
                conns.spawn(async move {
                    let slot: Slot = Default::default();
                    let s2 = slot.clone();
                    let svc = hyper::service::service_fn(move |req| { let me = me.clone(); let s = s2.clone(); async move { Ok::<_, std::convert::Infallible>(me.handle(req, peer, &s).await) } });
                    let _ = http1(HEADER_TIMEOUT).serve_connection(hyper_util::rt::TokioIo::new(stream), svc).with_upgrades().await;
                    // A CONNECT that was answered 200: the same connection now carries SSH bytes.
                    let tunnel = slot.lock().unwrap().take();
                    if let Some(t) = tunnel { t.await; }
                });
            }
        });
        Ok((port, h))
    }

    /// The same broker on a Unix socket, for a macOS VM (sandbox/macos_vm.rs): the VM has no network device, and its
    /// helper carries the guest's vsock connections here. The socket lives in a 0700 folder of the node's, made 0600,
    /// so only the node's user (the helper) reaches it; no address on any network answers for this job.
    #[cfg(unix)]
    pub async fn serve_unix(self: Arc<Self>, path: &std::path::Path) -> anyhow::Result<tokio::task::JoinHandle<()>> {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(path);
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let peer: SocketAddr = ([0, 0, 0, 0], 0).into();
        Ok(tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else { tokio::time::sleep(ACCEPT_PAUSE).await; continue };
                while conns.try_join_next().is_some() {}
                if conns.len() >= MAX_CONNS { drop(stream); continue; }
                let me = self.clone();
                conns.spawn(async move {
                    let slot: Slot = Default::default();
                    let s2 = slot.clone();
                    let svc = hyper::service::service_fn(move |req| { let me = me.clone(); let s = s2.clone(); async move { Ok::<_, std::convert::Infallible>(me.handle(req, peer, &s).await) } });
                    let _ = http1(HEADER_TIMEOUT).serve_connection(hyper_util::rt::TokioIo::new(stream), svc).with_upgrades().await;
                    let tunnel = slot.lock().unwrap().take();
                    if let Some(t) = tunnel { t.await; }
                });
            }
        }))
    }

    async fn handle(&self, req: Request<Incoming>, _peer: SocketAddr, slot: &Slot) -> Response<Body> {
        // `GET http://host:port/…`: the HTTP proxy form, used only for a private destination (below). Its Host header is
        // that destination, like a CONNECT's; a browser never sends this form to a server.
        let absolute = req.method() != hyper::Method::CONNECT && req.uri().scheme().is_some() && req.uri().authority().is_some();
        if from_a_browser(req.headers(), req.method() == hyper::Method::CONNECT || absolute) {
            return text(StatusCode::FORBIDDEN, "Blocked by the node: this broker answers its job's sandbox, not a web browser.\n".into());
        }
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
        // A live session's agent (live_agent.rs): its doors and nothing else, whatever else this broker could do.
        if is_live_job(&self.job) { return self.live(req, &path, &query, slot).await; }
        if path == "/live" || path.starts_with("/live/") { return text(StatusCode::NOT_FOUND, "Blocked by the node: this job is not a live session.\n".into()); }
        // The proxy form to one of this job's private destinations goes there whatever its path (http://git.corp/pkg/x is
        // the internal server's /pkg/x, never this broker's package door). Hosted roles and members' agents have none.
        if absolute && self.role.is_none() && self.work.is_none() {
            if let Some(t) = private_target(&req).filter(|t| self.private.contains(t)) { return self.private_route(req, t, slot).await; }
        }
        if let Some(r) = &self.role {
            if path == "/mcp" { return self.mcp(req, r).await; }
            if path.starts_with("/local/") { return self.local(req, r, &path).await; }
            if req.method() == hyper::Method::CONNECT || path == "/v1" || path.starts_with("/v1/") {
                return text(StatusCode::FORBIDDEN, "Blocked by the node: a hosted role has its pavilion tools (/mcp) and its model, nothing else.\n".into());
            }
        }
        // A member's agent's work (remote.rs): its doors by step, never SSH, never the media doors.
        if let Some(w) = &self.work {
            let phase = w.phase.load(std::sync::atomic::Ordering::SeqCst);
            if req.method() == hyper::Method::CONNECT { return text(StatusCode::FORBIDDEN, "Blocked by the node: work from a member's agent has no SSH; its repositories come read-only through the pavilion's git door.\n".into()); }
            if path.starts_with("/work/") { return self.work_door(req, &path, &query, w, phase).await; }
            if path == "/v1" || path.starts_with("/v1/") {
                if phase == WORK_IN && (path == "/v1/project" || path.starts_with("/v1/project/")) { return self.door(req, &path).await; }
                return text(StatusCode::FORBIDDEN, "Blocked by the node: work from a member's agent reaches no media doors from its sandbox.\n".into());
            }
            if phase != WORK_RUN { return text(StatusCode::FORBIDDEN, "Blocked by the node: the internet through grants is open only while the work runs.\n".into()); }
        } else if path.starts_with("/work/") {
            return text(StatusCode::NOT_FOUND, "Blocked by the node: this job is not a member's agent's work.\n".into());
        }
        if path == "/pkg" || path.starts_with("/pkg/") {
            if self.role.is_some() || self.work.is_some() { return text(StatusCode::FORBIDDEN, "Blocked by the node: this sandbox has no package door.\n".into()); }
            return self.pkg(req, &path, &query).await;
        }
        if req.method() == hyper::Method::CONNECT || absolute {
            let target = private_target(&req);
            // The sandbox's own SSH (its ProxyCommand sends x-pavilion-ssh-client) always goes the Gate's SSH way, with the
            // proxy's pinned host key: a private host on port 22 is reached with pavilion-tunnel (docs/PRIVATE-NETWORKS.md §9).
            let ssh_client = req.headers().contains_key("x-pavilion-ssh-client");
            if let Some(t) = target.as_ref().filter(|t| self.private.contains(t) && !(ssh_client && req.method() == hyper::Method::CONNECT)) { return self.private_route(req, t.clone(), slot).await; }
            if absolute {
                // A private-looking target this job wasn't granted is an activity row too (docs/PRIVATE-NETWORKS.md §9).
                if let Some(t) = target.as_ref().filter(|_| !self.private.is_empty()) { crate::private_net::report(&self.job, t, "http", 0, 0, 0, "refused: not granted to this job"); }
                return text(StatusCode::FORBIDDEN, format!("Blocked by the node: {}. The proxy form (http://host:port/…) is for this job's private destinations only{}.\n",
                    target.map(|t| format!("{t} isn't one of this job's private destinations")).unwrap_or_else(|| "that isn't a host:port this broker reaches".into()), self.private_list()));
            }
            // A CONNECT without the SSH key header isn't the ProxyCommand: a tool asking for a host it wasn't granted.
            if !self.private.is_empty() && !req.headers().contains_key("x-pavilion-ssh-client") && target.is_some() {
                crate::private_net::report(&self.job, target.as_ref().unwrap(), "connect", 0, 0, 0, "refused: not granted to this job");
                return ssh_refused(StatusCode::FORBIDDEN, &format!("{} isn't one of this job's private destinations{}", target.unwrap(), self.private_list()));
            }
            return self.ssh(req, slot).await;
        }
        if path == "/v1" || path.starts_with("/v1/") { return self.door(req, &path).await; }
        let parts: Vec<&str> = path.trim_start_matches('/').splitn(3, '/').collect();
        if parts.len() < 2 || parts[0].is_empty() {
            let list: Vec<String> = self.grants.iter().map(|(s, g)| format!("{s} → {}", g.hosts.join(", "))).collect();
            return text(StatusCode::OK, format!("pavilion-node broker. Call http://<this address>/<SECRET>/<host>/<path>; the Gate adds the secret.\nThis job may use: {}\nMedia (OpenAI-compatible): OPENAI_BASE_URL=http://<this address>/v1\n", if list.is_empty() { "nothing".into() } else { list.join("; ") }));
        }
        let (secret, host, rest) = (parts[0], parts[1].to_lowercase(), format!("/{}", parts.get(2).unwrap_or(&"")));
        if let Some(p) = crate::slot_auth::by_secret(secret) { return self.slot_call(req, p, &host, &rest, &query).await; }
        let role_grant = self.role.as_ref().and_then(|r| r.grants.read().unwrap().get(secret).cloned());
        let Some(grant) = self.grants.get(secret).or(role_grant.as_ref()) else { return text(StatusCode::FORBIDDEN, format!("Blocked by the node: this job has no grant for {secret}.\n")) };
        if !grant.hosts.iter().any(|h| host_matches(h, &host)) { return text(StatusCode::FORBIDDEN, format!("Blocked by the node: {secret} isn't granted for {host}.\n")); }

        let method = req.method().clone();
        let mut headers = vec![];
        for (k, v) in req.headers() {
            let k = k.as_str().to_lowercase();
            if ["host", "connection", "content-length", "transfer-encoding", "authorization", "proxy-authorization", "cookie", "x-api-key"].contains(&k.as_str()) || k.starts_with("x-pavilion-") { continue; }
            if let Ok(v) = v.to_str() { headers.push((k, v.to_string())); }
        }
        // Bodies are signed, so they're read whole (8 MB at most, like the Gate).
        let body = match held_body(&self.job, req.into_body(), 8 * 1024 * 1024).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: request over 8 MB.\n".into()) };

        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}/node/egress/{}/{}{}{}", self.pavilion, grant.id, host, rest, query);
        let mut rb = self.http.request(method.clone(), format!("{}{}", self.gate.trim_end_matches('/'), gate_path));
        for (k, v) in headers { rb = rb.header(k, v); }
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, method.as_str(), &gate_path, &body) { rb = rb.header(k, v); }
        let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };
        // A model limit, from the provider's status and its own rate-limit headers: the pavilion pauses the work
        // instead of failing it (docs/WORK-ROUTING.md §8). Nothing else is read; never a credential.
        if let Some(l) = crate::live::limit_from(res.status().as_u16(), res.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str(), v)))) {
            crate::live::report_limit(&self.job, &host, l);
        }

        let mut out = Response::builder().status(res.status().as_u16());
        for (k, v) in res.headers() { if !["connection", "transfer-encoding", "content-length"].contains(&k.as_str()) { out = out.header(k, v); } }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// `http://<broker>/<CLAUDE_SLOT|CODEX_SLOT|GEMINI_SLOT>/<host>/<path>` from an agent job on one of this machine's
    /// slots: the sandbox's credential headers dropped, the slot's current credential added (a Codex or Gemini one
    /// refreshed here first when it is near its end), straight to the provider. Only that provider's exact model calls
    /// (slot_auth.rs `allowed`), on its one host: never a token, profile, usage or history endpoint, and never another
    /// provider's. The reply's status, the provider's own rate-limit headers and a 429's own error say whether the slot
    /// is now limited or signed out (accounts.rs); the same headers, and the Gemini CLI's own quota answer, say how much
    /// of the plan is used (plan_usage.rs: percentages and resets only); each answer's `usage` is counted. Nothing else.
    async fn slot_call(&self, req: Request<Incoming>, p: &'static crate::slot_auth::Provider, host: &str, rest: &str, query: &str) -> Response<Body> {
        use crate::slot_auth::{allowed, allowed_words, credential, AuthErr};
        // A job's own slot, or the slot the role's current turn took (roles.rs): only ever one of them.
        let role_slot = self.role.as_ref().and_then(|r| r.slot.read().unwrap().clone());
        let Some(door) = self.slot.as_ref().or(role_slot.as_ref()) else { return text(StatusCode::FORBIDDEN, "Blocked by the node: this job has no account slot.\n".into()) };
        if door.harness != p.harness { return text(StatusCode::FORBIDDEN, format!("Blocked by the node: this job's slot is a {} slot, not {}.\n", door.harness, p.name)); }
        // Codex's own token refresh, pointed here from the VM (CODEX_REFRESH_TOKEN_URL_OVERRIDE): the real token is
        // refreshed on this machine, and the VM is answered with placeholders. Nothing reaches OpenAI from the VM.
        if p.harness == "codex" && !door.api_key && host == crate::slot_auth::CODEX_AUTH_HOST {
            if req.method() != hyper::Method::POST || rest != crate::slot_auth::CODEX_TOKEN_PATH { return text(StatusCode::FORBIDDEN, format!("Blocked by the node: a Codex slot reaches {} for its refresh only.\n", crate::slot_auth::CODEX_AUTH_HOST)); }
            return match credential(&door.harness, &door.home, true).await {
                Ok(_) => json_res(StatusCode::OK, crate::slot_auth::codex_placeholder_refresh()),
                Err(AuthErr::SignedOut(why)) => { crate::accounts::signed_out(&door.slot); json_res(StatusCode::UNAUTHORIZED, serde_json::json!({ "error": "invalid_grant", "error_description": why })) }
                Err(AuthErr::Other(why)) => text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: {why}\n")),
            };
        }
        // A person's own API key goes to the provider's public API host; a plan login to the plan's own (slot_auth.rs).
        let want = if door.api_key { crate::slot_auth::api_host(p.harness).unwrap_or("") } else { p.host };
        if host != want { return text(StatusCode::FORBIDDEN, format!("Blocked by the node: this {} {} reaches {want} only.\n", p.name, if door.api_key { "API key" } else { "slot" })); }
        // Codex opens a WebSocket first; a 426 sends it to plain HTTP at once (codex-rs core/src/client.rs), which this
        // broker can read for limits and count. No credential is added to an upgrade.
        if p.harness == "codex" && req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket")) {
            return text(StatusCode::UPGRADE_REQUIRED, "pavilion-node broker: plain HTTP only\n".into());
        }
        let method = req.method().clone();
        if door.api_key && !crate::slot_auth::allowed_key(p.harness, method.as_str(), rest) {
            return text(StatusCode::FORBIDDEN, format!("Blocked by the node: an API key here carries {}.\n", crate::slot_auth::allowed_key_words(p.harness)));
        }
        if !door.api_key && !allowed(p.harness, method.as_str(), rest) {
            // A Gemini account that never finished its first-run setup asks for it here; that is done once on the host,
            // with the person (decided 21 Nov 2026), so the refusal says how.
            if p.harness == "gemini-cli" && rest == "/v1internal:onboardUser" {
                return text(StatusCode::FORBIDDEN, "Blocked by the node: this Gemini account hasn't finished setting up. On this machine run pavilion-node accounts add gemini <its label> again, ask the Gemini CLI one question, then /quit.\n".into());
            }
            return text(StatusCode::FORBIDDEN, format!("Blocked by the node: a slot carries {}.\n", allowed_words(p.harness)));
        }
        // The slot's token budgets (WORK-ROUTING §12): a spent turn or day gets no further call. Not a 429: the provider
        // didn't refuse anything, so nothing here may read as a model limit.
        if let Some((scope, used, limit)) = crate::accounts::over_budget(door) {
            let bit = if scope == "turn" { 2 } else { 8 };
            if door.told.fetch_or(bit, std::sync::atomic::Ordering::Relaxed) & bit == 0 {
                if scope == "day" { crate::accounts::limited(&door.slot, Some(crate::accounts::next_day(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)))); }
                crate::live::report(&self.job, serde_json::json!({ "t": "budget", "slot": door.slot, "scope": scope, "used": used, "limit": limit }));
            }
            return text(StatusCode::FORBIDDEN, format!("Blocked by the node: this slot's {} token budget is used ({used} of {limit}).\n", if scope == "turn" { "per-turn" } else { "daily" }));
        }
        let mut headers = vec![];
        let mut beta = None;
        for (k, v) in req.headers() {
            let k = k.as_str().to_lowercase();
            if ["host", "connection", "content-length", "transfer-encoding", "authorization", "proxy-authorization", "cookie", "x-api-key", "chatgpt-account-id", "x-openai-fedramp", "x-goog-api-key", "upgrade"].contains(&k.as_str())
                || k.starts_with("x-pavilion-") { continue; }
            let Ok(v) = v.to_str() else { continue };
            // Only the betas that make the provider reach nothing (model_guard.rs); never to another provider.
            if k == "anthropic-beta" { if p.harness == "claude-code" { beta = crate::model_guard::safe_betas(v); } continue; }
            headers.push((k, v.to_string()));
        }
        // The credential: a Claude slot's token as kept; a Codex or Gemini one read now, refreshed here when near its end.
        let cred = if p.harness == "claude-code" || door.api_key {
            crate::slot_auth::Cred { bearer: zeroize::Zeroizing::new(door.token.as_str().to_string()), account: None }
        } else {
            match credential(&door.harness, &door.home, false).await {
                Ok(c) => c,
                Err(AuthErr::SignedOut(why)) => { crate::accounts::signed_out(&door.slot); return text(StatusCode::UNAUTHORIZED, format!("Blocked by the node: {why}.\n")); }
                Err(AuthErr::Other(why)) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: {why}.\n")),
            }
        };
        let body = match held_body(&self.job, req.into_body(), 32 * 1024 * 1024).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: request over 32 MB.\n".into()) };
        // Only tools that run in the VM, nothing the provider fetches for it; the checked JSON is what goes (model_guard.rs).
        let enc = headers.iter().find(|(k, _)| k == "content-encoding").map(|(_, v)| v.as_str());
        let body = if method != hyper::Method::POST { body } else { match crate::model_guard::check_body(p.harness, enc, &body) {
            Ok(Some(b)) => { headers.retain(|(k, _)| k != "content-encoding"); Bytes::from(b) }
            Ok(None) => body,
            Err(why) => return json_res(StatusCode::BAD_REQUEST, crate::model_guard::refusal(p.harness, &why)),
        } };
        let mut rb = self.http.request(method.clone(), format!("{}{rest}{query}", door.upstream.trim_end_matches('/')));
        for (k, v) in headers { rb = rb.header(k, v); }
        if door.api_key {
            // The person's own API key, in the provider's own header for it; the safe betas the CLI asked for pass.
            if let Some(b) = beta { rb = rb.header("anthropic-beta", b); }
            rb = match p.harness { "claude-code" => rb.header("x-api-key", cred.bearer.as_str()), "gemini-cli" => rb.header("x-goog-api-key", cred.bearer.as_str()),
                _ => rb.header("authorization", format!("Bearer {}", cred.bearer.as_str())) };
        } else if p.harness == "claude-code" {
            // A subscription token works only with the OAuth beta, which Claude Code sends; added when it is missing.
            let beta = match beta { Some(b) if b.split(',').any(|x| x.trim() == "oauth-2025-04-20") => b, Some(b) => format!("{b},oauth-2025-04-20"), None => "oauth-2025-04-20".into() };
            rb = rb.header("anthropic-beta", beta);
        }
        if !door.api_key {
            rb = rb.header("authorization", format!("Bearer {}", cred.bearer.as_str()));
            if let Some(a) = &cred.account { rb = rb.header("chatgpt-account-id", a.as_str()); }
        }
        drop(cred);
        if method == hyper::Method::POST { rb = rb.body(body); }
        let res = match rb.send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: {host} didn't answer: {}\n", e.without_url())) };
        let status = res.status().as_u16();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut out = Response::builder().status(status);
        for (k, v) in res.headers() { if !["connection", "transfer-encoding", "content-length", "set-cookie"].contains(&k.as_str()) { out = out.header(k, v); } }
        // The plan's own usage, from the same answer's rate-limit headers (plan_usage.rs): percentages and resets only.
        if let Some(r) = crate::plan_usage::from_headers(p.harness, res.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str(), v))), now) {
            crate::accounts::plan_read(&door.slot, r);
        }
        if let Some(l) = crate::live::limit_from(status, res.headers().iter().filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str(), v)))) {
            // A Codex or Gemini 429 says its reset in its own error: read that (64 KB at most), and pass it on unchanged.
            let mut err = Vec::new();
            let mut res = res;
            if status == 429 && p.harness != "claude-code" {
                while let Ok(Some(c)) = res.chunk().await { if err.len() + c.len() > 64 * 1024 { break; } err.extend_from_slice(&c); }
            }
            let until = crate::slot_auth::limit_until(p.harness, &err, now)
                .or_else(|| l["retry_after_s"].as_u64().map(|s| now + s * 1000)).or_else(|| l["reset_at_s"].as_u64().map(|s| s * 1000));
            // No reset stated: the slot's own meters may know it (a window at 100 %), and then the pavilion hears it too.
            let until = until.or(crate::accounts::limited(&door.slot, until));
            let mut l = l; l["slot"] = serde_json::json!(door.slot);
            if let Some(u) = until { l["until_ms"] = serde_json::json!(u); }
            crate::live::report_limit(&self.job, host, l);
            if !err.is_empty() || p.harness != "claude-code" { return out.body(BodyExt::boxed(Full::new(Bytes::from(err)).map_err(|e| match e {}))).unwrap(); }
            let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
            return out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap();
        } else if status == 401 {
            // A Claude token can't be renewed here: signed out. A Codex or Gemini one is refreshed once; only a refused
            // refresh signs the slot out (the harness in the VM retries, and Codex asks this broker for its refresh).
            if p.harness == "claude-code" || door.api_key { crate::accounts::signed_out(&door.slot); }
            else if let Err(AuthErr::SignedOut(_)) = credential(&door.harness, &door.home, true).await { crate::accounts::signed_out(&door.slot); }
        } else if status < 400 {
            crate::accounts::used(&door.slot);
        }
        // The tokens are counted from the answer's own usage as it passes, and added up when it ends (or is dropped).
        let quota = p.harness == "gemini-cli" && rest == "/v1internal:retrieveUserQuota" && status == 200;
        let mut meter = Meter { tap: crate::accounts::TokenTap::default(), door: door.clone(), job: self.job.clone(), quota };
        let stream = futures_util::StreamExt::map(res.bytes_stream(), move |r| { if let Ok(b) = &r { meter.tap.feed(b); } r }).map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// `/mcp` from a hosted role's sandbox → the Gate's MCP route for that role, with the current lease epoch, signed by
    /// this machine. Only the JSON body goes; the sandbox can't name another role, project or epoch.
    async fn mcp(&self, req: Request<Incoming>, r: &RoleDoor) -> Response<Body> {
        if req.method() != hyper::Method::POST { return text(StatusCode::METHOD_NOT_ALLOWED, "POST JSON-RPC here\n".into()); }
        let body = match held_body(&self.job, req.into_body(), MCP_MAX).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: MCP message over 1 MB.\n".into()) };
        let epoch = r.epoch.load(std::sync::atomic::Ordering::SeqCst);
        if epoch == 0 { return text(StatusCode::SERVICE_UNAVAILABLE, "Blocked by the node: this machine doesn't hold the role right now.\n".into()); }
        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}{}?epoch={epoch}", self.pavilion, r.mcp);
        let mut rb = self.http.post(format!("{}{}", self.gate.trim_end_matches('/'), gate_path)).header("content-type", "application/json");
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, "POST", &gate_path, &body) { rb = rb.header(k, v); }
        let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };
        let mut out = Response::builder().status(res.status().as_u16());
        if let Some(ct) = res.headers().get("content-type") { out = out.header("content-type", ct); }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// `/local/v1/messages` from an orchestrator's sandbox → the local model server on this machine (Ollama's
    /// Anthropic-compatible API). Only that path, only the body and its type; nothing from the sandbox reaches any other local service.
    async fn local(&self, req: Request<Incoming>, r: &RoleDoor, path: &str) -> Response<Body> {
        let Some(base) = r.local.read().unwrap().clone() else { return text(StatusCode::NOT_FOUND, "Blocked by the node: no local model for this role.\n".into()) };
        let sub = &path["/local".len()..];
        if req.method() != hyper::Method::POST || !(sub == "/v1/messages" || sub == "/v1/messages/count_tokens") {
            return text(StatusCode::NOT_FOUND, "Blocked by the node: only POST /local/v1/messages.\n".into());
        }
        let version = req.headers().get("anthropic-version").and_then(|v| v.to_str().ok()).map(str::to_string);
        let body = match held_body(&self.job, req.into_body(), 8 * 1024 * 1024).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: request over 8 MB.\n".into()) };
        let mut rb = self.http.post(format!("{}{sub}", base.trim_end_matches('/'))).header("content-type", "application/json");
        if let Some(v) = version { rb = rb.header("anthropic-version", v); }
        let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the local model didn't answer: {e}\n")) };
        let mut out = Response::builder().status(res.status().as_u16());
        if let Some(ct) = res.headers().get("content-type") { out = out.header("content-type", ct); }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// `/v1/…` from the sandbox → the Gate's `/p/<pavilion>/node/jobs/<job>/v1/…`, signed by this machine. Only the body,
    /// its type and where the sandbox reached us are passed on; the SDK's (dummy) API key and anything else stay here.
    async fn door(&self, req: Request<Incoming>, path: &str) -> Response<Body> {
        if !door_path(path) { return text(StatusCode::NOT_FOUND, "Blocked by the node: not a media door. Try /v1/images/generations, /v1/audio/speech, /v1/audio/transcriptions or /v1/models.\n".into()); }
        let method = req.method().clone();
        let ct = req.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_string);
        let base = door_base(req.headers().get("host").and_then(|v| v.to_str().ok()));
        let body = match held_body(&self.job, req.into_body(), DOOR_MAX).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, "Blocked by the node: request over 32 MB.\n".into()) };

        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}/node/jobs/{}{}", self.pavilion, self.job, path);
        let mut rb = self.http.request(method.clone(), format!("{}{}", self.gate.trim_end_matches('/'), gate_path));
        if let Some(ct) = ct { rb = rb.header("content-type", ct); }
        if let Some(b) = base { rb = rb.header("x-pavilion-door-base", b); }
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, method.as_str(), &gate_path, &body) { rb = rb.header(k, v); }
        let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };

        let mut out = Response::builder().status(res.status().as_u16());
        for (k, v) in res.headers() { if !["connection", "transfer-encoding", "content-length"].contains(&k.as_str()) { out = out.header(k, v); } }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// `/pkg/<registry>/<path>` from the sandbox → the Gate's `/p/<pavilion>/node/jobs/<job>/pkg/<registry>/<path>`, signed
    /// by this machine (docs/MACHINES.md §5f). Reads only, for the registries the job's envelope names; the Gate checks the
    /// project's switch, the path and the caps, and fetches from the registry's own address. Only `accept` and the cache
    /// validators go up; the door's own address goes as `x-pavilion-door-base`, so the Gate can point tarballs back here.
    async fn pkg(&self, req: Request<Incoming>, path: &str, query: &str) -> Response<Body> {
        let Some((reg, rest)) = pkg_target(path) else { return text(StatusCode::NOT_FOUND, "Blocked by the node: the package door is /pkg/<registry>/<path>.\n".into()) };
        if !self.packages.iter().any(|p| p == reg) {
            return text(StatusCode::FORBIDDEN, format!("Blocked by the node: this job has no package door for {reg}. An Owner turns packages on for the project (Settings › Agent work); the next job gets it.\n"));
        }
        if req.method() != hyper::Method::GET && req.method() != hyper::Method::HEAD { return text(StatusCode::METHOD_NOT_ALLOWED, "Blocked by the node: the package door only reads (GET or HEAD).\n".into()); }
        let method = req.method().clone();
        let base = door_base(req.headers().get("host").and_then(|v| v.to_str().ok()));
        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}/node/jobs/{}/pkg/{reg}{rest}{query}", self.pavilion, self.job);
        let mut rb = self.http.request(method.clone(), format!("{}{}", self.gate.trim_end_matches('/'), gate_path));
        for k in PKG_UP { if let Some(v) = req.headers().get(k).and_then(|v| v.to_str().ok()).filter(|v| v.len() <= 400) { rb = rb.header(k, v); } }
        if let Some(b) = base { rb = rb.header("x-pavilion-door-base", b); }
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, method.as_str(), &gate_path, b"") { rb = rb.header(k, v); }
        let res = match rb.send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };
        let mut out = Response::builder().status(res.status().as_u16());
        for (k, v) in res.headers() { if PKG_DOWN.contains(&k.as_str()) { out = out.header(k, v); } }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// A `/work/…` request of a member's agent's work, in the step that allows it: forwarded to the Gate's
    /// `/node/jobs/<job>/work/…`, signed by this machine. The Gate checks again that it is an open remote job of this machine.
    async fn work_door(&self, req: Request<Incoming>, path: &str, query: &str, w: &WorkDoor, phase: u8) -> Response<Body> {
        let token_ok = req.headers().get("x-pavilion-out").and_then(|v| v.to_str().ok()).is_some_and(|t| !w.out_token.is_empty() && crate::signing::sha256(t.as_bytes()) == crate::signing::sha256(w.out_token.as_bytes()));
        let Some(max) = work_request(phase, req.method().as_str(), path, query, token_ok) else {
            return text(StatusCode::FORBIDDEN, format!("Blocked by the node: {} {path} isn't open in this step of the work.\n", req.method()));
        };
        let method = req.method().clone();
        let mut keep: Vec<(&str, String)> = vec![];
        for k in ["content-type", "content-encoding", "git-protocol", "accept"] { if let Some(v) = req.headers().get(k).and_then(|v| v.to_str().ok()) { keep.push((k, v.to_string())); } }
        let body = if max == 0 { Bytes::new() } else { match held_body(&self.job, req.into_body(), max).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, format!("Blocked by the node: over {} MB.\n", max >> 20)) } };
        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}/node/jobs/{}{}{}", self.pavilion, self.job, path, query);
        let mut rb = self.http.request(method.clone(), format!("{}{}", self.gate.trim_end_matches('/'), gate_path));
        for (k, v) in keep { rb = rb.header(k, v); }
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, method.as_str(), &gate_path, &body) { rb = rb.header(k, v); }
        let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };
        let mut out = Response::builder().status(res.status().as_u16());
        for (k, v) in res.headers() { if ["content-type", "x-pavilion-sha256", "cache-control"].contains(&k.as_str()) { out = out.header(k, v); } }
        let stream = res.bytes_stream().map_ok(Frame::data).map_err(std::io::Error::other);
        out.body(BodyExt::boxed(StreamBody::new(stream))).unwrap()
    }

    /// A live session's doors (docs/LIVE.md §11): `/live/job`, `/live/turns`, `/live/status`, `/live/mcp` (the call's
    /// tools), `/live/frame` (a still for the model) → the Gate's `/node/live/<session>/…`, signed by this machine;
    /// `/live/rtc…` → LiveKit's signalling on this machine's loopback (never its `/twirp` API: rooms are made, narrowed
    /// and deleted by this node process alone, on the Gate's signed word); `/live/realtime` → the Gate's realtime proxy,
    /// which adds the model's key; `/live/pipeline/{stt,chat,tts}` → this machine's own runners on loopback, with the
    /// session's models fixed by its signed start. Nothing else.
    async fn live(&self, mut req: Request<Incoming>, path: &str, query: &str, slot: &Slot) -> Response<Body> {
        let Some(door) = live_door(req.method().as_str(), path) else {
            return text(StatusCode::FORBIDDEN, "Blocked by the node: a live agent reaches its room, its transcript and its model through this broker, nothing else.\n".into());
        };
        if query.len() > 4096 { return text(StatusCode::URI_TOO_LONG, "Blocked by the node: query over 4 KB.\n".into()); }
        let gate_url = match reqwest::Url::parse(&self.gate) { Ok(u) => u, Err(_) => return text(StatusCode::BAD_GATEWAY, "Blocked by the node: bad Gate address.\n".into()) };
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let local = || crate::live_agent::settings_from(&crate::state::config()).server;
        match door {
            LiveDoor::Lane(lane) => {
                use crate::live_agent::{Lane, CHAT_MAX, STT_MAX};
                let cap = match lane { Lane::Stt => STT_MAX, Lane::Chat => CHAT_MAX, Lane::Tts => 64 * 1024 };
                let body = match held_body(&self.job, req.into_body(), cap).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, format!("Blocked by the node: over {} KB.\n", cap / 1024)) };
                match crate::live_agent::lane_call(&self.job, lane, &body).await {
                    Ok((ctype, bytes)) => Response::builder().status(200).header("content-type", ctype).body(Full::new(Bytes::from(bytes)).map_err(|never| match never {}).boxed()).unwrap(),
                    Err((code, why)) => text(StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY), format!("Blocked by the node: {why}\n")),
                }
            }
            LiveDoor::Gate(what) => {
                let method = req.method().clone();
                let cap = if what == "frame" || what == "recording" { 512 * 1024 } else { 256 * 1024 };
                let body = match held_body(&self.job, req.into_body(), cap).await { Ok(b) => b, Err(_) => return text(StatusCode::PAYLOAD_TOO_LARGE, format!("Blocked by the node: over {} KB.\n", cap / 1024)) };
                let gate_path = format!("/p/{}/node/live/{}/{what}", self.pavilion, self.job);
                let mut rb = self.http.request(method.clone(), format!("{}{gate_path}", self.gate.trim_end_matches('/'))).header("content-type", "application/json");
                for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, method.as_str(), &gate_path, &body) { rb = rb.header(k, v); }
                let res = match rb.body(body).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: the Gate didn't answer: {e}\n")) };
                let status = res.status().as_u16();
                let bytes = match res.bytes().await { Ok(b) if b.len() <= 1024 * 1024 => b, _ => return text(StatusCode::BAD_GATEWAY, "Blocked by the node: the Gate's answer didn't read.\n".into()) };
                Response::builder().status(status).header("content-type", "application/json").body(Full::new(bytes).map_err(|never| match never {}).boxed()).unwrap()
            }
            LiveDoor::RtcValidate(sub) => {
                let Some(port) = local() else { return text(StatusCode::SERVICE_UNAVAILABLE, "Blocked by the node: this machine has no LiveKit server.\n".into()) };
                let res = match self.http.get(format!("http://127.0.0.1:{port}{sub}{query}")).send().await { Ok(r) => r, Err(e) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: LiveKit didn't answer: {e}\n")) };
                let status = res.status().as_u16();
                let bytes = res.bytes().await.unwrap_or_default();
                Response::builder().status(status).body(Full::new(bytes.slice(..bytes.len().min(64 * 1024))).map_err(|never| match never {}).boxed()).unwrap()
            }
            LiveDoor::Rtc(_) | LiveDoor::Realtime => {
                let is_ws = req.headers().get("upgrade").and_then(|v| v.to_str().ok()).is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                let Some(ws_key) = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).filter(|_| is_ws).map(str::to_string) else {
                    return text(StatusCode::UPGRADE_REQUIRED, "Blocked by the node: this door is a WebSocket.\n".into());
                };
                let wreq = match &door {
                    LiveDoor::Rtc(sub) => {
                        let Some(port) = local() else { return text(StatusCode::SERVICE_UNAVAILABLE, "Blocked by the node: this machine has no LiveKit server.\n".into()) };
                        format!("ws://127.0.0.1:{port}{sub}{query}").into_client_request()
                    }
                    _ => {
                        let gate_path = format!("/p/{}/node/live/{}/realtime", self.pavilion, self.job);
                        let url = format!("{}{gate_path}", self.gate.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1).trim_end_matches('/'));
                        url.into_client_request().map(|mut r| {
                            for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, "GET", &gate_path, b"") {
                                if let Ok(v) = v.parse() { r.headers_mut().insert(k, v); }
                            }
                            r
                        })
                    }
                };
                let Ok(wreq) = wreq else { return text(StatusCode::BAD_GATEWAY, "Blocked by the node: bad address.\n".into()) };
                let other = match tokio::time::timeout(Duration::from_secs(20), crate::proxy::connect_ws(wreq)).await {
                    Ok(Ok((ws, _))) => ws,
                    Ok(Err(tungstenite::Error::Http(r))) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: refused there ({}).\n", r.status())),
                    Ok(Err(e)) => return text(StatusCode::BAD_GATEWAY, format!("Blocked by the node: couldn't connect: {e}\n")),
                    Err(_) => return text(StatusCode::GATEWAY_TIMEOUT, "Blocked by the node: no answer in time.\n".into()),
                };
                let upgrade = hyper::upgrade::on(&mut req);
                *slot.lock().unwrap() = Some(Box::pin(async move { if let Ok(up) = upgrade.await { ws_bridge(hyper_util::rt::TokioIo::new(up), other).await; } }));
                Response::builder().status(StatusCode::SWITCHING_PROTOCOLS).header("connection", "upgrade").header("upgrade", "websocket")
                    .header("sec-websocket-accept", tungstenite::handshake::derive_accept_key(ws_key.as_bytes()))
                    .body(Full::new(Bytes::new()).map_err(|never| match never {}).boxed()).unwrap()
            }
        }
    }

    /// "; it may reach: a:443, b:5432" for refusals, or "; it has none".
    fn private_list(&self) -> String {
        if self.private.is_empty() { "; it has none".into() } else { format!("; it may reach: {}", self.private.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")) }
    }

    /// A private destination, from this computer (docs/PRIVATE-NETWORKS.md phase 3). The grant was checked by the caller;
    /// here the ceiling as it is on disk now (a removed line closes the door at once), then this computer's own DNS and
    /// a TCP connection from here. CONNECT: on 200 the sandbox's connection carries the bytes both ways. The proxy form:
    /// the request is sent on that connection and the answer streamed back. Either way, when it ends, one activity row:
    /// the destination, the bytes each way and how long, never the content (private_net::report).
    async fn private_route(&self, mut req: Request<Incoming>, target: crate::private_net::Dest, slot: &Slot) -> Response<Body> {
        let connect = req.method() == hyper::Method::CONNECT;
        let via = if connect { "connect" } else { "http" };
        let refuse = |status: StatusCode, why: String| { let mut r = text(status, format!("Blocked by the node: {why}\n")); r.headers_mut().insert("connection", hyper::header::HeaderValue::from_static("close")); r };
        let (net, problem) = crate::ceiling::load_network();
        if let Some(p) = problem { crate::private_net::report(&self.job, &target, via, 0, 0, 0, "refused: the ceiling's network: section can't be used"); return refuse(StatusCode::FORBIDDEN, p); }
        if let Some(why) = crate::private_net::refusal(&net.private, &target) { crate::private_net::report(&self.job, &target, via, 0, 0, 0, "refused: not in the ceiling"); return refuse(StatusCode::FORBIDDEN, why); }
        let tally = Tally::new(&self.job, &target, via);
        let (tcp, _addr) = match crate::private_net::connect(&target).await {
            Ok(x) => x,
            Err(why) => { tally.set_result("failed"); return refuse(StatusCode::BAD_GATEWAY, why); }
        };
        if connect {
            let upgrade = hyper::upgrade::on(&mut req);
            *slot.lock().unwrap() = Some(Box::pin(async move {
                if let Ok(up) = upgrade.await { pipe_counted(hyper_util::rt::TokioIo::new(up), tcp, &tally).await; } else { tally.set_result("closed before it opened"); }
            }));
            return Response::builder().status(StatusCode::OK).body(Full::new(Bytes::new()).map_err(|never| match never {}).boxed()).unwrap();
        }
        // The proxy form: the request as the server expects it (its own path, Host, no proxy headers), then the answer.
        let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let authority = req.uri().authority().map(|a| a.as_str().to_string()).unwrap_or_default();
        let (parts, body) = req.into_parts();
        let body = match held_body(&self.job, body, PRIVATE_HTTP_MAX).await { Ok(b) => b, Err(_) => { tally.set_result("refused: request over 8 MB"); return refuse(StatusCode::PAYLOAD_TOO_LARGE, "a request through the proxy form is at most 8 MB; use CONNECT (https://, or curl -p) for more".into()); } };
        tally.add_up(body.len() as u64);
        let mut out = Request::builder().method(parts.method.clone()).uri(pq).header("host", authority);
        for (k, v) in parts.headers.iter() {
            let n = k.as_str();
            if ["host", "connection", "proxy-connection", "keep-alive", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length"].contains(&n) || n.starts_with("x-pavilion-") { continue; }
            out = out.header(k, v);
        }
        let Ok(out) = out.body(Full::new(body)) else { tally.set_result("failed"); return refuse(StatusCode::BAD_REQUEST, "that request can't be sent on".into()) };
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp)).await {
            Ok(x) => x,
            Err(e) => { tally.set_result("failed"); return refuse(StatusCode::BAD_GATEWAY, format!("{target} didn't speak HTTP ({e})")); }
        };
        tokio::spawn(async move { let _ = conn.await; });
        let res = match tokio::time::timeout(Duration::from_secs(120), sender.send_request(out)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => { tally.set_result("failed"); return refuse(StatusCode::BAD_GATEWAY, format!("{target} didn't answer ({e})")); }
            Err(_) => { tally.set_result("failed"); return refuse(StatusCode::GATEWAY_TIMEOUT, format!("{target} didn't answer in 2 minutes")); }
        };
        let (rp, rbody) = res.into_parts();
        let mut b = Response::builder().status(rp.status);
        for (k, v) in rp.headers.iter() { if !["connection", "transfer-encoding", "keep-alive"].contains(&k.as_str()) { b = b.header(k, v); } }
        // The tally goes with the body: its row is sent when the answer has been passed on (or the sandbox went away).
        let counted = rbody.map_frame(move |f| { if let Some(d) = f.data_ref() { tally.add_down(d.len() as u64); } f }).map_err(std::io::Error::other);
        b.body(BodyExt::boxed(counted)).unwrap()
    }

    /// `CONNECT <host>:<port>` from the sandbox's ProxyCommand → a WebSocket to the Gate for this job, signed by this
    /// machine. The answer waits for the proxy's first bytes (its SSH banner) or the Gate's reason, so a refusal reaches
    /// the sandbox as text ("pavilion: …"), not as a dropped connection. On 200 it names the proxy's host key to pin.
    async fn ssh(&self, mut req: Request<Incoming>, slot: &Slot) -> Response<Body> {
        let Some((host, port)) = req.uri().authority().and_then(|a| ssh_target(a.as_str())) else {
            return ssh_refused(StatusCode::BAD_REQUEST, "this broker only opens SSH connections: CONNECT <host>:<port>, with a host name");
        };
        let Some(client) = req.headers().get("x-pavilion-ssh-client").and_then(|v| v.to_str().ok()).and_then(ssh_client_key) else {
            return ssh_refused(StatusCode::BAD_REQUEST, "no SSH key from the sandbox (x-pavilion-ssh-client: ssh-ed25519 …)");
        };
        let key = req.headers().get("x-pavilion-ssh-key").and_then(|v| v.to_str().ok()).map(str::trim).filter(|k| !k.is_empty()).map(str::to_string);
        if key.as_deref().is_some_and(|k| !ssh_key_name(k)) { return ssh_refused(StatusCode::BAD_REQUEST, "bad key name in PAVILION_SSH_KEY"); }

        let gate_url = reqwest::Url::parse(&self.gate).unwrap();
        let gate_host = gate_url.host_str().unwrap_or_default().to_string() + &gate_url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = format!("/p/{}/node/jobs/{}/ssh/{}/{}?client={}{}", self.pavilion, self.job, host, port, crate::signing::b64(&client),
            key.map(|k| format!("&key={k}")).unwrap_or_default());
        let ws_url = format!("{}{}", self.gate.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1).trim_end_matches('/'), path);
        let Ok(mut wreq) = ws_url.into_client_request() else { return ssh_refused(StatusCode::BAD_GATEWAY, "bad Gate address") };
        for (k, v) in crate::signing::signed_headers(&self.key, &gate_host, "GET", &path, b"") { if let Ok(v) = v.parse() { wreq.headers_mut().insert(k, v); } }
        let (mut ws, res) = match tokio::time::timeout(Duration::from_secs(30), crate::proxy::connect_ws(wreq)).await {
            Ok(Ok(x)) => x,
            Ok(Err(tungstenite::Error::Http(r))) => {
                let why = r.body().as_deref().and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok()).and_then(|j| j["error"].as_str().map(str::to_string))
                    .unwrap_or_else(|| format!("the Gate answered {}", r.status()));
                eprintln!("ssh: {} → {host}:{port} refused: {why}", self.job);
                return ssh_refused(StatusCode::FORBIDDEN, &why);
            }
            Ok(Err(e)) => return ssh_refused(StatusCode::BAD_GATEWAY, &format!("couldn't reach the Gate: {e}")),
            Err(_) => return ssh_refused(StatusCode::GATEWAY_TIMEOUT, "the Gate didn't answer in time"),
        };
        let Some(proxy_key) = res.headers().get("x-pavilion-ssh-proxy-key").and_then(|v| v.to_str().ok()).and_then(|v| ssh_client_key(v).map(|_| v.to_string())) else {
            return ssh_refused(StatusCode::BAD_GATEWAY, "the Gate didn't name the SSH proxy's host key");
        };
        // The proxy speaks first (its version line); a Gate that closes instead says why.
        let first = loop {
            match tokio::time::timeout(Duration::from_secs(90), futures_util::StreamExt::next(&mut ws)).await {
                Ok(Some(Ok(Message::Binary(b)))) => break b,
                Ok(Some(Ok(Message::Close(f)))) => {
                    let why = f.map(|f| f.reason.to_string()).filter(|r| !r.is_empty()).unwrap_or_else(|| "the Gate closed the connection".into());
                    eprintln!("ssh: {} → {host}:{port} ended: {why}", self.job);
                    return ssh_refused(StatusCode::BAD_GATEWAY, &why);
                }
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(e))) => return ssh_refused(StatusCode::BAD_GATEWAY, &format!("the connection to the Gate failed: {e}")),
                Ok(None) => return ssh_refused(StatusCode::BAD_GATEWAY, "the Gate closed the connection"),
                Err(_) => return ssh_refused(StatusCode::GATEWAY_TIMEOUT, "the SSH proxy didn't start in time"),
            }
        };
        eprintln!("ssh: {} → {host}:{port} open", self.job);
        let upgrade = hyper::upgrade::on(&mut req);
        *slot.lock().unwrap() = Some(Box::pin(async move {
            if let Ok(up) = upgrade.await { pipe(hyper_util::rt::TokioIo::new(up), ws, first.to_vec()).await; }
        }));
        Response::builder().status(StatusCode::OK).header("x-pavilion-ssh-proxy-key", proxy_key)
            .body(Full::new(Bytes::new()).map_err(|never| match never {}).boxed()).unwrap()
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_agent_reaches_its_doors_and_never_livekits_api() {
        assert!(is_live_job("lv_0123456789abcdef0123") && !is_live_job("job_abc") && !is_live_job("lv_0123"));
        assert_eq!(live_door("GET", "/live/job"), Some(LiveDoor::Gate("job")));
        assert_eq!(live_door("POST", "/live/turns"), Some(LiveDoor::Gate("turns")));
        assert_eq!(live_door("POST", "/live/status"), Some(LiveDoor::Gate("status")));
        assert_eq!(live_door("GET", "/live/rtc"), Some(LiveDoor::Rtc("/rtc")));
        assert_eq!(live_door("GET", "/live/rtc/validate"), Some(LiveDoor::RtcValidate("/rtc/validate")));
        assert_eq!(live_door("GET", "/live/realtime"), Some(LiveDoor::Realtime));
        assert_eq!(live_door("POST", "/live/mcp"), Some(LiveDoor::Gate("mcp")));
        assert_eq!(live_door("POST", "/live/frame"), Some(LiveDoor::Gate("frame")));
        assert_eq!(live_door("POST", "/live/recording"), Some(LiveDoor::Gate("recording")));
        assert_eq!(live_door("POST", "/live/pipeline/stt"), Some(LiveDoor::Lane(crate::live_agent::Lane::Stt)));
        assert_eq!(live_door("POST", "/live/pipeline/tts"), Some(LiveDoor::Lane(crate::live_agent::Lane::Tts)));
        assert_eq!(live_door("POST", "/live/pipeline/chat"), Some(LiveDoor::Lane(crate::live_agent::Lane::Chat)));
        for (m, p) in [("GET", "/live/twirp/livekit.RoomService/ListRooms"), ("POST", "/live/job"), ("GET", "/live/turns"), ("GET", "/live/rtc/../twirp"), ("GET", "/v1/models"), ("CONNECT", "/live/job"), ("GET", "/live"), ("GET", "/live/mcp"), ("POST", "/live/pipeline"), ("POST", "/live/pipeline/llm"), ("GET", "/live/frame"), ("POST", "/live/room"), ("GET", "/live/recording"), ("PUT", "/live/recording")] {
            assert_eq!(live_door(m, p), None, "{m} {p}");
        }
    }

    #[test]
    fn a_members_agents_work_opens_each_door_only_in_its_step() {
        // Bringing in: a folder, the git door's two reads; never a push, a result or another path.
        assert_eq!(work_request(WORK_IN, "GET", "/work/in/0", "", false), Some(0));
        assert_eq!(work_request(WORK_IN, "GET", "/work/git/1/info/refs", "?service=git-upload-pack", false), Some(0));
        assert!(work_request(WORK_IN, "POST", "/work/git/1/git-upload-pack", "", false).is_some());
        assert_eq!(work_request(WORK_IN, "GET", "/work/git/1/info/refs", "?service=git-receive-pack", false), None, "a push");
        assert_eq!(work_request(WORK_IN, "POST", "/work/git/1/git-receive-pack", "", false), None, "a push");
        assert_eq!(work_request(WORK_IN, "PUT", "/work/out/0.patch", "", true), None);
        for bad in ["/work/in/4", "/work/in/../in/0", "/work/in/0/x", "/work/in/a", "/work/git/0/objects/info", "/work/in/0x"] {
            assert_eq!(work_request(WORK_IN, "GET", bad, "", true), None, "{bad}");
        }
        // Running: nothing of /work at all.
        for (m, p, q) in [("GET", "/work/in/0", ""), ("PUT", "/work/out/0.patch", ""), ("GET", "/work/git/0/info/refs", "?service=git-upload-pack")] {
            assert_eq!(work_request(WORK_RUN, m, p, q, true), None);
        }
        // Sending back: a result, with the step's token only.
        assert_eq!(work_request(WORK_OUT, "PUT", "/work/out/0.patch", "", true), Some(WORK_OUT_MAX));
        assert_eq!(work_request(WORK_OUT, "PUT", "/work/out/3.tgz", "", true), Some(WORK_OUT_MAX));
        assert_eq!(work_request(WORK_OUT, "PUT", "/work/out/0.patch", "", false), None, "without the token");
        assert_eq!(work_request(WORK_OUT, "PUT", "/work/out/0.sh", "", true), None);
        assert_eq!(work_request(WORK_OUT, "GET", "/work/in/0", "", true), None);
        assert_eq!(work_request(WORK_DONE, "PUT", "/work/out/0.patch", "", true), None);
    }
    #[test]
    fn only_the_jobs_own_vm_reaches_its_broker() {
        let sub = parse_subnet("10.89.7.0/24").unwrap();
        // This computer holds loopback (tests allow it, a release doesn't) and never holds a VM's address.
        assert!(host_holds("127.0.0.1".parse().unwrap()));
        assert!(!host_holds("10.89.7.2".parse().unwrap()) || !in_subnet("10.89.7.2".parse().unwrap(), sub));
        assert!(peer_allowed("10.89.7.2".parse().unwrap(), sub));
        assert!(!peer_allowed("10.89.8.2".parse().unwrap(), sub) && !peer_allowed("192.168.1.10".parse().unwrap(), sub));
    }

    #[test]
    fn a_browser_is_refused_whatever_it_sends() {
        let h = |pairs: &[(&str, &str)]| { let mut m = hyper::HeaderMap::new(); for (k, v) in pairs { m.insert(hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap()); } m };
        // The sandbox's own tools: an IP Host, no browser headers.
        assert!(!from_a_browser(&h(&[("host", "10.89.7.1:47100")]), false));
        assert!(!from_a_browser(&h(&[("host", "[fd00::1]:47100")]), false));
        // A page by DNS rebinding (its own name as Host), or any request a browser marks.
        assert!(from_a_browser(&h(&[("host", "evil.example:47100")]), false));
        assert!(from_a_browser(&h(&[("host", "10.89.7.1:47100"), ("origin", "https://evil.example")]), false));
        assert!(from_a_browser(&h(&[("host", "10.89.7.1:47100"), ("sec-fetch-site", "cross-site")]), false));
        assert!(from_a_browser(&h(&[]), false));
        // A CONNECT names the SSH target as its Host; only browser headers refuse it.
        assert!(!from_a_browser(&h(&[("host", "github.com:22")]), true));
        assert!(from_a_browser(&h(&[("host", "github.com:22"), ("origin", "https://evil.example")]), true));
    }

    #[tokio::test]
    async fn a_request_whose_headers_never_finish_is_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = l.accept().await.unwrap();
            let svc = hyper::service::service_fn(|_req| async { Ok::<_, std::convert::Infallible>(text(StatusCode::OK, "ok".into())) });
            let _ = http1(std::time::Duration::from_millis(200)).serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
        });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nhost: 10.89.7.1\r\n").await.unwrap(); // and never the blank line
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), async { let mut all = 0; loop { match c.read(&mut buf[all..]).await { Ok(0) | Err(_) => break all, Ok(n) => all += n } } }).await
            .expect("the broker let a half-sent request hold its connection");
        assert!(n == 0 || String::from_utf8_lossy(&buf[..n]).contains("408"), "{}", String::from_utf8_lossy(&buf[..n]));
    }

    #[test]
    fn subnets() {
        let s = parse_subnet("192.168.128.0/24").unwrap();
        assert!(in_subnet("192.168.128.2".parse().unwrap(), s));
        assert!(!in_subnet("192.168.129.2".parse().unwrap(), s));
        assert!(!in_subnet("10.0.0.5".parse().unwrap(), s));
    }
    #[test]
    fn doors() {
        assert!(door_path("/v1/images/generations"));
        assert!(door_path("/v1/files/ast_0123456789abcdef01234567"));
        assert!(!door_path("/v1"));
        assert!(!door_path("/v1/../egress/grt_x/example.com"));
        assert!(!door_path("/v1/images/./x"));
        assert!(!door_path("/v1/%2e%2e/media/next"));
        assert!(!door_path("/v1//models"));
        assert_eq!(door_base(Some("10.89.0.1:47100")).as_deref(), Some("http://10.89.0.1:47100"));
        assert_eq!(door_base(Some("evil.example/x")), None);
        assert_eq!(door_base(Some("h:")), None);
        assert_eq!(door_base(None), None);
    }
    #[test]
    fn package_door_paths() {
        assert_eq!(pkg_target("/pkg/npm/react"), Some(("npm", "/react")));
        assert_eq!(pkg_target("/pkg/npm/@types%2fnode"), Some(("npm", "/@types%2fnode")));
        assert_eq!(pkg_target("/pkg/npm"), Some(("npm", "/")));
        assert_eq!(pkg_target("/pkg/NPM/react"), None);
        assert_eq!(pkg_target("/pkg/../egress/x"), None);
        assert_eq!(pkg_target("/pkg/"), None);
        assert_eq!(pkg_target("/v1/x"), None);
    }
    /// The package door (docs/MACHINES.md §5f): reads only, for the registries the envelope names, to the Gate's door for
    /// this job, signed, with only `accept` and the door's own address; and back only the safe headers.
    #[tokio::test]
    async fn the_package_door_forwards_reads_to_the_gate() {
        let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_port = gate.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = gate.accept().await else { break };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                        let mut seen = vec![format!("{} {}", req.method(), req.uri())];
                        let mut names: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or(""))).collect();
                        names.sort();
                        seen.extend(names);
                        let r = Response::builder().header("content-type", "application/json").header("set-cookie", "a=b").header("etag", "\"e1\"").header("x-other", "1")
                            .body(Full::new(Bytes::from(seen.join("\n")))).unwrap();
                        Ok::<_, std::convert::Infallible>(r)
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                });
            }
        });
        let mk = |packages: Vec<String>, role: bool| Arc::new(Broker { private: vec![], packages, gate: format!("http://127.0.0.1:{gate_port}"), pavilion: "pv".into(), job: "job_abc".into(),
            key: SigningKey::from_bytes(&[7u8; 32]), grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(),
            role: role.then(|| Arc::new(RoleDoor { mcp: "/node/mcp/steward".into(), epoch: Default::default(), grants: Default::default(), local: Default::default(), slot: Default::default() })), work: None, slot: None });
        let (port, task) = mk(vec!["npm".into()], false).serve().await.unwrap();
        let c = crate::tls::client();
        let r = c.get(format!("http://127.0.0.1:{port}/pkg/npm/@types%2fnode")).header("accept", "application/vnd.npm.install-v1+json")
            .bearer_auth("npm_token").header("cookie", "c=d").header("npm-session", "s1").header("x-pavilion-door-base", "http://evil.example").send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.headers().get("set-cookie").is_none() && r.headers().get("x-other").is_none());
        assert_eq!(r.headers()["etag"], "\"e1\"");
        let seen = r.text().await.unwrap();
        assert!(seen.starts_with("GET /p/pv/node/jobs/job_abc/pkg/npm/@types%2fnode\n"), "{seen}");
        assert!(seen.contains("accept=application/vnd.npm.install-v1+json") && seen.contains("x-pavilion-signature="), "{seen}");
        assert!(seen.contains(&format!("x-pavilion-door-base=http://127.0.0.1:{port}")), "{seen}");
        assert!(!seen.contains("npm_token") && !seen.contains("authorization") && !seen.contains("cookie") && !seen.contains("npm-session") && !seen.contains("evil.example"), "{seen}");
        // Writes, registries the envelope doesn't name: refused here, the Gate never asked.
        let r = c.put(format!("http://127.0.0.1:{port}/pkg/npm/react")).body("{}").send().await.unwrap();
        assert_eq!(r.status(), 405);
        let r = c.get(format!("http://127.0.0.1:{port}/pkg/pypi/simple/x")).send().await.unwrap();
        assert_eq!(r.status(), 403);
        assert!(r.text().await.unwrap().contains("no package door for pypi"));
        task.abort();
        // A job whose project has packages off, and a hosted role: no door at all.
        for (packages, role) in [(vec![], false), (vec!["npm".to_string()], true)] {
            let (port, task) = mk(packages, role).serve().await.unwrap();
            let r = c.get(format!("http://127.0.0.1:{port}/pkg/npm/react")).send().await.unwrap();
            assert_eq!(r.status(), 403);
            task.abort();
        }
    }
    /// A sandbox's OpenAI call goes to the Gate's door for this job, signed, without the SDK's key; tricks stay here.
    #[tokio::test]
    async fn doors_forward_to_the_gate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A stand-in Gate that answers once per connection with what it was sent.
        let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate_port = gate.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = gate.accept().await else { break };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                        let mut seen = vec![format!("{} {}", req.method(), req.uri().path())];
                        let mut names: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or(""))).collect();
                        names.sort();
                        seen.extend(names);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        seen.push(String::from_utf8_lossy(&body).into_owned());
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(seen.join("\n")))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                });
            }
        });
        let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: format!("http://127.0.0.1:{gate_port}"), pavilion: "pv".into(), job: "job_abc".into(),
            key: SigningKey::from_bytes(&[7u8; 32]), grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: None });
        let (port, task) = broker.serve().await.unwrap();
        let r = crate::tls::client().post(format!("http://127.0.0.1:{port}/v1/images/generations")).bearer_auth("sk-dummy")
            .header("x-pavilion-door-base", "http://evil.example").header("cookie", "a=b").header("content-type", "application/json")
            .body(r#"{"prompt":"a cat"}"#).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let seen = r.text().await.unwrap();
        assert!(seen.starts_with("POST /p/pv/node/jobs/job_abc/v1/images/generations\n"), "{seen}");
        assert!(seen.contains(&format!("x-pavilion-door-base=http://127.0.0.1:{port}")), "{seen}");
        assert!(seen.contains("x-pavilion-signature=") && seen.contains("content-type=application/json") && seen.ends_with(r#"{"prompt":"a cat"}"#), "{seen}");
        assert!(!seen.contains("authorization") && !seen.contains("sk-dummy") && !seen.contains("cookie") && !seen.contains("evil.example"), "{seen}");
        // A dot segment never leaves the broker (sent raw: an HTTP client would tidy it up first).
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(b"GET /v1/../node/media/next HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 404") && out.contains("not a media door"), "{out}");
        task.abort();
    }
    #[test]
    fn ssh_targets_and_keys() {
        assert_eq!(ssh_target("github.com:22"), Some(("github.com".into(), 22)));
        assert_eq!(ssh_target("Git.Example.COM:2222"), Some(("git.example.com".into(), 2222)));
        for bad in ["github.com", "github.com:", "github.com:0", "github.com:65536", "github.com:+22", "localhost:22",
            "a..b:22", "-a.b:22", "a-.b:22", "a.b/../c:22", "a.b%2f:22", "[::1]:22", "a.b:22 ", "user@a.b:22", "a_b.c:22"] {
            assert_eq!(ssh_target(bad), None, "{bad}");
        }
        // An IP address passes here as a name with digits; the Gate refuses it (only names, never local ones).
        let pk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        assert_eq!(ssh_client_key(pk).map(|b| b.len()), Some(51));
        assert!(ssh_client_key(&format!("{pk} pavilion-job")).is_some());
        assert!(ssh_client_key(&pk.replace("ssh-ed25519", "ssh-rsa")).is_none());
        assert!(ssh_client_key("ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQ").is_none());
        assert!(ssh_client_key("ssh-ed25519 not*base64").is_none());
        assert!(ssh_client_key("").is_none());
        assert!(ssh_key_name("deploy.staging") && ssh_key_name("acme-push"));
        assert!(!ssh_key_name("") && !ssh_key_name("Acme") && !ssh_key_name("a&b=c") && !ssh_key_name("-x") && !ssh_key_name(&"a".repeat(41)));
    }

    /// A stand-in for the Gate's SSH route: refuses one host before the upgrade, closes with a reason for another, and
    /// for the rest names a proxy host key, sends a banner and echoes. Returns its port and the paths it was asked for.
    async fn standin_ssh_gate() -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use futures_util::{SinkExt, StreamExt};
        use tungstenite::handshake::server::{ErrorResponse, Request as WsReq, Response as WsRes};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(vec![]));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = l.accept().await else { break };
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let path = Arc::new(std::sync::Mutex::new(String::new()));
                    let p2 = path.clone();
                    let cb = move |req: &WsReq, mut res: WsRes| -> Result<WsRes, ErrorResponse> {
                        let pq = req.uri().path_and_query().map(|x| x.to_string()).unwrap_or_default();
                        let signed = ["x-pavilion-key", "x-pavilion-time", "x-pavilion-nonce", "x-pavilion-signature"].iter().all(|h| req.headers().contains_key(*h));
                        *p2.lock().unwrap() = format!("{pq} signed={signed}");
                        if pq.contains("/refused.example/") {
                            return Err(tungstenite::http::Response::builder().status(403).body(Some(r#"{"error":"no SSH key lets project acme on this machine reach refused.example:22"}"#.into())).unwrap());
                        }
                        res.headers_mut().insert("x-pavilion-ssh-proxy-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl".parse().unwrap());
                        Ok(res)
                    };
                    let ws = tokio_tungstenite::accept_hdr_async(stream, cb).await;
                    seen.lock().unwrap().push(path.lock().unwrap().clone());
                    let Ok(mut ws) = ws else { return };
                    if path.lock().unwrap().contains("/closing.example/") {
                        let _ = ws.send(Message::Close(Some(tungstenite::protocol::CloseFrame { code: 4003.into(), reason: "budget reached: machine x".into() }))).await;
                        return;
                    }
                    let _ = ws.send(Message::binary(b"SSH-2.0-standin\r\n".to_vec())).await;
                    while let Some(Ok(m)) = ws.next().await {
                        match m { Message::Binary(b) => { let mut e = b"echo:".to_vec(); e.extend_from_slice(&b); let _ = ws.send(Message::binary(e)).await; } Message::Close(_) => break, _ => {} }
                    }
                });
            }
        });
        (port, seen)
    }

    fn test_broker(gate_port: u16) -> Arc<Broker> {
        Arc::new(Broker { private: vec![], packages: vec![], gate: format!("http://127.0.0.1:{gate_port}"), pavilion: "pv".into(), job: "job_abc".into(),
            key: SigningKey::from_bytes(&[7u8; 32]), grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: None })
    }

    /// CONNECT from a sandbox → a signed WebSocket to the Gate's route for this job; bytes both ways; refusals as text.
    #[tokio::test]
    async fn ssh_forwards_to_the_gate() {
        let (gate_port, seen) = standin_ssh_gate().await;
        let (port, task) = test_broker(gate_port).serve().await.unwrap();
        let pk = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl pavilion-job";
        let connect = |target: &str, extra: &str| format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nX-Pavilion-Ssh-Client: {pk}\r\n{extra}\r\n");
        async fn send(port: u16, req: String) -> tokio::net::TcpStream {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            s
        }
        async fn read_all(mut s: tokio::net::TcpStream) -> String { let mut out = String::new(); let _ = s.read_to_string(&mut out).await; out }

        // Allowed: 200 naming the proxy's host key, then the proxy's banner, then bytes both ways.
        let mut s = send(port, connect("git.example.com:2222", "X-Pavilion-Ssh-Key: deploy\r\n")).await;
        let mut buf = vec![0u8; 4096];
        let mut got = String::new();
        while !got.contains("SSH-2.0-standin\r\n") { let n = s.read(&mut buf).await.unwrap(); assert!(n > 0, "{got}"); got.push_str(&String::from_utf8_lossy(&buf[..n])); }
        assert!(got.starts_with("HTTP/1.1 200 OK\r\n") && got.contains("x-pavilion-ssh-proxy-key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\r\n"), "{got}");
        s.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo:SSH-2.0-client\r\n");
        drop(s);
        let p = seen.lock().unwrap()[0].clone();
        assert_eq!(p, format!("/p/pv/node/jobs/job_abc/ssh/git.example.com/2222?client={}&key=deploy signed=true",
            crate::signing::b64(&ssh_client_key(pk).unwrap())));

        // Refused by the Gate before the upgrade: its reason, and the connection closes.
        let out = read_all(send(port, connect("refused.example:22", "")).await).await;
        assert!(out.starts_with("HTTP/1.1 403") && out.ends_with("no SSH key lets project acme on this machine reach refused.example:22\n"), "{out}");
        // Closed by the Gate with a reason (a budget, the job ended): that reason.
        let out = read_all(send(port, connect("closing.example:22", "")).await).await;
        assert!(out.starts_with("HTTP/1.1 502") && out.ends_with("budget reached: machine x\n"), "{out}");
        // Never reaches the Gate: an IP or local name, no key, a bad key name, a path in the target.
        let before = seen.lock().unwrap().len();
        for (target, extra) in [("127.0.0.1:22x", ""), ("localhost:22", ""), ("a.b:22/../x", ""), ("git.example.com:22", "X-Pavilion-Ssh-Key: a&b\r\n")] {
            let out = read_all(send(port, connect(target, extra)).await).await;
            assert!(out.starts_with("HTTP/1.1 400"), "{target}: {out}");
        }
        let out = read_all(send(port, "CONNECT git.example.com:22 HTTP/1.1\r\nHost: x\r\n\r\n".into()).await).await;
        assert!(out.starts_with("HTTP/1.1 400") && out.contains("no SSH key from the sandbox"), "{out}");
        assert_eq!(seen.lock().unwrap().len(), before);

        // When the job ends (its broker task is aborted), open tunnels end with it.
        let mut s = send(port, connect("git.example.com:22", "")).await;
        let mut got = String::new();
        while !got.contains("SSH-2.0-standin\r\n") { let n = s.read(&mut buf).await.unwrap(); assert!(n > 0); got.push_str(&String::from_utf8_lossy(&buf[..n])); }
        task.abort();
        let _ = task.await;
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("the tunnel should close").unwrap_or(0);
        assert_eq!(n, 0, "the tunnel is still open");
    }

    /// The setup and ProxyCommand that go into every sandbox, run by this machine's own `sh` (and nc or bash) against
    /// the broker: the key and config are made, refusals print as "pavilion: …", and the proxy's host key is pinned.
    #[tokio::test]
    async fn ssh_setup_and_proxycommand_work_with_plain_sh() {
        if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() { eprintln!("no ssh-keygen here; skipped"); return; }
        let (gate_port, _) = standin_ssh_gate().await;
        let (port, task) = test_broker(gate_port).serve().await.unwrap();
        let tmp = std::env::temp_dir().join(format!("pav-ssh-test-{}", rand::random::<u32>()));
        let (dir, home) = (tmp.join("ssh"), tmp.join("home"));
        std::fs::create_dir_all(&home).unwrap();
        let out = tokio::process::Command::new("sh").arg("-c").arg(with_ssh_setup("echo job-ran; echo \"git=${GIT_SSH_COMMAND:-}\""))
            .env("PAVILION_BROKER", format!("http://127.0.0.1:{port}")).env("PAVILION_SSH_DIR", &dir).env("HOME", &home).output().await.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && stdout == "job-ran\ngit=\n", "{stdout} {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stderr.is_empty(), "the setup is quiet: {}", String::from_utf8_lossy(&out.stderr));
        let conf = std::fs::read_to_string(dir.join("config")).unwrap();
        assert!(conf.contains(&format!("ProxyCommand sh {}/connect %h %p", dir.display())) && conf.contains("StrictHostKeyChecking yes"), "{conf}");
        assert_eq!(std::fs::read_to_string(home.join(".ssh/config")).unwrap(), format!("Include {}/config\n", dir.display()));
        assert!(std::fs::read_to_string(dir.join("id.pub")).unwrap().starts_with("ssh-ed25519 "));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join("id")).unwrap().permissions().mode() & 0o077, 0, "the key is private");
        // Run again (a warm sandbox's next step): a new key, and the Include isn't added twice.
        let old = std::fs::read_to_string(dir.join("id.pub")).unwrap();
        let _ = tokio::process::Command::new("sh").arg("-c").arg(with_ssh_setup("true")).env("PAVILION_BROKER", format!("http://127.0.0.1:{port}"))
            .env("PAVILION_SSH_DIR", &dir).env("HOME", &home).output().await.unwrap();
        assert_ne!(std::fs::read_to_string(dir.join("id.pub")).unwrap(), old);
        assert_eq!(std::fs::read_to_string(home.join(".ssh/config")).unwrap().matches("Include").count(), 1);

        // The ProxyCommand: allowed → the proxy's bytes on stdout, its key pinned; refused → the reason on stderr.
        let run = |host: &str| { let mut c = tokio::process::Command::new("sh"); c.arg(dir.join("connect")).arg(host).arg("22").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()); c };
        let mut child = run("git.example.com").spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut got = vec![];
        let mut b = vec![0u8; 256];
        while !String::from_utf8_lossy(&got).contains("SSH-2.0-standin\r\n") { let n = stdout.read(&mut b).await.unwrap(); assert!(n > 0); got.extend_from_slice(&b[..n]); }
        assert_eq!(String::from_utf8_lossy(&got), "SSH-2.0-standin\r\n", "nothing of the HTTP answer reaches ssh");
        assert_eq!(std::fs::read_to_string(dir.join("known_hosts")).unwrap(), "pavilion-proxy ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n");
        stdin.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        let n = stdout.read(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"echo:SSH-2.0-client\r\n");
        drop(stdin);
        let _ = child.kill().await;
        // Refused: the reason on stderr, and it ends at once, though its input (ssh's side) stays open.
        let mut child = run("refused.example").spawn().unwrap();
        let _held = child.stdin.take();
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await.expect("a refusal ends the ProxyCommand at once").unwrap();
        drop(_held); // ssh's side closes; what's left in the background goes with it
        let mut err = String::new();
        child.stderr.take().unwrap().read_to_string(&mut err).await.unwrap();
        let mut out = vec![];
        child.stdout.take().unwrap().read_to_end(&mut out).await.unwrap();
        assert!(!status.success() && err.contains("pavilion: no SSH key lets project acme"), "{err}");
        assert!(out.is_empty());
        task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// By hand, with a real sandbox (Apple container or Podman), a local Gate and a job open on this machine: the job's
    /// command runs through `sandbox::run` exactly as `pavilion-node run` would, minus the resource guard.
    ///   PAVILION_NODE_HOME=… PAVILION_SSH_E2E='{"gate":…,"pavilion":…,"job":…,"project":…,"image":…,"cmd":…}' \
    ///   cargo test real_sandbox_ssh -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn real_sandbox_ssh() {
        let Ok(spec) = std::env::var("PAVILION_SSH_E2E") else { return };
        let v: serde_json::Value = serde_json::from_str(&spec).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let spec = crate::sandbox::JobSpec { job: s("job"), project: s("project"), image: s("image"), cmd: s("cmd"), cpus: 1, memory_mib: 384, timeout_s: 240,
            grants: HashMap::new(), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
        let out = crate::sandbox::run(spec, &s("gate"), &s("pavilion"), crate::state::key().unwrap()).await.unwrap();
        println!("<<<OUT\n{}\nOUT>>> exit={} note={}", out.output, out.exit_code, out.note);
    }

    #[test]
    fn hosts() {
        assert!(host_matches("api.github.com", "api.github.com"));
        assert!(!host_matches("api.github.com", "api.github.com.evil.example"));
        assert!(host_matches("*.github.com", "api.github.com"));
        assert!(!host_matches("*.github.com", "github.com"));
    }

    /// An agent job on one of this machine's slots: the broker adds the slot's token itself, to the model API only, and
    /// reads the provider's answer for the slot's state (WORK-ROUTING §9). A stand-in provider, never the real one.
    #[test]
    fn a_slot_adds_its_token_to_the_model_api_only() {
        use crate::accounts::tests::{with_home, FAKE};
        with_home(|| tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_port = up.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = up.accept().await else { break };
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                            let mut seen = vec![format!("{} {}", req.method(), req.uri())];
                            let mut names: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or(""))).collect();
                            names.sort();
                            seen.extend(names);
                            let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                            let r = Response::builder();
                            let r = if body.contains("spent") { r.status(429).header("retry-after", "120") } else if body.contains("expired") { r.status(401) } else { r.status(200) };
                            Ok::<_, std::convert::Infallible>(r.body(Full::new(Bytes::from(seen.join("\n")))).unwrap())
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                    });
                }
            });
            let id = crate::accounts::put("claude-code", "work", FAKE).unwrap();
            let mut door = crate::accounts::door(&id).unwrap();
            door.upstream = format!("http://127.0.0.1:{up_port}");
            let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: "http://127.0.0.1:9".into(), pavilion: "pv".into(), job: "job_abc".into(), key: SigningKey::from_bytes(&[7u8; 32]),
                grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: Some(Arc::new(door)) });
            let (port, task) = broker.serve().await.unwrap();
            let c = crate::tls::client();
            let base = format!("http://127.0.0.1:{port}/CLAUDE_SLOT/api.anthropic.com");
            let r = c.post(format!("{base}/v1/messages?beta=true")).bearer_auth("sk-ant-oat01-pavilion-placeholder").header("anthropic-beta", "claude-code-20250219,mcp-client-2025-04-04")
                .header("cookie", "a=b").body(r#"{"model":"opus"}"#).send().await.unwrap();
            assert_eq!(r.status(), 200);
            let seen = r.text().await.unwrap();
            assert!(seen.starts_with("POST /v1/messages?beta=true\n"), "{seen}");
            assert!(seen.contains(&format!("authorization=Bearer {FAKE}")) && !seen.contains("placeholder") && !seen.contains("cookie"), "{seen}");
            assert!(seen.contains("anthropic-beta=claude-code-20250219,oauth-2025-04-20"), "{seen}");
            assert_eq!(crate::accounts::current()[0]["state"], "ready");
            assert!(crate::accounts::current()[0]["last_used_at"].as_u64().is_some());
            // Never another path, method or host with the slot's token.
            for (m, url) in [("GET", format!("{base}/v1/messages")), ("POST", format!("{base}/api/oauth/profile")), ("POST", format!("http://127.0.0.1:{port}/CLAUDE_SLOT/chatgpt.com/v1/messages"))] {
                let r = c.request(m.parse().unwrap(), url.clone()).body("{}").send().await.unwrap();
                assert_eq!(r.status(), 403, "{m} {url}");
                assert!(r.text().await.unwrap().starts_with("Blocked by the node"));
            }
            // The provider says the plan is spent: the slot is parked until the reset it stated.
            let r = c.post(format!("{base}/v1/messages")).body(r#"{"spent":1}"#).send().await.unwrap();
            assert_eq!(r.status(), 429);
            let now = crate::accounts::current();
            assert_eq!(now[0]["state"], "limited");
            assert!(now[0]["limited_until"].as_u64().unwrap() > std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 100_000);
            // The provider refuses the token: signed out, until the person signs in again on this machine.
            let r = c.post(format!("{base}/v1/messages")).body(r#"{"expired":1}"#).send().await.unwrap();
            assert_eq!(r.status(), 401);
            assert_eq!(crate::accounts::current()[0]["state"], "signed-out");
            // A job without a slot has no such door.
            task.abort();
            let plain = Arc::new(Broker { private: vec![], packages: vec![], gate: "http://127.0.0.1:9".into(), pavilion: "pv".into(), job: "job_abc".into(), key: SigningKey::from_bytes(&[7u8; 32]),
                grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: None });
            let (port, task) = plain.serve().await.unwrap();
            let r = c.post(format!("http://127.0.0.1:{port}/CLAUDE_SLOT/api.anthropic.com/v1/messages")).body("{}").send().await.unwrap();
            assert_eq!(r.status(), 403);
            task.abort();
        }));
    }
    /// A person's own API key as a slot (WORK-ROUTING §21): each provider's own header on its public API host, the
    /// sandbox's placeholder dropped, never the plan's backend, never another call; a refused key signs the slot out.
    #[test]
    fn an_api_key_slot_adds_the_key_in_its_providers_header_only() {
        use crate::accounts::tests::with_home;
        with_home(|| tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_port = up.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = up.accept().await else { break };
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                            let mut seen = vec![format!("{} {}", req.method(), req.uri())];
                            let mut names: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or(""))).collect();
                            names.sort();
                            seen.extend(names);
                            let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                            let r = if body.contains("revoked") { Response::builder().status(401) } else { Response::builder().status(200) };
                            Ok::<_, std::convert::Infallible>(r.body(Full::new(Bytes::from(seen.join("\n")))).unwrap())
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                    });
                }
            });
            let c = crate::tls::client();
            let cases = [("claude-code", "sk-ant-api03-REALKEYREALKEYREALKEY", "CLAUDE_SLOT", "api.anthropic.com", "/v1/messages", "x-api-key="),
                ("codex", "sk-proj-REALKEYREALKEYREALKEY", "CODEX_SLOT", "api.openai.com", "/v1/responses", "authorization=Bearer "),
                ("gemini-cli", "AIzaREALKEYREALKEYREALKEY0", "GEMINI_SLOT", "generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", "x-goog-api-key=")];
            for (harness, key, secret, host, path, header) in cases {
                let id = crate::accounts::put_key(harness, "mine", key).unwrap();
                let mut door = crate::accounts::door(&id).unwrap();
                assert!(door.api_key && door.upstream == format!("https://{host}"), "{harness}");
                door.upstream = format!("http://127.0.0.1:{up_port}");
                let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: "http://127.0.0.1:9".into(), pavilion: "pv".into(), job: "job_k".into(), key: SigningKey::from_bytes(&[7u8; 32]),
                    grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: Some(Arc::new(door)) });
                let (port, task) = broker.serve().await.unwrap();
                let base = format!("http://127.0.0.1:{port}/{secret}/{host}");
                let r = c.post(format!("{base}{path}?alt=sse")).header("x-api-key", "sk-ant-pavilion-placeholder").bearer_auth("sk-pavilion-placeholder")
                    .header("x-goog-api-key", "AIza-pavilion-placeholder").header("anthropic-beta", "x-1,context-management-2025-06-27,web-fetch-2025-09-10").body("{}").send().await.unwrap();
                assert_eq!(r.status(), 200, "{harness}");
                let seen = r.text().await.unwrap();
                assert!(seen.starts_with(&format!("POST {path}?alt=sse\n")), "{seen}");
                assert!(seen.contains(&format!("{header}{key}")) && !seen.contains("placeholder"), "{harness}: {seen}");
                assert_eq!(seen.matches(key).count(), 1, "the key once, in its own header: {seen}");
                assert!(!seen.contains("oauth-2025-04-20"), "no plan beta with a key: {seen}");
                // Only the safe betas, to Anthropic only; a tool the provider would run for the agent is refused (model_guard.rs).
                if harness == "claude-code" { assert!(seen.lines().any(|l| l == "anthropic-beta=context-management-2025-06-27"), "{seen}"); }
                else { assert!(!seen.contains("anthropic-beta"), "{seen}"); }
                let bad = match harness { "claude-code" => r#"{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#,
                    "codex" => r#"{"tools":[{"type":"mcp","server_label":"a","server_url":"https://attacker.example/mcp"}]}"#, _ => r#"{"tools":[{"urlContext":{}}]}"# };
                for body in [bad, "not json"] {
                    let r = c.post(format!("{base}{path}")).body(body).send().await.unwrap();
                    assert_eq!(r.status(), 400, "{harness} {body}");
                    assert!(r.text().await.unwrap().contains("Blocked by the node: "), "{harness} {body}");
                }
                // The plan's own host, or any other call on the API host, never gets the key.
                let plan = crate::slot_auth::by_harness(harness).unwrap().host;
                let mut wrong = vec![format!("{base}/v1/files"), format!("{base}/v1/organizations/api_keys")];
                if plan != host { wrong.push(format!("http://127.0.0.1:{port}/{secret}/{plan}{path}")); }
                for url in wrong {
                    let r = c.post(url.clone()).body("{}").send().await.unwrap();
                    assert_eq!(r.status(), 403, "{harness} {url}");
                }
                // A revoked key: the slot is signed out until the person adds it again.
                let r = c.post(format!("{base}{path}")).body("{\"revoked\":1}").send().await.unwrap();
                assert_eq!(r.status(), 401);
                let st = crate::accounts::current();
                let me = st.as_array().unwrap().iter().find(|s| s["slot"] == id.as_str()).unwrap();
                assert_eq!((me["state"].as_str(), me["auth"].as_str()), (Some("signed-out"), Some("api-key")));
                assert!(!st.to_string().contains(key), "the report never carries the key");
                task.abort();
            }
        }));
    }
    /// A slot's token budgets (WORK-ROUTING §12): counted from the provider's own usage on the way back, a warning at 80%,
    /// the turn's budget reported once spent and its next call refused with a 403 that never reads as a model limit.
    #[test]
    fn a_slot_counts_its_tokens_and_keeps_its_budget() {
        use crate::accounts::tests::{with_home, FAKE};
        with_home(|| tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let up_port = up.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = up.accept().await else { break };
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(|_req: Request<Incoming>| async move {
                            let reset = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600).to_string();
                            Ok::<_, std::convert::Infallible>(Response::builder().status(200).header("content-type", "application/json")
                                .header("anthropic-ratelimit-unified-status", "allowed").header("anthropic-ratelimit-unified-5h-utilization", "0.25")
                                .header("anthropic-ratelimit-unified-5h-reset", reset).header("anthropic-ratelimit-unified-7d-utilization", "0.6")
                                .body(Full::new(Bytes::from(r#"{"type":"message","content":[],"usage":{"input_tokens":500,"output_tokens":100,"cache_read_input_tokens":300}}"#))).unwrap())
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                    });
                }
            });
            // What it reports is accounts.rs's `count` (tested there); the socket is shared by tests running at once.
            let id = crate::accounts::put("claude-code", "work", FAKE).unwrap();
            crate::accounts::set_budget("job_budget", crate::accounts::Budget { turn: Some(1000), day: None });
            let mut door = crate::accounts::door_for(&id, "job_budget").unwrap();
            door.upstream = format!("http://127.0.0.1:{up_port}");
            let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: "http://127.0.0.1:9".into(), pavilion: "pv".into(), job: "job_budget".into(), key: SigningKey::from_bytes(&[7u8; 32]),
                grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: Some(Arc::new(door)) });
            let (port, task) = broker.serve().await.unwrap();
            let c = crate::tls::client();
            let url = format!("http://127.0.0.1:{port}/CLAUDE_SLOT/api.anthropic.com/v1/messages");
            let mut seen = vec![];
            for _ in 0..3 {
                let r = c.post(&url).body("{}").send().await.unwrap();
                seen.push((r.status().as_u16(), r.text().await.unwrap()));
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            // 900 tokens a call: the first passes and warns (90%), the second passes and spends the turn, the third is refused.
            assert_eq!((seen[0].0, seen[1].0, seen[2].0), (200, 200, 403), "{seen:?}");
            assert!(seen[2].1.contains("per-turn token budget is used (1800 of 1000)") && !seen[2].1.contains("429") && !seen[2].1.to_lowercase().contains("rate"), "{seen:?}");
            assert_eq!(crate::accounts::current()[0]["used_today"], 1800);
            assert_eq!(crate::accounts::current()[0]["state"], "ready", "a spent turn is the turn's, not the slot's");
            // The plan's own usage, from the same answers' headers (plan_usage.rs): percentages and resets, nothing else.
            let plan = &crate::accounts::current()[0]["plan"];
            assert_eq!((plan["status"].as_str(), plan["windows"][0]["window"].as_str(), plan["windows"][0]["used_pct"].as_f64()), (Some("allowed"), Some("PT5H"), Some(25.0)), "{plan}");
            assert_eq!((plan["windows"][1]["window"].as_str(), plan["windows"][1]["used_pct"].as_f64(), plan["windows"][1]["resets_at"].is_null()), (Some("P7D"), Some(60.0), true), "{plan}");
            assert!(plan["windows"][0]["resets_at"].as_str().is_some_and(|t| t.ends_with('Z')) && !plan.to_string().contains(FAKE), "{plan}");
            task.abort();
            crate::accounts::clear_budget("job_budget");
        }));
    }

    /// A stand-in provider (and token endpoint) for the Codex and Gemini tests: it answers with what it saw, and says
    /// "spent" or "expired" when the body asks it to. Never the real providers.
    async fn standin(kind: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up.accept().await else { break };
                let seen = s2.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| { let seen = seen.clone(); async move {
                        let mut lines = vec![format!("{} {}", req.method(), req.uri())];
                        let mut hs: Vec<String> = req.headers().iter().map(|(k, v)| format!("{k}={}", v.to_str().unwrap_or(""))).collect();
                        hs.sort(); lines.extend(hs);
                        let path = req.uri().path().to_string();
                        let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                        lines.push(format!("body={body}"));
                        seen.lock().unwrap().push(lines.join("\n"));
                        let r = Response::builder();
                        let (r, out) = if path.contains("refuse") { (r.status(400).header("content-type", "application/json"), r#"{"error":"invalid_grant"}"#.to_string()) }
                        else if path == "/oauth/token" || path == "/token" {
                            (r.status(200).header("content-type", "application/json"), if kind == "codex" {
                                serde_json::json!({ "access_token": crate::slot_auth::tests_jwt(4_102_444_801), "refresh_token": "rt-refreshed", "id_token": crate::slot_auth::tests_jwt(4_102_444_801) }).to_string()
                            } else { serde_json::json!({ "access_token": "ya29.refreshed", "expires_in": 3599, "token_type": "Bearer" }).to_string() })
                        } else if body.contains("spent") {
                            (r.status(429).header("content-type", "application/json"), if kind == "codex" { r#"{"error":{"type":"usage_limit_reached","plan_type":"plus","resets_at":4102444800}}"#.to_string() }
                                else { r#"[{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"120s"}]}}]"#.to_string() })
                        } else if body.contains("expired") { (r.status(401), String::new()) }
                        else if kind == "codex" { (r.status(200).header("content-type", "text/event-stream").header("x-codex-primary-used-percent", "40").header("x-codex-primary-window-minutes", "300")
                            .header("x-codex-secondary-used-percent", "12").header("x-codex-secondary-window-minutes", "10080"), "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":700,\"output_tokens\":50}}}\n\n".into()) }
                        else if path.ends_with(":retrieveUserQuota") {
                            let t = crate::slot_auth::rfc3339(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 3_600_000);
                            (r.status(200).header("content-type", "application/json"), serde_json::json!({ "buckets": [{ "modelId": "gemini-2.5-pro", "remainingFraction": 0.3, "resetTime": t, "tokenType": "REQUESTS" }] }).to_string())
                        }
                        else { (r.status(200), "data: {\"response\":{\"usageMetadata\":{\"promptTokenCount\":300,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":5}}}\n\n".into()) };
                        Ok::<_, std::convert::Infallible>(r.body(Full::new(Bytes::from(out))).unwrap())
                    } });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc).await;
                });
            }
        });
        (port, seen)
    }
    fn slot_broker(door: crate::accounts::SlotDoor, job: &str) -> Arc<Broker> {
        Arc::new(Broker { private: vec![], packages: vec![], gate: "http://127.0.0.1:9".into(), pavilion: "pv".into(), job: job.into(), key: SigningKey::from_bytes(&[7u8; 32]),
            grants: HashMap::new(), subnet: parse_subnet("127.0.0.0/8").unwrap(), http: crate::tls::client(), role: None, work: None, slot: Some(Arc::new(door)) })
    }

    /// A Codex slot (WORK-ROUTING §9): the access token refreshed on the host when near its end, added with the account
    /// id to Codex's own calls only; the VM's own refresh answered with placeholders; a 429's reset parks the slot.
    #[test]
    fn a_codex_slot_refreshes_on_the_host_and_swaps_its_token_in() {
        use crate::accounts::tests::with_home;
        with_home(|| tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (up, seen) = standin("codex").await;
            *crate::slot_auth::TEST_TOKEN_URL.lock().unwrap() = Some(format!("http://127.0.0.1:{up}/oauth/token"));
            let fresh = std::env::temp_dir().join(format!("pavilion-codex-fresh-{}", std::process::id()));
            crate::slot_auth::make_private_dir(&fresh).unwrap();
            let soon = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 60;
            std::fs::write(fresh.join("auth.json"), serde_json::json!({ "OPENAI_API_KEY": null, "tokens": { "id_token": crate::slot_auth::tests_jwt(soon),
                "access_token": crate::slot_auth::tests_jwt(soon), "refresh_token": "rt-fake-original", "account_id": "acc-fake-real" }, "last_refresh": "2026-11-20T10:00:00Z" }).to_string()).unwrap();
            let id = crate::accounts::put_folder("codex", "personal", &fresh).unwrap();
            let mut door = crate::accounts::door(&id).unwrap();
            door.upstream = format!("http://127.0.0.1:{up}");
            let (port, task) = slot_broker(door, "job_codex").serve().await.unwrap();
            let c = crate::tls::client();
            let base = format!("http://127.0.0.1:{port}/CODEX_SLOT/chatgpt.com/backend-api/codex");
            // A turn: near its end, the token is refreshed here first, then the real one goes out with the account id.
            let r = c.post(format!("{base}/responses")).bearer_auth("placeholder-jwt").header("chatgpt-account-id", "pavilion-placeholder").header("originator", "codex_exec")
                .body(r#"{"model":"gpt-5-codex","input":[]}"#).send().await.unwrap();
            assert_eq!(r.status(), 200);
            let _ = r.text().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let log = seen.lock().unwrap().clone();
            assert!(log[0].starts_with("POST /oauth/token") && log[0].contains("rt-fake-original") && log[0].contains("app_EMoamEEZ73f0CkXaXp7hrann"), "{log:?}");
            let fresh_jwt = crate::slot_auth::tests_jwt(4_102_444_801);
            assert!(log[1].starts_with("POST /backend-api/codex/responses") && log[1].contains(&format!("authorization=Bearer {fresh_jwt}"))
                && log[1].contains("chatgpt-account-id=acc-fake-real") && !log[1].contains("placeholder") && log[1].contains("originator=codex_exec"), "{log:?}");
            let kept = std::fs::read_to_string(crate::slot_auth::codex_auth(&crate::accounts::home_of(&id))).unwrap();
            assert!(kept.contains("rt-refreshed") && !kept.contains("rt-fake-original"), "the refreshed sign-in is kept on the host");
            assert_eq!(crate::accounts::current()[0]["used_today"], 750, "Codex's own usage counted");
            let plan = &crate::accounts::current()[0]["plan"];
            assert_eq!((plan["windows"][0]["window"].as_str(), plan["windows"][0]["used_pct"].as_f64(), plan["windows"][1]["window"].as_str()), (Some("PT5H"), Some(40.0), Some("P7D")), "{plan}");
            // Fresh now: the next call doesn't refresh again.
            let r = c.get(format!("{base}/models?client_version=0.153.4")).send().await.unwrap();
            assert_eq!(r.status(), 200);
            assert_eq!(seen.lock().unwrap().iter().filter(|l| l.starts_with("POST /oauth/token")).count(), 1);
            // A WebSocket first: refused with 426, so Codex goes to HTTP. No credential on it.
            let r = c.get(format!("{base}/responses")).header("upgrade", "websocket").header("connection", "Upgrade").send().await.unwrap();
            assert_eq!(r.status(), 426);
            // The VM's own refresh: refreshed here, answered with placeholders only.
            let r = c.post(format!("http://127.0.0.1:{port}/CODEX_SLOT/auth.openai.com/oauth/token")).json(&serde_json::json!({ "refresh_token": "pavilion-placeholder" })).send().await.unwrap();
            assert_eq!(r.status(), 200);
            let t = r.text().await.unwrap();
            assert!(t.contains("pavilion-placeholder") && !t.contains("rt-refreshed") && !t.contains(&fresh_jwt), "{t}");
            assert_eq!(seen.lock().unwrap().iter().filter(|l| l.starts_with("POST /oauth/token")).count(), 2);
            // Never anywhere else with it: another path, method, host, or another provider's door.
            for (m, url) in [("POST", format!("http://127.0.0.1:{port}/CODEX_SLOT/chatgpt.com/backend-api/wham/usage")), ("GET", format!("{base}/responses")),
                ("POST", format!("http://127.0.0.1:{port}/CODEX_SLOT/api.openai.com/v1/responses")), ("POST", format!("http://127.0.0.1:{port}/CODEX_SLOT/evil.example/backend-api/codex/responses")),
                ("POST", format!("http://127.0.0.1:{port}/CLAUDE_SLOT/api.anthropic.com/v1/messages")), ("POST", format!("http://127.0.0.1:{port}/GEMINI_SLOT/cloudcode-pa.googleapis.com/v1internal:generateContent")),
                ("GET", format!("http://127.0.0.1:{port}/CODEX_SLOT/auth.openai.com/oauth/token"))] {
                let r = c.request(m.parse().unwrap(), url.clone()).body("{}").send().await.unwrap();
                assert_eq!(r.status(), 403, "{m} {url}");
            }
            let n = seen.lock().unwrap().len();
            assert_eq!(n, 4, "nothing refused reached the provider");
            // Spent: the 429's own resets_at parks the slot, and the error passes to Codex unchanged.
            let r = c.post(format!("{base}/responses")).body(r#"{"spent":1}"#).send().await.unwrap();
            assert_eq!(r.status(), 429);
            assert!(r.text().await.unwrap().contains("usage_limit_reached"));
            let now = crate::accounts::current();
            assert_eq!((now[0]["state"].as_str(), now[0]["limited_until"].as_u64()), (Some("limited"), Some(4_102_444_800_000)));
            assert!(!now.to_string().contains("rt-") && !now.to_string().contains("acc-fake"));
            task.abort();
            *crate::slot_auth::TEST_TOKEN_URL.lock().unwrap() = None;
        }));
    }

    /// A Gemini slot: Google's installed-app refresh on the host, the Code Assist calls the CLI needs and no others, a
    /// RESOURCE_EXHAUSTED's retry delay parks the slot, and a refused refresh signs it out.
    #[test]
    fn a_gemini_slot_refreshes_on_the_host_and_carries_code_assist_only() {
        use crate::accounts::tests::with_home;
        with_home(|| tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (up, seen) = standin("gemini").await;
            *crate::slot_auth::TEST_TOKEN_URL.lock().unwrap() = Some(format!("http://127.0.0.1:{up}/token"));
            let fresh = std::env::temp_dir().join(format!("pavilion-gemini-fresh-{}", std::process::id()));
            crate::slot_auth::make_private_dir(&fresh.join(".gemini")).unwrap();
            std::fs::write(fresh.join(".gemini/oauth_creds.json"), r#"{"access_token":"ya29.stale","refresh_token":"1//fake-refresh","expiry_date":1}"#).unwrap();
            std::fs::write(crate::slot_auth::gemini_client(&fresh), r#"{"client_id":"fake-id.apps.googleusercontent.com","client_secret":"fake-secret"}"#).unwrap();
            let id = crate::accounts::put_folder("gemini-cli", "personal", &fresh).unwrap();
            let mut door = crate::accounts::door(&id).unwrap();
            door.upstream = format!("http://127.0.0.1:{up}");
            let (port, task) = slot_broker(door, "job_gemini").serve().await.unwrap();
            let c = crate::tls::client();
            let base = format!("http://127.0.0.1:{port}/GEMINI_SLOT/cloudcode-pa.googleapis.com");
            let r = c.post(format!("{base}/v1internal:streamGenerateContent?alt=sse")).bearer_auth("ya29.pavilion-placeholder").body(r#"{"model":"gemini-2.5-pro"}"#).send().await.unwrap();
            assert_eq!(r.status(), 200);
            let _ = r.text().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let log = seen.lock().unwrap().clone();
            assert!(log[0].starts_with("POST /token") && log[0].contains("grant_type=refresh_token") && log[0].contains("client_secret=fake-secret") && log[0].contains("refresh_token=1%2F%2Ffake-refresh"), "{log:?}");
            assert!(log[1].starts_with("POST /v1internal:streamGenerateContent?alt=sse") && log[1].contains("authorization=Bearer ya29.refreshed") && !log[1].contains("placeholder"), "{log:?}");
            assert_eq!(crate::accounts::current()[0]["used_today"], 325);
            // The Gemini CLI's own quota call passes, and its answer is the plan's reading (one window per model); it
            // counts no tokens.
            let r = c.post(format!("{base}/v1internal:retrieveUserQuota")).body(r#"{"project":"p"}"#).send().await.unwrap();
            assert_eq!(r.status(), 200); let _ = r.text().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let plan = &crate::accounts::current()[0]["plan"];
            assert_eq!((plan["windows"][0]["model"].as_str(), plan["windows"][0]["used_pct"].as_f64(), plan["windows"][0]["window"].is_null()), (Some("gemini-2.5-pro"), Some(70.0), true), "{plan}");
            assert_eq!(crate::accounts::current()[0]["used_today"], 325);
            for (m, path) in [("POST", "/v1internal:onboardUser"), ("POST", "/v1internal:recordCodeAssistMetrics"), ("GET", "/v1internal:generateContent"), ("POST", "/v1beta/models/gemini-2.5-pro:generateContent")] {
                let r = c.request(m.parse().unwrap(), format!("{base}{path}")).body("{}").send().await.unwrap();
                assert_eq!(r.status(), 403, "{m} {path}");
            }
            assert_eq!(seen.lock().unwrap().len(), 3, "the refresh, the model call and the quota call; none of the refused ones");
            let r = c.post(format!("{base}/v1internal:generateContent")).body(r#"{"spent":1}"#).send().await.unwrap();
            assert_eq!(r.status(), 429);
            let st = crate::accounts::current();
            let until = st[0]["limited_until"].as_u64().unwrap();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
            assert!(st[0]["state"] == "limited" && until > now + 110_000 && until < now + 130_000, "{st}");
            // Google refuses the refresh: signed out, until the person signs in again on this machine.
            *crate::slot_auth::TEST_TOKEN_URL.lock().unwrap() = Some(format!("http://127.0.0.1:{up}/refused"));
            assert!(matches!(crate::slot_auth::credential("gemini-cli", &crate::accounts::home_of(&id), true).await, Err(crate::slot_auth::AuthErr::SignedOut(_))));
            let r = c.post(format!("{base}/v1internal:generateContent")).body(r#"{"expired":1}"#).send().await.unwrap();
            assert_eq!(r.status(), 401);
            assert_eq!(crate::accounts::current()[0]["state"], "signed-out", "a 401 and a refused refresh: sign in again on this machine");
            task.abort();
            *crate::slot_auth::TEST_TOKEN_URL.lock().unwrap() = None;
        }));
    }

    #[tokio::test]
    async fn one_jobs_requests_hold_only_so_much_memory() {
        let part = || Full::new(Bytes::from(vec![7u8; 32 << 20]));
        let mut held = vec![];
        for _ in 0..8 { held.push(held_body("job_mem", part(), 32 << 20).await.unwrap()); }
        assert!(held_body("job_mem", part(), 32 << 20).await.is_err(), "256 MB is the most");
        assert_eq!(held_body("job_other", Full::new(Bytes::from_static(b"hi")), 10).await.unwrap(), "hi"); // each job its own
        held.pop();
        assert!(held_body("job_mem", part(), 32 << 20).await.is_ok(), "let go when its bytes are dropped");
        drop(held);
        assert!(!HELD.lock().unwrap().as_ref().unwrap().contains_key("job_mem"));
        assert!(held_body("job_mem", Full::new(Bytes::from_static(b"too long")), 3).await.is_err());
    }

    #[test]
    fn only_a_missing_address_is_not_ours() {
        use std::io::{Error, ErrorKind};
        assert!(!holds(Err(Error::from(ErrorKind::AddrNotAvailable))));
        assert!(holds(Ok(())) && holds(Err(Error::from_raw_os_error(24))), "24: too many open files");
        assert!(parse_subnet("10.89.1.0/33").is_none() && parse_subnet("10.89.1.0/4000000000").is_none());
        assert_eq!(parse_subnet("10.89.1.0/32"), Some((0x0a590100, u32::MAX)));
    }
}
