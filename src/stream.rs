//! A live stream of a sandbox's screen (docs/STREAMS.md step 1; the Gate's side is gate/src/streams.ts).
//!
//! The Gate says `stream.open` on the machine's socket. This node then:
//!   1. finds the sandbox that runs the stream's turn and checks it has a display (screen.rs);
//!   2. connects to the stream's relay, `GET /p/<pavilion>/node/streams/<stream>`, signed by the machine;
//!   3. waits for the viewer's `hello` (its P-256 public key), answers with its own, signed with the machine's key, and
//!      derives the AES-256-GCM key with HKDF-SHA256 (`seal_key`). The relay only ever sees ciphertext;
//!   4. reads the screen over and over through one long `exec` (`cat` of Xvfb's screen file, ~8 a second), cuts it
//!      into 64×64 tiles, and sends only the tiles that changed since the last frame, each a JPEG from our own encoder.
//!      A still screen sends nothing.
//!
//! It stops when the viewer or the relay leaves, at the stream's `until`, or when the screen can't be read. At most
//! `MAX_STREAMS` at once on this machine. The host's own screen is never streamed from here (that is devices/).
//!
//! Several viewers (docs/STREAMS.md §4f): the node asks the relay for seats (`SEATS_HEADER`), and a relay that gives
//! them says so in its answer. Then each viewer's words carry their seat (`"v"`), each viewer agrees its own key, the
//! one capture is sealed once for each of them and sent with their seat's byte first, and a viewer who arrives gets the
//! whole screen. Copied text (kind 2) goes to the seat that holds the hand alone, and only that seat's input is taken.
//! A relay that doesn't give seats keeps one viewer, as before.
//!
//! Direct WebRTC (step 6b, rtc.rs): a viewer may offer a data channel over the relay (`rtc.offer`); while it is open,
//! that viewer's sealed messages go there instead of the relay, with the same counter. Everything else stays on the relay.
//!
//! H.264 (step 7, D4; a Mac's own screen, and sandboxes): a viewer's `hello` says `"codecs":["h264"]` when its browser
//! decodes it (WebCodecs). While every viewer present says so, and the Mac's helper said it has an encoder
//! (VideoToolbox), the helper sends H.264 instead of raw frames and the node passes each access unit on as kind 3:
//!   [3][W u16][H u16][flags u8: bit 0 = key frame][ts_ms u32], then on a key frame [avcC len u16][avcC], then the
//!   access unit in AVCC form (NAL units, each after its 4-byte big-endian length).
//! The helper is ours, but its output is checked as untrusted all the same (`video_msg`): the sizes, the flags, the
//! avcC, every NAL length, and the whole message under the relay's 1 MiB. One too big turns the stream to tiles. When a
//! viewer who can't decode it comes, the node tells the helper `tiles` (and `h264` again when they leave); the helper
//! answers with the whole screen in the new form, so nobody waits for a change. `keyframe` asks for a key frame.
//! A sandbox does the same with pavilion-screen (`Source::Guest`): when the owner switched Cisco's openh264 on
//! (openh264.rs: downloaded from Cisco, never shipped by us), the library and `pavilion-h264` go into the sandbox
//! beside the guest, which is told `h264` and `tiles` and sends kind 3 itself. Each of its frames goes through the same
//! `video_msg`, and only while the node asked for video: a kind 3 at any other time is dropped. One too big turns that
//! stream to tiles; a sandbox that can't load the library (no glibc) just keeps sending tiles.
//! Cloud computers stay on tiles: Cisco's licence covers its library on the end user's device, not on Cloudflare.
//!
//! Take control (step 6; the protocol is gate/src/stream-input.ts): only on a stream the Gate opened with `input: true`
//! (an operator who may watch), and only with pavilion-screen in the sandbox, which puts events in with XTEST. The
//! viewer's input is untrusted here: it must open with the viewer→node key (so the relay can't make one up), its
//! counter must grow, every event is checked against the screen being shown (`input_lines`), at most `EVENTS_PER_S` a
//! second are done, and the relay forwards it only while that viewer holds the hand. When the hand goes back or the
//! stream ends, everything held is let go.
//!
//! A stream is a window (docs/STREAMS.md §2b): a Mac's own screen can be one window alone (`source.window`, its id),
//! picked from the sources the Gate asks for with `screen.sources` (`sources`): the displays and the windows on screen,
//! names and sizes only. Both only while the ceiling says `screen: watch: on`.
use crate::screen::{self, Picture};
use pavilion_screen_core::{changed, pack};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use ring::{aead, agreement, hkdf, rand::SystemRandom};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

const MAX_STREAMS: usize = 4;
const HELLO_WAIT: Duration = Duration::from_secs(70);
const QUALITY: u8 = 75;
/// Input events done a second at most (and twice that at once), and per message.
const EVENTS_PER_S: f64 = 200.0;
const MAX_EVENTS: usize = 40;
/// The modifiers a viewer may hold down (X keysyms): Shift, Control, Meta, Alt, Super, left and right.
const MODIFIERS: [i64; 10] = [0xffe1, 0xffe2, 0xffe3, 0xffe4, 0xffe7, 0xffe8, 0xffe9, 0xffea, 0xffeb, 0xffec];
static OPEN: AtomicUsize = AtomicUsize::new(0);
/// The person at this Mac took control back: whoever asks next (in any stream) waits for their Allow.
static LOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Sessions of this computer's own screen running now, each let in.
static LET_IN: AtomicUsize = AtomicUsize::new(0);
struct LetIn;
impl LetIn { fn new() -> Self { LET_IN.fetch_add(1, Ordering::SeqCst); LetIn } }
impl Drop for LetIn { fn drop(&mut self) { LET_IN.fetch_sub(1, Ordering::SeqCst); } }
/// How many times they did: every other stream of this screen sees it change, and whoever drives there lets go too.
static TAKEN: AtomicUsize = AtomicUsize::new(0);

/// What `stream.open` asks, checked.
fn stream_id(s: &str) -> bool { s.len() == 24 && s.starts_with("str_") && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
pub fn read_open(v: &Value) -> Option<(String, String, Option<String>, u64)> {
    let stream = v["stream"].as_str().filter(|s| stream_id(s))?;
    let agent = v["agent"].as_str().filter(|s| (1..=80).contains(&s.len()))?;
    let turn = v["turn"].as_str().filter(|s| (1..=80).contains(&s.len())).map(String::from);
    if v["source"]["kind"] != "display" { return None; }
    Some((stream.into(), agent.into(), turn, v["until"].as_u64().unwrap_or(0)))
}

/// A stream of an iOS build's simulator (docs/MACHINES.md §13c): `source: {kind: "macos-vm", job}`. Watch only.
pub fn read_vm_open(v: &Value) -> Option<(String, String, u64)> {
    if v["source"]["kind"] != "macos-vm" { return None; }
    let stream = v["stream"].as_str().filter(|s| stream_id(s))?;
    let job = v["source"]["job"].as_str().filter(|j| (5..=64).contains(&j.len()) && j.starts_with("job_") && j.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))?;
    Some((stream.into(), job.into(), v["until"].as_u64().unwrap_or(0)))
}

/// A stream of an Android emulator here (docs/APP-BUILDS.md §7): `source: {kind: "emulator", device, watch}`, `watch` the
/// pavilion's signature over this stream and device (sims.rs `stream_device`). Watch only.
pub fn read_emulator_open(v: &Value) -> Option<(String, u64)> {
    if v["source"]["kind"] != "emulator" { return None; }
    let mut x = v.clone(); x["source"] = json!({ "kind": "display" });
    read_open(&x).map(|(stream, _, _, until)| (stream, until))
}

/// Whether the Gate lets this stream's viewer take control (it sends `input: true` only for an operator who may watch).
pub fn input_allowed(v: &Value) -> bool { v["input"] == true }

/// A stream of this computer's own screen (step 4): `source.kind` "host", asked by an owner.
#[derive(Debug, PartialEq)]
pub struct HostOpen {
    pub stream: String,
    pub until: u64,
    /// The owner's name, for the "being watched" sign.
    pub by: String,
    /// One window alone (§2b): its id, as `screen_sources` listed it; None for the whole screen.
    pub window: Option<u32>,
}

/// A host open, checked; None for anything else, and for a `window` that isn't a positive 32-bit whole number.
pub fn read_host_open(v: &Value) -> Option<HostOpen> {
    if v["source"]["kind"] != "host" { return None; }
    let window = match v["source"].get("window") {
        None | Some(Value::Null) => None,
        Some(w) => Some(w.as_u64().filter(|n| (1..=u32::MAX as u64).contains(n))? as u32),
    };
    let mut x = v.clone(); x["source"] = json!({ "kind": "display" }); x["agent"] = json!("host");
    let (stream, _, _, until) = read_open(&x)?;
    let by: String = v["by"].as_str().unwrap_or("a pavilion owner").chars().filter(|c| !c.is_control()).take(80).collect();
    Some(HostOpen { stream, until, by: if by.trim().is_empty() { "a pavilion owner".into() } else { by }, window })
}

/// The id of the Gate's `screen.sources` ask: 1–40 letters, digits, `_` or `-`; None otherwise.
pub fn read_sources_ask(v: &Value) -> Option<String> {
    if v["t"] != "screen.sources" { return None; }
    v["id"].as_str().filter(|s| (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')).map(String::from)
}

/// Words from the helper for the Gate: no control characters, at most `n` characters.
fn plain(v: &Value, n: usize) -> String { v.as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string() }
fn side(v: &Value) -> u64 { v.as_u64().unwrap_or(0).min(100_000) }

/// The helper's `screen_sources` answer, checked as untrusted all the same: 16 displays and 200 windows at most, each
/// with a positive 32-bit id, an app name of 80 characters and a title of 120 at most, and sizes; nothing else passes.
pub fn clean_sources(r: &Value) -> Value {
    let id = |v: &Value| v["id"].as_u64().filter(|n| (1..=u32::MAX as u64).contains(n));
    let list = |k: &str| r[k].as_array().cloned().unwrap_or_default();
    let displays: Vec<Value> = list("displays").iter().filter_map(|d| Some(json!({ "id": id(d)?, "w": side(&d["w"]), "h": side(&d["h"]), "main": d["main"] == true }))).take(16).collect();
    let windows: Vec<Value> = list("windows").iter().filter_map(|w| Some(json!({ "id": id(w)?, "app": plain(&w["app"], 80), "title": plain(&w["title"], 120), "w": side(&w["w"]), "h": side(&w["h"]) }))).take(200).collect();
    json!({ "displays": displays, "windows": windows })
}

/// The Gate's `screen.sources` (§2b): this computer's displays and windows on screen, for an owner to pick one to
/// watch. Only while the ceiling says `screen: watch: on`, as the stream itself; else `none` with why. None for a
/// message that isn't one.
pub async fn sources(v: &Value) -> Option<Value> {
    let id = read_sources_ask(v)?;
    let none = |why: String| Some(json!({ "t": "screen.sources", "id": id, "none": why.chars().take(300).collect::<String>() }));
    if crate::viewer::own_signed() { return none(crate::viewer::OWN_NOT_SEALED.into()); } // windows' titles pass through the Gate
    match own_sources().await {
        Ok(r) => Some(json!({ "t": "screen.sources", "id": id, "sources": r })),
        Err(e) => none(e),
    }
}
/// This computer's displays and windows, where its ceiling lets its screen be watched; else why not.
pub async fn own_sources() -> std::result::Result<Value, String> {
    let (sc, problem) = crate::ceiling::load_screen();
    let who = crate::screen_here::who();
    if let Some(why) = crate::screen_here::refusal(&sc, problem, who) { return Err(why); }
    // Asked each time: what is open here is seen only by someone let in, so not before a session of this screen runs.
    if who == crate::screen_here::Who::Ask && LET_IN.load(Ordering::SeqCst) == 0 { return Err("the person at this computer is asked first: open its screen, then pick a window".into()); }
    if !cfg!(target_os = "macos") { return Err("only a Mac's own screen can be watched for now".into()); }
    Ok(clean_sources(&helper_sources().await?))
}
#[cfg(target_os = "macos")]
async fn helper_sources() -> std::result::Result<Value, String> { crate::devices::helper::call(json!({ "op": "screen_sources" }), Duration::from_secs(15)).await }
#[cfg(not(target_os = "macos"))]
async fn helper_sources() -> std::result::Result<Value, String> { Err("only a Mac's own screen can be watched for now".into()) }

/// What the node signs: the same words as the Gate's `keyTranscript` and the console's check.
pub fn transcript(stream: &str, viewer_pub: &str, node_pub: &str) -> String { format!("pavilion-stream-v1\n{stream}\n{viewer_pub}\n{node_pub}") }

fn classic_salt(stream: &str) -> String { format!("pavilion-stream-v1:{stream}") }
/// Bound to the stream and to both keys sent, which the machine's signature covers too.
fn hybrid_salt(stream: &str, viewer_pub: &str, node_pub: &str) -> String {
    format!("pavilion-stream-v2:{stream}:{}", crate::signing::b64(ring::digest::digest(&ring::digest::SHA256, transcript(stream, viewer_pub, node_pub).as_bytes()).as_ref()))
}
/// One direction's key: HKDF-SHA256 over the agreed secret; info "node->viewer" for the pictures, "viewer->node" for Take control.
fn derive(secret: &[u8], salt: &str, info: &[u8]) -> Result<aead::LessSafeKey> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt.as_bytes()).extract(secret);
    let info = [info];
    let okm = prk.expand(&info, &aead::AES_256_GCM).map_err(|_| anyhow!("hkdf"))?;
    Ok(aead::LessSafeKey::new(aead::UnboundKey::from(okm)))
}
#[cfg(test)]
pub fn seal_key(secret: &[u8], stream: &str) -> Result<aead::LessSafeKey> { derive(secret, &classic_salt(stream), b"node->viewer") }
#[cfg(test)]
pub fn open_key(secret: &[u8], stream: &str) -> Result<aead::LessSafeKey> { derive(secret, &classic_salt(stream), b"viewer->node") }

/// Opens one `in` message's `d`: its counter, which must be above `last`, and its JSON. None for anything else.
pub fn open_input(key: &aead::LessSafeKey, stream: &str, d: &str, last: u64) -> Option<(u64, Value)> {
    if d.len() < 38 || d.len() > 3000 { return None; }
    let b = crate::signing::unb64(d).ok()?;
    if b.len() < 29 || b[..4] != [0, 0, 0, 0] { return None; }
    let n = u64::from_be_bytes(b[4..12].try_into().ok()?);
    if n <= last { return None; }
    let mut body = b[12..].to_vec();
    let plain = key.open_in_place(aead::Nonce::try_assume_unique_for_key(&b[..12]).ok()?, aead::Aad::from(stream.as_bytes()), &mut body).ok()?;
    Some((n, serde_json::from_slice(plain).ok()?))
}

/// A message's events checked against a W×H screen: pavilion-screen's lines (screen-guest/src/x11.rs), or why the
/// whole message is dropped. The same rules as the Gate's `inputLine` (gate/src/stream-input.ts).
pub fn input_lines(v: &Value, w: u16, h: u16) -> std::result::Result<Vec<String>, &'static str> {
    if w == 0 || h == 0 { return Err("no picture yet"); }
    let list = v.as_array().filter(|l| !l.is_empty() && l.len() <= MAX_EVENTS).ok_or("a message is 1 to 40 events")?;
    let mut out = Vec::with_capacity(list.len());
    for e in list {
        let e = e.as_array().filter(|e| !e.is_empty() && e.len() <= 3).ok_or("an event that isn't one")?;
        let n = |i: usize| e.get(i).and_then(|x| x.as_i64());
        let line = match (e[0].as_str(), e.len()) {
            (Some("m"), 3) => match (n(1), n(2)) { (Some(x), Some(y)) if (0..w as i64).contains(&x) && (0..h as i64).contains(&y) => format!("m {x} {y}"), _ => return Err("off the screen") },
            (Some(k @ ("d" | "u")), 2) => match n(1) { Some(b) if (1..=3).contains(&b) => format!("{k} {b}"), _ => return Err("a button is 1 to 3") },
            (Some(k @ ("w" | "h")), 2) => match n(1) { Some(s) if s != 0 && s.abs() <= 10 => format!("{k} {s}"), _ => return Err("a scroll is 1 to 10 steps") },
            (Some("t"), 2) => match n(1) { Some(s) if typable(s) => format!("t {s}"), _ => return Err("not a keysym a viewer types") },
            (Some(k @ ("kd" | "ku")), 2) => match n(1) { Some(s) if MODIFIERS.contains(&s) => format!("{k} {s}"), _ => return Err("only modifiers are held") },
            (Some("r"), 1) => "r".into(),
            (Some("c"), 1) => "c".into(), // copy out: what's copied in the sandbox comes back to this viewer (kind 2)
            _ => return Err("an event that isn't one"),
        };
        out.push(line);
    }
    Ok(out)
}

/// The keysyms a viewer may type: printable Latin-1, the function and cursor keys, Unicode characters. Never the 0xfe00
/// block (its keys carry server actions: Terminate_Server, the pointer keys, locks) nor vendor keysyms.
pub fn typable(s: i64) -> bool { (0x20..=0x7e).contains(&s) || (0xa0..=0xff).contains(&s) || (0xff08..=0xffff).contains(&s) || (0x0100_0100..=0x0110_ffff).contains(&s) }

/// A token bucket: `rate` a second, twice that at once.
struct Bucket { tokens: f64, at: std::time::Instant, rate: f64 }
impl Bucket {
    fn new(rate: f64) -> Bucket { Bucket { tokens: rate * 2.0, at: std::time::Instant::now(), rate } }
    fn take(&mut self, n: usize) -> bool {
        self.tokens = (self.tokens + self.at.elapsed().as_secs_f64() * self.rate).min(self.rate * 2.0); self.at = std::time::Instant::now();
        if (n as f64) > self.tokens { return false; }
        self.tokens -= n as f64; true
    }
}

/// One sealed message: 12-byte nonce (4 zero bytes, then `n`, big-endian) + ciphertext + tag; the stream id is the
/// additional data, so a message can't be replayed into another stream.
pub fn seal(key: &aead::LessSafeKey, stream: &str, n: u64, mut plain: Vec<u8>) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_be_bytes());
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(stream.as_bytes()), &mut plain).map_err(|_| anyhow!("seal"))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&plain);
    Ok(out)
}


/// `stream.open` from the Gate: runs the stream until it ends. Errors are said to the viewer when it can be reached.
pub async fn open(v: Value) {
    if let Some(HostOpen { stream, until, by, window }) = read_host_open(&v) {
        // One more than sandboxes' streams can fill: operators watching agents never lock the owner out of this
        // computer's own screen (security review #11).
        let Some(_slot) = Slot::take(MAX_STREAMS + 1) else { let _ = refuse(&stream, &format!("this machine already sends {} streams", MAX_STREAMS + 1)).await; return };
        eprintln!("stream {stream}: this computer's own {}, for {by}", if window.is_some() { "window" } else { "screen" });
        let r = run_host(&stream, until, input_allowed(&v), &by, window).await;
        match r { Ok(why) => eprintln!("stream {stream}: ended ({why})"), Err(e) => eprintln!("stream {stream}: {e}") }
        return;
    }
    if let Some((stream, job, until)) = read_vm_open(&v) {
        let Some(_slot) = Slot::take(MAX_STREAMS) else { let _ = refuse(&stream, &format!("this machine already sends {MAX_STREAMS} streams")).await; return };
        eprintln!("stream {stream}: the simulator of {job}");
        let r = serve(&stream, until, false, Start::MacVm(job)).await;
        match r { Ok(why) => eprintln!("stream {stream}: ended ({why})"), Err(e) => eprintln!("stream {stream}: {e}") }
        return;
    }
    if let Some((stream, until)) = read_emulator_open(&v) {
        let Some(_slot) = Slot::take(MAX_STREAMS) else { let _ = refuse(&stream, &format!("this machine already sends {MAX_STREAMS} streams")).await; return };
        let r = match crate::sims::stream_device(&v) { Ok(d) => serve(&stream, until, false, Start::Emulator(d)).await, Err(why) => { let _ = refuse(&stream, &why).await; Err(anyhow!(why)) } };
        match r { Ok(why) => eprintln!("stream {stream}: ended ({why})"), Err(e) => eprintln!("stream {stream}: {e}") }
        return;
    }
    let Some((stream, agent, turn, until)) = read_open(&v) else { eprintln!("stream: a stream.open that isn't one"); return };
    let Some(_slot) = Slot::take(MAX_STREAMS) else { let _ = refuse(&stream, &format!("this machine already sends {MAX_STREAMS} streams")).await; return };
    let input = input_allowed(&v);
    eprintln!("stream {stream}: {agent} opened{}", if input { " (its viewer may take control)" } else { "" });
    let r = run(&stream, turn.as_deref(), until, input).await;
    match r { Ok(why) => eprintln!("stream {stream}: ended ({why})"), Err(e) => eprintln!("stream {stream}: {e}") }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
/// The node asks the relay for seats with this header; the relay answers with it when they're on (gate/src/streams.ts).
pub const SEATS_HEADER: &str = "x-pavilion-stream-seats";
async fn connect(stream: &str) -> Result<Ws> { Ok(connect_seats(stream).await?.0) }
/// Connects as the stream's sender, asking for seats; true when the relay gave them.
async fn connect_seats(stream: &str) -> Result<(Ws, bool)> {
    let st = crate::state::load()?;
    let key = crate::state::key()?;
    let url = reqwest::Url::parse(&st.gate)?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = format!("/p/{}/node/streams/{stream}", st.pavilion);
    let ws_url = format!("{}{}", st.gate.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1).trim_end_matches('/'), path);
    let mut req = ws_url.into_client_request()?;
    for (k, v) in crate::signing::signed_headers(&key, &host, "GET", &path, b"") { req.headers_mut().insert(k, v.parse()?); }
    req.headers_mut().insert(SEATS_HEADER, "1".parse()?);
    let (ws, res) = tokio::time::timeout(Duration::from_secs(30), crate::proxy::connect_ws(req)).await.map_err(|_| anyhow!("connecting to the relay: no answer in 30 s"))?.map_err(|e| anyhow!("connecting to the relay: {e}"))?;
    let seats = res.headers().get(SEATS_HEADER).is_some_and(|v| v == "1");
    Ok((ws, seats))
}

/// One viewer's keys and counters.
struct Seat { key: aead::LessSafeKey, in_key: aead::LessSafeKey, n: u64, last_in: u64, h264: bool }

/// Whether a viewer's `hello` says its browser decodes H.264 (step 7).
pub fn says_h264(v: &Value) -> bool { v["codecs"].as_array().is_some_and(|l| l.len() <= 8 && l.iter().any(|c| c == "h264")) }
/// H.264 only while there are viewers and every one of them decodes it.
pub fn use_h264(mut each: impl Iterator<Item = bool>) -> bool { let mut any = false; each.all(|h| { any = true; h }) && any }
fn seats_h264(seats: &std::collections::BTreeMap<u8, Seat>) -> bool { use_h264(seats.values().map(|s| s.h264)) }

/// A viewer's seat from its message: 1 when the relay gave no seats, else its `v` (1..=255), or None.
pub fn seat_of(v: &Value, seats: bool) -> Option<u8> {
    if !seats { return Some(1); }
    v["v"].as_u64().filter(|n| (1..=255).contains(n)).map(|n| n as u8)
}

/// Agrees a key with a viewer's `hello`: their seat's keys, and our public key with its signature (the key message).
/// One message sealed to one viewer (one_shot.rs): this machine's one-time key, its signature, and the sealed bytes, b64url.
pub fn seal_once(id: &str, viewer_pub: &str, plain: Vec<u8>) -> Result<(String, String, String)> {
    let (seat, my_pub, sig) = agree(id, viewer_pub)?;
    Ok((my_pub, sig, crate::signing::b64(&seal(&seat.key, id, 1, plain)?)))
}
/// The bytes of an ML-KEM-768 encapsulation key and of its ciphertext (FIPS 203).
const KEM_KEY: usize = 1184;
/// Our half of the key (docs/STREAMS.md §2h): P-256 alone for a viewer that sent only that, and P-256 with ML-KEM-768 for
/// one that sent both. The keys then come from both secrets, so whoever records the stream has to break both.
fn agree_keys(stream: &str, viewer_pub: &str) -> Result<(aead::LessSafeKey, aead::LessSafeKey, String)> {
    let vp = crate::signing::unb64(viewer_pub).context("the viewer's key")?;
    if (vp.len() != 65 && vp.len() != 65 + KEM_KEY) || vp[0] != 4 { bail!("the viewer's key isn't an uncompressed P-256 point, alone or with an ML-KEM-768 key"); }
    let (point, ek) = vp.split_at(65);
    let mine = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new()).map_err(|_| anyhow!("key"))?;
    let mut my = mine.compute_public_key().map_err(|_| anyhow!("key"))?.as_ref().to_vec();
    let mut secret = zeroize::Zeroizing::new(Vec::with_capacity(64));
    if !ek.is_empty() {
        use aws_lc_rs::kem;
        let (ct, shared) = kem::EncapsulationKey::new(&kem::ML_KEM_768, ek).ok().and_then(|k| k.encapsulate().ok()).ok_or_else(|| anyhow!("the viewer's ML-KEM key can't be used"))?;
        secret.extend_from_slice(shared.as_ref());
        my.extend_from_slice(ct.as_ref());
    }
    agreement::agree_ephemeral(mine, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, point), |s| secret.extend_from_slice(s)).map_err(|_| anyhow!("the viewer's key isn't on the curve"))?;
    let my_pub = crate::signing::b64(&my);
    let salt = if ek.is_empty() { classic_salt(stream) } else { hybrid_salt(stream, viewer_pub, &my_pub) };
    Ok((derive(&secret, &salt, b"node->viewer")?, derive(&secret, &salt, b"viewer->node")?, my_pub))
}
fn agree(stream: &str, viewer_pub: &str) -> Result<(Seat, String, String)> {
    let (key, in_key, my_pub) = agree_keys(stream, viewer_pub)?;
    let sig = ed25519_dalek::Signer::sign(&crate::state::key()?, transcript(stream, viewer_pub, &my_pub).as_bytes());
    Ok((Seat { key, in_key, n: 0, last_in: 0, h264: false }, my_pub, crate::signing::b64(&sig.to_bytes())))
}

/// Whether a viewer asking for the hand of this computer's own screen waits for the person at the Mac first: after they
/// took control back (`locked`, every stream), or on `control: on` for anyone they haven't allowed in this stream.
pub fn must_ask(locked: bool, ask_first: bool, allowed: &std::collections::BTreeSet<u8>, seat: u8) -> bool { locked || (ask_first && !allowed.contains(&seat)) }
/// Whether a viewer's input is done now. Never while the person at this Mac has control back (`locked`), whatever the
/// relay says about seats or the hand, and in every stream of this screen, one opened since too (audit of 21 Dec 2026).
fn takes(locked: bool, seats_on: bool, hand: Option<u8>, seat: u8, ask_first: bool, allowed: &std::collections::BTreeSet<u8>) -> bool {
    !locked && (!seats_on || hand == Some(seat)) && may_drive(ask_first, allowed, seat)
}
/// Whether a viewer's input may be done: on `control: on`, only once the person at the Mac allowed that viewer.
pub fn may_drive(ask_first: bool, allowed: &std::collections::BTreeSet<u8>, seat: u8) -> bool { !ask_first || allowed.contains(&seat) }

/// A viewer left: what the person at the Mac allowed was allowed to them, not to whoever gets the seat's number next (a
/// relay that lies could say "left" and come back with a key of its own). An ask still on the Mac's screen stays open for
/// nobody (`NOBODY`), so its answer can't go to someone else either: the next to ask waits for a new one.
pub fn seat_left(seat: u8, allowed: &mut std::collections::BTreeSet<u8>, asking: &mut Option<u8>) {
    allowed.remove(&seat);
    if *asking == Some(seat) { *asking = Some(NOBODY); }
}
/// Seats start at 1 (`seat_of`).
const NOBODY: u8 = 0;

/// Where a message goes: every seat, or (copied text, with seats on) only the seat with the hand.
pub fn seats_for(kind: u8, seats_on: bool, all: &[u8], hand: Option<u8>) -> Vec<u8> {
    if kind == 2 && seats_on { return hand.filter(|h| all.contains(h)).into_iter().collect(); }
    all.to_vec()
}
/// A sealed message for a seat: with its byte first when the relay gave seats.
pub fn framed(seats_on: bool, seat: u8, sealed: Vec<u8>) -> Vec<u8> {
    if !seats_on { return sealed; }
    let mut out = Vec::with_capacity(sealed.len() + 1); out.push(seat); out.extend_from_slice(&sealed); out
}

/// A `stream.open` refused before it was read (link_sign.rs): its viewer is told why.
pub async fn refuse_open(v: &Value, why: &str) {
    if let Some(stream) = v["stream"].as_str().filter(|s| stream_id(s)) { if let Err(e) = refuse(stream, why).await { eprintln!("stream {stream}: {e}"); } }
}
/// Joins the relay only to tell the viewer why there is no stream.
async fn refuse(stream: &str, why: &str) -> Result<()> {
    let mut ws = connect(stream).await?;
    ws.send(Message::text(json!({ "t": "none", "why": why }).to_string())).await?;
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.close(None)).await;
    Ok(())
}

async fn run(stream: &str, turn: Option<&str>, until: u64, input: bool) -> Result<String> {
    let Some(turn) = turn else { refuse(stream, "the request names no turn, so this machine can't tell which sandbox to show").await?; bail!("no turn") };
    let Some((name, display)) = screen::box_for(turn) else { refuse(stream, "that turn didn't run in a sandbox on this machine").await?; bail!("unknown turn") };
    if !display { refuse(stream, "this sandbox's image has no display (Xvfb): only the agent's terminal text exists").await?; bail!("no display") }
    serve(stream, until, input, Start::Sandbox(name)).await
}

/// This computer's own screen (docs/STREAMS.md step 4, D3): only when its root-owned ceiling says `screen: watch: on`,
/// and control only with `control: on` too. The Gate asks only for its owners; the person at the Mac sees a sign in the
/// menu bar for as long as it runs, and its Stop ends it.
async fn run_host(stream: &str, until: u64, input: bool, by: &str, window: Option<u32>) -> Result<String> {
    let (sc, problem) = crate::ceiling::load_screen();
    if let Some(why) = crate::screen_here::refusal(&sc, problem, crate::screen_here::who()) { refuse(stream, &why).await?; bail!("the screen is off here"); }
    if !cfg!(target_os = "macos") { refuse(stream, "only a Mac's own screen can be watched for now").await?; bail!("not a Mac"); }
    let Some(helper) = helper_file() else { refuse(stream, "Pavilion Node.app isn't installed on this Mac, and its screen is captured by the app").await?; bail!("no app") };
    // `control: on` asks the person at the Mac before each new control session; `without-asking` doesn't (M3, 3 Dec 2026).
    serve(stream, until, input && sc.control, Start::Host { helper, by: by.to_string(), control: input && sc.control, ask: !sc.without_asking, window }).await
}

#[cfg(target_os = "macos")]
fn helper_file() -> Option<std::path::PathBuf> { crate::devices::helper::helper_path() }
#[cfg(not(target_os = "macos"))]
fn helper_file() -> Option<std::path::PathBuf> { None }

/// Where a stream's pictures come from.
enum Start { Sandbox(String), Host { helper: std::path::PathBuf, by: String, control: bool, ask: bool, window: Option<u32> }, MacVm(String), Emulator(String), Camera(tokio::sync::watch::Receiver<Option<crate::devices::video::Frame>>) }

/// A live camera's stream (docs/DEVICES-PROTOCOL.md §24b, devices/video.rs): the session's pictures, whole JPEGs, watch
/// only. The session already has the person's Allow; this only sends what its camera gives to the relay, sealed per seat.
pub async fn serve_camera(stream: &str, until: u64, frames: tokio::sync::watch::Receiver<Option<crate::devices::video::Frame>>) -> Result<String> {
    serve(stream, until, false, Start::Camera(frames)).await
}

/// Asks the person here, telling the viewer that it waits. A viewer who leaves, or a relay that ends it, is a no.
/// What the relay says meanwhile about others (`kept`) is read once the stream runs, so someone who came during the question isn't lost.
async fn let_in<S>(ws: &mut S, q: &crate::devices::Ask, seat: u8, seats_on: bool, kept: &mut std::collections::VecDeque<String>) -> Result<(), String>
where S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>> + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin {
    ws.send(Message::text(json!({ "t": "wait", "why": "Waiting for the person at the computer to allow it" }).to_string())).await.map_err(|e| e.to_string())?;
    let mut ask = std::pin::pin!(crate::devices::platform_ask(q));
    loop {
        tokio::select! {
            d = &mut ask => return match d {
                // Closed while the question was up: that wins.
                Ok(crate::devices::Decision::Allow) if crate::screen_here::who() == crate::screen_here::Who::Nobody => Err(crate::screen_here::WORDS.into()),
                Ok(crate::devices::Decision::Allow) => Ok(()),
                Ok(crate::devices::Decision::Deny) => Err(crate::screen_here::SAID_NO.into()),
                Ok(crate::devices::Decision::NoAnswer) => Err(crate::screen_here::NO_ANSWER.into()),
                Err(e) => Err(format!("the question couldn't be shown there: {}", e.chars().take(200).collect::<String>())),
            },
            m = ws.next() => match m {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return Err("the viewer left".into()),
                Some(Ok(Message::Text(t))) => { let v: Value = serde_json::from_str(&t).unwrap_or_default(); if v["t"] == "end" || (v["t"] == "left" && seat_of(&v, seats_on) == Some(seat)) { return Err("the viewer left".into()); }
                    if seats_on && t.len() <= 4096 && kept.len() < 64 { kept.push_back(t.to_string()); } }
                _ => {}
            }
        }
    }
}

/// The answer to a question about a viewer who came while others watch.
type Answer = std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<crate::devices::Decision, String>> + Send>>;
/// Whether a viewer of this computer's own screen is an Owner: by its own key list when the device signed, else in the
/// pavilion's words. A pavilion that says nothing is one from before the screen could be shared: only Owners came then.
fn is_owner(proved_owner: bool, proved: bool, told: Option<&Value>) -> bool {
    proved_owner || (!proved && told.is_none_or(|w| w["may"].as_array().is_some_and(|l| l.iter().any(|m| m == "pass"))))
}

/// The stream itself, once its source is known: the relay, each viewer's key, the pictures, the input.
async fn serve(stream: &str, until: u64, input: bool, start: Start) -> Result<String> {
    let (mut ws, on) = connect_seats(stream).await?;

    // The first viewer's key, then ours, signed. `told`: who each seat is, in the relay's words (§4h, crowd.rs).
    let mut told: std::collections::BTreeMap<u8, Value> = Default::default();
    let (first, hello) = tokio::time::timeout(HELLO_WAIT, async {
        while let Some(m) = ws.next().await {
            if let Message::Text(t) = m? {
                let v: Value = serde_json::from_str(&t).unwrap_or_default();
                if v["t"] == "hello" { if let Some(n) = seat_of(&v, on) { return Ok::<_, anyhow::Error>((n, v)); } }
                if v["t"] == "who" && on { if let Some(n) = seat_of(&v, on) { told.insert(n, v); continue; } }
                if v["t"] == "end" { bail!("the relay ended it before the viewer came"); }
            }
        }
        bail!("the relay closed before the viewer came")
    }).await.map_err(|_| anyhow!("no viewer came"))??;
    // Who it is, when their device says (viewer.rs): before the key, and before anything is captured. A camera's session
    // already has the person's Allow here, and no screen.
    let is_host = matches!(start, Start::Host { .. });
    if is_host && crate::screen_here::was_taken() { LOCKED.store(true, Ordering::SeqCst); } // taken back before the node restarted
    let is_screen = !matches!(start, Start::Camera(_));
    let is_emulator = matches!(start, Start::Emulator(_));
    let who = |v: &Value| if is_host { crate::viewer::check_own_now(stream, v) } else if is_screen { crate::viewer::check_now(false, is_emulator, stream, v).map(|n| (n, false)) } else { Ok((None, false)) };
    let (proved, first_owner) = match who(&hello) {
        Ok(p) => p,
        Err(why) => {
            let _ = ws.send(Message::text(json!({ "t": "none", "why": why.chars().take(300).collect::<String>() }).to_string())).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ws.close(None)).await;
            bail!("a viewer was refused: {why}");
        }
    };
    // This computer's own screen, asked each time: the person here says yes to this viewer before anything is captured.
    let mut kept: std::collections::VecDeque<String> = Default::default();
    // Where its choice is "without asking", that is for Owners: a member it is shared with is asked about as well (§4h).
    if is_host && crate::screen_here::asks(crate::screen_here::who(), crate::screen_here::team(), is_owner(first_owner, proved.is_some(), told.get(&first))) {
        let name: String = proved.as_deref().or(if let Start::Host { by, .. } = &start { Some(by.as_str()) } else { None }).unwrap_or("Someone").chars().filter(|c| !c.is_control()).take(80).collect();
        if let Err(why) = let_in(&mut ws, &crate::screen_here::question(&name, proved.is_some(), input, now_ms() / 1000), first, on, &mut kept).await {
            let _ = ws.send(Message::text(json!({ "t": "none", "why": why }).to_string())).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ws.close(None)).await;
            bail!("its screen wasn't shown: {why}");
        }
    }
    let _let_in = is_host.then(LetIn::new);
    let (mut seat, my_pub, sig) = agree(stream, hello["pub"].as_str().unwrap_or_default())?;
    seat.h264 = says_h264(&hello);
    let mut seats: std::collections::BTreeMap<u8, Seat> = std::collections::BTreeMap::new();
    seats.insert(first, seat);

    // The screen: our guest program inside the sandbox when there is one for its kind of processor (only changed tiles
    // leave the sandbox), else the whole screen copied out and compared here (step 1). Input needs the guest.
    // The name on the Mac's sign: the one its key list has for a proved viewer, else the one the Gate said.
    let mut start = start;
    if let (Start::Host { by, .. }, Some(name)) = (&mut start, &proved) { *by = name.chars().filter(|c| !c.is_control()).take(80).collect(); }
    let host_by = if let Start::Host { by, .. } = &start { by.clone() } else { String::new() };
    let mut refused: std::collections::BTreeSet<u8> = Default::default(); // told why once, then not heard until they leave
    let mut names: std::collections::BTreeMap<u8, String> = proved.map(|n| (first, n)).into_iter().collect();
    let mut asking: Option<u8> = None; // a seat waiting for the Mac's Allow
    // This computer's own screen with `control: on`: each viewer waits for the person at the Mac to allow them before
    // their first input in this stream (M3, security audit 3 Dec 2026), whatever the relay says about the hand.
    let mut ask_first = matches!(start, Start::Host { ask: true, .. });
    let mut allowed: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
    // Several people (§4h): who is here and what each sends the others, opened and sealed here alone. `shown_hand`: whose
    // the hand is as they were told. The next viewers of this computer's own screen are asked about one at a time.
    let mut crowd = (on && is_screen).then(crate::crowd::Crowd::default);
    if let Some(c) = &mut crowd { for (n, w) in &told { c.who(*n, w, names.get(n).map(String::as_str)); } c.greet(); }
    let mut shown_hand: Option<u8> = None;
    let mut waiting: std::collections::VecDeque<(u8, Value, Option<String>)> = Default::default();
    let mut question: Option<(u8, Value, Option<String>, Answer)> = None;
    let mut admit: Option<(u8, Value, Option<String>)> = None;
    let started = match start { Start::Sandbox(name) => Source::start(&name, input).await, Start::Host { helper, by, control, window, .. } => Source::host(&helper, &by, control, seats_h264(&seats), window).await,
        Start::MacVm(job) => Source::mac_vm(&job), Start::Emulator(d) => Source::emulator(d).await, Start::Camera(rx) => Ok(Source::Camera { rx, again: true }) };
    let mut src = match started {
        Ok(s) => s,
        Err(e) => {
            // Said to the viewer, then the socket closed properly so the words get there before the relay ends it.
            let _ = ws.send(Message::text(json!({ "t": "none", "why": e.to_string().chars().take(300).collect::<String>() }).to_string())).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), ws.close(None)).await;
            return Err(e);
        }
    };
    src.set_h264(seats_h264(&seats)).await; // a sandbox's guest starts on tiles: video now if every viewer so far plays it
    eprintln!("stream {stream}: {}{}", src.describe(), if on { " (seats on)" } else { "" });
    // Atomic: the Mac's own switch can take control away while the stream runs (below).
    let takes_input = std::sync::atomic::AtomicBool::new(input && src.takes_input());
    let key_msg = |n: u8, pub_: &str, sig: &str| { let mut k = json!({ "t": "key", "pub": pub_, "sig": sig, "input": takes_input.load(Ordering::Relaxed) }); if on { k["v"] = json!(n); } Message::text(k.to_string()) };
    ws.send(key_msg(first, &my_pub, &sig)).await?;
    let (mut tx, mut rx) = ws.split();
    // A viewer may ask for the whole screen again (after a lost update), at most once every 2 s: each is ~200 kB.
    let mut last_full = tokio::time::Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(until.saturating_sub(now_ms()).min(31 * 60_000));
    // Input: the screen it may point at (from the newest picture), who holds the hand, and how fast it may come.
    let (mut screen, mut touched, mut bucket, mut hand) = ((0u16, 0u16), false, Bucket::new(EVENTS_PER_S), None::<u8>);
    // Direct WebRTC (step 6b, rtc.rs): a viewer's pictures go on its own data channel while that is open. `behind`: one
    // was dropped there (a slow link), so a whole screen follows once `last_full` allows.
    let (mut rtc, mut behind) = (crate::rtc::Peers::new(crate::rtc::Opts::machine()), false);
    let to_seat = |n: u8, mut m: Value| { if on { m["v"] = json!(n); } Message::text(m.to_string()) };
    let mut screen_check = tokio::time::interval(Duration::from_secs(if is_host { 1 } else { 5 })); // the Mac's own: who closes it there isn't watched on
    let mut taken = TAKEN.load(Ordering::SeqCst);
    let why: Result<String> = async {
        loop {
            // The person at the Mac took control back in another stream of this screen: whoever drives in this one lets go.
            if is_host && taken != TAKEN.load(Ordering::SeqCst) {
                taken = TAKEN.load(Ordering::SeqCst);
                if touched { touched = false; src.input(&["r".to_string()]).await; }
                allowed.clear(); takes_input.store(false, Ordering::Relaxed);
                if let Some(h) = hand.take() {
                    tx.send(to_seat(h, json!({ "t": "hand", "on": false, "why": "the person at the Mac took back control" }))).await.context("sending")?;
                    tx.send(Message::text(json!({ "t": "yield" }).to_string())).await.context("sending")?;
                    src.say_hand(false).await;
                }
            }
            // Another viewer let in: their own key, and the whole screen so they have a picture at once.
            if let Some((n, v, name)) = admit.take() {
                if let Ok((mut s, p, g)) = agree(stream, v["pub"].as_str().unwrap_or_default()) {
                    s.h264 = says_h264(&v);
                    match name { Some(x) => { names.insert(n, x); } None => { names.remove(&n); } }
                    seats.insert(n, s);
                    tx.send(key_msg(n, &p, &g)).await.context("sending")?;
                    src.set_h264(seats_h264(&seats)).await; // tiles for everyone when the new viewer can't decode H.264
                    src.keyframe().await; last_full = tokio::time::Instant::now();
                    if let Some(c) = &mut crowd { if let Some(w) = told.get(&n) { c.who(n, w, names.get(&n).map(String::as_str)); } c.greet(); }
                }
            }
            // The next one to ask the person here about.
            if question.is_none() {
                if let Some((n, v, name)) = waiting.pop_front() {
                    let said = name.clone().unwrap_or_else(|| told.get(&n).map_or(String::new(), |w| crate::crowd::clean_name(w["name"].as_str().unwrap_or_default())));
                    let q = crate::screen_here::question(if said.is_empty() { "Someone" } else { &said }, name.is_some(), input, now_ms() / 1000);
                    question = Some((n, v, name, Box::pin(async move { crate::devices::platform_ask(&q).await })));
                }
            }
            // What the others are to know: who is here, where they point, who controls. Sealed to each with their own key.
            let mut nap = None;
            if let Some(c) = &mut crowd {
                if shown_hand != hand { if let Some(h) = shown_hand { c.gave(h, false); } if let Some(h) = hand { c.gave(h, true); } shown_hand = hand; }
                for (n, m) in c.take(now_ms(), |n| seats.contains_key(&n)) {
                    let Some(s) = seats.get_mut(&n) else { continue };
                    s.n += 1;
                    let d = crate::signing::b64(&seal(&s.key, stream, s.n, m.to_string().into_bytes())?);
                    tx.send(Message::text(json!({ "t": "pt", "v": n, "d": d }).to_string())).await.context("sending")?;
                }
                nap = c.next(now_ms()).map(|ms| tokio::time::Instant::now() + Duration::from_millis(ms.max(5)));
            }
            let plain = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return Ok("its time is up".into()),
                _ = tokio::time::sleep_until(nap.unwrap_or(deadline)), if nap.is_some() => continue, // a pointer is due, or rests
                d = async { match question.as_mut() { Some(q) => q.3.as_mut().await, None => std::future::pending().await } }, if question.is_some() => {
                    let Some((n, v, name, _)) = question.take() else { continue };
                    let no = match d {
                        Ok(crate::devices::Decision::Allow) if crate::screen_here::who() == crate::screen_here::Who::Nobody => crate::screen_here::WORDS.to_string(), // closed while the question was up
                        Ok(crate::devices::Decision::Allow) => { admit = Some((n, v, name)); continue; }
                        Ok(crate::devices::Decision::Deny) => crate::screen_here::SAID_NO.into(),
                        Ok(crate::devices::Decision::NoAnswer) => crate::screen_here::NO_ANSWER.into(),
                        Err(e) => format!("the question couldn't be shown there: {}", e.chars().take(200).collect::<String>()),
                    };
                    refused.insert(n);
                    tx.send(to_seat(n, json!({ "t": "end", "why": no }))).await.context("sending")?;
                    continue;
                }
                m = async { match kept.pop_front() { Some(t) => Some(Ok(Message::text(t))), None => rx.next().await } } => match m {
                    None | Some(Err(_)) => return Ok("the relay closed".into()),
                    Some(Ok(Message::Close(_))) => return Ok("the viewer left".into()),
                    Some(Ok(Message::Text(t))) => {
                        if t.len() > 4096 { continue; }
                        let v: Value = serde_json::from_str(&t).unwrap_or_default();
                        if v["t"] == "end" { return Ok(v["why"].as_str().unwrap_or("ended").chars().take(120).collect()); }
                        let Some(n) = seat_of(&v, on) else { continue };
                        // Another viewer arrives (seats): let in at the top of the loop, after the person here where they are asked.
                        if v["t"] == "hello" && on && !seats.contains_key(&n) && !refused.contains(&n) && seats.len() < 32 && !waiting.iter().any(|w| w.0 == n) && question.as_ref().is_none_or(|q| q.0 != n) {
                            match who(&v) {
                                Err(why) => { refused.insert(n); tx.send(to_seat(n, json!({ "t": "end", "why": why.chars().take(300).collect::<String>() }))).await.context("sending")?; }
                                Ok((name, owner)) if is_host && crate::screen_here::asks(crate::screen_here::who(), crate::screen_here::team(), is_owner(owner, name.is_some(), told.get(&n))) => {
                                    tx.send(to_seat(n, json!({ "t": "wait", "why": "Waiting for the person at the computer to allow it" }))).await.context("sending")?;
                                    waiting.push_back((n, v, name));
                                }
                                Ok((name, _)) => admit = Some((n, v, name)),
                            }
                            continue;
                        }
                        // Who a seat is, or that it changed: a word of the relay's own, as `left` and `hand` are.
                        if v["t"] == "who" && on { if let Some(c) = &mut crowd { c.who(n, &v, names.get(&n).map(String::as_str)); } told.insert(n, v); continue; }
                        // A viewer's own pointer, and what they say of the hand: opened with their key, so nobody speaks for another.
                        if v["t"] == "pt" || v["t"] == "say" {
                            let (Some(c), Some(s)) = (&mut crowd, seats.get_mut(&n)) else { continue };
                            let Some((k, p)) = v["d"].as_str().and_then(|d| open_input(&s.in_key, stream, d, s.last_in)) else { continue };
                            s.last_in = k;
                            if v["t"] == "pt" { c.point(n, &p, now_ms()); }
                            else if let Some((to, by)) = c.say(n, &p, now_ms()) { tx.send(Message::text(json!({ "t": "hand_to", "v": to, "by": by }).to_string())).await.context("sending")?; }
                            continue;
                        }
                        if v["t"] == "left" && on {
                            // A question about them still up goes away with them, so its answer lets nobody in.
                            waiting.retain(|w| w.0 != n); if question.as_ref().is_some_and(|q| q.0 == n) { question = None; }
                            if let Some(c) = &mut crowd { c.left(n); } if shown_hand == Some(n) { shown_hand = None; }
                            told.remove(&n); names.remove(&n);
                            seats.remove(&n); rtc.remove(n);
                            seat_left(n, &mut allowed, &mut asking); refused.remove(&n);
                            src.set_h264(seats_h264(&seats)).await;
                            if hand == Some(n) { hand = None; if touched { touched = false; src.input(&["r".to_string()]).await; } }
                        }
                        if v["t"] == "keyframe" && last_full.elapsed() >= Duration::from_secs(2) { src.keyframe().await; last_full = tokio::time::Instant::now(); }
                        // A viewer whose key is agreed asks to go direct: our answer (or why not), then our candidates.
                        if v["t"] == "rtc.offer" && seats.contains_key(&n) {
                            let reply = match rtc.offer(n, v["sdp"].as_str().unwrap_or_default()) {
                                Some(Ok(sdp)) => Some(json!({ "t": "rtc.answer", "sdp": sdp })),
                                Some(Err(why)) => Some(json!({ "t": "rtc.no", "why": why })),
                                None => None,
                            };
                            if let Some(r) = reply { tx.send(to_seat(n, r)).await.context("sending")?; }
                        }
                        if v["t"] == "rtc.ice" && seats.contains_key(&n) { rtc.remote(n, &v["c"]); }
                        if v["t"] == "in" && takes_input.load(Ordering::Relaxed) && takes(is_host && LOCKED.load(Ordering::SeqCst), on, hand, n, ask_first, &allowed) {
                            let Some(s) = seats.get_mut(&n) else { continue };
                            let Some((k, plain)) = v["d"].as_str().and_then(|d| open_input(&s.in_key, stream, d, s.last_in)) else { continue };
                            s.last_in = k;
                            let Ok(lines) = input_lines(&plain, screen.0, screen.1) else { continue };
                            if bucket.take(lines.len()) { touched = true; src.input(&lines).await; }
                        }
                        // The hand went back (or was taken away): nothing stays pressed in the sandbox.
                        // Locked at the Mac: control waits for its person's Allow (none until they answer).
                        if v["t"] == "hand" && v["on"] == true && is_host && hand.is_none() && must_ask(LOCKED.load(Ordering::SeqCst), ask_first, &allowed, n) {
                            if asking.is_none() { asking = Some(n); src.ask_control(names.get(&n).map_or(if n == first { host_by.as_str() } else { "another viewer" }, |s| s.as_str())).await; }
                            tx.send(to_seat(n, json!({ "t": "hand_wait", "why": "waiting for the person at the Mac to allow it" }))).await.context("sending")?;
                            continue;
                        }
                        if v["t"] == "hand" {
                            let had = hand.is_some();
                            if v["on"] == true { hand = Some(n); }
                            else { if hand == Some(n) { hand = None; } if touched { touched = false; src.input(&["r".to_string()]).await; } }
                            if had != hand.is_some() { src.say_hand(hand.is_some()).await; }
                        }
                        continue;
                    }
                    Some(Ok(_)) => continue,
                },
                (n, e) = rtc.next() => {
                    match e {
                        crate::rtc::Event::Candidate(c) => tx.send(to_seat(n, json!({ "t": "rtc.ice", "c": c }))).await.context("sending")?,
                        // On the channel now, or back on the relay: messages still in flight on the other path will be
                        // dropped by the viewer's counter check, so it gets a whole screen.
                        crate::rtc::Event::Open | crate::rtc::Event::Closed { was_open: true, .. } => {
                            match &e { crate::rtc::Event::Closed { why, .. } => eprintln!("stream {stream}: viewer {n} back on the relay ({why})"), _ => eprintln!("stream {stream}: viewer {n} direct (WebRTC)") }
                            src.keyframe().await; last_full = tokio::time::Instant::now();
                        }
                        crate::rtc::Event::Closed { .. } => {}
                        crate::rtc::Event::Behind => behind = true,
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(last_full + Duration::from_secs(2)), if behind => { behind = false; src.keyframe().await; last_full = tokio::time::Instant::now(); continue; }
                // This computer's own screen: its root-owned switch and the person's own (screen_here.rs) are read again every second (security review
                // 30 Nov, #3). Turned off at the computer, the stream ends; control off, input stops at once.
                _ = screen_check.tick() => {
                    // Paused by the owner at this computer (M6): every stream ends, whatever it shows.
                    if crate::state::paused() { return Ok("this computer's owner paused pavilion-node".into()); }
                    // `screens: signed` written since: a stream with a viewer who proved nothing ends (they may open it again, signed).
                    if is_screen && (if is_host { crate::viewer::own_signed() } else { crate::viewer::signed_only() }) && seats.keys().any(|n| !names.contains_key(n)) { return Ok("this computer now shows this screen only to signed devices".into()); }
                    if !is_host { continue; }
                    // Taken back in a stream of another pavilion on this computer: here too (one screen, one person).
                    if !LOCKED.load(Ordering::SeqCst) && crate::screen_here::was_taken() { LOCKED.store(true, Ordering::SeqCst); TAKEN.fetch_add(1, Ordering::SeqCst); }
                    let (sc, _) = crate::ceiling::load_screen();
                    if crate::screen_here::refusal(&sc, None, crate::screen_here::who()).is_some() { return Ok(if sc.watch { crate::screen_here::WORDS.into() } else { "its screen was switched off at the computer".into() }); }
                    if !sc.control && takes_input.load(Ordering::Relaxed) {
                        takes_input.store(false, Ordering::Relaxed); touched = false;
                        src.drop_control().await;
                        eprintln!("stream {stream}: control was switched off at the computer");
                    }
                    // `without-asking` taken out at the computer: whoever drives without having been allowed lets go now.
                    if sc.control && !sc.without_asking && !ask_first {
                        ask_first = true;
                        if let Some(h) = hand.filter(|h| !allowed.contains(h)) {
                            hand = None;
                            if touched { touched = false; src.input(&["r".to_string()]).await; }
                            tx.send(to_seat(h, json!({ "t": "hand", "on": false, "why": "the person at the Mac now allows control first" }))).await.context("sending")?;
                            tx.send(Message::text(json!({ "t": "yield" }).to_string())).await.context("sending")?;
                            src.say_hand(false).await;
                        }
                    }
                    continue;
                }
                // The source ended (the Mac's Stop, a window that closed…): its viewers are told why before the relay closes.
                r = src.next() => match r {
                    Ok(p) => p,
                    Err(e) => { let _ = tx.send(Message::text(json!({ "t": "end", "why": e.to_string().chars().take(200).collect::<String>() }).to_string())).await; return Err(e); }
                },
            };
            // What the person at the Mac did (the owner, 30 Nov): took control back (locked until they allow it again, across
            // streams), paused it by using their own mouse or keys, or answered an ask.
            while let Some((kind, why)) = src.take_said() {
                match kind {
                    // The viewer it was asked for is gone: whatever the answer, nobody gets the hand from it.
                    b'A' | b'D' if asking == Some(NOBODY) => { asking = None; src.say_hand(hand.is_some()).await; }
                    b'Y' => {
                        LOCKED.store(true, Ordering::SeqCst); crate::screen_here::keep_taken(true);
                        taken = TAKEN.fetch_add(1, Ordering::SeqCst) + 1;
                        allowed.clear();
                        takes_input.store(false, Ordering::Relaxed); touched = false;
                        if let Some(h) = hand { tx.send(to_seat(h, json!({ "t": "hand", "on": false, "why": why }))).await.context("sending")?; }
                        tx.send(Message::text(json!({ "t": "yield" }).to_string())).await.context("sending")?; // the relay takes the hand away too
                        hand = None; asking = None;
                        eprintln!("stream {stream}: {why}");
                    }
                    b'P' => if let Some(h) = hand { tx.send(to_seat(h, json!({ "t": "paused", "on": why == "1" }))).await.context("sending")?; },
                    b'A' => if let Some(n) = asking.take() {
                        LOCKED.store(false, Ordering::SeqCst); crate::screen_here::keep_taken(false);
                        allowed.insert(n);
                        src.restore_control(); takes_input.store(input && src.takes_input(), Ordering::Relaxed);
                        hand = Some(n);
                        tx.send(to_seat(n, json!({ "t": "hand", "on": true }))).await.context("sending")?;
                        src.say_hand(true).await;
                        eprintln!("stream {stream}: the person at the Mac allowed control");
                    },
                    _ => if let Some(n) = asking.take() {
                        tx.send(to_seat(n, json!({ "t": "hand", "on": false, "why": "the person at the Mac said no" }))).await.context("sending")?;
                        tx.send(Message::text(json!({ "t": "yield" }).to_string())).await.context("sending")?;
                        eprintln!("stream {stream}: the person at the Mac said no to control");
                    },
                }
            }
            if let Some(plain) = plain {
                if (plain[0] == 1 || plain[0] == 3) && plain.len() >= 5 { screen = (u16::from_be_bytes([plain[1], plain[2]]), u16::from_be_bytes([plain[3], plain[4]])); } // a picture, not copied text
                let all: Vec<u8> = seats.keys().copied().collect();
                for n in seats_for(plain[0], on, &all, hand) {
                    let s = seats.get_mut(&n).expect("a seat listed");
                    s.n += 1;
                    // One counter per viewer across both paths; its open data channel takes it, else the relay.
                    if let Some(sealed) = rtc.send(n, seal(&s.key, stream, s.n, plain.clone())?) { tx.send(Message::binary(framed(on, n, sealed))).await.context("sending")?; }
                }
            }
        }
    }.await;
    if touched { src.input(&["r".to_string()]).await; }
    src.close().await;
    why
}

/// The guest program's file name for a sandbox's processor (`uname -m`), or None for one there is no build for.
pub fn guest_name(uname_m: &str) -> Option<&'static str> {
    match uname_m.trim() { "aarch64" | "arm64" => Some("pavilion-screen-linux-aarch64"), "x86_64" | "amd64" => Some("pavilion-screen-linux-x86_64"), _ => None }
}
/// Where the node finds the guest builds (node/screen-guest/build.sh): PAVILION_SCREEN_GUEST_DIR (a development build only), else beside its own
/// executable, else the app bundle's Resources.
fn guest_file(name: &str) -> Option<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = vec![];
    if let Some(d) = crate::dev_env("PAVILION_SCREEN_GUEST_DIR") { dirs.push(d.into()); }
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) { dirs.push(d.join("../Resources")); dirs.push(d); }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}
/// The guest program's path inside the sandbox.
const GUEST: &str = "/tmp/.pavilion-screen/pavilion-screen";
/// H.264 (step 7): the program that loads openh264 in the sandbox, and Cisco's library, beside the guest.
const GUEST_H264: &str = "/tmp/.pavilion-screen/pavilion-h264";
const GUEST_LIB: &str = "/tmp/.pavilion-screen/libopenh264.so";
/// The H.264 program's file name for a sandbox's processor (screen-guest/build.sh builds it beside the guest).
pub fn guest_h264_name(uname_m: &str) -> Option<String> { guest_name(uname_m).map(|g| g.replace("pavilion-screen-", "pavilion-h264-")) }
/// H.264 for a sandbox (step 7): only when the owner switched openh264 on here. Cisco's library (checked against its
/// SHA-256 again) and pavilion-h264 are written into the sandbox, again for each stream: the agent could have replaced
/// them. False, and the stream stays on tiles, when it's off or either can't go in.
async fn guest_video(name: &str, arch: &str) -> bool {
    let Some(lib) = crate::openh264::library(arch) else { return false };
    let Some(helper) = guest_h264_name(arch).and_then(|n| guest_file(&n)) else { eprintln!("stream: openh264 is on, but pavilion-h264 isn't beside this node; tiles"); return false };
    let Ok(helper) = tokio::fs::read(&helper).await else { return false };
    for (path, bytes) in [(GUEST_H264, &helper), (GUEST_LIB, &lib)] {
        if let Err(e) = crate::sandbox::write_file(name, path, bytes).await { eprintln!("stream: couldn't put {path} in the sandbox ({e}); tiles"); return false; }
    }
    true
}
/// A guest message is at most this: under the relay's 1 MiB once sealed (a whole 1280×800 screen is about 210 kB).
/// The most copied text that comes back at once (pavilion-screen's MAX_CLIP).
const COPY_MAX: usize = 64 * 1024;
const MAX_GUEST_MSG: usize = 900 * 1024;

/// Reads whole messages inside a `select!`. The stream's loop drops `Source::next` whenever something else happens first
/// (a viewer's message, the 5 s check), often in the middle of a picture. What has come stays here and the next call
/// goes on from it: read straight into a local buffer it was lost, and the stream ended on bytes that made no sense
/// (found 7 Dec 2026 by the streams walk; since the 5 s check of 30 Nov).
struct Whole<R> { r: R, buf: Vec<u8> }
impl<R: tokio::io::AsyncRead + Unpin> Whole<R> {
    fn new(r: R) -> Self { Whole { r, buf: Vec::new() } }
    /// Waits until the first `n` bytes of the message are here (the caller checked `n`), never reading past them.
    /// A message that has begun must go on coming: 10 s without a byte ends it.
    async fn need(&mut self, n: usize) -> Result<()> {
        while self.buf.len() < n {
            let (begun, left) = (!self.buf.is_empty(), n - self.buf.len());
            self.buf.reserve_exact(left);
            let mut part = (&mut self.r).take(left as u64);
            let read = part.read_buf(&mut self.buf); // cancel safe: bytes are in `buf` or still in the pipe
            let got = if begun { tokio::time::timeout(Duration::from_secs(10), read).await.map_err(|_| anyhow!("the screen stopped coming"))? } else { read.await }.context("reading the screen")?;
            if got == 0 { bail!("the screen's program stopped sending"); }
        }
        Ok(())
    }
    /// One message after its 4-byte big-endian length, of 1 to `max` bytes.
    async fn msg(&mut self, max: usize, who: &str) -> Result<Vec<u8>> {
        self.need(4).await?;
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len < 1 || len > max { bail!("{who} sent a message of {len} bytes"); }
        self.need(4 + len).await?;
        let mut m = std::mem::take(&mut self.buf);
        m.drain(..4);
        Ok(m)
    }
}

/// A picture compared with the one before it, on a thread of its own. `work` outlives a dropped `Source::next` too: the
/// next call waits for the same comparison, so no picture is lost (a still Mac sends no other).
#[derive(Default)]
struct Compare { before: Option<Picture>, work: Option<tokio::task::JoinHandle<Result<(Picture, Vec<Vec<u8>>)>>> }
impl Compare {
    /// The next picture is sent whole; one being compared now is dropped.
    fn whole(&mut self) { *self = Compare::default(); }
    fn start(&mut self, read: impl FnOnce() -> Result<Picture> + Send + 'static) {
        let prev = self.before.take();
        self.work = Some(tokio::task::spawn_blocking(move || {
            let p = read()?;
            let tiles = changed(&p, prev.as_ref());
            let msgs = if tiles.is_empty() { vec![] } else { pack_capped(&p, &tiles, QUALITY) };
            Ok((p, msgs))
        }));
    }
    /// The messages of the picture being compared (none when nothing changed).
    async fn done(&mut self) -> Result<Vec<Vec<u8>>> {
        let Some(work) = self.work.as_mut() else { return Ok(vec![]) };
        let r = work.await;
        self.work = None;
        let (p, msgs) = r.map_err(|e| anyhow!("{e}"))??;
        self.before = Some(p);
        Ok(msgs)
    }
}

/// Where the frames come from.
/// What is said to a screen's program, a few short lines at a time. One that doesn't read them (the agent may have put
/// its own in the guest's place) never holds the stream: it is given up after a few seconds, and the stream ends.
struct Words { w: tokio::process::ChildStdin, stuck: bool }
impl Words {
    fn new(w: tokio::process::ChildStdin) -> Words { Words { w, stuck: false } }
    async fn put(&mut self, b: &[u8]) { self.put_within(b, Duration::from_secs(5)).await }
    async fn put_within(&mut self, b: &[u8], most: Duration) {
        if self.stuck { return; }
        let w = &mut self.w;
        if tokio::time::timeout(most, async { let _ = w.write_all(b).await; let _ = w.flush().await; }).await.is_err() { self.stuck = true; }
    }
}
/// One of the streams this machine sends at once; given back however its stream ends, a crash included.
struct Slot;
impl Slot {
    fn take(most: usize) -> Option<Slot> { let s = Slot; if OPEN.fetch_add(1, Ordering::SeqCst) < most { Some(s) } else { None } }
}
impl Drop for Slot { fn drop(&mut self) { OPEN.fetch_sub(1, Ordering::SeqCst); } }

enum Source {
    /// `pavilion-screen` in the sandbox: one length-prefixed message per change. Untrusted (the agent could replace it):
    /// each message's size and kind are checked before it is sealed.
    /// H.264 as for the Mac (step 7): `h264` on now, `can_h264` Cisco's library went in with it and no frame was too big.
    Guest { _child: tokio::process::Child, out: Whole<tokio::process::ChildStdout>, input: Words, arch: String, last: tokio::time::Instant, h264: bool, can_h264: bool },
    /// The whole screen file copied out about 8 times a second and compared here (step 1).
    Host { _child: tokio::process::Child, out: Whole<tokio::process::ChildStdout>, pic: Compare, pending: std::collections::VecDeque<Vec<u8>> },
    /// This Mac's own screen: the app's helper (macos/helper `screen_stream`) gives changed frames, compared here, or
    /// H.264 (`h264`: on now; `can_h264`: the helper has an encoder, and none of its frames was too big).
    Mac { _child: tokio::process::Child, out: Whole<tokio::process::ChildStdout>, input: Words, pic: Compare, control: bool, h264: bool, can_h264: bool, pending: std::collections::VecDeque<Vec<u8>>, window: bool, said: std::collections::VecDeque<(u8, String)>, ctl0: bool },
    /// An iOS build's simulator in its macOS VM (sandbox/macos_screen.rs): pictures read on a thread of their own from
    /// the guest program's frames, compared here. Watch only.
    MacVm { rx: tokio::sync::mpsc::Receiver<Result<Option<Picture>>>, pic: Compare, pending: std::collections::VecDeque<Vec<u8>> },
    /// A device's live camera (devices/video.rs): its newest picture, sent whole (kind 4); `again`: send the current one now.
    Camera { rx: tokio::sync::watch::Receiver<Option<crate::devices::video::Frame>>, again: bool },
}
/// The most an H.264 access unit and its header may be: under the relay's 1 MiB once sealed and framed.
const MAX_VIDEO_MSG: usize = MAX_GUEST_MSG;
/// The most an avcC may be (a screen's is about 30 bytes: profile, level, one SPS and one PPS).
const MAX_AVCC: usize = 4096;

/// One "V" message from the Mac's helper, checked, as a kind-3 message: `[3]` and the body as it came (stream.rs's
/// module doc has the layout). Ok(None) when it's well made but too big to send; Err when it isn't one.
pub fn video_msg(b: &[u8]) -> Result<Option<Vec<u8>>> {
    let u16_at = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    if b.len() < 9 { bail!("a video frame without its header"); }
    let (w, h, flags) = (u16_at(0), u16_at(2), b[4]);
    if w == 0 || h == 0 || w > 4096 || h > 4096 { bail!("a video frame of {w}×{h}"); }
    if flags & !1 != 0 { bail!("a video frame with flags {flags:#x}"); }
    let mut i = 9;
    if flags & 1 == 1 {
        if b.len() < i + 2 { bail!("a key frame without its avcC"); }
        let n = u16_at(i); i += 2;
        if !(7..=MAX_AVCC).contains(&n) || b.len() < i + n { bail!("an avcC of {n} bytes"); }
        // Version 1, and NAL lengths of 4 bytes (lengthSizeMinusOne = 3): what the browser is told to expect.
        if b[i] != 1 || b[i + 4] & 3 != 3 { bail!("an avcC that isn't one with 4-byte lengths"); }
        i += n;
    }
    let au = &b[i..];
    if au.is_empty() { bail!("a video frame with nothing in it"); }
    let mut j = 0;
    while j < au.len() {
        if au.len() - j < 5 { bail!("a NAL unit cut short"); }
        let n = u32::from_be_bytes([au[j], au[j + 1], au[j + 2], au[j + 3]]) as usize;
        if n == 0 || n > au.len() - j - 4 { bail!("a NAL unit's length that doesn't fit"); }
        j += 4 + n;
    }
    if 1 + b.len() > MAX_VIDEO_MSG { return Ok(None); }
    let mut m = Vec::with_capacity(1 + b.len()); m.push(3); m.extend_from_slice(b);
    Ok(Some(m))
}
/// The biggest frame the Mac's helper sends: 2560 px wide (its own limit) by 1600, RGB.
const MAX_MAC_FRAME: usize = 4 + 2560 * 1600 * 3;

/// One picture message is at most this before sealing: under the relay's 1 MiB a WebSocket message (a Mac's whole
/// screen of detailed tiles can be more; found 30 Nov on a real 1600×900 screen, when the viewer's socket was closed).
pub const MAX_PICTURE_MSG: usize = 900 * 1024;
/// Tiles packed into as many messages as it takes to keep each under MAX_PICTURE_MSG (halving the set until it fits).
/// Each message is whole by itself ([1][W][H][n] + tiles), and the viewer draws each as it comes.
pub fn pack_capped(p: &Picture, tiles: &[(u32, u32, u32, u32)], quality: u8) -> Vec<Vec<u8>> {
    let m = pack(p, tiles, quality);
    if m.len() <= MAX_PICTURE_MSG || tiles.len() <= 1 { return vec![m]; }
    let (a, b) = tiles.split_at(tiles.len() / 2);
    let mut out = pack_capped(p, a, quality);
    out.extend(pack_capped(p, b, quality));
    out
}

/// One message from the Mac's helper: a 4-byte big-endian length, a kind byte, its body.
pub async fn read_helper_msg<R: tokio::io::AsyncRead + Unpin>(out: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut len = [0u8; 4];
    out.read_exact(&mut len).await.context("the screen helper stopped")?;
    let len = u32::from_be_bytes(len) as usize;
    if len < 1 || len > MAX_MAC_FRAME + 1 { bail!("the screen helper sent a message of {len} bytes"); }
    let mut m = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(10), out.read_exact(&mut m)).await.map_err(|_| anyhow!("the screen helper stopped mid-message"))?.context("reading the screen")?;
    let kind = m.remove(0);
    Ok((kind, m))
}

/// A frame from the helper (W u16, H u16, RGB) as a picture, or why not.
pub fn mac_frame(b: &[u8]) -> Result<Picture> {
    if b.len() < 4 { bail!("a frame without its size"); }
    let (w, h) = (u16::from_be_bytes([b[0], b[1]]) as u32, u16::from_be_bytes([b[2], b[3]]) as u32);
    if w == 0 || h == 0 || w > 4096 || h > 4096 || b.len() != 4 + (w * h * 3) as usize { bail!("a frame of the wrong size"); }
    Ok(Picture { w, h, rgb: b[4..].to_vec() })
}
impl Source {
    #[cfg(unix)]
    fn mac_vm(job: &str) -> Result<Source> {
        let conn = crate::sandbox::macos_vm::open_exec(job, &["/bin/sh", "-c", crate::sandbox::macos_screen::SIM_LOOP])?;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        std::thread::spawn(move || {
            let mut f = crate::sandbox::macos_screen::Frames::new(conn);
            loop { let r = f.next(); let end = r.is_err(); if tx.blocking_send(r).is_err() || end { break; } }
        });
        Ok(Source::MacVm { rx, pic: Compare::default(), pending: Default::default() })
    }
    /// An Android emulator's screen through adb, about once a second; the stream ends, saying why, when it can't be read.
    async fn emulator(device: String) -> Result<Source> {
        let first = crate::sims::stream_picture(&device).await.map_err(|e| anyhow!(e))?;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tokio::spawn(async move {
            let mut next = Ok(Some(first));
            loop {
                let end = next.is_err();
                if tx.send(next).await.is_err() || end { break; }
                tokio::time::sleep(Duration::from_secs(1)).await;
                next = crate::sims::stream_picture(&device).await.map(Some).map_err(|e| anyhow!(e));
            }
        });
        Ok(Source::MacVm { rx, pic: Compare::default(), pending: Default::default() })
    }
    #[cfg(not(unix))]
    fn mac_vm(_: &str) -> Result<Source> { bail!("macOS VMs need a Mac") }
    /// `input`: the guest may put input into display :99 (Take control); otherwise it is never told the display.
    async fn start(name: &str, input: bool) -> Result<Source> {
        let (_, arch, _) = crate::sandbox::exec_in(name, &[], "uname -m", 10).await;
        let arch = arch.trim().to_string();
        if let Some(file) = guest_name(&arch).and_then(guest_file) {
            let bytes = tokio::fs::read(&file).await.with_context(|| format!("reading {}", file.display()))?;
            match crate::sandbox::write_file(name, GUEST, &bytes).await {
                Ok(()) => {
                    let n = screen::DISPLAY.trim_start_matches(':');
                    let display = if input { format!(" --display {n}") } else { String::new() };
                    // --watch: the guest reads the screen only when the display says it changed (DAMAGE), not 8 times a second.
                    // --h264: it may send video, when told `h264` (step 7).
                    let video = guest_video(name, &arch).await;
                    let h264 = if video { format!(" --h264 {GUEST_LIB} --h264-helper {GUEST_H264}") } else { String::new() };
                    let mut child = crate::sandbox::exec_stream(name, &format!("exec {GUEST} --fps 8 --quality {QUALITY}{display} --watch {n}{h264}"), true)?;
                    let out = child.stdout.take().ok_or_else(|| anyhow!("no output from the sandbox"))?;
                    let input = child.stdin.take().ok_or_else(|| anyhow!("no input to the sandbox"))?;
                    return Ok(Source::Guest { _child: child, out: Whole::new(out), input: Words::new(input), arch, last: tokio::time::Instant::now(), h264: false, can_h264: video });
                }
                Err(e) => eprintln!("stream: couldn't put pavilion-screen in the sandbox ({e}); comparing on this machine instead"),
            }
        }
        let mut child = crate::sandbox::exec_stream(name, &format!("while :; do cat {} || exit 1; sleep 0.1; done", screen::FB_FILE), false)?;
        let out = child.stdout.take().ok_or_else(|| anyhow!("no output from the sandbox"))?;
        Ok(Source::Host { _child: child, out: Whole::new(out), pic: Compare::default(), pending: Default::default() })
    }
    /// The Mac's own screen, or one window of it (§2b), through the app's helper. It says first whether it captures, or
    /// why not. `h264`: every viewer so far decodes H.264, so the helper starts with it if it can.
    async fn host(helper: &std::path::Path, by: &str, control: bool, h264: bool, window: Option<u32>) -> Result<Source> {
        let mut child = tokio::process::Command::new(helper).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
            .env_clear().env("HOME", std::env::var("HOME").unwrap_or_default()).env("PATH", "/usr/bin:/bin").kill_on_drop(true).spawn().context("starting the screen helper")?;
        let mut input = child.stdin.take().ok_or_else(|| anyhow!("no input to the helper"))?;
        let mut out = child.stdout.take().ok_or_else(|| anyhow!("no output from the helper"))?;
        let mut req = json!({ "op": "screen_stream", "fps": 8, "max_w": 1600, "by": by, "control": control });
        if h264 { req["codec"] = json!("h264"); }
        if let Some(w) = window { req["window"] = json!(w); }
        input.write_all(format!("{req}\n").as_bytes()).await?; input.flush().await?;
        let (kind, body) = tokio::time::timeout(Duration::from_secs(30), read_helper_msg(&mut out)).await.map_err(|_| anyhow!("the screen helper didn't start"))??;
        match kind {
            b'R' => {
                let r: Value = serde_json::from_slice(&body).unwrap_or_default();
                let can_h264 = says_h264(&r);
                Ok(Source::Mac { _child: child, out: Whole::new(out), input: Words::new(input), pic: Compare::default(), control: control && r["control"] == true, h264: h264 && can_h264, can_h264, pending: Default::default(), window: window.is_some(), said: Default::default(), ctl0: control && r["control"] == true })
            }
            b'E' => bail!("{}", String::from_utf8_lossy(&body).chars().take(300).collect::<String>()),
            _ => bail!("the screen helper said something else first"),
        }
    }
    fn describe(&self) -> String {
        match self {
            Source::Guest { arch, can_h264, .. } => format!("pavilion-screen compares in the sandbox ({arch}){}", if *can_h264 { ", H.264 with Cisco's openh264 (OpenH264 Video Codec provided by Cisco Systems, Inc.)" } else { "" }),
            Source::Host { .. } => "the screen is compared on this machine (no pavilion-screen for the sandbox)".into(),
            Source::MacVm { .. } => "a build's simulator or emulator, watch only".into(),
            Source::Mac { control, h264, window, .. } => format!("this Mac's own {}{}{}", if *window { "window" } else { "screen" }, if *control { ", with control" } else { "" }, if *h264 { ", as H.264" } else { "" }),
            Source::Camera { .. } => "this computer's camera, watch only, as whole JPEGs".into(),
        }
    }
    /// Someone took or gave back control: the Mac's sign says "Being controlled" while they hold it.
    async fn say_hand(&mut self, on: bool) {
        if let Source::Mac { input, .. } = self { input.put(if on { b"hand 1\n" } else { b"hand 0\n" }).await; }
    }
    /// The person at the Mac took control back since the last look: why, once.
    /// What the person at the Mac did since the last look: `Y` took control back, `P` paused ("1") or resumed ("0"),
    /// `A` allowed or `D` denied control when asked.
    fn take_said(&mut self) -> Option<(u8, String)> { if let Source::Mac { said, .. } = self { said.pop_front() } else { None } }
    /// Allowed again at the Mac: input as it was when the stream began.
    fn restore_control(&mut self) { if let Source::Mac { control, ctl0, .. } = self { *control = *ctl0; } }
    /// Asks the person at the Mac whether `who` may take control (Allow / Deny on the screen).
    async fn ask_control(&mut self, who: &str) {
        if let Source::Mac { input, .. } = self { let w: String = who.chars().filter(|c| !c.is_control()).take(80).collect(); input.put(format!("ask {w}\n").as_bytes()).await; }
    }
    /// The Mac's own switch turned control off: no more input to the helper (it lets go of what it held first).
    async fn drop_control(&mut self) { if let Source::Mac { control, input, .. } = self { if *control { input.put(b"r\n").await; } *control = false; } }
    /// The stream is over. The Mac's helper lets go of the mouse and keys when its input ends, so it gets a moment to:
    /// ended at once, a key it held would stay pressed on this Mac.
    async fn close(self) {
        if let Source::Mac { _child: mut child, input, .. } = self { drop(input); let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await; }
    }
    fn takes_input(&self) -> bool { match self { Source::Guest { .. } => true, Source::Mac { control, .. } => *control, Source::Host { .. } | Source::MacVm { .. } | Source::Camera { .. } => false } }
    /// Checked lines (`input_lines`) to the guest or the Mac's helper; the host's fallback takes no input.
    async fn input(&mut self, lines: &[String]) {
        let input = match self { Source::Guest { input, .. } => input, Source::Mac { input, control: true, .. } => input, _ => return };
        let mut b = lines.join("\n"); b.push('\n');
        input.put(b.as_bytes()).await;
    }
    async fn keyframe(&mut self) {
        match self {
            Source::Guest { input, .. } => { input.put(b"k\n").await; }
            Source::Host { pic, .. } | Source::MacVm { pic, .. } => pic.whole(),
            // The whole screen on the next frame, and the helper sends its last frame again (a still screen sends none).
            Source::Mac { pic, input, .. } => { pic.whole(); input.put(b"k\n").await; }
            Source::Camera { again, .. } => *again = true,
        }
    }
    /// H.264 on or off (step 7): only the Mac's helper has it, and only when it said it has an encoder. Going to tiles,
    /// the next frame is the whole screen (the helper sends its last frame again on a switch either way).
    async fn set_h264(&mut self, on: bool) {
        // A sandbox's guest: it answers `tiles` with the whole screen and `h264` with a key frame.
        if let Source::Guest { input, h264, can_h264, .. } = self {
            let on = on && *can_h264;
            if on == *h264 { return; }
            *h264 = on;
            input.put(if on { b"h264\n" as &[u8] } else { b"tiles\n" }).await;
            return;
        }
        if let Source::Mac { input, h264, can_h264, pic, .. } = self {
            let on = on && *can_h264;
            if on == *h264 { return; }
            *h264 = on;
            if !on { pic.whole(); }
            input.put(if on { b"h264\n" as &[u8] } else { b"tiles\n" }).await;
        }
    }
    /// The next frame's message before sealing, or None when nothing changed.
    async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if let Source::Guest { input: Words { stuck: true, .. }, .. } | Source::Mac { input: Words { stuck: true, .. }, .. } = self { bail!("the screen's program stopped listening"); }
        match self {
            Source::Guest { out, last, input, h264, can_h264, .. } => {
                // At most 30 messages a second, whatever runs in the sandbox: a faster one waits (its pipe fills, so it does too).
                tokio::time::sleep_until(*last + Duration::from_millis(33)).await;
                *last = tokio::time::Instant::now();
                let msg = out.msg(MAX_GUEST_MSG, "pavilion-screen").await?;
                let len = msg.len();
                // Kind 2: what was copied in the sandbox, asked for with `c` (Take control); at most 64 kB and a byte.
                // Copied text over the cap (Latin-1 grown into UTF-8, review #5) is cut, never the end of the stream.
                if msg[0] == 2 { let mut msg = msg; msg.truncate(COPY_MAX + 2); return Ok(Some(msg)); }
                // Kind 3: H.264 (step 7), only while the node asked for it (every viewer decodes it), checked as the Mac's.
                if msg[0] == 3 {
                    if !*h264 { return Ok(None); } // asked for tiles, or never asked for video: dropped
                    return match video_msg(&msg[1..])? {
                        Some(m) => Ok(Some(m)),
                        None => {
                            eprintln!("stream: an H.264 frame of {len} bytes is too big to send; tiles from now on");
                            (*h264, *can_h264) = (false, false);
                            input.put(b"tiles\n").await;
                            Ok(None)
                        }
                    };
                }
                if msg[0] != 1 || len < 7 { bail!("pavilion-screen sent a message of an unknown kind"); }
                let side = |i: usize| u16::from_be_bytes([msg[i], msg[i + 1]]);
                if side(1) == 0 || side(1) > 4096 || side(3) == 0 || side(3) > 4096 { bail!("pavilion-screen sent a screen of {}×{}", side(1), side(3)); }
                Ok(Some(msg))
            }
            Source::Mac { out, pic, input, h264, can_h264, pending, said, control, .. } => {
                if let Some(m) = pending.pop_front() { return Ok(Some(m)); } // the rest of a big update, one message at a time
                if pic.work.is_some() { pending.extend(pic.done().await?); return Ok(pending.pop_front()); }
                let mut body = out.msg(MAX_MAC_FRAME + 1, "the screen helper").await?;
                let kind = body.remove(0);
                match kind {
                    // H.264 (step 7), checked; dropped when the stream has just gone to tiles (frames already on their way).
                    b'V' => {
                        if !*h264 { return Ok(None); }
                        pic.whole(); // tiles after video start from the whole screen
                        match video_msg(&body)? {
                            Some(m) => Ok(Some(m)),
                            None => {
                                eprintln!("stream: an H.264 frame of {} bytes is too big to send; tiles from now on", body.len());
                                (*h264, *can_h264) = (false, false);
                                input.put(b"tiles\n").await;
                                Ok(None)
                            }
                        }
                    }
                    b'E' => bail!("{}", String::from_utf8_lossy(&body).chars().take(200).collect::<String>()),
                    // The person at the Mac took control back ("Take back control", or their own mouse and keys).
                    b'Y' | b'P' | b'A' | b'D' => {
                        if kind == b'Y' { *control = false; }
                        if said.len() < 16 { said.push_back((kind, String::from_utf8_lossy(&body).chars().filter(|c| !c.is_control()).take(120).collect())); }
                        Ok(None)
                    }
                    // What's on the Mac's clipboard, asked with `c` by the one holding the hand (kind 2, as a sandbox's).
                    b'C' => { if body.len() > COPY_MAX { bail!("the screen helper sent too much copied text"); } let mut m = vec![2u8]; m.extend_from_slice(&body); Ok(Some(m)) }
                    b'F' => {
                        pic.start(move || mac_frame(&body));
                        pending.extend(pic.done().await?);
                        Ok(pending.pop_front())
                    }
                    _ => Ok(None),
                }
            }
            Source::Camera { rx, again } => {
                if !*again { rx.changed().await.map_err(|_| anyhow!("the camera stopped sharing"))?; }
                *again = false;
                let f = rx.borrow_and_update().clone();
                Ok(f.and_then(|f| crate::devices::video::whole_msg(&f)))
            }
            Source::MacVm { rx, pic, pending } => {
                if let Some(m) = pending.pop_front() { return Ok(Some(m)); }
                if pic.work.is_none() {
                    let Some(r) = rx.recv().await else { bail!("the simulator's screen stopped coming") };
                    let Some(p) = r? else { return Ok(None) }; // no simulator up at this moment
                    pic.start(move || Ok(p));
                }
                pending.extend(pic.done().await?);
                Ok(pending.pop_front())
            }
            Source::Host { out, pic, pending, .. } => {
                if let Some(m) = pending.pop_front() { return Ok(Some(m)); }
                if pic.work.is_none() {
                    out.need(100).await?;
                    let len = screen::xwd_len(&out.buf).ok_or_else(|| anyhow!("the screen file isn't one this node reads"))?;
                    if len > 4096 * 4096 * 4 + 64 * 1024 { bail!("the screen file is too big"); }
                    out.need(len).await?;
                    let file = std::mem::take(&mut out.buf);
                    pic.start(move || screen::parse_xwd(&file).map_err(|e| anyhow!(e)));
                }
                pending.extend(pic.done().await?);
                Ok(pending.pop_front())
            }
        }
    }
}

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_of_this_computers_screen_waits_for_the_person_at_it() {
        // M3, security audit 3 Dec 2026: with `control: on`, nobody drives until the person at the Mac allowed them in
        // this stream; `without-asking` lets them at once unless the person took control back (locked).
        let mut allowed = std::collections::BTreeSet::new();
        assert!(must_ask(false, true, &allowed, 1) && !may_drive(true, &allowed, 1));
        allowed.insert(1);
        assert!(!must_ask(false, true, &allowed, 1) && may_drive(true, &allowed, 1));
        assert!(must_ask(false, true, &allowed, 2) && !may_drive(true, &allowed, 2), "each viewer is allowed on their own");
        assert!(must_ask(true, true, &allowed, 1), "taken back: asked again");
        assert!(!must_ask(false, false, &Default::default(), 1) && may_drive(false, &Default::default(), 1), "without-asking");
        assert!(must_ask(true, false, &Default::default(), 1), "without-asking, but taken back: asked");
    }

    #[test]
    fn nobody_drives_while_the_person_at_the_mac_has_control_back() {
        let ok = std::collections::BTreeSet::from([1u8]);
        // Without seats (an old relay) nobody "holds the hand", so only the lock stands in the way.
        assert!(takes(false, false, None, 1, false, &ok) && !takes(true, false, None, 1, false, &ok));
        assert!(takes(false, true, Some(1), 1, true, &ok) && !takes(true, true, Some(1), 1, true, &ok));
        assert!(!takes(false, true, Some(2), 1, true, &ok) && !takes(false, true, Some(2), 2, true, &ok));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_that_ends_lets_go_first_and_the_helper_gets_time_to() {
        // In the helper's place: writes down what it is told, and when its input ended.
        let log = std::env::temp_dir().join(format!("pav-letgo-{}", rand::random::<u32>()));
        let mac = |log: &std::path::Path| {
            let mut c = tokio::process::Command::new("/bin/sh").args(["-c", &format!("cat >> '{0}'; sleep 0.2; echo end >> '{0}'", log.display())])
                .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
            let (out, input) = (c.stdout.take().unwrap(), c.stdin.take().unwrap());
            Source::Mac { _child: c, out: Whole::new(out), input: Words::new(input), pic: Compare::default(), control: true, h264: false, can_h264: false, pending: Default::default(), window: false, said: Default::default(), ctl0: true }
        };
        let mut s = mac(&log);
        s.input(&["d 1".to_string()]).await;
        s.drop_control().await;
        s.input(&["d 3".to_string()]).await; // no control any more: not passed on
        s.close().await;
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "d 1\nr\nend\n");
        let _ = std::fs::remove_file(&log);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_program_that_never_reads_ends_its_stream_and_places_come_back() {
        let mut c = tokio::process::Command::new("/bin/sh").args(["-c", "exec sleep 60"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let (out, mut input) = (c.stdout.take().unwrap(), Words::new(c.stdin.take().unwrap()));
        let t = std::time::Instant::now();
        input.put_within(&vec![b'k'; 4 << 20], Duration::from_millis(200)).await;
        assert!(input.stuck && t.elapsed() < Duration::from_secs(5));
        let mut src = Source::Guest { _child: c, out: Whole::new(out), input, arch: "aarch64".into(), last: tokio::time::Instant::now(), h264: false, can_h264: false };
        src.keyframe().await; // at once
        assert!(src.next().await.unwrap_err().to_string().contains("stopped listening") && t.elapsed() < Duration::from_secs(5));
        // A place goes back even when the stream crashes.
        let _ = std::panic::catch_unwind(|| { let _s = Slot::take(usize::MAX).unwrap(); panic!("a crash") });
        let held: Vec<Slot> = std::iter::from_fn(|| Slot::take(3)).collect();
        assert!(held.len() == 3 && Slot::take(3).is_none());
        drop(held);
        assert!(Slot::take(3).is_some());
    }

    #[test]
    fn the_macs_helper_lets_go_when_its_person_takes_over() {
        // macos/helper/main.swift: no test runs it (it needs the screen), so its text is checked.
        let s = include_str!("../macos/helper/main.swift");
        for f in ["@MainActor func pauseForLocal() {", "@MainActor func takeBack(_ why: String) {"] {
            let i = s.find(f).unwrap();
            assert!(s[i..i + s[i..].find("\n}\n").unwrap()].contains("letGo()"), "{f}");
        }
        // Every line that does something is on a line of its own, not behind a comment (the bar's settings were).
        assert!(!s.lines().any(|l| l.split_once("//").is_some_and(|(_, c)| c.contains("hidesOnDeactivate ="))));
    }

    #[test]
    fn what_the_person_allowed_ends_when_that_viewer_leaves() {
        // Audit 7 Dec 2026: a relay that lies said "left" for an allowed seat, then "hello" for it with its own key.
        let (mut allowed, mut asking) = (std::collections::BTreeSet::from([1u8, 2]), None);
        seat_left(1, &mut allowed, &mut asking);
        assert!(!may_drive(true, &allowed, 1) && must_ask(false, true, &allowed, 1), "asked again");
        assert!(may_drive(true, &allowed, 2) && asking.is_none(), "others keep theirs");
        // The same while the ask is on the Mac's screen: its answer is for nobody, and no new ask starts under it.
        asking = Some(3);
        seat_left(2, &mut allowed, &mut asking);
        assert_eq!(asking, Some(3), "another viewer's ask stays theirs");
        seat_left(3, &mut allowed, &mut asking);
        assert_eq!(asking, Some(NOBODY));
        assert_eq!(seat_of(&json!({ "v": NOBODY }), true), None, "no viewer has that seat");
    }

    #[test]
    fn an_owner_is_known_by_the_key_list_first_and_by_the_pavilions_word_only_without_one() {
        let (owner, member) = (json!({ "may": ["watch", "control", "pass"] }), json!({ "may": ["watch", "control"] }));
        assert!(is_owner(true, true, Some(&member)) && is_owner(false, false, Some(&owner)) && is_owner(false, false, None));
        assert!(!is_owner(false, true, Some(&owner)), "a signed Operator is no Owner, whatever the pavilion says");
        assert!(!is_owner(false, false, Some(&member)));
    }
    #[test]
    fn a_guest_build_for_each_processor() {
        assert_eq!(guest_name("aarch64\n"), Some("pavilion-screen-linux-aarch64"));
        assert_eq!(guest_name("x86_64"), Some("pavilion-screen-linux-x86_64"));
        assert_eq!(guest_name("riscv64"), None);
    }

    #[test]
    fn an_open_is_checked() {
        let ok = json!({ "t": "stream.open", "stream": "str_0123456789abcdef0123", "agent": "steward", "turn": "turn_a", "source": { "kind": "display" }, "until": 5 });
        assert_eq!(read_open(&ok), Some(("str_0123456789abcdef0123".into(), "steward".into(), Some("turn_a".into()), 5)));
        let mut bad = ok.clone(); bad["stream"] = json!("str_../../x");
        assert!(read_open(&bad).is_none());
        let mut win = ok.clone(); win["source"] = json!({ "kind": "window" });
        assert!(read_open(&win).is_none(), "windows come later");
    }


    /// The same derivation the console does with WebCrypto, checked from both ends with ring: what one seals the other opens.
    #[test]
    fn both_ends_derive_the_same_key_and_a_message_opens() {
        let rng = SystemRandom::new();
        let (a, b) = (agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap(), agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap());
        let (pa, pb) = (a.compute_public_key().unwrap(), b.compute_public_key().unwrap());
        let ka = agreement::agree_ephemeral(a, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, pb.as_ref()), |s| seal_key(s, "str_x")).unwrap().unwrap();
        let kb = agreement::agree_ephemeral(b, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, pa.as_ref()), |s| seal_key(s, "str_x")).unwrap().unwrap();
        let sealed = seal(&ka, "str_x", 7, b"tiles".to_vec()).unwrap();
        assert_eq!(&sealed[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        let mut body = sealed[12..].to_vec();
        let nonce = aead::Nonce::try_assume_unique_for_key(&sealed[..12]).unwrap();
        assert_eq!(kb.open_in_place(nonce, aead::Aad::from(b"str_x"), &mut body).unwrap(), b"tiles");
        let mut other = sealed[12..].to_vec();
        assert!(kb.open_in_place(aead::Nonce::try_assume_unique_for_key(&sealed[..12]).unwrap(), aead::Aad::from(b"str_y"), &mut other).is_err(), "bound to its stream");
        assert_eq!(transcript("str_x", "V", "N"), "pavilion-stream-v1\nstr_x\nV\nN");
    }

    /// What HKDF gives for a fixed secret under a hybrid key's salt: gate/test/stream-key.test.ts reads this same line.
    const HYBRID_VECTOR: &str = "2886f846e95f69cc6a7c242361b9a148b859e06e4dd15e32ccf82f16f078fb3a";
    #[test]
    fn a_viewer_with_both_keys_gets_both_and_one_without_gets_the_old_one() {
        use aws_lc_rs::kem;
        let rng = SystemRandom::new();
        let point = || { let k = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).unwrap(); let p = k.compute_public_key().unwrap().as_ref().to_vec(); (k, p) };
        let opens = |key: &aead::LessSafeKey, sealed: &[u8]| { let mut b = sealed[12..].to_vec(); key.open_in_place(aead::Nonce::try_assume_unique_for_key(&sealed[..12]).unwrap(), aead::Aad::from(b"str_x"), &mut b).map(|p| p.to_vec()).ok() };
        // Both: 65 + 1184 bytes out, 65 + 1088 back, and the key needs both secrets.
        let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768).unwrap();
        let (mine, p) = point();
        let v = crate::signing::b64(&[p.as_slice(), dk.encapsulation_key().unwrap().key_bytes().unwrap().as_ref()].concat());
        let (key, _, my_pub) = agree_keys("str_x", &v).unwrap();
        let back = crate::signing::unb64(&my_pub).unwrap();
        assert_eq!(back.len(), 65 + 1088);
        let shared = dk.decapsulate(kem::Ciphertext::from(&back[65..])).unwrap();
        let ecdh = agreement::agree_ephemeral(mine, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &back[..65]), |s| s.to_vec()).unwrap();
        let salt = hybrid_salt("str_x", &v, &my_pub);
        let sealed = seal(&key, "str_x", 1, b"tiles".to_vec()).unwrap();
        assert_eq!(opens(&derive(&[shared.as_ref(), &ecdh].concat(), &salt, b"node->viewer").unwrap(), &sealed).unwrap(), b"tiles");
        for wrong in [ecdh.clone(), shared.as_ref().to_vec(), [&ecdh, shared.as_ref()].concat()] { assert!(opens(&derive(&wrong, &salt, b"node->viewer").unwrap(), &sealed).is_none(), "one half, or the wrong order, opens nothing"); }
        // One: exactly as before.
        let (mine, p) = point();
        let (key, _, my_pub) = agree_keys("str_x", &crate::signing::b64(&p)).unwrap();
        let back = crate::signing::unb64(&my_pub).unwrap();
        assert_eq!(back.len(), 65);
        let theirs = agreement::agree_ephemeral(mine, &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &back), |s| seal_key(s, "str_x")).unwrap().unwrap();
        assert_eq!(opens(&theirs, &seal(&key, "str_x", 1, b"tiles".to_vec()).unwrap()).unwrap(), b"tiles");
        for n in [0usize, 64, 66, 1184, 1248, 1250] { assert!(agree_keys("str_x", &crate::signing::b64(&vec![4u8; n])).is_err(), "{n} bytes"); }
        // The same derivation as the console's and the Worker's (HKDF's raw output, from a fixed secret).
        struct Len; impl hkdf::KeyType for Len { fn len(&self) -> usize { 32 } }
        let mut out = [0u8; 32];
        hkdf::Salt::new(hkdf::HKDF_SHA256, hybrid_salt("str_x", "V", "N").as_bytes()).extract(&[7u8; 64]).expand(&[b"node->viewer"], Len).unwrap().fill(&mut out).unwrap();
        assert_eq!(out.iter().map(|b| format!("{b:02x}")).collect::<String>(), HYBRID_VECTOR);
    }

    #[test]
    fn input_is_checked_against_the_screen() {
        let ok = json!([["m", 10, 20], ["d", 1], ["u", 3], ["w", -2], ["h", 10], ["t", 97], ["t", 0x010020ac], ["kd", 0xffe3], ["ku", 0xffe3], ["r"]]);
        assert_eq!(input_lines(&ok, 1280, 800).unwrap(), vec!["m 10 20", "d 1", "u 3", "w -2", "h 10", "t 97", "t 16785580", "kd 65507", "ku 65507", "r"]);
        for bad in [json!([["m", 1280, 0]]), json!([["m", -1, 0]]), json!([["m", 1.5, 0]]), json!([["d", 4]]), json!([["w", 0]]), json!([["w", 11]]), json!([["t", 31]]),
            json!([["kd", 97]]), json!([["r", 1]]), json!([["t", 0xfed5]]), json!([["t", 0xfee0]]), json!([["t", 0x7f]]), json!([["x"]]), json!([]), json!("m 1 2"), json!([["m", 1, 2], ["m", 1, 2, 3]])] {
            assert!(input_lines(&bad, 1280, 800).is_err(), "{bad}");
        }
        assert!(input_lines(&json!([["r"]]), 0, 0).is_err(), "no picture yet");
        assert_eq!(input_lines(&json!([["c"]]), 100, 100).unwrap(), vec!["c"], "copy out");
        assert!(input_lines(&json!([["c", 1]]), 100, 100).is_err());
        assert!(input_lines(&json!((0..41).map(|_| json!(["r"])).collect::<Vec<_>>()), 100, 100).is_err(), "too many");
        let mut b = Bucket::new(10.0);
        assert!(b.take(20)); assert!(!b.take(1));
        assert!(input_allowed(&json!({ "input": true })) && !input_allowed(&json!({ "input": "yes" })) && !input_allowed(&json!({})));
    }

    /// Sealed as the console seals it (WebCrypto, info viewer->node): opens only with that key, that stream, a growing counter.
    #[test]
    fn sealed_input_opens_only_for_this_stream() {
        let secret = [7u8; 32];
        let (to_node, pictures) = (open_key(&secret, "str_x").unwrap(), seal_key(&secret, "str_x").unwrap());
        let viewer = open_key(&secret, "str_x").unwrap(); // the viewer derives the same key and seals with it
        let sealed = crate::signing::b64(&seal(&viewer, "str_x", 5, br#"[["m",1,2]]"#.to_vec()).unwrap());
        assert_eq!(open_input(&to_node, "str_x", &sealed, 0), Some((5, json!([["m", 1, 2]]))));
        assert_eq!(open_input(&to_node, "str_x", &sealed, 5), None, "replayed");
        assert_eq!(open_input(&to_node, "str_y", &sealed, 0), None, "another stream");
        assert_eq!(open_input(&pictures, "str_x", &sealed, 0), None, "the pictures' key doesn't open input");
        assert_eq!(open_input(&to_node, "str_x", "short", 0), None);
    }

    /// Seats (STREAMS §4f): each viewer's words name their seat when the relay gave seats; copied text goes to the hand alone.
    #[test]
    fn seats_route_words_and_pictures() {
        assert_eq!(seat_of(&json!({ "t": "hello" }), false), Some(1));
        assert_eq!(seat_of(&json!({ "t": "hello", "v": 3 }), true), Some(3));
        assert_eq!(seat_of(&json!({ "t": "hello" }), true), None);
        assert_eq!(seat_of(&json!({ "t": "hello", "v": 0 }), true), None);
        assert_eq!(seat_of(&json!({ "t": "hello", "v": 256 }), true), None);
        assert_eq!(seat_of(&json!({ "t": "hello", "v": "2" }), true), None);
        assert_eq!(seats_for(1, true, &[1, 2], Some(2)), vec![1, 2]);
        assert_eq!(seats_for(2, true, &[1, 2], Some(2)), vec![2]);
        assert_eq!(seats_for(2, true, &[1, 2], None), Vec::<u8>::new());
        assert_eq!(seats_for(2, true, &[1], Some(2)), Vec::<u8>::new(), "a hand whose viewer left");
        assert_eq!(seats_for(2, false, &[1], None), vec![1], "one viewer: theirs");
        assert_eq!(framed(true, 7, vec![0, 1]), vec![7, 0, 1]);
        assert_eq!(framed(false, 7, vec![0, 1]), vec![0, 1]);
    }

    /// Step 4: the Gate's open for this computer's own screen, and the helper's messages.
    #[tokio::test]
    async fn a_host_open_and_the_helpers_frames() {
        let ok = json!({ "t": "stream.open", "stream": "str_0123456789abcdef0123", "agent": "host", "turn": null, "source": { "kind": "host" }, "until": 5, "by": "Marta\u{7}" });
        assert_eq!(read_host_open(&ok), Some(HostOpen { stream: "str_0123456789abcdef0123".into(), until: 5, by: "Marta".into(), window: None }));
        assert!(read_host_open(&json!({ "source": { "kind": "display" } })).is_none());
        let mut bad = ok.clone(); bad["stream"] = json!("str_x"); assert!(read_host_open(&bad).is_none());
        let mut anon = ok.clone(); anon["by"] = json!(" "); assert_eq!(read_host_open(&anon).unwrap().by, "a pavilion owner");
        // A 2×1 frame, then a ready message, then a broken one.
        let mut wire = vec![];
        let frame = [0u8, 2, 0, 1, 255, 0, 0, 0, 255, 0];
        wire.extend_from_slice(&(frame.len() as u32 + 1).to_be_bytes()); wire.push(b'F'); wire.extend_from_slice(&frame);
        wire.extend_from_slice(&3u32.to_be_bytes()); wire.extend_from_slice(b"R{}");
        wire.extend_from_slice(&0u32.to_be_bytes());
        let mut r = &wire[..];
        let (k, b) = read_helper_msg(&mut r).await.unwrap();
        assert_eq!(k, b'F');
        let p = mac_frame(&b).unwrap();
        assert_eq!((p.w, p.h, p.rgb.len()), (2, 1, 6));
        assert_eq!(read_helper_msg(&mut r).await.unwrap(), (b'R', b"{}".to_vec()));
        assert!(read_helper_msg(&mut r).await.is_err(), "an empty message");
        assert!(mac_frame(&[0, 2, 0, 1, 1, 2, 3]).is_err(), "too few bytes for its size");
        assert!(mac_frame(&[0, 0, 0, 1]).is_err());
    }

    /// The node's side of step 4 against a stand-in for the app's helper: it asks for the screen, gets ready, a frame
    /// (cut into tiles here), the last frame again on `k`, and an end with its reason. /usr/bin/python3 stands in.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_macs_helper_stand_in_streams_and_ends() {
        let dir = std::env::temp_dir().join(format!("pav-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("helper");
        std::fs::write(&script, r#"#!/usr/bin/python3 -I
import sys, json, struct
req = json.loads(sys.stdin.readline())
assert req["op"] == "screen_stream" and req["by"] == "Marta" and req["control"] is False
def say(k, b): sys.stdout.buffer.write(struct.pack(">I", len(b) + 1) + k + b); sys.stdout.buffer.flush()
say(b"R", json.dumps({"w": 128, "h": 64, "control": False}).encode())
frame = struct.pack(">HH", 128, 64) + bytes([200, 30, 30]) * (128 * 64)
say(b"F", frame)
if sys.stdin.readline().strip() == "k": say(b"F", frame)
say(b"E", b"stopped at the Mac")
"#).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut src = Source::host(&script, "Marta", false, false, None).await.unwrap();
        assert!(!src.takes_input());
        let first = src.next().await.unwrap().unwrap();
        assert_eq!((first[0], u16::from_be_bytes([first[1], first[2]]), u16::from_be_bytes([first[3], first[4]]), u16::from_be_bytes([first[5], first[6]])), (1, 128, 64, 2), "two 64×64 tiles");
        src.keyframe().await;
        assert!(src.next().await.unwrap().is_some(), "the whole screen again after k");
        let end = src.next().await.unwrap_err().to_string();
        assert!(end.contains("stopped at the Mac"), "{end}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// §2b: one window by its id, checked; anything else that says `window` isn't an open at all.
    #[test]
    fn a_host_open_names_one_window_or_none() {
        let ok = json!({ "t": "stream.open", "stream": "str_0123456789abcdef0123", "agent": "host", "turn": null, "source": { "kind": "host", "window": 4242 }, "until": 5, "by": "Marta" });
        assert_eq!(read_host_open(&ok).unwrap().window, Some(4242));
        let mut null = ok.clone(); null["source"]["window"] = Value::Null; assert_eq!(read_host_open(&null).unwrap().window, None);
        let mut top = ok.clone(); top["source"]["window"] = json!(u32::MAX); assert_eq!(read_host_open(&top).unwrap().window, Some(u32::MAX));
        for bad in [json!(0), json!(-3), json!(1.5), json!("4242"), json!(u32::MAX as u64 + 1), json!([1]), json!({ "id": 1 }), json!(true)] {
            let mut b = ok.clone(); b["source"]["window"] = bad.clone();
            assert!(read_host_open(&b).is_none(), "{bad}");
        }
    }

    #[test]
    fn an_emulators_open_is_its_own_kind() {
        let v = json!({ "t": "stream.open", "stream": "str_0123456789abcdef0123", "agent": "build", "until": 5, "source": { "kind": "emulator", "device": "avd_0123456789ab" } });
        assert_eq!(read_emulator_open(&v), Some(("str_0123456789abcdef0123".into(), 5)));
        assert!(read_open(&v).is_none() && read_vm_open(&v).is_none() && read_host_open(&v).is_none(), "and nothing else's: an older node leaves it alone");
        assert!(read_emulator_open(&json!({ "stream": "str_x", "agent": "build", "source": { "kind": "emulator" } })).is_none());
    }

    /// §2b: the Gate's ask for the sources, and the helper's answer cleaned before it goes back.
    #[test]
    fn sources_are_asked_by_id_and_cleaned() {
        assert_eq!(read_sources_ask(&json!({ "t": "screen.sources", "id": "ssq_0123abcd" })), Some("ssq_0123abcd".into()));
        for bad in [json!({ "t": "screen.sources" }), json!({ "t": "screen.sources", "id": "" }), json!({ "t": "screen.sources", "id": "a b" }), json!({ "t": "screen.sources", "id": "x".repeat(41) }), json!({ "t": "stream.open", "id": "ssq_1" })] {
            assert!(read_sources_ask(&bad).is_none(), "{bad}");
        }
        let long = "T".repeat(300);
        let r = json!({ "ok": true, "secret": "no",
            "displays": [{ "id": 1, "w": 1512, "h": 982, "main": true, "extra": 1 }, { "id": 0, "w": 1, "h": 1 }],
            "windows": [{ "id": 77, "app": "Safari\u{7}", "title": long, "w": 1200, "h": 800 }, { "id": -1, "app": "x" }, { "id": 78, "w": 1e12 }, { "app": "no id" }] });
        let c = clean_sources(&r);
        assert_eq!(c["displays"], json!([{ "id": 1, "w": 1512, "h": 982, "main": true }]));
        let w = c["windows"].as_array().unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!((w[0]["id"].as_u64(), w[0]["app"].as_str(), w[0]["title"].as_str().unwrap().chars().count()), (Some(77), Some("Safari"), 120));
        assert_eq!((w[1]["id"].as_u64(), w[1]["app"].as_str(), w[1]["title"].as_str(), w[1]["w"].as_u64()), (Some(78), Some(""), Some(""), Some(0)), "a size that isn't a whole number");
        assert!(c.get("secret").is_none() && c.get("ok").is_none());
        let many: Vec<Value> = (1..=300).map(|i| json!({ "id": i, "app": "A", "title": "t", "w": 10, "h": 10 })).collect();
        assert_eq!(clean_sources(&json!({ "windows": many }))["windows"].as_array().unwrap().len(), 200);
        assert_eq!(clean_sources(&json!({ "windows": "no" })), json!({ "displays": [], "windows": [] }));
    }

    /// §2b against a stand-in helper: the window's id goes in the request, and a window that closes ends it with why.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_macs_helper_stand_in_streams_one_window() {
        let dir = std::env::temp_dir().join(format!("pav-win-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("helper");
        std::fs::write(&script, r#"#!/usr/bin/python3 -I
import sys, json, struct
req = json.loads(sys.stdin.readline())
assert req["op"] == "screen_stream" and req["window"] == 4242
def say(k, b): sys.stdout.buffer.write(struct.pack(">I", len(b) + 1) + k + b); sys.stdout.buffer.flush()
say(b"R", json.dumps({"w": 64, "h": 64, "control": False, "window": True}).encode())
say(b"F", struct.pack(">HH", 64, 64) + bytes([10, 20, 30]) * (64 * 64))
say(b"E", b"the window was closed")
"#).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut src = Source::host(&script, "Marta", false, false, Some(4242)).await.unwrap();
        assert!(src.describe().contains("own window"), "{}", src.describe());
        assert!(src.next().await.unwrap().is_some());
        let end = src.next().await.unwrap_err().to_string();
        assert_eq!(end, "the window was closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    /// Two "V" bodies as the Mac's helper wrote them (node/macos/helper/h264.swift, VideoToolbox, a drawn 48×32 frame):
    /// a key frame with its avcC (Main profile, level 2.0), then a delta frame 125 ms later.
    const KEY_48X32: &str = "003000200100000000001a014d0014ffe1000b274d0014ab4186f024c10a01000428ee3c800000003506052d47564adc5c4c433f94efc5113cd143a801000003000403000003000102001e84800b0000030000030000df480c03912b01800000004a25b82000d7fffa7fc255ff028efe58fff544eca623a0c6a7bd22ba94d3b6db4a0cadee3fe20aa9154c2718bd4475d1f3345944d5d35a8e21cecf8826486b04078d000e09c000ce831f4a";
    const DELTA_48X32: &str = "00300020000000007d0000001821e10441affedaa99043b865e416afef01c0192248581348";

    /// Step 7: what the helper encodes goes on as kind 3, byte for byte after the 3, and only if it checks.
    #[test]
    fn h264_frames_are_checked_and_packed_as_kind_3() {
        let key = unhex(KEY_48X32);
        let m = video_msg(&key).unwrap().unwrap();
        assert_eq!(m[0], 3);
        assert_eq!(&m[1..], &key[..]);
        assert_eq!((u16::from_be_bytes([m[1], m[2]]), u16::from_be_bytes([m[3], m[4]]), m[5]), (48, 32, 1), "W, H, a key frame");
        assert_eq!(&m[10..12], &[0, 26], "its avcC's length");
        assert_eq!(&m[12..16], &[1, 0x4d, 0, 0x14], "avcC: version 1, Main profile, level 2.0 (avc1.4D0014)");
        let delta = unhex(DELTA_48X32);
        let d = video_msg(&delta).unwrap().unwrap();
        assert_eq!((d[5], u32::from_be_bytes([d[6], d[7], d[8], d[9]])), (0, 125), "a delta frame, 125 ms in");

        let bad = |f: &dyn Fn(&mut Vec<u8>)| { let mut b = key.clone(); f(&mut b); video_msg(&b) };
        assert!(bad(&|b| b.truncate(8)).is_err(), "no header");
        assert!(bad(&|b| { b[0] = 0; b[1] = 0; }).is_err(), "a width of 0");
        assert!(bad(&|b| { b[2] = 0x10; b[3] = 1; }).is_err(), "taller than 4096");
        assert!(bad(&|b| b[4] = 3).is_err(), "unknown flags");
        assert!(bad(&|b| { b[9] = 0x10; }).is_err(), "an avcC longer than the message");
        assert!(bad(&|b| b[11] = 0).is_err(), "an avcC that isn't version 1");
        assert!(bad(&|b| b[15] = 0xfd).is_err(), "NAL lengths of 2 bytes");
        assert!(bad(&|b| b.truncate(9 + 2 + 26)).is_err(), "a key frame with no picture");
        assert!(bad(&|b| { let n = b.len(); b.truncate(n - 1); }).is_err(), "the last NAL unit cut short");
        assert!(bad(&|b| b.extend_from_slice(&[0, 0, 0, 0, 9])).is_err(), "a NAL unit of 0 bytes");
        assert!(bad(&|b| b.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 9])).is_err(), "a NAL length past the end");
        // Well made but over the relay's limit: not sent (the stream goes to tiles), and not an error that ends it.
        let mut big = delta[..9].to_vec();
        let n = MAX_VIDEO_MSG - 9 - 4;
        big.extend_from_slice(&(n as u32).to_be_bytes()); big.resize(9 + 4 + n, 0x41);
        assert_eq!(video_msg(&big).unwrap(), None);
        big.truncate(big.len() - 1); big[12] -= 1;
        assert!(video_msg(&big).unwrap().is_some(), "one byte under: sent");
    }

    /// Step 7: H.264 only while every viewer present says they decode it.
    #[test]
    fn h264_only_when_every_viewer_decodes_it() {
        assert!(says_h264(&json!({ "t": "hello", "codecs": ["h264"] })));
        assert!(says_h264(&json!({ "codecs": ["vp9", "h264"] })));
        for no in [json!({ "t": "hello" }), json!({ "codecs": "h264" }), json!({ "codecs": ["H264"] }), json!({ "codecs": [] }), json!({ "codecs": (0..9).map(|_| "h264").collect::<Vec<_>>() })] {
            assert!(!says_h264(&no), "{no}");
        }
        assert!(use_h264([true, true].into_iter()));
        assert!(!use_h264([true, false].into_iter()));
        assert!(!use_h264(std::iter::empty()), "nobody watching");
    }

    /// The node's side of step 7 against a stand-in for the helper: it asks for H.264, passes the helper's frames on as
    /// kind 3, goes to tiles when told (a viewer without H.264 came), drops video still on its way, and turns to tiles
    /// for good on a frame too big to send.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn the_macs_helper_stand_in_switches_between_h264_and_tiles() {
        let dir = std::env::temp_dir().join(format!("pav-h264-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("helper");
        std::fs::write(&script, format!(r#"#!/usr/bin/python3 -I
import sys, json, struct
req = json.loads(sys.stdin.readline())
assert req["op"] == "screen_stream" and req["codec"] == "h264"
def say(k, b): sys.stdout.buffer.write(struct.pack(">I", len(b) + 1) + k + b); sys.stdout.buffer.flush()
say(b"R", json.dumps({{"w": 48, "h": 32, "control": False, "codecs": ["h264"]}}).encode())
key, delta = bytes.fromhex("{KEY_48X32}"), bytes.fromhex("{DELTA_48X32}")
frame = struct.pack(">HH", 48, 32) + bytes([10, 20, 30]) * (48 * 32)
say(b"V", key)
assert sys.stdin.readline().strip() == "tiles"
say(b"V", delta)  # already on its way: dropped
say(b"F", frame)
assert sys.stdin.readline().strip() == "h264"
say(b"V", key)
big = delta[:9] + struct.pack(">I", {big}) + b"A" * {big}
say(b"V", big)
assert sys.stdin.readline().strip() == "tiles"
say(b"F", frame)
say(b"E", b"done")
"#, big = MAX_VIDEO_MSG)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut src = Source::host(&script, "Marta", false, true, None).await.unwrap();
        assert!(src.describe().contains("H.264"));
        assert_eq!(src.next().await.unwrap().unwrap(), [&[3u8][..], &unhex(KEY_48X32)].concat());
        src.set_h264(false).await;
        assert_eq!(src.next().await.unwrap(), None, "video still on its way is dropped");
        assert_eq!(src.next().await.unwrap().unwrap()[0], 1, "tiles: the whole screen");
        src.set_h264(true).await;
        assert_eq!(src.next().await.unwrap().unwrap()[0], 3);
        assert_eq!(src.next().await.unwrap(), None, "too big: not sent, and tiles from now on");
        assert_eq!(src.next().await.unwrap().unwrap()[0], 1);
        src.set_h264(true).await; // not any more: the helper isn't told
        assert!(!src.describe().contains("H.264"));
        assert!(src.next().await.unwrap_err().to_string().contains("done"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A busy screen's whole picture is cut into several messages, each under the relay's limit, covering every tile.
    #[test]
    fn a_big_update_is_split_under_the_relays_limit() {
        let (w, h) = (1600u32, 900u32);
        let mut x: u32 = 1;
        let rgb = (0..w * h * 3).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect(); // noise: JPEG's worst case
        let p = Picture { w, h, rgb };
        let tiles = changed(&p, None);
        let msgs = pack_capped(&p, &tiles, QUALITY);
        assert!(msgs.len() > 1, "noise at 1600×900 is more than 900 kB");
        assert!(msgs.iter().all(|m| m.len() <= MAX_PICTURE_MSG && m[0] == 1));
        let n: usize = msgs.iter().map(|m| u16::from_be_bytes([m[5], m[6]]) as usize).sum();
        assert_eq!(n, tiles.len(), "every tile, once");
    }

    /// Two kind-3 messages as pavilion-screen packs them (screen-guest/src/h264.rs) from Cisco's openh264 2.7.0 (its
    /// arm64 build in a Debian container, through pavilion-h264): a 320×240 key frame (Constrained Baseline), then a
    /// delta frame 40 ms in.
    const GUEST_KEY: &str = "03014000f00100000000001c0142c033ffe1000d6742c0338c68141fa01e1108d401000468ce3c80000001a565b800047ff0ffc251400040b6baafffff84aabaafffff84aabaafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517eb625aac5d62c65e5c4fac55ac58cbcb89f58ab58b1979713eb156b1632f2e27d62ad62c6bfe1c300e13f58a00020c9ffe0180727fc3fc8b4d67525e5eb4d67525e5eb4d67525e5eb4d67525e5ebaebad8d72f5d6eb97aeb75cbd75bae5ebadd7c3f840038575d57ff80601c2b5175d7ff87f820af5d75d72f5d75cbd75d72f5d75d72e2eb156b18a2ebaebaebaebaebaebaebaebae5e5d4bcbd75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d780";
    const GUEST_DELTA: &str = "03014000f000000000280000003c61e0007e4782a2ff82181462eaaaa2e4e2ece8bfe0860519b379b848f99423f0917c10c0a304d0f44555545c9c5d9d17c1ec0a302141e499bcdc06cc";

    /// Step 7 on Linux: what the guest encodes passes the same checks as the Mac's helper's frames, unchanged.
    #[test]
    fn the_guests_h264_passes_the_checks() {
        for (hex, key) in [(GUEST_KEY, true), (GUEST_DELTA, false)] {
            let m = unhex(hex);
            assert_eq!(video_msg(&m[1..]).unwrap().unwrap(), m, "sent as it came");
            assert_eq!((u16::from_be_bytes([m[1], m[2]]), u16::from_be_bytes([m[3], m[4]]), m[5] == 1), (320, 240, key));
        }
        assert_eq!(&unhex(GUEST_KEY)[12..16], &[1, 0x42, 0xc0, 0x33], "avcC: Constrained Baseline, level 5.1 (avc1.42C033)");
        assert_eq!(guest_h264_name("aarch64").as_deref(), Some("pavilion-h264-linux-aarch64"));
        assert_eq!(guest_h264_name("x86_64").as_deref(), Some("pavilion-h264-linux-x86_64"));
        assert_eq!(guest_h264_name("riscv64"), None);
    }

    /// A real run's output, when a test run is given one (PAVILION_TEST_GUEST_CAPTURE: pavilion-screen's messages,
    /// length-prefixed, from Xvfb with openh264): every video frame passes `video_msg` unchanged.
    #[test]
    fn a_real_guest_capture_passes_the_checks_when_given_one() {
        let Ok(path) = std::env::var("PAVILION_TEST_GUEST_CAPTURE") else { return };
        let b = std::fs::read(path).unwrap();
        let (mut i, mut frames, mut keys) = (0, 0, 0);
        while i + 4 <= b.len() {
            let n = u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) as usize;
            let m = &b[i + 4..i + 4 + n];
            assert!(n <= MAX_GUEST_MSG);
            if m[0] == 3 { assert_eq!(video_msg(&m[1..]).unwrap().unwrap(), m); frames += 1; keys += (m[5] & 1) as usize; }
            i += 4 + n;
        }
        assert_eq!(i, b.len());
        assert!(frames > 0 && keys > 0, "{frames} frames, {keys} key frames");
    }

    /// The loop drops `next` when a viewer says something or the 5 s check comes: a picture half read is still read whole.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_picture_half_read_is_kept_when_next_is_dropped() {
        // Every message comes in two halves with a pause between, inside the length's 4 bytes too.
        let script = r#"import sys, struct, time
def say(b):
    for part in (b[:2], b[2:len(b)//2], b[len(b)//2:]): sys.stdout.buffer.write(part); sys.stdout.buffer.flush(); time.sleep(0.06)
for i in range(6):
    m = bytes([1, 0, 64, 0, 64, 0, 0, i]) + bytes([i]) * 50000
    say(struct.pack(">I", len(m)) + m)
"#;
        let mut child = tokio::process::Command::new("/usr/bin/python3").args(["-I", "-c", script]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let (out, input) = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let mut src = Source::Guest { _child: child, out: Whole::new(out), input: Words::new(input), arch: "aarch64".into(), last: tokio::time::Instant::now(), h264: false, can_h264: false };
        let (mut got, mut dropped) = (vec![], 0);
        while got.len() < 6 {
            match tokio::time::timeout(Duration::from_millis(15), src.next()).await { Err(_) => { dropped += 1; assert!(dropped < 2000, "nothing comes"); } Ok(m) => got.push(m.unwrap().unwrap()) }
        }
        assert!(dropped > 6, "next was dropped in the middle ({dropped})");
        for (i, m) in got.iter().enumerate() { assert!(m.len() == 50008 && m[7..].iter().all(|b| *b == i as u8), "message {i}"); }
    }

    /// A comparison under way when `next` is dropped isn't lost; asking for the whole screen drops it.
    #[tokio::test]
    async fn a_comparison_outlives_a_dropped_next() {
        let pic = || Picture { w: 64, h: 64, rgb: vec![9; 64 * 64 * 3] };
        let slow = move || { std::thread::sleep(Duration::from_millis(80)); Ok(pic()) };
        let mut c = Compare::default();
        c.start(slow);
        assert!(tokio::time::timeout(Duration::from_millis(5), c.done()).await.is_err());
        assert_eq!(c.done().await.unwrap().len(), 1, "the same picture, after the drop");
        c.start(slow);
        assert!(c.done().await.unwrap().is_empty(), "nothing changed");
        c.start(slow); c.whole(); c.start(slow);
        assert_eq!(c.done().await.unwrap().len(), 1, "whole again");
    }

    /// The node's side of step 7 for a sandbox, against a stand-in for pavilion-screen: video is passed on only after
    /// the node said `h264` (before, and after `tiles`, it is dropped), tiles always pass, and a broken frame ends it.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_sandboxs_guest_switches_between_h264_and_tiles() {
        let dir = std::env::temp_dir().join(format!("pav-guest-h264-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("guest");
        std::fs::write(&script, format!(r#"#!/usr/bin/python3 -I
import sys, struct
key, delta = bytes.fromhex("{GUEST_KEY}"), bytes.fromhex("{GUEST_DELTA}")
tiles = bytes([1, 0, 64, 0, 64, 0, 0])
def say(m): sys.stdout.buffer.write(struct.pack(">I", len(m)) + m); sys.stdout.buffer.flush()
say(key)    # not asked for: dropped
say(tiles)
assert sys.stdin.readline().strip() == "h264"
say(key); say(delta)
assert sys.stdin.readline().strip() == "tiles"
say(delta)  # already on its way: dropped
say(tiles)
assert sys.stdin.readline().strip() == "h264"
say(bytes([3, 0, 0, 0, 0, 0, 0, 0, 0, 0]))  # a frame of 0x0
"#)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut child = tokio::process::Command::new(&script).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let (out, input) = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let mut src = Source::Guest { _child: child, out: Whole::new(out), input: Words::new(input), arch: "aarch64".into(), last: tokio::time::Instant::now(), h264: false, can_h264: true };
        assert!(src.describe().contains("OpenH264 Video Codec provided by Cisco Systems, Inc."));
        assert_eq!(src.next().await.unwrap(), None, "video nobody asked for");
        assert_eq!(src.next().await.unwrap().unwrap()[0], 1);
        src.set_h264(true).await;
        assert_eq!(src.next().await.unwrap().unwrap(), unhex(GUEST_KEY));
        assert_eq!(src.next().await.unwrap().unwrap(), unhex(GUEST_DELTA));
        src.set_h264(false).await;
        assert_eq!(src.next().await.unwrap(), None, "video still on its way is dropped");
        assert_eq!(src.next().await.unwrap().unwrap()[0], 1);
        src.set_h264(true).await;
        assert!(src.next().await.is_err(), "a broken frame ends the stream");
        // Without Cisco's library in the sandbox it is never told `h264`.
        let mut child = tokio::process::Command::new("/bin/cat").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let (out, input) = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        let mut plain = Source::Guest { _child: child, out: Whole::new(out), input: Words::new(input), arch: "aarch64".into(), last: tokio::time::Instant::now(), h264: false, can_h264: false };
        plain.set_h264(true).await;
        assert!(matches!(plain, Source::Guest { h264: false, .. }));
        assert!(!plain.describe().contains("H.264"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_screen_file_says_its_length() {
        let name = b"x\0";
        let f = [100 + 2u32, 7, 2, 24, 4, 2, 0, 0, 32, 0, 32, 32, 16, 4, 0xff0000, 0xff00, 0xff, 8, 256, 3, 4, 2, 0, 0, 0];
        let mut b: Vec<u8> = f.iter().flat_map(|x| x.to_be_bytes()).collect();
        b.extend_from_slice(name);
        assert_eq!(screen::xwd_len(&b), Some(102 + 3 * 12 + 16 * 2));
        assert_eq!(screen::xwd_len(&b[..50]), None);
    }
}
