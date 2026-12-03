//! Live video from this computer's camera (docs/DEVICES-PROTOCOL.md §24). A `live_video_start` action is checked,
//! asked (Allow, then Touch ID / Windows Hello: one session, never standing) and said `running` like any capture
//! (mod.rs); from there this runs the session, outside the one-action-at-a-time queue:
//!
//!   1. the camera, through the platform: the app's helper on a Mac (`camera_stream`, with a sign in the menu bar
//!      whose Stop ends it), MediaCapture on Windows (with a window whose OK stops it); never on Linux yet;
//!   2. the Gate asked every 3 s (`GET …/video/<act>`): go on or stop, and a relay stream to send to when someone
//!      watches (the socket says `device_video.stream` / `device_video.stop` sooner);
//!   3. each stream: the same relay, seats and end-to-end keys as a screen (stream.rs), the pictures whole JPEGs
//!      (kind 4). No H.264 for a camera here: tiles and video are the screen's;
//!   4. with `sample_every_s`, one still that often to the Gate (`PUT …/video/<act>/frames`), signed with the machine
//!      key over its sequence and hash; the Gate keeps it 30 minutes for the agent as outside data;
//!   5. at the end (its time, the Gate, the person here, a failure): the camera off, the streams closed, and the
//!      action's result, `{ended, seconds, frames}` — numbers and one word, signed like any result.
use super::{envelope, BoxFut, History};
use crate::signing::{b64, sha256};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// How often the Gate is asked (protocol §24a), in seconds.
pub const POLL_S: u64 = 3;
/// With no answer from the Gate this long (seconds), the session ends by itself.
pub const SILENT_S: u64 = 60;
/// A still is at most this (the Gate's limit).
pub const FRAME_MAX: usize = 1024 * 1024;
/// Pictures a second from the camera: enough to see what is there, little to send.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const FPS: u32 = 5;

/// One picture from the camera: its size and a whole JPEG.
#[derive(Clone, Debug, PartialEq)]
pub struct Frame { pub w: u16, pub h: u16, pub jpeg: Arc<Vec<u8>> }
/// What the camera side says.
#[derive(Debug)]
pub enum Cam { Frame(Frame), Person, Failed(String) }
/// What the Gate's socket says about a running session.
#[derive(Debug, PartialEq)]
pub enum Ctl { Stream { id: String, until: u64 }, Stop }

/// The session, as the action allowed it.
pub struct Start {
    pub act: String,
    pub pavilion: String,
    pub agent: String,
    pub camera: String,
    pub minutes: u32,
    pub every_s: u32,
    pub max_px: u32,
    pub key: SigningKey,
    pub history: Arc<History>,
}

/// The exact string the machine key signs over a still (protocol §24a).
pub fn frame_message(act: &str, seq: u64, body: &[u8]) -> String { format!("pavilion-device-frame-v1\n{act}\n{seq}\n{}", b64(&sha256(body))) }

/// A kind-4 message (protocol §24b): `[4][W u16][H u16][len u32][JPEG]`, or None for one that can't be sent.
pub fn whole_msg(f: &Frame) -> Option<Vec<u8>> {
    let n = f.jpeg.len();
    if f.w == 0 || f.h == 0 || f.w > 4096 || f.h > 4096 || n < 4 || 9 + n > crate::stream::MAX_PICTURE_MSG { return None; }
    if f.jpeg[0] != 0xff || f.jpeg[1] != 0xd8 { return None; }
    let mut m = Vec::with_capacity(9 + n);
    m.push(4); m.extend_from_slice(&f.w.to_be_bytes()); m.extend_from_slice(&f.h.to_be_bytes()); m.extend_from_slice(&(n as u32).to_be_bytes()); m.extend_from_slice(&f.jpeg);
    Some(m)
}

/// A frame from the Mac's helper (`J`: W u16, H u16, JPEG), checked.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn helper_frame(b: &[u8]) -> Option<Frame> {
    if b.len() < 8 || b.len() > FRAME_MAX + 4 { return None; }
    let (w, h) = (u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]]));
    let j = &b[4..];
    if w == 0 || h == 0 || w > 4096 || h > 4096 || j[0] != 0xff || j[1] != 0xd8 { return None; }
    Some(Frame { w, h, jpeg: Arc::new(j.to_vec()) })
}

pub fn stream_id_ok(s: &str) -> bool { s.len() == 24 && s.starts_with("str_") && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// The Gate's answer to the session's ask: go on (with a stream to join, maybe), or stop and why.
#[derive(Debug, PartialEq)]
pub enum Said { Run { stream: Option<(String, u64)> }, Stop(&'static str) }
pub fn read_poll(v: &Value) -> Said {
    match v["status"].as_str() {
        Some("running") => Said::Run { stream: v["stream"]["id"].as_str().filter(|s| stream_id_ok(s)).map(|s| (s.to_string(), v["stream"]["until"].as_u64().unwrap_or(0))) },
        _ => Said::Stop(match v["why"].as_str() { Some("credits") => "credits", Some("time") => "time", _ => "gate" }),
    }
}

/// What came of one still.
#[derive(Debug, PartialEq)]
pub enum Still { Taken, Wait(Duration), Stop(&'static str), Skip }
pub fn still_answer(status: u16, body: &[u8], every_s: u32) -> Still {
    match status {
        200..=299 => Still::Taken,
        429 => Still::Wait(Duration::from_secs(serde_json::from_slice::<Value>(body).ok().and_then(|v| v["wait_s"].as_u64()).unwrap_or(every_s as u64).clamp(1, 60))),
        402 => Still::Stop("credits"),
        404 | 409 => Still::Stop("gate"),
        _ => Still::Skip,
    }
}

/// The Gate, and a way to send one stream (real: stream.rs; a stand-in in tests).
pub trait Link: Send + Sync {
    fn send<'a>(&'a self, method: &'a str, path: &'a str, ctype: &'a str, body: Vec<u8>, headers: Vec<(&'static str, String)>) -> BoxFut<'a, Result<(u16, Vec<u8>), String>>;
    fn stream(&self, id: String, until_ms: u64, frames: watch::Receiver<Option<Frame>>) -> tokio::task::JoinHandle<()>;
}

fn path(s: &Start, rest: &str) -> String { format!("/p/{}/node/devices/video/{}{rest}", s.pavilion, s.act) }

/// The session from its start to its end: returns how it ended, the stills taken, and a failure before any picture.
/// `second`: how long a second is (a real one; much shorter in tests).
pub async fn session(link: &dyn Link, s: &Start, mut cam: mpsc::Receiver<Cam>, mut ctl: mpsc::Receiver<Ctl>, second: Duration) -> (&'static str, u64, Option<String>) {
    let t0 = tokio::time::Instant::now();
    let deadline = t0 + second * (s.minutes.clamp(1, 30) * 60);
    let (tx, rx) = watch::channel::<Option<Frame>>(None);
    let mut poll = tokio::time::interval(second * POLL_S as u32);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut heard, mut seq, mut taken, mut pictures) = (t0, 0u64, 0u64, 0u64);
    let every = second * s.every_s;
    let mut next_still = t0 + every;
    let mut seen: Vec<String> = vec![];
    let mut streams: Vec<tokio::task::JoinHandle<()>> = vec![];
    let mut failed: Option<String> = None;
    let mut open = |id: String, until: u64, streams: &mut Vec<tokio::task::JoinHandle<()>>| {
        if seen.contains(&id) || seen.len() >= 64 { return; }
        seen.push(id.clone());
        streams.retain(|h| !h.is_finished());
        if streams.len() < 4 { streams.push(link.stream(id, until, rx.clone())); }
    };
    let ended: &'static str = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break "time",
            _ = poll.tick() => match link.send("GET", &path(s, ""), "", vec![], vec![]).await {
                Ok((200, b)) => {
                    heard = tokio::time::Instant::now();
                    match read_poll(&serde_json::from_slice(&b).unwrap_or(json!({}))) {
                        Said::Run { stream: Some((id, until)) } => open(id, until, &mut streams),
                        Said::Run { stream: None } => {}
                        Said::Stop(w) => break w,
                    }
                }
                Ok((404, _)) | Ok((409, _)) => break "gate",
                _ => if heard.elapsed() > second * SILENT_S as u32 { break "error" },
            },
            Some(c) = ctl.recv() => match c { Ctl::Stop => break "gate", Ctl::Stream { id, until } => open(id, until, &mut streams) },
            m = cam.recv() => match m {
                None => break "error",
                Some(Cam::Person) => break "person",
                Some(Cam::Failed(e)) => { failed = Some(e); break "error" }
                Some(Cam::Frame(f)) => {
                    pictures += 1;
                    let now = tokio::time::Instant::now();
                    let _ = tx.send(Some(f.clone()));
                    if s.every_s > 0 && now >= next_still && f.jpeg.len() <= FRAME_MAX {
                        seq += 1;
                        let headers = vec![("x-pavilion-frame-seq", seq.to_string()), ("x-pavilion-frame-sig", envelope::sign(&s.key, &frame_message(&s.act, seq, &f.jpeg)))];
                        let a = match link.send("PUT", &path(s, "/frames"), "image/jpeg", f.jpeg.to_vec(), headers).await { Ok((st, b)) => still_answer(st, &b, s.every_s), Err(_) => Still::Skip };
                        match a {
                            Still::Taken => { taken += 1; next_still = now + every; }
                            Still::Wait(w) => next_still = now + second * w.as_secs() as u32,
                            Still::Skip => next_still = now + every,
                            Still::Stop(w) => break w,
                        }
                    }
                }
            },
        }
    };
    for h in streams { h.abort(); }
    drop(cam); // the camera's side sees its channel closed and lets go of the camera
    (ended, taken, if pictures == 0 { failed } else { None })
}

/// The whole session, then its result to the Gate and a line in the history.
pub async fn run(link: &dyn Link, s: Start, cam: mpsc::Receiver<Cam>, ctl: mpsc::Receiver<Ctl>) { run_timed(link, s, cam, ctl, Duration::from_secs(1)).await }
pub async fn run_timed(link: &dyn Link, s: Start, cam: mpsc::Receiver<Cam>, ctl: mpsc::Receiver<Ctl>, second: Duration) {
    let t0 = std::time::Instant::now();
    let (ended, frames, failed) = session(link, &s, cam, ctl, second).await;
    unregister(&s.act);
    let seconds = (t0.elapsed().as_millis() / second.as_millis().max(1)) as u64;
    let act_path = |rest: &str| format!("/p/{}/node/devices/actions/{}{rest}", s.pavilion, s.act);
    let base = json!({ "at": super::now(), "act": s.act, "agent": s.agent, "tool": "live_video_start" });
    let mut line = base.clone();
    if let Some(why) = failed {
        // The camera never gave a picture: the action fails with why (the person's words stay on this computer).
        let body = serde_json::to_vec(&json!({ "status": "failed", "error": why.chars().take(300).collect::<String>() })).unwrap();
        let _ = link.send("POST", &act_path("/fail"), "application/json", body, vec![]).await;
        line["status"] = json!("failed"); line["error"] = json!(why);
    } else {
        let body = serde_json::to_vec(&json!({ "ended": ended, "seconds": seconds, "frames": frames })).unwrap();
        let sig = envelope::sign(&s.key, &envelope::result_message(&s.act, &body));
        let r = link.send("PUT", &act_path("/result"), "application/json", body, vec![("x-pavilion-result-sig", sig)]).await;
        line["status"] = json!(if matches!(r, Ok((200..=299, _))) { "succeeded" } else { "failed" });
        line["ended"] = json!(ended); line["seconds"] = json!(seconds); line["frames"] = json!(frames);
    }
    s.history.add(line);
    eprintln!("devices: live camera {} ended ({ended}, {seconds} s, {frames} stills)", s.act);
}

/* ---------- the sessions running now, for the socket's words ---------- */

fn live() -> &'static Mutex<HashMap<String, mpsc::Sender<Ctl>>> { static L: OnceLock<Mutex<HashMap<String, mpsc::Sender<Ctl>>>> = OnceLock::new(); L.get_or_init(Default::default) }
pub fn register(act: &str, tx: mpsc::Sender<Ctl>) { live().lock().unwrap().insert(act.to_string(), tx); }
pub fn unregister(act: &str) { live().lock().unwrap().remove(act); }
/// `{t: "device_video.stream", act, stream, until}` or `{t: "device_video.stop", act}` from the Gate's socket. true if it was one.
pub fn control(v: &Value) -> bool {
    let m = if v["event"].is_object() { &v["event"] } else { v };
    let c = match m["t"].as_str() {
        Some("device_video.stream") => match m["stream"].as_str().filter(|s| stream_id_ok(s)) { Some(id) => Ctl::Stream { id: id.to_string(), until: m["until"].as_u64().unwrap_or(0) }, None => return true },
        Some("device_video.stop") => Ctl::Stop,
        _ => return false,
    };
    let tx = m["act"].as_str().and_then(|a| live().lock().unwrap().get(a).cloned());
    if let Some(tx) = tx { let _ = tx.try_send(c); }
    true
}

/* ---------- the camera, per platform ---------- */

/// Starts the camera; its pictures come on the channel until it is dropped. Errs when this computer can't.
pub async fn camera(s: &Start) -> Result<mpsc::Receiver<Cam>, String> { platform_camera(s).await }

#[cfg(target_os = "macos")]
async fn platform_camera(s: &Start) -> Result<mpsc::Receiver<Cam>, String> {
    use tokio::io::AsyncWriteExt;
    let helper = super::helper::helper_path().ok_or("Pavilion Node.app isn't installed on this Mac, and the camera is used through the app")?;
    let mut child = tokio::process::Command::new(helper).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
        .env_clear().env("HOME", std::env::var("HOME").unwrap_or_default()).env("PATH", "/usr/bin:/bin").kill_on_drop(true).spawn().map_err(|e| format!("starting the camera helper: {e}"))?;
    let mut input = child.stdin.take().ok_or("no input to the helper")?;
    let mut out = child.stdout.take().ok_or("no output from the helper")?;
    let by: String = s.agent.chars().filter(|c| !c.is_control()).take(80).collect();
    let req = json!({ "op": "camera_stream", "camera": s.camera, "max_px": s.max_px, "fps": FPS, "by": by, "minutes": s.minutes });
    input.write_all(format!("{req}\n").as_bytes()).await.map_err(|e| e.to_string())?; input.flush().await.map_err(|e| e.to_string())?;
    // The first time, macOS asks for the camera: up to two minutes for the person to answer.
    match tokio::time::timeout(Duration::from_secs(120), crate::stream::read_helper_msg(&mut out)).await {
        Ok(Ok((b'R', _))) => {}
        Ok(Ok((b'E', why))) => return Err(String::from_utf8_lossy(&why).chars().take(300).collect()),
        Ok(Ok(_)) => return Err("the camera helper said something else first".into()),
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("the camera didn't start".into()),
    }
    let (tx, rx) = mpsc::channel(2);
    tokio::spawn(async move {
        let _keep = (child, input); // the helper stops when its stdin closes; killed when this ends
        loop {
            let said = match crate::stream::read_helper_msg(&mut out).await {
                Ok((b'J', b)) => match helper_frame(&b) { Some(f) => { if tx.is_closed() { return; } let _ = tx.try_send(Cam::Frame(f)); continue } None => Cam::Failed("the camera helper sent a picture that isn't one".into()) },
                Ok((b'S', _)) => Cam::Person,
                Ok((b'E', why)) => Cam::Failed(String::from_utf8_lossy(&why).chars().take(300).collect()),
                Ok(_) => continue,
                Err(e) => Cam::Failed(e.to_string()),
            };
            let _ = tx.send(said).await;
            return;
        }
    });
    Ok(rx)
}

#[cfg(windows)]
async fn platform_camera(s: &Start) -> Result<mpsc::Receiver<Cam>, String> { super::windows::camera_frames(s.camera.clone(), s.max_px, s.agent.clone(), s.minutes).await }

#[cfg(not(any(target_os = "macos", windows)))]
async fn platform_camera(_s: &Start) -> Result<mpsc::Receiver<Cam>, String> { Err("a live camera from a computer works on a Mac and on Windows for now, not on Linux".into()) }

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    const JPEG: [u8; 6] = [0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9];
    /// A second, in these tests.
    const SEC: Duration = Duration::from_millis(10);
    fn frame() -> Frame { Frame { w: 64, h: 48, jpeg: Arc::new(JPEG.to_vec()) } }

    #[test]
    fn kind_4_and_helper_frames() {
        let m = whole_msg(&frame()).unwrap();
        assert_eq!(m[0], 4);
        assert_eq!(&m[1..5], &[0, 64, 0, 48]);
        assert_eq!(u32::from_be_bytes([m[5], m[6], m[7], m[8]]), 6);
        assert_eq!(&m[9..], &JPEG);
        assert!(whole_msg(&Frame { w: 0, ..frame() }).is_none());
        assert!(whole_msg(&Frame { jpeg: Arc::new(vec![1, 2, 3, 4, 5]), ..frame() }).is_none());
        let mut b = vec![0, 64, 0, 48]; b.extend_from_slice(&JPEG);
        assert_eq!(helper_frame(&b), Some(frame()));
        b[0] = 0x20; // 8256 wide
        assert_eq!(helper_frame(&b), None);
    }

    #[test]
    fn reads_the_gate() {
        assert_eq!(read_poll(&json!({ "status": "running", "stream": null })), Said::Run { stream: None });
        assert_eq!(read_poll(&json!({ "status": "running", "stream": { "id": "str_0123456789abcdef0123", "until": 5 } })), Said::Run { stream: Some(("str_0123456789abcdef0123".into(), 5)) });
        assert_eq!(read_poll(&json!({ "status": "running", "stream": { "id": "../x" } })), Said::Run { stream: None });
        assert_eq!(read_poll(&json!({ "status": "stopping", "why": "credits" })), Said::Stop("credits"));
        assert_eq!(read_poll(&json!({ "status": "ended" })), Said::Stop("gate"));
        assert_eq!(read_poll(&json!({})), Said::Stop("gate"));
        assert_eq!(still_answer(200, b"{}", 10), Still::Taken);
        assert_eq!(still_answer(429, br#"{"wait_s":4}"#, 10), Still::Wait(Duration::from_secs(4)));
        assert_eq!(still_answer(402, b"", 10), Still::Stop("credits"));
        assert_eq!(still_answer(409, b"", 10), Still::Stop("gate"));
        assert_eq!(still_answer(500, b"", 10), Still::Skip);
        assert_eq!(frame_message("act_x", 3, b"abc"), format!("pavilion-device-frame-v1\nact_x\n3\n{}", b64(&sha256(b"abc"))));
    }

    #[test]
    fn socket_words_reach_only_a_session_here() {
        let (tx, mut rx) = mpsc::channel(4);
        register("act_00000000000000000001", tx);
        assert!(control(&json!({ "t": "device_video.stream", "act": "act_00000000000000000001", "stream": "str_0123456789abcdef0123", "until": 9 })));
        assert_eq!(rx.try_recv().unwrap(), Ctl::Stream { id: "str_0123456789abcdef0123".into(), until: 9 });
        assert!(control(&json!({ "t": "device_video.stream", "act": "act_00000000000000000001", "stream": "nope" })));
        assert!(rx.try_recv().is_err());
        assert!(control(&json!({ "event": { "t": "device_video.stop", "act": "act_00000000000000000001" } })));
        assert_eq!(rx.try_recv().unwrap(), Ctl::Stop);
        assert!(control(&json!({ "t": "device_video.stop", "act": "act_someone_else" })));
        assert!(!control(&json!({ "t": "stream.open" })));
        unregister("act_00000000000000000001");
    }

    /// A Gate in a box: answers polls from a script, keeps the stills and the result.
    struct Box_ { polls: StdMutex<Vec<Value>>, frames: StdMutex<Vec<(Vec<(&'static str, String)>, usize)>>, result: StdMutex<Option<(String, Vec<u8>, Vec<(&'static str, String)>)>>, streams: StdMutex<Vec<String>>, still_status: u16 }
    impl Link for Box_ {
        fn send<'a>(&'a self, method: &'a str, path: &'a str, _ctype: &'a str, body: Vec<u8>, headers: Vec<(&'static str, String)>) -> BoxFut<'a, Result<(u16, Vec<u8>), String>> {
            Box::pin(async move {
                if method == "GET" { let mut p = self.polls.lock().unwrap(); let v = if p.len() > 1 { p.remove(0) } else { p[0].clone() }; return Ok((200, v.to_string().into_bytes())); }
                if path.ends_with("/frames") { self.frames.lock().unwrap().push((headers, body.len())); return Ok((self.still_status, b"{}".to_vec())); }
                *self.result.lock().unwrap() = Some((format!("{method} {path}"), body, headers));
                Ok((200, b"{}".to_vec()))
            })
        }
        fn stream(&self, id: String, _until: u64, _f: watch::Receiver<Option<Frame>>) -> tokio::task::JoinHandle<()> { self.streams.lock().unwrap().push(id); tokio::spawn(async {}) }
    }
    fn start(every_s: u32) -> Start {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        Start { act: "act_00000000000000000002".into(), pavilion: "acme".into(), agent: "site-bot".into(), camera: "front".into(), minutes: 1, every_s, max_px: 960, key,
            history: Arc::new(History::at(&std::env::temp_dir().join(format!("pav-video-test-{}", rand::random::<u32>())))) }
    }
    fn gate(polls: Vec<Value>, still_status: u16) -> Box_ { Box_ { polls: StdMutex::new(polls), frames: Default::default(), result: Default::default(), streams: Default::default(), still_status } }

    #[tokio::test]
    async fn a_session_sends_signed_stills_joins_its_stream_and_ends_when_the_gate_says() {
        let g = gate(vec![json!({ "status": "running", "stream": null }), json!({ "status": "running", "stream": { "id": "str_0123456789abcdef0123", "until": 1 } }),
            json!({ "status": "running", "stream": { "id": "str_0123456789abcdef0123", "until": 1 } }), json!({ "status": "running" }), json!({ "status": "running" }),
            json!({ "status": "running" }), json!({ "status": "stopping", "why": "stopped" })], 200);
        let (ctx, cam) = mpsc::channel(4);
        let (_c, ctl) = mpsc::channel(4);
        let feeder = tokio::spawn(async move { loop { if ctx.send(Cam::Frame(frame())).await.is_err() { return; } tokio::time::sleep(SEC / 2).await; } });
        let s = start(5);
        run_timed(&g, s, cam, ctl, SEC).await;
        feeder.abort();
        assert_eq!(*g.streams.lock().unwrap(), vec!["str_0123456789abcdef0123".to_string()]); // joined once
        let frames = g.frames.lock().unwrap();
        assert!(!frames.is_empty() && frames.len() <= 4, "{} stills", frames.len()); // one every 5 s, for about 18 s
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let (h, _) = &frames[0];
        assert_eq!(h[0], ("x-pavilion-frame-seq", "1".to_string()));
        assert_eq!(h[1].1, envelope::sign(&key, &frame_message("act_00000000000000000002", 1, &JPEG)));
        let (what, body, headers) = g.result.lock().unwrap().clone().unwrap();
        assert_eq!(what, "PUT /p/acme/node/devices/actions/act_00000000000000000002/result");
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ended"], "gate");
        assert_eq!(v["frames"].as_u64().unwrap() as usize, frames.len());
        assert_eq!(headers[0].1, envelope::sign(&key, &envelope::result_message("act_00000000000000000002", &body)));
    }

    #[tokio::test]
    async fn the_person_here_stops_it_and_credits_stop_it() {
        let g = gate(vec![json!({ "status": "running" })], 200);
        let (ctx, cam) = mpsc::channel(4);
        let (_c, ctl) = mpsc::channel(4);
        ctx.send(Cam::Frame(frame())).await.unwrap();
        ctx.send(Cam::Person).await.unwrap();
        run_timed(&g, start(0), cam, ctl, SEC).await;
        let (_, body, _) = g.result.lock().unwrap().clone().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["ended"], "person");
        assert!(g.frames.lock().unwrap().is_empty()); // no stills asked

        let g = gate(vec![json!({ "status": "running" })], 402);
        let (ctx, cam) = mpsc::channel(4);
        let (_c, ctl) = mpsc::channel(4);
        let feeder = tokio::spawn(async move { loop { if ctx.send(Cam::Frame(frame())).await.is_err() { return; } tokio::time::sleep(SEC / 2).await; } });
        run_timed(&g, start(5), cam, ctl, SEC).await;
        feeder.abort();
        let (_, body, _) = g.result.lock().unwrap().clone().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["ended"], "credits");
    }

    #[tokio::test]
    async fn a_camera_that_never_starts_fails_the_action_and_time_ends_the_rest() {
        let g = gate(vec![json!({ "status": "running" })], 200);
        let (ctx, cam) = mpsc::channel(4);
        let (_c, ctl) = mpsc::channel(4);
        ctx.send(Cam::Failed("Camera access isn't allowed".into())).await.unwrap();
        run_timed(&g, start(0), cam, ctl, SEC).await;
        let (what, body, _) = g.result.lock().unwrap().clone().unwrap();
        assert!(what.ends_with("/fail"));
        assert!(String::from_utf8_lossy(&body).contains("Camera access"));

        let g = gate(vec![json!({ "status": "running" })], 200);
        let (ctx, cam) = mpsc::channel(4);
        let (_c, ctl) = mpsc::channel(4);
        let feeder = tokio::spawn(async move { loop { if ctx.send(Cam::Frame(frame())).await.is_err() { return; } tokio::time::sleep(SEC * 5).await; } });
        run_timed(&g, start(0), cam, ctl, SEC).await; // one minute of 10 ms seconds
        feeder.abort();
        let (_, body, _) = g.result.lock().unwrap().clone().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["ended"], "time");
    }
}
