//! One live session, start to end (docs/LIVE.md §2, §7, §9, §10, §11b #6): the job from the Gate, the room, the
//! brain, and the doors that keep the Gate told — what was said (`/live/turns`), how it is going (`/live/status`, whose
//! answer may warn or end it), the stills a person consents to (`/live/frame`) and, only when the session records and
//! everyone acknowledged it, the recording (`/live/recording`). Every one of them is a broker door; nothing else is
//! reached. What people say and show is data; the agent's words come from the job's instructions.
use crate::brain::{self, Cmd as BrainCmd};
use crate::http::{self, Base};
use crate::model::{In, Provider};
use crate::room::{Cmd as RoomCmd, Ev};
use crate::signal::Person;
use crate::still::{self, Stills};
use crate::audio;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The job, as `/live/job` gives it.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    pub token: String, pub instructions: String, pub greeting: String,
    /// The latest the agent stays (ms since the epoch): the job's `until`, or its budget from now with a margin.
    pub until_ms: u64,
    pub provider: Option<Provider>, pub model: String, pub voice: Option<String>,
    pub pipeline: bool, pub mcp: bool, pub frames: bool,
    pub recorder: Option<Recorder>,
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Recorder { pub chunk_ms: u64, pub max_bytes: usize }

pub fn read_job(v: &Value, now_ms: u64) -> Result<Job, String> {
    let token = v["token"].as_str().filter(|t| (20..=4000).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))).ok_or("the job has no room token")?;
    let budget = v["budget_s"].as_u64().unwrap_or(1800).min(2 * 3600);
    let until = v["until"].as_str().and_then(iso_ms).unwrap_or(now_ms + budget * 1000).min(now_ms + (budget + 180) * 1000);
    let route = &v["route"];
    let realtime = v["realtime"].is_string();
    let provider = if realtime { Some(route["provider"].as_str().and_then(Provider::from_route).ok_or("the job's realtime model is one this agent doesn't speak")?) } else { None };
    let recorder = (v["recording"].as_bool() == Some(true)).then(|| v["recorder"].as_object().map(|r| Recorder {
        chunk_ms: r.get("chunk_ms").and_then(Value::as_u64).unwrap_or(10_000).clamp(1000, 60_000),
        max_bytes: r.get("max_bytes").and_then(Value::as_u64).unwrap_or(262_144).clamp(16_000, 4 * 1024 * 1024) as usize,
    })).flatten();
    Ok(Job {
        token: token.to_string(), instructions: v["instructions"].as_str().unwrap_or_default().chars().take(64_000).collect(),
        greeting: v["greeting"].as_str().unwrap_or_default().chars().take(1000).collect(), until_ms: until,
        provider, model: route["model"].as_str().unwrap_or_default().chars().take(128).collect(), voice: route["voice"].as_str().map(|s| s.chars().take(64).collect()),
        pipeline: v["pipeline"].is_object(), mcp: v["mcp"].is_string(), frames: v["frames"].is_object(), recorder,
    })
}

/// `2026-12-02T09:02:11.123Z` → ms since the epoch (UTC only, as the Gate writes it).
pub fn iso_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || !s.ends_with('Z') { return None; }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 { return None; }
    let frac = s.get(19..s.len() - 1).filter(|f| f.starts_with('.')).map(|f| { let f = &f[1..]; let t: String = f.chars().chain("000".chars()).take(3).collect(); t.parse::<i64>().unwrap_or(0) }).unwrap_or(0);
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from((days * 86_400 + h * 3600 + mi * 60 + se) * 1000 + frac).ok()
}

pub fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// How often things happen (shorter in tests).
#[derive(Debug, Clone, Copy)]
pub struct Timing { pub status: Duration, pub turns: Duration, pub end_grace: Duration, pub frame: Duration }
impl Default for Timing { fn default() -> Self { Timing { status: Duration::from_secs(5), turns: Duration::from_secs(3), end_grace: Duration::from_secs(18), frame: Duration::from_millis(20) } } }

/// What was said, waiting to go to the Gate (at most 100 a post, as `readLiveTurns` takes).
#[derive(Default)]
pub struct Turns { next: u64, waiting: Vec<Value>, start: Option<Instant> }
impl Turns {
    pub fn add(&mut self, who: &str, text: &str, now: Instant) {
        let text: String = text.chars().filter(|c| !c.is_control() || *c == '\n').take(2000).collect();
        if text.trim().is_empty() || self.waiting.len() >= 500 { return; }
        self.next += 1;
        let at = now.duration_since(*self.start.get_or_insert(now)).as_secs_f64();
        self.waiting.push(json!({ "id": format!("a{}", self.next), "who": who, "at_s": (at * 10.0).round() / 10.0, "text": text.trim() }));
    }
    pub fn take(&mut self) -> Option<Value> { (!self.waiting.is_empty()).then(|| json!({ "turns": self.waiting.drain(..self.waiting.len().min(100)).collect::<Vec<_>>() })) }
}

/// `person:<name>` for a turn: the name the room shows, without line breaks, at most 80 characters.
pub fn who_of(p: Option<&Person>) -> String {
    let name: String = p.map(|p| if p.name.trim().is_empty() { "someone" } else { p.name.trim() }).unwrap_or("someone").chars().filter(|c| !c.is_control()).take(80).collect();
    format!("person:{}", if name.is_empty() { "someone" } else { &name })
}

/// The recording, held in memory only and sent in order: 16-bit PCM at 8 kHz, everything heard and said, mixed.
pub struct Recording { pub r: Recorder, seq: u64, began: Option<Instant>, buf: Vec<i16>, pub on: bool }
impl Recording {
    pub fn new(r: Recorder) -> Recording { Recording { r, seq: 0, began: None, buf: Vec::new(), on: true } }
    fn samples(&self) -> usize { ((self.r.chunk_ms as usize) * 8).min((self.r.max_bytes - 44) / 2) }
    /// Adds a frame; a whole chunk comes back as the door's body.
    pub fn push(&mut self, f: &[i16], now: Instant) -> Option<Value> {
        if !self.on { return None; }
        self.began.get_or_insert(now);
        self.buf.extend_from_slice(f);
        if self.buf.len() < self.samples() { return None; }
        let chunk: Vec<i16> = self.buf.drain(..self.samples()).collect();
        // The sound is continuous from the first frame, so where a chunk starts is its place in it.
        let body = json!({ "seq": self.seq, "started_ms": self.seq * self.samples() as u64 / 8, "mime": "audio/wav", "data": B64.encode(audio::wav(&chunk, audio::RATE)) });
        self.seq += 1;
        Some(body)
    }
    /// Stopped for good: what is held is dropped.
    pub fn stop(&mut self) { self.on = false; self.buf = Vec::new(); }
    pub fn rest(&mut self) -> Option<Value> {
        if !self.on || self.buf.is_empty() { return None; }
        let chunk = std::mem::take(&mut self.buf);
        let body = json!({ "seq": self.seq, "started_ms": self.seq * self.samples() as u64 / 8, "mime": "audio/wav", "data": B64.encode(audio::wav(&chunk, audio::RATE)) });
        self.seq += 1;
        Some(body)
    }
}

/// What came back from a door the session posted to in the background.
#[derive(Debug)]
enum Back { Status(Value), RecordingRefused, Still(Value) }

/// Runs a session whose job is read and whose room is running (its events on `room_ev`, its commands on `room`).
/// Returns how it ended, for the last status.
pub async fn run(base: Base, job: Job, room: mpsc::Sender<RoomCmd>, mut room_ev: mpsc::Receiver<Ev>, t: Timing) -> (String, String) {
    let (btx, mut bev) = mpsc::channel::<In>(256);
    let (bcmd, brx) = mpsc::channel::<BrainCmd>(64);
    let tools = if job.mcp { brain::list_tools(&base).await } else { vec![] };
    let brain_on = if let Some(p) = job.provider {
        tokio::spawn(brain::realtime(base.clone(), p, job.model.clone(), job.voice.clone(), job.instructions.clone(), tools, brx, btx)); true
    } else if job.pipeline {
        tokio::spawn(brain::pipeline(base.clone(), job.instructions.clone(), tools, job.mcp.then(|| "/mcp".to_string()), brx, btx)); true
    } else { drop(brx); drop(btx); false };

    let (back_tx, mut back) = mpsc::channel::<Back>(32);
    // The recording's chunks go out one after another, in order, from their own task.
    let (rec_tx, mut rec_rx) = mpsc::channel::<Value>(8);
    { let (b, bt) = (base.clone(), back_tx.clone());
      tokio::spawn(async move {
          while let Some(body) = rec_rx.recv().await {
              let ok = match http::call(&b, "POST", "/recording", "application/json", body.to_string().as_bytes(), Duration::from_secs(30), 64 * 1024).await {
                  Ok(a) => a.ok() && a.json()["recording"].as_bool() != Some(false), Err(_) => false };
              if !ok { let _ = bt.send(Back::RecordingRefused).await; return; }
          }
      }); }

    let mut rec = job.recorder.map(Recording::new);
    let mut turns = Turns::default();
    let mut people: HashMap<String, Person> = HashMap::new();
    let mut heard: HashMap<String, VecDeque<i16>> = HashMap::new();
    let mut loudest: Option<(String, f32)> = None;
    let mut out: VecDeque<i16> = VecDeque::new();
    let mut to_brain: Vec<i16> = Vec::new();
    let mut stills = Stills::default();
    let mut live = false;
    let mut ending: Option<Instant> = None;
    let mut said_unheard = false;
    let deadline = Instant::now() + Duration::from_millis(job.until_ms.saturating_sub(now_ms()));
    let mut frame = tokio::time::interval(t.frame);
    let mut status = tokio::time::interval(t.status);
    let mut flush = tokio::time::interval(t.turns);
    let started = Instant::now();
    let post = |door: &'static str, body: Value| { let b = base.clone(); async move { http::call(&b, "POST", door, "application/json", body.to_string().as_bytes(), Duration::from_secs(20), 256 * 1024).await } };

    let end: (String, String) = loop {
        tokio::select! {
            e = room_ev.recv() => match e {
                Some(Ev::Up) => {
                    live = true;
                    let _ = post("/status", json!({ "state": "live" })).await;
                    if brain_on && !job.greeting.is_empty() { let _ = bcmd.send(BrainCmd::Say(job.greeting.clone())).await; }
                }
                Some(Ev::Audio { sid, pcm }) => { let q = heard.entry(sid).or_default(); if q.len() < 8000 { q.extend(pcm); } }
                Some(Ev::People(ps)) => for p in ps { if p.gone { people.remove(&p.sid); heard.remove(&p.sid); } else if !p.agent && (people.len() < 32 || people.contains_key(&p.sid)) { people.insert(p.sid.clone(), p); } },
                Some(Ev::Data(d)) if d.topic == still::TOPIC && job.frames => {
                    if let Some(s) = stills.chunk(&d.from, &d.payload, Instant::now()) {
                        let (b, bt, pipeline) = (base.clone(), back_tx.clone(), job.pipeline);
                        tokio::spawn(async move {
                            let body = brain::still_body(&s.from, s.source, s.mime, &s.data);
                            if let Ok(a) = http::call(&b, "POST", "/frame", "application/json", body.to_string().as_bytes(), Duration::from_secs(20), 64 * 1024).await {
                                // A pipeline's still goes with its next turn, with the Gate's ticket; a realtime model got it from the Gate.
                                if a.ok() && pipeline { let j = a.json(); if j["ticket"].is_object() { let _ = bt.send(Back::Still(json!({ "data": body["data"], "mime": s.mime, "ticket": j["ticket"] }))).await; } }
                            }
                        });
                    }
                }
                Some(Ev::Data(_)) => {}
                Some(Ev::Unheard) => if !said_unheard { said_unheard = true; eprintln!("live-agent: a track in the room isn't PCMU; the agent can't hear it"); },
                Some(Ev::Closed(why)) => break if ending.is_some() { ("ended".into(), why) } else { ("failed".into(), format!("the room: {why}")) },
                None => break ("failed".into(), "the room went away".into()),
            },
            e = bev.recv(), if brain_on => match e {
                Some(In::Audio(pcm)) => { if out.len() + pcm.len() <= 60 * audio::RATE as usize { out.extend(pcm); } }
                Some(In::Heard(text)) => turns.add(&who_of(loudest.as_ref().and_then(|(s, _)| people.get(s))), &text, Instant::now()),
                Some(In::Said(text)) => turns.add("agent", &text, Instant::now()),
                Some(In::Interrupted) => out.clear(),
                Some(In::Tool { id, name, args }) => {
                    let (b, c) = (base.clone(), bcmd.clone());
                    tokio::spawn(async move { let output = brain::call_tool(&b, 1, &name, &args).await; let _ = c.send(BrainCmd::ToolResult { id, name, output }).await; });
                }
                Some(In::Error(e)) => eprintln!("live-agent: {e}"),
                Some(In::Resume(_)) | Some(In::GoAway) => {}
                None => if ending.is_none() { break ("failed".into(), "the model's connection is gone".into()) },
            },
            b = back.recv() => match b {
                Some(Back::Status(v)) => {
                    if v["recording"].as_bool() == Some(false) { if let Some(r) = rec.as_mut() { r.stop(); } }
                    if let Some(say) = v["end"]["say"].as_str() {
                        if ending.is_none() {
                            ending = Some(Instant::now());
                            if brain_on && !say.is_empty() { let _ = bcmd.send(BrainCmd::Say(say.chars().take(1000).collect())).await; }
                        }
                    }
                    if let Some(left) = v["warn"]["left_s"].as_u64() { eprintln!("live-agent: about {left} s of the session's budget left"); }
                }
                Some(Back::RecordingRefused) => { if let Some(r) = rec.as_mut() { r.stop(); } }
                Some(Back::Still(s)) => { let _ = bcmd.try_send(BrainCmd::Still(s)); }
                None => {}
            },
            _ = frame.tick() => {
                let now = Instant::now();
                if now >= deadline { break ("ended".into(), "the session reached its end".into()); }
                // Ending: the closing sentence is said (the model has up to 4 s to start it), then the agent leaves;
                // at most `end_grace` after the Gate said so, whatever is still playing.
                if let Some(since) = ending { if now >= since + t.end_grace || (out.is_empty() && now >= since + t.end_grace.min(Duration::from_secs(4))) { break ("ended".into(), "the session ended".into()); } }
                // One 20 ms frame of everyone, mixed; who was loudest is who a turn is said to be from.
                let mut acc = vec![0i32; audio::FRAME];
                let mut best: Option<(String, f32)> = None;
                for (sid, q) in heard.iter_mut() {
                    let f: Vec<i16> = (0..audio::FRAME).map(|_| q.pop_front().unwrap_or(0)).collect();
                    let e = audio::rms(&f);
                    if e > 300.0 && best.as_ref().is_none_or(|(_, b)| e > *b) { best = Some((sid.clone(), e)); }
                    audio::mix_into(&mut acc, &f);
                }
                if best.is_some() { loudest = best; }
                let room_frame = audio::clamp(&acc);
                let mine: Vec<i16> = (0..audio::FRAME).map(|_| out.pop_front().unwrap_or(0)).collect();
                if live && mine.iter().any(|&s| s != 0) { let _ = room.try_send(RoomCmd::Play(mine.clone())); }
                if brain_on && live && ending.is_none() {
                    to_brain.extend_from_slice(&room_frame);
                    if to_brain.len() >= 5 * audio::FRAME { let _ = bcmd.try_send(BrainCmd::Audio(std::mem::take(&mut to_brain))); }
                }
                if let Some(r) = rec.as_mut() {
                    if live { let mut both = acc.clone(); audio::mix_into(&mut both, &mine); if let Some(body) = r.push(&audio::clamp(&both), now) { if rec_tx.try_send(body).is_err() { r.stop(); } } }
                }
            }
            _ = status.tick() => {
                let (b, bt, secs) = (base.clone(), back_tx.clone(), started.elapsed().as_secs());
                tokio::spawn(async move {
                    if let Ok(a) = http::call(&b, "POST", "/status", "application/json", json!({ "usage": { "seconds": secs } }).to_string().as_bytes(), Duration::from_secs(20), 64 * 1024).await {
                        if a.ok() { let _ = bt.send(Back::Status(a.json())).await; }
                    }
                });
            }
            _ = flush.tick() => { if let Some(b) = turns.take() { let _ = post("/turns", b).await; } }
        }
    };
    if let Some(r) = rec.as_mut() { if let Some(body) = r.rest() { let _ = rec_tx.try_send(body); } }
    drop(rec_tx);
    let _ = room.send(RoomCmd::Leave).await;
    while let Some(b) = turns.take() { let _ = post("/turns", b).await; }
    // Give the recording's last chunk a moment to go out in order.
    tokio::time::sleep(Duration::from_millis(200)).await;
    end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::standin;
    use std::sync::Arc;

    #[test]
    fn iso_times_read_as_the_gate_writes_them() {
        assert_eq!(iso_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(iso_ms("2026-12-02T09:02:11.123Z"), Some(1_796_202_131_123));
        assert_eq!(iso_ms("2000-02-29T12:00:00Z"), Some(951_825_600_000));
        for bad in ["2026-12-02 09:02:11Z", "2026-13-02T09:02:11Z", "2026-12-02T09:02:11+01:00", "x"] { assert_eq!(iso_ms(bad), None, "{bad}"); }
    }

    #[test]
    fn the_job_is_read_with_its_limits() {
        let tok = "a".repeat(30) + "." + &"b".repeat(30) + "." + &"c".repeat(30);
        let v = json!({ "token": tok, "instructions": "Be kind.", "greeting": "Hi, I am an AI agent.", "budget_s": 600, "until": "2026-12-02T10:00:00.000Z",
            "realtime": "/live/realtime", "route": { "kind": "voice-realtime", "provider": "gemini", "model": "gemini-live", "voice": null }, "mcp": "/live/mcp", "frames": { "door": "/live/frame" },
            "recording": true, "recorder": { "door": "/live/recording", "chunk_ms": 10000, "max_bytes": 262144, "mime": "audio/wav" } });
        let now = iso_ms("2026-12-02T09:55:00.000Z").unwrap();
        let j = read_job(&v, now).unwrap();
        assert_eq!((j.provider, j.model.as_str(), j.mcp, j.frames, j.pipeline), (Some(Provider::Gemini), "gemini-live", true, true, false));
        assert_eq!(j.until_ms, iso_ms("2026-12-02T10:00:00.000Z").unwrap());
        assert_eq!(j.recorder, Some(Recorder { chunk_ms: 10_000, max_bytes: 262_144 }));
        // `until` is held to the budget and a margin; no recorder unless recording is on.
        let mut v2 = v.clone(); v2["until"] = json!("2027-01-01T00:00:00.000Z"); v2["recording"] = json!(false);
        let j2 = read_job(&v2, now).unwrap();
        assert_eq!((j2.until_ms, j2.recorder), (now + 780_000, None));
        let mut bad = v.clone(); bad["route"]["provider"] = json!("other"); assert!(read_job(&bad, now).is_err());
        let mut bad = v.clone(); bad["token"] = json!("short"); assert!(read_job(&bad, now).is_err());
    }

    #[test]
    fn turns_and_recordings_are_shaped_for_the_gate() {
        let t0 = Instant::now();
        let mut t = Turns::default();
        t.add("agent", "Hello\u{0007}!", t0);
        t.add("person:Ana", "  ", t0);
        t.add(&who_of(Some(&Person { name: "Ana\nB".into(), ..Default::default() })), "add a task", t0 + Duration::from_millis(1500));
        let b = t.take().unwrap();
        assert_eq!(b["turns"], json!([{ "id": "a1", "who": "agent", "at_s": 0.0, "text": "Hello!" }, { "id": "a2", "who": "person:AnaB", "at_s": 1.5, "text": "add a task" }]));
        assert!(t.take().is_none());
        assert_eq!(who_of(None), "person:someone");
        let mut r = Recording::new(Recorder { chunk_ms: 1000, max_bytes: 262_144 });
        let mut got = vec![];
        for i in 0..120 { if let Some(b) = r.push(&[7; 160], t0 + Duration::from_millis(20 * i)) { got.push(b); } }
        assert_eq!(got.len(), 2);
        assert_eq!((got[0]["seq"].as_u64(), got[1]["seq"].as_u64()), (Some(0), Some(1)));
        let wav = B64.decode(got[0]["data"].as_str().unwrap()).unwrap();
        assert_eq!(audio::read_wav(&wav).unwrap().0.len(), 8000);
        r.stop();
        assert!(r.push(&[7; 160], t0).is_none() && r.rest().is_none());
    }

    /// The whole session against a stand-in broker, with a stand-in room: the agent says it is live, hears Ana, the
    /// local pipeline hears and answers, what was said and the recording go to the Gate, and when the status door says
    /// end, it says the closing sentence and leaves.
    #[tokio::test]
    async fn a_session_runs_through_the_brokers_doors_only() {
        let statuses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s2 = statuses.clone();
        let (port, seen) = standin::serve(Arc::new(move |m, p, _b| {
            match (m, p) {
                ("POST", "/live/status") => { let n = s2.fetch_add(1, std::sync::atomic::Ordering::SeqCst); (200, if n >= 12 { r#"{"ok":true,"end":{"say":"Our time is up. Goodbye."}}"#.into() } else { r#"{"ok":true}"#.into() }) }
                ("POST", "/live/turns") | ("POST", "/live/recording") => (200, r#"{"ok":true}"#.into()),
                ("POST", "/live/pipeline/stt") => (200, r#"{"text":"add a task to fix the cover"}"#.into()),
                ("POST", "/live/pipeline/chat") => (200, r#"{"content":"I made the task to fix the cover."}"#.into()),
                _ => (404, "{}".into()),
            }
        })).await;
        // The speech door answers WAV, which the JSON stand-in can't: the pipeline's speech errors are only logged.
        let base = Base::parse(&format!("http://127.0.0.1:{port}/live")).unwrap();
        let job = Job { token: "t".repeat(30), instructions: "i".into(), greeting: "Hello, I am an AI agent.".into(), until_ms: now_ms() + 60_000,
            provider: None, model: String::new(), voice: None, pipeline: true, mcp: false, frames: true, recorder: Some(Recorder { chunk_ms: 1000, max_bytes: 262_144 }) };
        let (rtx, mut rrx) = mpsc::channel(64);
        let (etx, erx) = mpsc::channel(256);
        let t = Timing { status: Duration::from_millis(100), turns: Duration::from_millis(100), end_grace: Duration::from_millis(500), frame: Duration::from_millis(5) };
        let task = tokio::spawn(run(base, job, rtx, erx, t));
        etx.send(Ev::People(vec![Person { sid: "PA_ana".into(), identity: "member:k1".into(), name: "Ana".into(), gone: false, agent: false }])).await.unwrap();
        etx.send(Ev::Up).await.unwrap();
        let loud: Vec<i16> = (0..160).map(|i| if i % 2 == 0 { 4000 } else { -4000 }).collect();
        for i in 0..200 { etx.send(Ev::Audio { sid: "PA_ana".into(), pcm: if i < 40 { loud.clone() } else { vec![0; 160] } }).await.unwrap(); tokio::time::sleep(Duration::from_millis(3)).await; }
        let (state, why) = tokio::time::timeout(Duration::from_secs(20), task).await.expect("ended in time").unwrap();
        assert_eq!(state, "ended", "{why}");
        // It left the room.
        let mut left = false; while let Ok(c) = rrx.try_recv() { if matches!(c, RoomCmd::Leave) { left = true; } } assert!(left);
        let seen = seen.lock().unwrap().clone();
        let paths: Vec<&str> = seen.iter().map(|(_, p, _)| p.as_str()).collect();
        assert!(paths.iter().all(|p| p.starts_with("/live/")), "{paths:?}");
        assert!(seen.iter().any(|(_, p, b)| p == "/live/status" && String::from_utf8_lossy(b).contains("\"live\"")));
        let said: String = seen.iter().filter(|(_, p, _)| p == "/live/turns").map(|(_, _, b)| String::from_utf8_lossy(b).to_string()).collect();
        assert!(said.contains("\"person:Ana\"") && said.contains("add a task to fix the cover"), "{said}");
        assert!(said.contains("\"agent\"") && said.contains("I made the task"), "{said}");
        let recs: Vec<Value> = seen.iter().filter(|(_, p, _)| p == "/live/recording").map(|(_, _, b)| serde_json::from_slice(b).unwrap()).collect();
        assert!(!recs.is_empty());
        for (i, r) in recs.iter().enumerate() { assert_eq!(r["seq"].as_u64(), Some(i as u64)); assert_eq!(r["mime"], "audio/wav"); }
        assert!(seen.iter().any(|(_, p, _)| p == "/live/pipeline/tts"), "the closing sentence or the answer was spoken");
    }

    #[tokio::test]
    async fn a_refused_recording_stops_for_good() {
        let (port, seen) = standin::serve(Arc::new(|_m, p, _b| match p { "/live/recording" => (403, r#"{"error":"stopped"}"#.into()), "/live/status" => (200, r#"{"ok":true}"#.into()), _ => (200, "{}".into()) })).await;
        let base = Base::parse(&format!("http://127.0.0.1:{port}/live")).unwrap();
        let job = Job { token: "t".repeat(30), instructions: String::new(), greeting: String::new(), until_ms: now_ms() + 1500, provider: None, model: String::new(), voice: None,
            pipeline: false, mcp: false, frames: false, recorder: Some(Recorder { chunk_ms: 1000, max_bytes: 262_144 }) };
        let (rtx, _rrx) = mpsc::channel(64);
        let (etx, erx) = mpsc::channel(256);
        let t = Timing { status: Duration::from_millis(100), turns: Duration::from_millis(100), end_grace: Duration::from_millis(200), frame: Duration::from_millis(2) };
        let task = tokio::spawn(run(base, job, rtx, erx, t));
        etx.send(Ev::Up).await.unwrap();
        let (state, _) = tokio::time::timeout(Duration::from_secs(10), task).await.unwrap().unwrap();
        assert_eq!(state, "ended");
        let n = seen.lock().unwrap().iter().filter(|(_, p, _)| p == "/live/recording").count();
        assert_eq!(n, 1, "after the first refusal nothing more is sent");
    }
}
