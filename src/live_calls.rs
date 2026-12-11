//! A room for people with no agent in it: an event's call (docs/LIVE.md §14; the Gate's side is gate/src/event-calls-store.ts
//! and live-sessions-store.ts `callOpen`). No sandbox, no model: one room on this machine's own LiveKit server.
//!
//! The Gate's `live.room` (live_agent.rs `check_room`) says `create`, `remove` or `delete`. Each is written down here at
//! once, in the order it came; one task a room then makes every call to LiveKit, so nothing overtakes anything: a
//! `delete` that arrives while the room is being made still ends with no room.
//!
//! - **Kept out means kept out.** LiveKit renews a joined person's token, and the old one still opens the room. So an
//!   identity the Gate removed is looked for every 2 seconds and taken out again, until the room closes.
//! - **A restart of the node leaves the call open.** LiveKit is its own program. What is held is in `live-rooms.json`
//!   (owner-only), and goes on from there.
//! - **A `delete` that never comes.** The machine's live line names the rooms held (`calls.open`), and the Gate answers
//!   with a `delete` for one that is over there. Whatever the Gate does, a room goes at its own end, a day at most.
//! - `pavilion-node pause`, `live.on` switched off or the machine's removal close every call here. Pause here doesn't: no
//!   agent is in a call (docs/MACHINE-ACCESS.md §7b).
//! - **No guests** (`GUESTS`).
use crate::live_agent::{room_ask, room_request, RoomAct, RoomCall, RoomMsg, Settings};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How many people one call holds. `CreateRoom` says it, which wins over the server's own `room.max_participants` (6, the
/// default for a room made without a number).
pub const PEOPLE: u64 = 12;
/// The most the Gate may ask for (gate/src/live-sessions.ts CALL_PEOPLE_MAX), and the longest a room lasts (CALL_ROOM_MAX_S).
pub const PEOPLE_MAX: u64 = 50;
pub const ROOM_MAX_S: u64 = 86_400;
/// Whether people outside can join without learning this machine's address. **They can't**, so this stays false:
/// - LiveKit sends every client its candidates: this machine's LAN addresses and, with `use_external_ip`, its public one;
/// - taking those out of the signalling wouldn't be enough. The relay is the guest's own TURN allocation, and TURN tells
///   its owner the peer's address with the first packet (XOR-PEER-ADDRESS). "Relay only" hides the guest, not this machine;
/// - LiveKit's server takes no relay of its own (its `turn_servers` are handed to clients), so nothing here can stand
///   between the guest and this machine's address.
/// It becomes true only with a relay on this machine's side, or a room somewhere else.
pub const GUESTS: bool = false;
/// The most connections kept out of one room; past it the call ends instead.
const OUT_MAX: usize = 1000;
const TICK: Duration = Duration::from_secs(2);
/// With nobody to keep out, the room is only looked at this often; an empty one is made again then (LiveKit restarted).
const LOOK: Duration = Duration::from_secs(30);
/// LiveKit answering nothing (or only refusals) for this long: the call is over.
const GIVE_UP: Duration = Duration::from_secs(60);
/// A room that couldn't be deleted for this long is let go of.
const LET_GO: Duration = Duration::from_secs(300);

#[derive(Clone)]
struct Room { until: u64, people: u64, empty_s: u64, token: String, made: bool, /** Identity → taken out at least once. */ out: BTreeMap<String, bool>, closing: bool, wake: Arc<Notify> }

/// What a room's task needs from the node around it; the tests give their own.
pub struct Around { pub file: PathBuf, pub port: Box<dyn Fn() -> Option<u16> + Send + Sync>, pub stop: Box<dyn Fn() -> Option<String> + Send + Sync>, pub say: Box<dyn Fn(Value) + Send + Sync> }
pub struct Calls { around: Around, rooms: Mutex<HashMap<String, Room>>, /** Closed, and until when a `create` sent before could still arrive. */ closed: Mutex<HashMap<String, u64>> }

fn now_ms() -> u64 { crate::orders::now_ms() }
/// When a LiveKit token stops working (`exp`, in ms). Read, not checked: LiveKit checks it.
pub fn token_until(t: &str) -> u64 {
    t.split('.').nth(1).and_then(|p| crate::signing::unb64(p).ok()).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["exp"].as_u64()).unwrap_or(0).saturating_mul(1000)
}
/// Why this machine won't hold the call; None: it will. Nothing about sandboxes: none is started.
pub fn refusal(s: &Settings, open: usize, server: u8, level: crate::guard::Level, stop: Option<String>) -> Option<String> {
    if !s.on { return Some("live sessions are switched off on this machine (its owner sets live.on in config.json)".into()); }
    if stop.is_some() { return stop; }
    if level > crate::guard::Level::Green { return Some("this machine is short of memory or disk now".into()); }
    if s.server.is_none() || server != 1 { return Some("this machine's LiveKit server isn't answering on loopback".into()); }
    (open >= s.sessions).then(|| format!("this machine runs {open} live session(s), its owner's most"))
}

impl Calls {
    pub fn new(around: Around) -> Arc<Calls> { Arc::new(Calls { around, rooms: Default::default(), closed: Default::default() }) }
    fn rooms(&self) -> std::sync::MutexGuard<'_, HashMap<String, Room>> { self.rooms.lock().unwrap_or_else(|p| p.into_inner()) }
    pub fn count(&self) -> usize { self.rooms().len() }
    /// The rooms held, for the live line. One that is closing too, until LiveKit has let go of it: the Gate then sends a
    /// `delete` with a token that works, should this one's have run out.
    /// With each, who is kept out of it.
    pub fn held(&self) -> BTreeMap<String, Vec<String>> { self.rooms().iter().map(|(k, r)| (k.clone(), r.out.keys().cloned().collect())).collect() }
    #[cfg(test)]
    fn open(&self) -> Vec<String> { self.held().into_keys().collect() }
    fn keep(&self, m: &HashMap<String, Room>) -> Result<(), String> {
        let v: Vec<Value> = m.iter().map(|(k, r)| json!({ "session": k, "until": r.until, "people": r.people, "empty_s": r.empty_s, "token": r.token, "out": r.out.keys().collect::<Vec<_>>(), "closing": r.closing })).collect();
        crate::state::write_private(&self.around.file, json!({ "v": 1, "rooms": v }).to_string().as_bytes()).map_err(|e| e.to_string())
    }
    fn noted(&self, m: &HashMap<String, Room>) { if let Err(e) = self.keep(m) { eprintln!("live: the open calls couldn't be written down ({e})"); } }
    fn say(&self, session: &str, state: &str, why: &str) { (self.around.say)(json!({ "t": "live.state", "session": session, "state": state, "why": why.chars().take(300).collect::<String>() })); }

    /// The calls a node that stopped left open: each goes on, or is closed if its time is over.
    pub fn restore(self: &Arc<Self>) {
        let v: Value = std::fs::read(&self.around.file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let mut ids = vec![];
        for r in v["rooms"].as_array().into_iter().flatten().take(64) {
            let (Some(s), Some(token)) = (r["session"].as_str().filter(|s| crate::live_agent::session_ok(s)), r["token"].as_str()) else { continue };
            let room = Room { until: r["until"].as_u64().unwrap_or(0), people: r["people"].as_u64().unwrap_or(2), empty_s: r["empty_s"].as_u64().unwrap_or(60), token: token.into(), made: true, closing: r["closing"] == true, wake: Default::default(),
                out: r["out"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).filter(|i| place_ok(i)).map(|i| (i.to_string(), false)).collect() };
            self.rooms().insert(s.into(), room);
            ids.push(s.to_string());
        }
        if !ids.is_empty() { eprintln!("live: {} call(s) were open when this node last stopped; they go on", ids.len()); }
        for id in ids { crate::monitor::begin("live", &id, "a call between people"); tokio::spawn(self.clone().run(id)); }
    }

    /// One checked message about a call's room. False: not a call's (the caller does what it did before).
    pub fn take(self: &Arc<Self>, m: RoomMsg, refused: impl FnOnce() -> Option<String>, now: u64) -> bool {
        let held = self.rooms().contains_key(&m.session);
        match m.act {
            RoomAct::Create { people, empty_s } => {
                // A `create` again, for a room that is here or was closed: nothing, and no answer that would end a call that goes on.
                let was = { let mut c = self.closed.lock().unwrap_or_else(|p| p.into_inner()); c.retain(|_, t| *t > now); c.contains_key(&m.session) };
                if held || was { eprintln!("live: {}: asked to open a call it already had", m.session); return true; }
                if let Some(why) = refused() { self.say(&m.session, "failed", &why); return true; }
                let room = Room { until: now + empty_s * 1000, people, empty_s, token: m.admin, made: false, out: BTreeMap::new(), closing: false, wake: Default::default() };
                let kept = { let mut g = self.rooms(); g.insert(m.session.clone(), room); let k = self.keep(&g); if k.is_err() { g.remove(&m.session); } k };
                if let Err(e) = kept { self.say(&m.session, "failed", &format!("this machine couldn't write the call down ({e})")); return true; }
                crate::monitor::begin("live", &m.session, "a call between people");
                tokio::spawn(self.clone().run(m.session));
                true
            }
            RoomAct::Remove { identity } => {
                if !held {
                    // Not a room this node knows, so it can't keep anybody out of it: over, and the Gate opens another.
                    self.say(&m.session, "ended", "this machine no longer holds the call");
                    return true;
                }
                let mut g = self.rooms();
                if let Some(r) = g.get_mut(&m.session) {
                    if r.out.len() >= OUT_MAX { r.closing = true; } else { r.out.entry(identity).or_insert(false); }
                    r.wake.notify_one();
                }
                self.noted(&g);
                true
            }
            RoomAct::End | RoomAct::Delete => {
                // Remembered even when it isn't here: its `create`, still on the way, must open nothing.
                self.closed.lock().unwrap_or_else(|p| p.into_inner()).insert(m.session.clone(), now + 10 * 60_000);
                let mut g = self.rooms();
                let Some(r) = g.get_mut(&m.session) else { return false };
                (r.closing, r.token) = (true, m.admin);
                r.wake.notify_one();
                self.noted(&g);
                true
            }
            RoomAct::Consent { .. } => false,
        }
    }

    /// Every call here is over, now (the pavilion removed this machine): at most `most`.
    pub async fn close_all(self: &Arc<Self>, most: Duration) {
        { let mut g = self.rooms(); for r in g.values_mut() { r.closing = true; r.wake.notify_one(); } if !g.is_empty() { self.noted(&g); } }
        let end = Instant::now() + most;
        while self.count() > 0 && Instant::now() < end { tokio::time::sleep(Duration::from_millis(50)).await; }
    }

    fn forget(&self, id: &str) {
        self.closed.lock().unwrap_or_else(|p| p.into_inner()).insert(id.into(), now_ms() + 10 * 60_000);
        let mut g = self.rooms(); g.remove(id); self.noted(&g);
    }
    /// Asks LiveKit; `Ok(None)`: it doesn't know that room or person (404), which a delete or a removal is fine with.
    async fn ask(&self, token: &str, c: &RoomCall) -> Result<Option<Value>, String> {
        let port = (self.around.port)().ok_or("this machine has no LiveKit server set")?;
        match room_ask(port, token, c).await? { (404, _) => Ok(None), (s, v) if (200..300).contains(&s) => Ok(Some(v)), (s, _) => Err(format!("LiveKit answered {s} to {}", room_request(c).0)) }
    }
    async fn make(&self, id: &str, r: &Room) -> Result<(), String> {
        let v = self.ask(&r.token, &RoomCall::Call { room: id.into(), people: r.people, empty_s: r.empty_s }).await?.ok_or("LiveKit answered 404 to CreateRoom")?;
        // A server that kept its own smaller number would turn people away whom the Gate let in.
        match v["max_participants"].as_u64().or(v["maxParticipants"].as_u64()) { Some(n) if n != 0 && n < r.people => Err(format!("LiveKit made the room for {n} people, not {}", r.people)), _ => Ok(()) }
    }

    /// The one task of a room: makes it, keeps removed people out, and deletes it.
    async fn run(self: Arc<Self>, id: String) {
        let (mut bad, mut looked): (Option<Instant>, Option<Instant>) = (None, None);
        let mut note = String::new();
        // A call has no program of the node's, so the root-owned update script couldn't see one (linux/updates.sh `busy`).
        let _seen = cfg!(target_os = "linux").then(|| tokio::process::Command::new("sleep").arg("90000").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true).spawn().ok());
        loop {
            let Some(r) = self.rooms().get(&id).cloned() else { break };
            let over = if r.closing { None } else if now_ms() >= r.until { Some("its time is over".to_string()) } else if r.out.len() >= OUT_MAX { Some("too many connections were taken out of it".into()) } else { (self.around.stop)() };
            if let Some(why) = over {
                { let mut g = self.rooms(); if let Some(x) = g.get_mut(&id) { x.closing = true; } self.noted(&g); }
                self.say(&id, "ended", &why); note = why; bad = None;
                continue;
            }
            let did = if r.closing { self.ask(&r.token, &RoomCall::Delete { room: id.clone() }).await.map(|_| ()) }
                else if !r.made {
                    match self.make(&id, &r).await {
                        Ok(()) => {
                            looked = Some(Instant::now());
                            // Closed meanwhile: not open, and deleted on the next turn of this loop.
                            let open = { let mut g = self.rooms(); g.get_mut(&id).map(|x| { x.made = true; !x.closing }).unwrap_or(false) };
                            if open { eprintln!("live: {id}: a call for {} people is open", r.people); self.say(&id, "open", ""); }
                            continue;
                        }
                        // It may have been made all the same (a late answer): deleted, not left.
                        Err(e) => { let why = format!("the room couldn't be made: {e}"); { let mut g = self.rooms(); if let Some(x) = g.get_mut(&id) { x.closing = true; } self.noted(&g); } self.say(&id, "failed", &why); note = why; continue }
                    }
                } else if !r.out.is_empty() || looked.map_or(true, |t| t.elapsed() >= LOOK) { self.look(&id, &r, &mut looked).await } else { Ok(()) };
            match did {
                Ok(()) if r.closing => { self.forget(&id); eprintln!("live: {id}: the call is closed"); break }
                Ok(()) => bad = None,
                Err(e) => {
                    let since = *bad.get_or_insert_with(|| { eprintln!("live: {id}: {e}"); Instant::now() });
                    if since.elapsed() >= if r.closing { LET_GO } else { GIVE_UP } {
                        if r.closing { eprintln!("live: {id}: the room couldn't be deleted: {e}"); self.forget(&id); break; }
                        { let mut g = self.rooms(); if let Some(x) = g.get_mut(&id) { x.closing = true; } self.noted(&g); }
                        note = "this machine's LiveKit server stopped answering".into(); self.say(&id, "ended", &note); bad = None;
                        continue;
                    }
                }
            }
            let _ = tokio::time::timeout(TICK, r.wake.notified()).await;
        }
        crate::monitor::end("live", &id, if note.starts_with("the room couldn't") { "failed" } else { "done" }, &note);
    }
    async fn look(&self, id: &str, r: &Room, looked: &mut Option<Instant>) -> Result<(), String> {
        let here: Vec<String> = self.ask(&r.token, &RoomCall::List { room: id.into() }).await?.unwrap_or_default()["participants"].as_array().into_iter().flatten().filter_map(|p| p["identity"].as_str().map(String::from)).collect();
        for (who, done) in &r.out {
            if *done && !here.contains(who) { continue; }
            self.ask(&r.token, &RoomCall::Remove { room: id.into(), identity: who.clone() }).await?;
            if let Some(x) = self.rooms().get_mut(id) { x.out.insert(who.clone(), true); }
        }
        // LiveKit keeps rooms in memory: after it restarted there is none, and nobody could come back. Making one that is
        // there changes nothing.
        if looked.map_or(true, |t| t.elapsed() >= LOOK) { if here.is_empty() { self.make(id, r).await?; } *looked = Some(Instant::now()); }
        Ok(())
    }
}

/// A person's place in an event's call, as the Gate names it (gate/src/event-calls-store.ts `in_` and 20 hex digits).
pub fn place_ok(i: &str) -> bool { i.strip_prefix("in_").is_some_and(|h| h.len() == 20 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) }

/// This node's calls.
pub fn global() -> &'static Arc<Calls> {
    static CALLS: OnceLock<Arc<Calls>> = OnceLock::new();
    CALLS.get_or_init(|| Calls::new(Around {
        file: crate::state::dir().join("live-rooms.json"),
        port: Box::new(|| crate::live_agent::settings_from(&crate::state::config()).server),
        stop: Box::new(|| {
            if crate::state::paused() { return Some("this machine's owner paused the node".into()); }
            (!crate::live_agent::settings_from(&crate::state::config()).on).then(|| "live sessions were switched off on this machine".into())
        }),
        say: Box::new(crate::live::send),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::Level;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A stand-in LiveKit with rooms in memory: CreateRoom, ListParticipants, RemoveParticipant, DeleteRoom.
    #[derive(Default)]
    struct Kit { rooms: HashMap<String, Vec<String>>, seen: Vec<(String, Value)>, down: bool, slow_create: bool, cap: Option<u64> }
    type Shared = Arc<Mutex<Kit>>;
    async fn livekit() -> (u16, Shared) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (port, kit) = (l.local_addr().unwrap().port(), Shared::default());
        let k = kit.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let k = k.clone();
                tokio::spawn(async move {
                    let (mut b, mut t) = (Vec::new(), [0u8; 4096]);
                    let (head, body) = loop {
                        let n = c.read(&mut t).await.unwrap_or(0); if n == 0 { return; } b.extend_from_slice(&t[..n]);
                        let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                        let head = String::from_utf8_lossy(&b[..i]).to_string();
                        let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                        if b.len() >= i + 4 + len { break (head, serde_json::from_slice::<Value>(&b[i + 4..i + 4 + len]).unwrap()); }
                    };
                    let method = head.split(' ').nth(1).unwrap().rsplit('/').next().unwrap().to_string();
                    let slow = k.lock().unwrap().slow_create;
                    if slow && method == "CreateRoom" { tokio::time::sleep(Duration::from_millis(400)).await; }
                    let (status, out) = {
                        let mut k = k.lock().unwrap();
                        k.seen.push((method.clone(), body.clone()));
                        let room = body["room"].as_str().or(body["name"].as_str()).unwrap_or_default().to_string();
                        if k.down { (500, json!({})) } else { match method.as_str() {
                            "CreateRoom" => { k.rooms.entry(room).or_default(); (200, json!({ "max_participants": k.cap.or(body["max_participants"].as_u64()) })) }
                            "ListParticipants" => (200, json!({ "participants": k.rooms.get(&room).cloned().unwrap_or_default().iter().map(|i| json!({ "identity": i })).collect::<Vec<_>>() })),
                            "RemoveParticipant" => { let who = body["identity"].as_str().unwrap().to_string(); let r = k.rooms.entry(room).or_default(); let n = r.len(); r.retain(|x| *x != who); (if r.len() < n { 200 } else { 404 }, json!({})) }
                            "DeleteRoom" => (if k.rooms.remove(&room).is_some() { 200 } else { 404 }, json!({})),
                            _ => (501, json!({})),
                        } }
                    };
                    let out = out.to_string();
                    let _ = c.write_all(format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len()).as_bytes()).await;
                });
            }
        });
        (port, kit)
    }

    const S: &str = "lv_0123456789abcdef0123";
    const ANA: &str = "in_aaaaaaaaaaaaaaaaaaaa";
    const GIL: &str = "in_bbbbbbbbbbbbbbbbbbbb";
    struct World { calls: Arc<Calls>, kit: Shared, port: u16, said: Arc<Mutex<Vec<Value>>>, stop: Arc<Mutex<Option<String>>>, file: PathBuf }
    impl World {
        async fn new() -> World { let (port, kit) = livekit().await; let dir = std::env::temp_dir().join(format!("pavilion-calls-{}", rand::random::<u64>())); std::fs::create_dir_all(&dir).unwrap(); World::on(port, kit, dir.join("live-rooms.json")) }
        fn on(port: u16, kit: Shared, file: PathBuf) -> World {
            let (said, stop): (Arc<Mutex<Vec<Value>>>, Arc<Mutex<Option<String>>>) = Default::default();
            let (s, t) = (said.clone(), stop.clone());
            World { calls: Calls::new(Around { file: file.clone(), port: Box::new(move || Some(port)), stop: Box::new(move || t.lock().unwrap().clone()), say: Box::new(move |v| s.lock().unwrap().push(v)) }), kit, port, said, stop, file }
        }
        fn act(&self, act: RoomAct) -> bool { self.calls.take(RoomMsg { session: S.into(), act, admin: "a.b.c".into() }, || None, now_ms()) }
        fn states(&self) -> Vec<String> { self.said.lock().unwrap().iter().map(|v| v["state"].as_str().unwrap().to_string()).collect() }
        fn asked(&self, m: &str) -> usize { self.kit.lock().unwrap().seen.iter().filter(|(x, _)| x == m).count() }
        fn join(&self, who: &str) { self.kit.lock().unwrap().rooms.get_mut(S).unwrap().push(who.into()); }
        fn here(&self) -> Option<Vec<String>> { self.kit.lock().unwrap().rooms.get(S).cloned() }
    }
    async fn until(what: &str, f: impl Fn() -> bool) { for _ in 0..200 { if f() { return; } tokio::time::sleep(Duration::from_millis(50)).await; } panic!("never: {what}"); }
    fn hour() -> RoomAct { RoomAct::Create { people: 12, empty_s: 3600 } }

    #[tokio::test]
    async fn a_call_is_one_room_made_once_kept_clear_of_removed_people_and_deleted() {
        let w = World::new().await;
        assert!(w.act(hour()));
        assert_eq!((w.calls.count(), w.calls.open()), (1, vec![S.to_string()]), "it takes a place at once");
        until("open", || w.states() == ["open"]).await;
        assert_eq!(w.kit.lock().unwrap().seen[0], ("CreateRoom".into(), json!({ "name": S, "empty_timeout": 3600, "departure_timeout": 3600, "max_participants": 12 })));
        assert!(w.act(hour()), "replayed");
        w.join(ANA); w.join(GIL);
        assert!(w.act(RoomAct::Remove { identity: GIL.into() }));
        assert_eq!(w.calls.held()[S], [GIL], "the live line says it at once");
        until("out", || w.here() == Some(vec![ANA.to_string()])).await;
        // Their old token still opens the room: out again by itself, and nobody else is touched.
        w.join(GIL);
        until("out again", || w.here() == Some(vec![ANA.to_string()])).await;
        assert_eq!((w.states(), w.asked("CreateRoom")), (vec!["open".to_string()], 1));
        assert!(w.act(RoomAct::Delete));
        until("gone", || w.here().is_none() && w.calls.count() == 0).await;
        // The `create` sent before it, again: the room stays gone.
        assert!(w.act(hour()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!((w.calls.count(), w.asked("CreateRoom"), w.states().len()), (0, 1, 1));
        assert!(!String::from_utf8(std::fs::read(&w.file).unwrap()).unwrap().contains(S));
    }

    #[tokio::test]
    async fn a_delete_that_overtakes_its_create_leaves_no_room() {
        let w = World::new().await;
        w.kit.lock().unwrap().slow_create = true;
        w.act(hour()); tokio::time::sleep(Duration::from_millis(100)).await; w.act(RoomAct::Delete);
        until("closed", || w.calls.count() == 0).await;
        assert!(w.here().is_none() && w.states().is_empty(), "{:?}", w.states());
        // Here before its `create` at all.
        let w = World::new().await;
        assert!(!w.act(RoomAct::Delete), "nothing held: the caller deletes it on LiveKit as before");
        w.act(hour());
        assert_eq!(w.calls.count(), 0);
    }

    #[tokio::test]
    async fn a_restart_keeps_the_call_and_who_is_kept_out_and_closes_one_whose_time_is_over() {
        let w = World::new().await;
        w.act(hour()); until("open", || w.states() == ["open"]).await;
        w.join(ANA); w.act(RoomAct::Remove { identity: GIL.into() });
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&w.file).unwrap().permissions().mode() & 0o777, 0o600); }
        // Another node process on the same file and the same LiveKit (the first one's task has nothing to do with it).
        let again = World::on(w.port, w.kit.clone(), w.file.clone());
        w.calls.rooms().clear();
        again.calls.restore();
        assert_eq!(again.calls.open(), [S]);
        again.join(GIL);
        until("still kept out", || again.here() == Some(vec![ANA.to_string()])).await;
        // No `delete` ever comes: its own end closes it, and says so.
        again.calls.rooms().get_mut(S).unwrap().until = 1;
        until("closed by itself", || again.here().is_none() && again.calls.count() == 0).await;
        assert_eq!(again.states(), ["ended"]);
    }

    #[tokio::test]
    async fn a_pause_of_the_node_or_its_removal_closes_every_call() {
        let w = World::new().await;
        w.act(hour()); until("open", || w.states() == ["open"]).await; w.join(ANA);
        *w.stop.lock().unwrap() = Some("this machine's owner paused the node".into());
        until("closed", || w.here().is_none() && w.calls.count() == 0).await;
        assert_eq!(w.said.lock().unwrap()[1], json!({ "t": "live.state", "session": S, "state": "ended", "why": "this machine's owner paused the node" }));
        let w = World::new().await;
        w.act(hour()); until("open", || w.states() == ["open"]).await;
        w.calls.close_all(Duration::from_secs(5)).await;
        assert!(w.here().is_none() && w.calls.count() == 0);
    }

    #[tokio::test]
    async fn a_room_that_cant_be_made_or_held_is_said() {
        // A server that keeps its own smaller number would turn people away: not open, and not left behind.
        let w = World::new().await; w.kit.lock().unwrap().cap = Some(6);
        w.act(hour()); until("failed", || w.states() == ["failed"] && w.calls.count() == 0).await;
        assert!(w.here().is_none() && w.said.lock().unwrap()[0]["why"].as_str().unwrap().contains("for 6 people, not 12"));
        // LiveKit refuses, then works again: the room is deleted once it can be.
        let w = World::new().await; w.kit.lock().unwrap().down = true;
        w.act(hour()); until("failed", || w.states() == ["failed"]).await;
        assert_eq!(w.calls.count(), 1, "it holds its place until it is gone");
        w.kit.lock().unwrap().down = false;
        until("gone", || w.calls.count() == 0).await;
        // A removal for a call this node doesn't hold: it can't keep anybody out, so the call is over.
        assert!(World::new().await.act(RoomAct::Remove { identity: GIL.into() }));
        // Refused before anything starts.
        let w = World::new().await;
        w.calls.take(RoomMsg { session: S.into(), act: hour(), admin: "a.b.c".into() }, || Some("no place".into()), now_ms());
        assert_eq!((w.calls.count(), w.states()), (0, vec!["failed".to_string()]));
    }

    #[tokio::test]
    async fn a_livekit_that_restarted_gets_its_empty_room_again() {
        let w = World::new().await;
        w.act(hour()); until("open", || w.states() == ["open"]).await;
        w.kit.lock().unwrap().rooms.clear();
        let r = w.calls.rooms()[S].clone();
        let mut looked = None; // 30 seconds since the last look
        w.calls.look(S, &r, &mut looked).await.unwrap();
        assert!(looked.is_some() && w.here() == Some(vec![]));
        w.join(ANA); w.calls.look(S, &r, &mut None).await.unwrap();
        assert_eq!(w.asked("CreateRoom"), 2, "never while people are in it");
    }

    #[test]
    fn a_call_needs_the_owners_switch_a_place_and_livekit_but_no_sandbox_and_no_mac() {
        let s = crate::live_agent::settings_from(&json!({ "live": { "on": true, "sessions": 1 } }));
        assert_eq!(refusal(&s, 0, 1, Level::Green, None), None);
        for (why, r) in [("switched off", refusal(&Settings { on: false, ..s.clone() }, 0, 1, Level::Green, None)), ("paused", refusal(&s, 0, 1, Level::Green, Some("paused".into()))),
            ("memory", refusal(&s, 0, 1, Level::Amber, None)), ("LiveKit", refusal(&s, 0, 2, Level::Green, None)), ("most", refusal(&s, 1, 1, Level::Green, None))] { assert!(r.unwrap().contains(why), "{why}"); }
        assert!(crate::live_agent::calls_field(&Settings { on: false, ..s.clone() }, Default::default()).is_none() && crate::live_agent::calls_field(&Settings { server: None, ..s }, Default::default()).is_none());
    }

    #[test]
    fn the_gates_vectors() {
        let v: Value = serde_json::from_str(include_str!("../test/live-room-vectors.json")).unwrap();
        let t = |k: &str| v[k].as_str().unwrap();
        let all = v["messages"].as_array().unwrap();
        assert!(all.len() >= 17);
        for m in all {
            let got = crate::live_agent::check_room(&json!({ "t": "live.room", "session": t("session"), "room": m["room"] }), t("pavilion_key"), t("pavilion"), t("machine"), m["at"].as_u64().unwrap());
            let got = match got.map(|r| r.act) {
                Ok(RoomAct::Create { people, empty_s }) => json!({ "act": "create", "people": people, "empty_s": empty_s }),
                Ok(RoomAct::Remove { identity }) => json!({ "act": "remove", "identity": identity }),
                Ok(RoomAct::Delete) => json!({ "act": "delete" }), Ok(x) => panic!("{x:?}"), Err(_) => Value::Null,
            };
            assert_eq!(got, m["want"], "{}", m["name"]);
        }
        let s = crate::live_agent::settings_from(&json!({ "live": { "on": true } }));
        assert_eq!(crate::live_agent::calls_field(&s, [(t("session").to_string(), vec![GIL.to_string()])].into()).unwrap(), v["line"]);
        assert!(!GUESTS, "only with a relay on this machine's side (see GUESTS)");
    }
}
