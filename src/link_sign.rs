//! The pavilion's signature on the rest of the control link (docs/STREAMS.md §2d; audit of 7 Dec 2026). Jobs, live
//! sessions, model calls and simulator actions were signed already; a media job, opening a stream, a still, the window
//! list, a stop, the host roles and the H.264 switch were believed because the socket was the Gate's. A message of one
//! of those `KINDS` now carries `signed: {p, s}` beside its old fields:
//!
//! ```text
//! p = b64url(JSON {v: 1, pavilion, machine, conn, n, at, t, m})      m: the whole message; only this is acted on
//! s = b64url(Ed25519 by the pavilion's key pinned at join, over "pavilion-link-v1\n" + p)
//! ```
//! `conn` is this machine's own single-use `x-pavilion-nonce`, of the signed request being answered: the one that opened
//! the socket, or the HTTP call. So a message kept from another connection, machine or request is worth nothing here.
//! On the socket `n` only grows (no replays) and `at` is at most six minutes old (nothing held back and let go later,
//! except what only ends work).
//!
//! **Stripping.** A Gate from before this signs none of them, and is believed as before. Once this machine has seen its
//! pavilion sign, it keeps which kinds (`link.json`, this user's 0600 file) and takes those only signed from then on.
//! The signed `ready` that opens each connection lists what that Gate signs, and the list kept is exactly that, so a
//! pavilion that plans to go back to an older version says so first, signed (`signs: []`, LINK_SIGN=off on the Gate).
//!
//! **An older Gate that comes back without saying so** can't be told from somebody stripping signatures. What starts,
//! shows or changes something is then refused in words the pavilion shows; what only ends or acknowledges something
//! (`SOFT`) is still taken, and signed jobs run as always. `pavilion-node status` says it, and the machine's owner can
//! accept it here with `pavilion-node link accept-unsigned`, until signatures are seen again.
use crate::signing::unb64;
use crate::state::State;
use ed25519_dalek::{Verifier, VerifyingKey};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

pub const PREFIX: &str = "pavilion-link-v1";
/// The kinds the pavilion signs this way (gate/src/machine-link.ts LINK_KINDS). `media.*` and `host.next` are answers to
/// this machine's own HTTP calls; `host.roles` is the same answer on the socket or over HTTP.
pub const KINDS: &[&str] = &["media.next", "media.stop", "stream.open", "screen.sources", "screen.sealed", "still.lease", "still.sealed", "job.stop", "job.ack", "turn.stop",
    "host", "host.roles", "host.next", "h264.set", "live.end", "model.cancel", "remote.asked", "node.update", "media.wake"];
/// What only ends, acknowledges or nudges: still taken unsigned on a connection whose Gate signs nothing at all.
const SOFT: &[&str] = &["media.stop", "job.stop", "job.ack", "turn.stop", "host", "live.end", "model.cancel", "remote.asked", "node.update", "media.wake"];
/// What only ends work: never too late.
const ENDS: &[&str] = &["media.stop", "job.stop", "turn.stop", "live.end", "model.cancel"];
/// The clocks may differ by five minutes (the Gate's own limit for a signed request), plus one on the way.
const MAX_AGE_MS: u64 = 6 * 60 * 1000;
const FUTURE_MS: u64 = 5 * 60 * 1000;

pub const UNSIGNED: &str = "refused: this pavilion signed these messages before and this one isn't signed. Either something between this machine and the pavilion changes them, or the pavilion was put back to an older version. Updating the pavilion fixes it; its owner can accept it at this machine with: pavilion-node link accept-unsigned";

/* ---------------------------------------------------------------- what this machine has seen signed */

#[derive(Default, Clone, Debug, PartialEq)]
pub struct Seen { pub kinds: BTreeSet<String>, pub unsigned_since: Option<u64>, pub damaged: bool }

#[cfg(test)]
thread_local! { pub static TEST_FILE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) }; }
#[cfg(test)]
fn file() -> Option<PathBuf> { TEST_FILE.with(|f| f.borrow().clone()) }
#[cfg(not(test))]
fn file() -> Option<PathBuf> { Some(crate::state::dir().join("link.json")) }

/// What is kept for this pavilion's key. No file, or one of another pavilion (joined again since): nothing. A file that
/// is there and can't be read counts as "signs everything": it may say so.
pub fn seen(pavilion_key: &str) -> Seen {
    let Some(f) = file() else { return Seen::default() };
    let all = || Seen { kinds: KINDS.iter().map(|k| k.to_string()).collect(), unsigned_since: None, damaged: true };
    let b = match std::fs::read(&f) { Ok(b) => b, Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Seen::default(), Err(_) => return all() };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else { return all() };
    let (Some(k), Some(kinds)) = (v["pavilion_key"].as_str(), v["kinds"].as_array()) else { return all() };
    if k != pavilion_key { return Seen::default(); }
    Seen { kinds: known(kinds), unsigned_since: v["unsigned_since"].as_u64(), damaged: false }
}
fn known(a: &[Value]) -> BTreeSet<String> { a.iter().filter_map(|x| x.as_str()).filter(|x| KINDS.contains(x)).map(String::from).collect() }
fn keep(pavilion_key: &str, s: &Seen) {
    let Some(f) = file() else { return };
    let v = json!({ "v": 1, "pavilion_key": pavilion_key, "kinds": s.kinds, "unsigned_since": s.unsigned_since });
    if let Err(e) = crate::state::write_private(&f, &serde_json::to_vec_pretty(&v).unwrap_or_default()) { eprintln!("link: couldn't keep what the pavilion signs ({}): {e:#}", f.display()); }
}
/// `pavilion-node link accept-unsigned`: forgets it, until the pavilion signs again.
pub fn forget() -> std::io::Result<bool> {
    let Some(f) = file() else { return Ok(false) };
    match std::fs::remove_file(f) { Ok(()) => Ok(true), Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false), Err(e) => Err(e) }
}

/* ---------------------------------------------------------------- one message */

/// The connection now open said, signed, that its Gate signs (for the HTTP calls beside it).
static SIGNED_LINK: AtomicBool = AtomicBool::new(false);

/// What a valid signature covers, for this machine and this request: (n, at, the message). Err: refused.
fn open(v: &Value, t: &str, st: &State, conn: &str) -> Result<Option<(u64, u64, Value)>, String> {
    let e = &v["signed"];
    if e.is_null() { return Ok(None); }
    let bad = |w: &str| Err(format!("refused: {w}"));
    let (Some(p), Some(s)) = (e["p"].as_str(), e["s"].as_str()) else { return bad("the pavilion's signature on it is damaged") };
    let ok = (|| {
        let pk = <[u8; 32]>::try_from(unb64(&st.pavilion_key).ok()?.as_slice()).ok()?;
        let sig = ed25519_dalek::Signature::from_slice(&unb64(s).ok()?).ok()?;
        VerifyingKey::from_bytes(&pk).ok()?.verify(format!("{PREFIX}\n{p}").as_bytes(), &sig).ok()
    })();
    if ok.is_none() { return bad("it isn't signed by this machine's pavilion"); }
    let Some(b) = unb64(p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return bad("the pavilion's signature on it is damaged") };
    if b["v"] != 1 || b["pavilion"] != st.pavilion.as_str() || b["machine"] != st.machine.as_str() { return bad("it was signed for another machine"); }
    if conn.is_empty() || b["conn"] != conn { return bad("it was signed for another connection (a copy of an old message)"); }
    if b["t"] != t || !b["m"].is_object() { return bad("it was signed as another kind of message"); }
    let (Some(n), Some(at)) = (b["n"].as_u64(), b["at"].as_u64()) else { return bad("the pavilion's signature on it is damaged") };
    Ok(Some((n, at, b["m"].clone())))
}

/// One connection to the Gate: its nonce, the last number taken, and whether its `ready` was signed.
pub struct Conn { nonce: String, last: u64, signed: bool }
impl Conn {
    pub fn new(headers: &[(&'static str, String)]) -> Conn {
        SIGNED_LINK.store(false, Ordering::SeqCst);
        Conn { nonce: nonce_of(headers), last: 0, signed: false }
    }
    /// The message to act on, or why it is refused. A kind that isn't signed this way passes as it came.
    pub fn judge(&mut self, v: Value, st: &State, now: u64) -> Result<Value, String> {
        let t = v["t"].as_str().unwrap_or_default().to_string();
        let ready = t == "ready";
        if !ready && !KINDS.contains(&t.as_str()) { return Ok(v); }
        let got = match open(&v, &t, st, &self.nonce) {
            Ok(None) => None,
            Ok(Some((n, at, m))) => {
                if n <= self.last { return Err("refused: a copy of a message already taken".into()); }
                self.last = n;
                if at > now + FUTURE_MS { return Err("refused: it was signed in the future; check this computer's clock".into()); }
                if now > at + MAX_AGE_MS && !ENDS.contains(&t.as_str()) { return Err("refused: it was signed more than six minutes ago".into()); }
                Some(m)
            }
            Err(e) => return Err(e),
        };
        let mut s = seen(&st.pavilion_key);
        match got {
            Some(m) if ready => {
                let kinds = m["signs"].as_array().map(|a| known(a)).unwrap_or_default();
                // Exactly the signed list: this is also how the pavilion says it is going back to an older version.
                self.signed = !kinds.is_empty();
                SIGNED_LINK.store(self.signed, Ordering::SeqCst);
                if kinds != s.kinds || s.unsigned_since.is_some() || s.damaged {
                    eprintln!("link: {}", if kinds.is_empty() { "the pavilion says, signed, that it stops signing these messages: taken unsigned from now on".to_string() } else { format!("the pavilion signs {} kinds of message: they are taken only signed from now on", kinds.len()) });
                    keep(&st.pavilion_key, &Seen { kinds, unsigned_since: None, damaged: false });
                }
                Ok(m)
            }
            Some(m) => { learn(st, s, &t); Ok(m) }
            None if ready => {
                if !s.kinds.is_empty() && s.unsigned_since.is_none() {
                    eprintln!("link: {UNSIGNED}");
                    s.unsigned_since = Some(now);
                    if !s.damaged { keep(&st.pavilion_key, &s); }
                }
                Ok(v)
            }
            None => unsigned(v, &t, &s, self.signed),
        }
    }
}
fn learn(st: &State, mut s: Seen, t: &str) { if !s.damaged && s.kinds.insert(t.to_string()) { keep(&st.pavilion_key, &s); } }
fn unsigned(v: Value, t: &str, s: &Seen, signed_link: bool) -> Result<Value, String> {
    if s.kinds.contains(t) && (signed_link || !SOFT.contains(&t)) { Err(UNSIGNED.into()) } else { Ok(v) }
}

pub fn nonce_of(headers: &[(&'static str, String)]) -> String { headers.iter().find(|(k, _)| *k == "x-pavilion-nonce").map(|(_, v)| v.clone()).unwrap_or_default() }

/// The same for the answer to one of this machine's own signed HTTP calls. Its signature names the call, so it needs
/// no number and no clock.
pub fn answer(v: Value, t: &str, st: &State, nonce: &str) -> Result<Value, String> {
    match open(&v, t, st, nonce)? {
        Some((_, _, m)) => { learn(st, seen(&st.pavilion_key), t); Ok(m) }
        None => unsigned(v, t, &seen(&st.pavilion_key), SIGNED_LINK.load(Ordering::SeqCst)),
    }
}

/* ---------------------------------------------------------------- saying it */

/// For the inventory: `{signed: <how many kinds>, unsigned_since?}`.
pub fn describe(st: &State) -> Value {
    let s = seen(&st.pavilion_key);
    let mut v = json!({ "signed": s.kinds.len() });
    if let Some(u) = s.unsigned_since { v["unsigned_since"] = json!(u); }
    v
}
/// For `pavilion-node status`.
pub fn status_line(st: &State) -> String {
    let s = seen(&st.pavilion_key);
    if s.damaged { return format!("link: {} can't be read, so every message the pavilion can sign must be signed", file().map(|f| f.display().to_string()).unwrap_or_default()); }
    if s.kinds.is_empty() { return "link: this pavilion hasn't signed its stream, media, role and stop messages yet; they are believed because the connection is its own".into(); }
    if s.unsigned_since.is_some() { return format!("link: NOT SIGNED. {UNSIGNED}"); }
    "link: the pavilion's stream, media, role and stop messages are taken only with its signature".into()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::signing::b64;
    use ed25519_dalek::{Signer, SigningKey};
    const NOW: u64 = 1_800_000_000_000;

    pub fn pav() -> SigningKey { SigningKey::from_bytes(&[7; 32]) }
    pub fn st() -> State {
        State { gate: "https://gate.test".into(), pavilion: "acme".into(), machine: "mch_one".into(), name: "Mac".into(), pavilion_key: b64(pav().verifying_key().as_bytes()),
            owner_key_id: String::new(), owner_alg: String::new(), owner_public_key: String::new(), last_seq: 0 }
    }
    pub fn sign_as(k: &SigningKey, machine: &str, conn: &str, n: u64, at: u64, m: &Value) -> Value {
        let p = b64(json!({ "v": 1, "pavilion": "acme", "machine": machine, "conn": conn, "n": n, "at": at, "t": m["t"], "m": m }).to_string().as_bytes());
        let mut v = m.clone();
        v["signed"] = json!({ "p": p, "s": b64(&k.sign(format!("{PREFIX}\n{p}").as_bytes()).to_bytes()) });
        v
    }
    fn msg(conn: &str, n: u64, m: &Value) -> Value { sign_as(&pav(), "mch_one", conn, n, NOW, m) }
    fn conn(n: &str) -> Conn { Conn { nonce: n.into(), last: 0, signed: false } }
    pub struct Dir(PathBuf);
    impl Drop for Dir { fn drop(&mut self) { TEST_FILE.with(|f| *f.borrow_mut() = None); let _ = std::fs::remove_dir_all(&self.0); } }
    pub fn dir() -> Dir {
        let d = std::env::temp_dir().join(format!("link-{}", crate::signing::random_b64(9)));
        std::fs::create_dir_all(&d).unwrap();
        TEST_FILE.with(|f| *f.borrow_mut() = Some(d.join("link.json")));
        Dir(d)
    }
    fn ready(conn: &str, n: u64, signs: &[&str]) -> Value { msg(conn, n, &json!({ "t": "ready", "signs": signs })) }

    #[test]
    fn a_gate_that_never_signed_is_believed_as_before() {
        let _d = dir();
        let mut c = conn("a");
        for t in ["ready", "stream.open", "host.roles", "job.stop", "h264.set", "still.lease"] { assert!(c.judge(json!({ "t": t }), &st(), NOW).is_ok(), "{t}"); }
        assert!(answer(json!({ "job": { "id": "mj_x" } }), "media.next", &st(), "q").is_ok());
        assert_eq!(seen(&st().pavilion_key), Seen::default());
    }

    #[test]
    fn only_what_the_signature_covers_is_acted_on() {
        let _d = dir();
        let mut c = conn("a");
        let mut v = msg("a", 1, &json!({ "t": "stream.open", "stream": "str_good" }));
        v["stream"] = json!("str_evil"); v["extra"] = json!(1);
        assert_eq!(c.judge(v, &st(), NOW).unwrap(), json!({ "t": "stream.open", "stream": "str_good" }));
    }

    #[test]
    fn forged_replayed_expired_and_moved_messages_are_refused_even_before_the_first_ready() {
        let _d = dir();
        let m = json!({ "t": "stream.open", "stream": "str_x" });
        let evil = SigningKey::from_bytes(&[9; 32]);
        let no = |v: Value, w: &str| { let e = conn("a").judge(v, &st(), NOW).unwrap_err(); assert!(e.contains(w), "{e}"); };
        no(sign_as(&evil, "mch_one", "a", 1, NOW, &m), "isn't signed by");
        no(sign_as(&pav(), "mch_two", "a", 1, NOW, &m), "another machine");
        no(msg("b", 1, &m), "another connection");
        no(sign_as(&pav(), "mch_one", "a", 1, NOW - 7 * 60_000, &m), "six minutes");
        no(sign_as(&pav(), "mch_one", "a", 1, NOW + 6 * 60_000, &m), "future");
        // A signed still can't be passed off as a stream.
        let mut v = msg("a", 1, &json!({ "t": "still.lease" })); v["t"] = json!("stream.open"); no(v, "another kind");
        let mut v = msg("a", 1, &m); v["signed"]["s"] = json!("x"); no(v, "isn't signed by");
        let mut v = msg("a", 1, &m); v["signed"] = json!("x"); no(v, "damaged");
        // Replayed on the same connection, and one held back behind a later one.
        let mut c = conn("a");
        assert!(c.judge(msg("a", 5, &m), &st(), NOW).is_ok());
        for n in [5, 4] { assert!(c.judge(msg("a", n, &m), &st(), NOW).unwrap_err().contains("already taken")); }
        // A stop that comes late still stops.
        assert!(c.judge(sign_as(&pav(), "mch_one", "a", 6, NOW - 3_600_000, &json!({ "t": "job.stop", "job": "j" })), &st(), NOW).is_ok());
        // A machine without its connection's nonce believes no signature.
        assert!(conn("").judge(msg("", 1, &m), &st(), NOW).is_err());
    }

    #[test]
    fn once_signed_always_signed_across_restarts_and_stripping_is_refused() {
        let _d = dir();
        let mut c = conn("a");
        c.judge(ready("a", 1, KINDS), &st(), NOW).unwrap();
        // On a connection that says it signs, every kind, stops too.
        for k in KINDS { assert_eq!(c.judge(json!({ "t": k }), &st(), NOW), Err(UNSIGNED.into()), "{k}"); }
        assert!(c.judge(json!({ "t": "pong" }), &st(), NOW).is_ok() && c.judge(json!({ "t": "event" }), &st(), NOW).is_ok());
        // A new connection (a restart) whose `ready` was stripped too: what starts or shows is refused; what ends is taken.
        let mut c = conn("b");
        c.judge(json!({ "t": "ready" }), &st(), NOW + 5).unwrap();
        for k in KINDS { assert_eq!(c.judge(json!({ "t": k }), &st(), NOW).is_ok(), SOFT.contains(k), "{k}"); }
        assert_eq!(seen(&st().pavilion_key).unsigned_since, Some(NOW + 5));
        assert!(status_line(&st()).contains("NOT SIGNED") && describe(&st())["unsigned_since"] == NOW + 5);
        // A copy of the old signed `ready` doesn't help, nor does one with an empty list by somebody else.
        assert!(c.judge(ready("a", 9, &[]), &st(), NOW).is_err());
        assert!(c.judge(sign_as(&SigningKey::from_bytes(&[9; 32]), "mch_one", "b", 9, NOW, &json!({ "t": "ready", "signs": [] })), &st(), NOW).is_err());
        assert!(c.judge(json!({ "t": "stream.open" }), &st(), NOW).is_err());
        // The Gate signs again: all is well again.
        let mut c = conn("c");
        c.judge(ready("c", 1, KINDS), &st(), NOW).unwrap();
        assert_eq!(seen(&st().pavilion_key).unsigned_since, None);
    }

    #[test]
    fn a_planned_rollback_is_said_signed_and_an_unplanned_one_is_accepted_at_the_machine() {
        let _d = dir();
        let mut c = conn("a");
        c.judge(ready("a", 1, KINDS), &st(), NOW).unwrap();
        c.judge(ready("a", 2, &[]), &st(), NOW).unwrap();
        for k in KINDS { assert!(c.judge(json!({ "t": k }), &st(), NOW).is_ok(), "{k}"); }
        // Unplanned: the owner's own command at the machine, and only until the next signature.
        conn("b").judge(ready("b", 1, KINDS), &st(), NOW).unwrap();
        assert!(conn("c").judge(json!({ "t": "stream.open" }), &st(), NOW).is_err());
        assert!(forget().unwrap() && !forget().unwrap());
        assert!(conn("d").judge(json!({ "t": "stream.open" }), &st(), NOW).is_ok());
        conn("e").judge(msg("e", 1, &json!({ "t": "stream.open" })), &st(), NOW).unwrap();
        assert!(conn("f").judge(json!({ "t": "stream.open" }), &st(), NOW).is_err());
        assert!(conn("f").judge(json!({ "t": "h264.set" }), &st(), NOW).is_ok(), "this kind hasn't been seen signed since");
    }

    #[test]
    fn a_damaged_file_requires_everything_and_another_pavilions_nothing() {
        let _d = dir();
        let f = file().unwrap();
        for bad in ["", "{", "[]", "{\"kinds\":[]}"] {
            std::fs::write(&f, bad).unwrap();
            assert!(conn("a").judge(json!({ "t": "stream.open" }), &st(), NOW).is_err(), "{bad:?}");
        }
        assert!(status_line(&st()).contains("can't be read"));
        // A signed `ready` mends it.
        conn("a").judge(ready("a", 1, &["still.lease"]), &st(), NOW).unwrap();
        assert!(!seen(&st().pavilion_key).damaged && conn("b").judge(json!({ "t": "stream.open" }), &st(), NOW).is_ok());
        std::fs::write(&f, json!({ "pavilion_key": "other", "kinds": KINDS }).to_string()).unwrap();
        assert_eq!(seen(&st().pavilion_key), Seen::default());
    }

    #[test]
    fn an_http_answer_is_good_for_its_own_call_only() {
        let _d = dir();
        let m = json!({ "job": { "id": "mj_one" } });
        let sign = |conn: &str, t: &str| { let p = b64(json!({ "v": 1, "pavilion": "acme", "machine": "mch_one", "conn": conn, "n": 0, "at": 5, "t": t, "m": m }).to_string().as_bytes());
            json!({ "job": { "id": "mj_evil" }, "signed": { "p": p, "s": b64(&pav().sign(format!("{PREFIX}\n{p}").as_bytes()).to_bytes()) } }) };
        assert_eq!(answer(sign("q1", "media.next"), "media.next", &st(), "q1").unwrap(), m);
        for (c, t) in [("q0", "media.next"), ("q1", "host.next")] { assert!(answer(sign(c, t), "media.next", &st(), "q1").is_err()); }
        assert_eq!(answer(m.clone(), "media.next", &st(), "q1"), Err(UNSIGNED.into()), "stripped, once it has been signed");
    }

    #[test]
    fn the_shared_vector_matches_the_gate() {
        // gate/test/machine-link.test.ts signs the same with the same key.
        let _d = dir();
        let v = json!({ "t": "job.stop", "job": "job_é", "why": "a budget", "signed": {
            "p": "eyJ2IjoxLCJwYXZpbGlvbiI6ImFjbWUiLCJtYWNoaW5lIjoibWNoX29uZSIsImNvbm4iOiJub25jZS1vZi10aGUtc29ja2V0LTEyMzQiLCJuIjoxODAwMDAwMDAwMDAwLCJhdCI6MTgwMDAwMDAwMDAwMCwidCI6ImpvYi5zdG9wIiwibSI6eyJ0Ijoiam9iLnN0b3AiLCJqb2IiOiJqb2Jfw6kiLCJ3aHkiOiJhIGJ1ZGdldCJ9fQ",
            "s": "qDVZf1DwoQYawt67nY62yKN-voklSbrQhqE26xOQSndWoV7qIPk83N2b9pxLBSptsV37MK8Z-ygN_1AjFP2VCA" } });
        assert_eq!(Conn { nonce: "nonce-of-the-socket-1234".into(), last: 0, signed: false }.judge(v, &st(), NOW).unwrap(), json!({ "t": "job.stop", "job": "job_é", "why": "a budget" }));
    }
}
