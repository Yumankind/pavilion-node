//! A sandbox's screen, as stills (docs/MACHINES.md §8, *Stills for glimpses*; the first frame, 25 Nov 2026).
//!
//! **Where the pixels come from.** A sandbox whose image has `Xvfb` gets one virtual display, `:99`, started by the
//! node with `-fbdir`. Xvfb then keeps its screen in a file inside the sandbox, `/tmp/.pavilion-screen/Xvfb_screen0`,
//! in the XWD format. So nothing new runs in the sandbox to capture it: the node reads that file through the runtime's
//! `exec` (`head -c`, so its size is capped), and everything after that happens here, on the host:
//!   1. `parse_xwd`: the header is checked field by field, against our own limits. The bytes are untrusted: the agent
//!      in the sandbox can write anything into that file, so a bad file gives an error, never a panic;
//!   2. `fit`: shrunk to the lease's `max_w` × `max_h`, averaging the pixels each one covers (text stays readable);
//!   3. `jpeg`: our own baseline JPEG encoder (4:4:4, the standard tables of ITU T.81 Annex K), with the quality
//!      lowered until the picture fits the Gate's 160 kB.
//!
//! **Which sandbox.** A lease names an agent and the turn it is on. The host roles (roles.rs) note the turns they run
//! here and in which sandbox (`note_turn`); a lease for a turn this node didn't run gets `still.none`. The host's own
//! screen is never read here: that is devices/, owners only.
//!
//! **How often.** One frame per lease message, at most one per `every_ms` (never under 2 s) per sandbox, and one
//! capture at a time per sandbox. The Gate renews a lease every 2 s while a glimpse is open, so a closed glimpse stops the
//! captures with no message needed.
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The display every sandbox with Xvfb gets, and where Xvfb keeps its screen.
pub const DISPLAY: &str = ":99";
pub const FB_DIR: &str = "/tmp/.pavilion-screen";
pub const FB_FILE: &str = "/tmp/.pavilion-screen/Xvfb_screen0";
/// The display's size. A still is shrunk from it; MACHINES §8's live track would send it whole.
pub const SIZE: (u32, u32) = (1280, 800);
/// The Gate's limits (gate/src/stills.ts): 160 kB, 1280 px a side.
pub const MAX_BYTES: usize = 160_000;
pub const MAX_SIDE: u32 = 1280;
/// The largest screen file read: 4096 × 4096 at 4 bytes, plus a header. Anything bigger is refused unread.
const MAX_FILE: usize = 4096 * 4096 * 4 + 64 * 1024;
/// A sealed still's largest size, the one the Gate asks of the others.
const STILL: (u32, u32) = (640, 400);
const MIN_EVERY: Duration = Duration::from_millis(2000);


/* ---------------------------------------------------------------- the display in a sandbox */

/// The script that starts the display in a sandbox, if its image has Xvfb (exit 3 when it hasn't). Xvfb listens on
/// its Unix socket only, inside the sandbox; `-fbdir` makes it keep the screen in `FB_FILE`.
pub fn start_script() -> String {
    format!(r#"command -v Xvfb >/dev/null 2>&1 || exit 3
[ -S /tmp/.X11-unix/X{n} ] && exit 0
mkdir -p {FB_DIR} && chmod 700 {FB_DIR}
setsid Xvfb {DISPLAY} -screen 0 {w}x{h}x24 -fbdir {FB_DIR} -nolisten tcp </dev/null >/dev/null 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S /tmp/.X11-unix/X{n} ] && exit 0; sleep 0.3; done
exit 4"#, n = &DISPLAY[1..], w = SIZE.0, h = SIZE.1)
}

/* ---------------------------------------------------------------- which sandbox runs which turn */

#[derive(Default)]
struct Boxes {
    /// Role → its sandbox, whether it has a display, and the last turns run in it (newest last).
    roles: HashMap<String, (String, bool, VecDeque<String>)>,
    /// Sandbox → when its last frame was sent (per sandbox, so leases naming several of its turns can't go faster).
    sent: HashMap<String, Instant>,
    /// Sandboxes being captured right now.
    busy: Vec<String>,
    /// Sandbox → its last still of the usual size, whoever it was taken for: when, its time for the viewer, the JPEG.
    last: HashMap<String, (Instant, u64, Vec<u8>)>,
    /// Sandbox → the last still that went out in answer to a lease: when, and its time.
    plain: HashMap<String, (Instant, u64)>,
}

/// What somebody who asks for a still gets: a new picture, the one just taken for somebody else, or nothing yet.
#[derive(Debug, PartialEq)]
enum Turn { Take, Have(u64, Vec<u8>), Wait }

impl Boxes {
    /// At most one new picture of a sandbox every 2 s, whoever asks.
    fn take(&mut self, name: &str, every: Duration) -> bool {
        if self.busy.iter().any(|x| x == name) || self.sent.get(name).is_some_and(|t| t.elapsed() < every) { return false; }
        self.busy.push(name.to_string());
        self.sent.retain(|_, t| t.elapsed() < Duration::from_secs(600));
        self.sent.insert(name.to_string(), Instant::now());
        true
    }
    fn fresh(&self, name: &str) -> Option<(u64, Vec<u8>)> { self.last.get(name).filter(|(t, _, _)| t.elapsed() < MIN_EVERY * 2).map(|(_, at, j)| (*at, j.clone())) }
    /// A lease's turn. One that finds the slot taken by a sealed still gets that picture, once: otherwise a console
    /// asking for sealed stills would leave a phone beside it with none. `usual`: it takes the usual size.
    fn lease_turn(&mut self, name: &str, every: Duration, usual: bool) -> Turn {
        if self.plain.get(name).is_some_and(|(t, _)| t.elapsed() < every) { return Turn::Wait; }
        if self.take(name, every) { return Turn::Take; }
        if !usual || self.busy.iter().any(|x| x == name) { return Turn::Wait; }
        match self.fresh(name) {
            Some((at, j)) if self.plain.get(name).map_or(true, |(_, seen)| *seen != at) => { self.gave(name, at); Turn::Have(at, j) }
            _ => Turn::Wait,
        }
    }
    fn sealed_turn(&mut self, name: &str) -> Turn {
        if self.take(name, MIN_EVERY) { return Turn::Take; }
        if self.busy.iter().any(|x| x == name) { return Turn::Wait; }
        self.fresh(name).map_or(Turn::Wait, |(at, j)| Turn::Have(at, j))
    }
    fn gave(&mut self, name: &str, at: u64) {
        self.plain.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(600));
        self.plain.insert(name.to_string(), (Instant::now(), at));
    }
    fn keep(&mut self, name: &str, at: u64, jpg: &[u8]) {
        self.last.retain(|_, (t, _, _)| t.elapsed() < Duration::from_secs(20));
        self.last.insert(name.to_string(), (Instant::now(), at, jpg.to_vec()));
    }
}
static BOXES: Mutex<Option<Boxes>> = Mutex::new(None);
fn with<T>(f: impl FnOnce(&mut Boxes) -> T) -> T { f(BOXES.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(Default::default)) }

/// A role's sandbox started (or started again): `display` says whether it has one.
pub fn note_box(role: &str, name: &str, display: bool) { with(|b| { b.roles.insert(role.to_string(), (name.to_string(), display, VecDeque::new())); }); }
/// A role's sandbox went away.
pub fn forget_box(role: &str) { with(|b| { b.roles.remove(role); }); }
/// A role takes a turn (or a piece of work) in its sandbox. The last 8 are kept, so a glimpse opened just after a turn
/// ended still finds the sandbox.
pub fn note_turn(role: &str, turn: &str) {
    if turn.is_empty() || turn.len() > 80 { return; }
    with(|b| if let Some((_, _, t)) = b.roles.get_mut(role) {
        t.retain(|x| x != turn);
        t.push_back(turn.to_string());
        while t.len() > 8 { t.pop_front(); }
    });
}
/// The sandbox that ran this turn, and whether it has a display.
pub fn box_for(turn: &str) -> Option<(String, bool)> { with(|b| b.roles.values().find(|(_, _, t)| t.iter().any(|x| x == turn)).map(|(n, d, _)| (n.clone(), *d))) }

/* ---------------------------------------------------------------- the answer to a lease */

/// What a lease asks, checked: (lease, agent, turn, max_w, max_h, every).
fn read_lease(v: &Value) -> Option<(String, String, Option<String>, u32, u32, Duration)> {
    let lease = v["lease"].as_str().filter(|s| (1..=40).contains(&s.len()))?;
    let agent = v["agent"].as_str().filter(|s| (1..=80).contains(&s.len()))?;
    let turn = v["turn"].as_str().filter(|s| (1..=80).contains(&s.len())).map(String::from);
    let side = |k: &str, d: u32| v[k].as_u64().map_or(d, |x| x.clamp(16, MAX_SIDE as u64) as u32);
    let every = Duration::from_millis(v["every_ms"].as_u64().unwrap_or(2000)).max(MIN_EVERY);
    Some((lease.into(), agent.into(), turn, side("max_w", 640), side("max_h", 400), every))
}

fn none(lease: &str, agent: &str, why: &str) -> Value { json!({ "t": "still.none", "lease": lease, "agent": agent, "why": why }) }

/// The answer to `still.lease`: one `still.frame`, a `still.none` with why, or nothing (asked again sooner than every
/// `every_ms`, or a capture of that sandbox is already running). None for a lease that isn't one.
pub async fn answer(v: &Value) -> Option<Value> {
    let (lease, agent, turn, mw, mh, every) = read_lease(v)?;
    if !v["formats"].as_array().map_or(true, |f| f.iter().any(|x| x == "image/jpeg")) { return Some(none(&lease, &agent, "this node sends JPEG stills, which the lease doesn't take")); }
    if crate::viewer::signed_only() { return Some(none(&lease, &agent, crate::viewer::NOT_SEALED)); }
    let Some(turn) = turn else { return Some(none(&lease, &agent, "the request names no turn, so this machine can't tell which sandbox to show")) };
    let Some((name, display)) = box_for(&turn) else { return Some(none(&lease, &agent, "that turn didn't run in a sandbox on this machine")) };
    if !display { return Some(none(&lease, &agent, "this sandbox's image has no display (Xvfb): only the agent's terminal text exists")); }
    let frame = |at: u64, jpg: &[u8]| {
        let (w, h) = jpeg_size(jpg).unwrap_or((0, 0));
        json!({ "t": "still.frame", "lease": lease, "agent": agent, "at": at, "mime": "image/jpeg", "w": w, "h": h, "b64": STANDARD.encode(jpg) })
    };
    match with(|b| b.lease_turn(&name, every, mw >= STILL.0 && mh >= STILL.1)) {
        Turn::Wait => return None,
        Turn::Have(at, jpg) => return Some(frame(at, &jpg)),
        Turn::Take => {}
    }
    let r = capture(&name, mw, mh).await;
    let at = now_ms();
    with(|b| {
        b.busy.retain(|x| x != &name);
        if let Ok(j) = &r { b.gave(&name, at); if (mw, mh) == STILL { b.keep(&name, at, j); } }
    });
    Some(match r {
        Ok(jpg) => frame(at, &jpg),
        Err(e) => none(&lease, &agent, &format!("the sandbox's screen couldn't be read: {}", e.to_string().chars().take(140).collect::<String>())),
    })
}

/// The still for a viewer it is sealed to (one_shot.rs): the same small picture for everyone who asks, and on the same
/// clock as `answer`'s, so asking both ways, or many times, never gives more than one new picture every 2 s.
pub async fn shared_still(turn: &str) -> std::result::Result<(u64, Vec<u8>), String> {
    let Some((name, display)) = box_for(turn) else { return Err("that turn didn't run in a sandbox on this machine".into()) };
    if !display { return Err("this sandbox's image has no display (Xvfb): only the agent's terminal text exists".into()); }
    for _ in 0..25 {
        match with(|b| b.sealed_turn(&name)) {
            Turn::Have(at, j) => return Ok((at, j)),
            Turn::Wait => tokio::time::sleep(Duration::from_millis(200)).await,
            Turn::Take => {
                let r = capture(&name, STILL.0, STILL.1).await;
                let at = now_ms();
                with(|b| { b.busy.retain(|x| x != &name); if let Ok(j) = &r { b.keep(&name, at, j); } });
                return r.map(|j| (at, j)).map_err(|e| format!("the sandbox's screen couldn't be read: {}", e.to_string().chars().take(140).collect::<String>()));
            }
        }
    }
    Err("its picture is being taken for somebody else; try again".into())
}

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64) }

/// Reads a sandbox's screen and makes the still: XWD → fit → JPEG under `MAX_BYTES`.
pub async fn capture(name: &str, max_w: u32, max_h: u32) -> Result<Vec<u8>> {
    let bytes = crate::sandbox::read_bytes(name, FB_FILE, MAX_FILE).await?;
    tokio::task::spawn_blocking(move || still(&bytes, max_w, max_h)).await.map_err(|e| anyhow!("{e}"))?
}

/// The still from a screen file's bytes (pure: everything `capture` does after the read).
pub fn still(xwd: &[u8], max_w: u32, max_h: u32) -> Result<Vec<u8>> {
    let p = fit(&parse_xwd(xwd).map_err(|e| anyhow!(e))?, max_w, max_h);
    for q in [80, 65, 50, 35, 20] {
        let j = jpeg(&p, q);
        if j.len() <= MAX_BYTES { return Ok(j); }
    }
    bail!("even at the lowest quality the picture is over {} kB", MAX_BYTES / 1000)
}

/* The pictures themselves (XWD, shrinking, tiles, our JPEG encoder) are in `screen-core`, shared with the guest program. */
pub use pavilion_screen_core::{fit, jpeg, jpeg_size, parse_xwd, xwd_len, Picture};

#[cfg(test)]
mod tests {
    use super::*;

    /// An XWD file as Xvfb writes one: big-endian header, LSB-first 32-bit pixels (B, G, R, X in memory).
    fn xwd(w: u32, h: u32, px: impl Fn(u32, u32) -> (u8, u8, u8)) -> Vec<u8> {
        let name = b"Xvfb main window\0";
        let header = 100 + name.len() as u32;
        let f = [header, 7, 2, 24, w, h, 0, 0, 32, 0, 32, 32, w * 4, 4, 0xff0000, 0xff00, 0xff, 8, 256, 0, w, h, 0, 0, 0];
        let mut b: Vec<u8> = f.iter().flat_map(|x| x.to_be_bytes()).collect();
        b.extend_from_slice(name);
        for y in 0..h { for x in 0..w { let (r, g, bl) = px(x, y); b.extend_from_slice(&[bl, g, r, 0]); } }
        b
    }

    #[test]
    fn a_full_screen_becomes_a_still_under_the_limit() {
        let file = xwd(1280, 800, |x, y| (((x ^ y) & 0xff) as u8, (x / 5) as u8, (y / 4) as u8));
        let j = still(&file, 640, 400).unwrap();
        assert!(j.len() <= MAX_BYTES, "{} bytes", j.len());
        assert_eq!(jpeg_size(&j), Some((640, 400)));
    }

    #[tokio::test]
    async fn a_lease_finds_its_sandbox_by_turn() {
        let lease = |turn: &str| json!({ "t": "still.lease", "lease": "lse_0123456789abcdef", "agent": "steward", "turn": turn, "ttl_ms": 6000, "every_ms": 2000, "max_w": 640, "max_h": 400, "formats": ["image/jpeg", "image/png"] });
        assert!(answer(&json!({ "t": "still.lease", "agent": "steward" })).await.is_none(), "not a lease");
        let a = answer(&json!({ "lease": "lse_1", "agent": "steward" })).await.unwrap();
        assert!(a["why"].as_str().unwrap().contains("names no turn"));
        let a = answer(&lease("turn_unknown0001")).await.unwrap();
        assert_eq!(a["t"], "still.none");
        assert!(a["why"].as_str().unwrap().contains("didn't run in a sandbox"));
        note_box("steward-test", "pav-role-steward-test", false);
        note_turn("steward-test", "turn_aaaaaaaaaaaa");
        let a = answer(&lease("turn_aaaaaaaaaaaa")).await.unwrap();
        assert!(a["why"].as_str().unwrap().contains("no display"), "{a}");
        assert_eq!(a["lease"], "lse_0123456789abcdef");
        assert_eq!(a["agent"], "steward");
        let png_only = json!({ "lease": "lse_2", "agent": "steward", "turn": "turn_aaaaaaaaaaaa", "formats": ["image/png"] });
        assert!(answer(&png_only).await.unwrap()["why"].as_str().unwrap().contains("JPEG"));
        for i in 0..12 { note_turn("steward-test", &format!("turn_{i:012}")); }
        assert!(answer(&lease("turn_aaaaaaaaaaaa")).await.unwrap()["why"].as_str().unwrap().contains("didn't run"), "only the last 8 turns are kept");
        forget_box("steward-test");
        assert!(answer(&lease("turn_000000000011")).await.unwrap()["why"].as_str().unwrap().contains("didn't run"));
    }

    #[test]
    fn a_console_and_a_phone_share_one_picture_every_two_seconds() {
        let mut b = Boxes::default();
        assert_eq!(b.sealed_turn("x"), Turn::Take);
        assert_eq!(b.lease_turn("x", MIN_EVERY, true), Turn::Wait, "being taken");
        b.busy.clear();
        b.keep("x", 7, b"jpg");
        assert_eq!(b.lease_turn("x", MIN_EVERY, false), Turn::Wait, "a lease for a smaller picture doesn't get the usual one");
        assert_eq!(b.lease_turn("x", MIN_EVERY, true), Turn::Have(7, b"jpg".to_vec()), "the phone isn't starved");
        assert_eq!(b.lease_turn("x", MIN_EVERY, true), Turn::Wait, "the same picture goes out once");
        assert_eq!(b.sealed_turn("x"), Turn::Have(7, b"jpg".to_vec()), "a second console: the same picture, no new one");
        // And the other way: taken for the phone, shared with the console.
        assert_eq!(b.lease_turn("y", MIN_EVERY, true), Turn::Take);
        b.busy.clear();
        b.gave("y", 9);
        b.keep("y", 9, b"two");
        assert_eq!(b.sealed_turn("y"), Turn::Have(9, b"two".to_vec()));
    }

    #[test]
    fn the_display_script_listens_inside_the_sandbox_only() {
        let s = start_script();
        assert!(s.contains("-nolisten tcp"));
        assert!(s.contains("-fbdir /tmp/.pavilion-screen"));
        assert!(s.contains("Xvfb :99 -screen 0 1280x800x24"));
    }
}

#[cfg(test)]
mod look {
    /// Writes test pictures for a person (or `sips`) to check: PAVILION_STILL_OUT=<folder> cargo test screen::look -- --ignored
    #[test]
    #[ignore]
    fn writes_pictures_to_look_at() {
        let dir = std::env::var("PAVILION_STILL_OUT").expect("PAVILION_STILL_OUT");
        let p = super::Picture { w: 200, h: 120, rgb: (0..200 * 120).flat_map(|i| { let (x, y) = (i % 200, i / 200); [(x * 255 / 199) as u8, (y * 255 / 119) as u8, if (x / 20 + y / 20) % 2 == 0 { 40 } else { 220 }] }).collect() };
        std::fs::write(format!("{dir}/gradient.jpg"), super::jpeg(&p, 90)).unwrap();
        std::fs::write(format!("{dir}/gradient.rgb"), &p.rgb).unwrap();
    }
}

#[cfg(test)]
mod real {
    /// The first frame from a real sandbox on this machine: starts one from `pavilion-screen-test:1`
    /// (node/images/screen-test), starts its display the way roles.rs does, opens two X apps, reads the screen and
    /// writes the still to `PAVILION_STILL_OUT`/sandbox.jpg; then removes the sandbox.
    ///   container build -t pavilion-screen-test:1 node/images/screen-test
    ///   PAVILION_STILL_OUT=<folder> cargo test screen::real -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn a_frame_from_a_real_sandbox() {
        let dir = std::env::var("PAVILION_STILL_OUT").expect("PAVILION_STILL_OUT");
        let name = "pav-screen-real";
        crate::sandbox::remove_named(name).await;
        crate::sandbox::start_long(name, "pavilion.job=screen-real", "pavilion-screen-test:1", 512, 1).await.expect("start the sandbox");
        let (code, out, note) = crate::sandbox::exec_in(name, &[], &super::start_script(), 20).await;
        assert_eq!(code, 0, "the display didn't start: {out} {note}");
        let apps = "export DISPLAY=:99; setsid xterm -geometry 100x30+40+40 -fa DejaVuSansMono -fs 12 -e sh -c 'echo first frame from a pavilion sandbox; uname -a; top' </dev/null >/dev/null 2>&1 & setsid xclock -geometry 300x300+900+60 </dev/null >/dev/null 2>&1 & sleep 2";
        let (code, out, note) = crate::sandbox::exec_in(name, &[], apps, 20).await;
        assert_eq!(code, 0, "{out} {note}");
        let t = std::time::Instant::now();
        let r = super::capture(name, 640, 400).await;
        let took = t.elapsed();
        crate::sandbox::remove_named(name).await;
        let jpg = r.expect("capture");
        println!("still: {} bytes, {:?}, in {took:?}", jpg.len(), super::jpeg_size(&jpg));
        assert!(jpg.len() <= super::MAX_BYTES);
        std::fs::write(format!("{dir}/sandbox.jpg"), &jpg).unwrap();
    }
}
