//! One screen, several people (docs/STREAMS.md §4h): who watches, whose pointer is where, who asks for control and who
//! passes it. The same rules as gate/src/shared-screen.ts, which runs a cloud computer's streams; the steps of
//! gate/test/fixtures/shared-screen-vectors.json are run against both. No key, no socket and no clock here: stream.rs
//! opens what came, tells the time (ms), and seals what `take` gives, each message to one seat with that seat's own key.
//!
//! A seat only ever moves its own pointer: the seat is the one the relay's socket has and whose key opened the message,
//! never a word inside it. Someone from an outside link is given nothing from here, and nothing of theirs is taken.
use serde_json::{json, Value};
use std::collections::BTreeMap;

const COLORS: u8 = 8;
const POINTS_PER_S: f64 = 20.0;
const POINT_EVERY_MS: u64 = 50;
const REST_MS: u64 = 3000;
const SAYS_PER_S: f64 = 2.0;
const SAYS_BURST: f64 = 5.0;
const MAX_NAME: usize = 40;
const MAY: [&str; 4] = ["watch", "comment", "control", "pass"];

/// A token bucket on the caller's clock.
struct Bucket { tokens: f64, at: Option<u64>, rate: f64, burst: f64 }
impl Bucket {
    fn new(rate: f64, burst: f64) -> Bucket { Bucket { tokens: burst, at: None, rate, burst } }
    fn take(&mut self, now: u64) -> bool {
        if let Some(at) = self.at { self.tokens = (self.tokens + now.saturating_sub(at) as f64 * self.rate / 1000.0).min(self.burst); }
        self.at = Some(now);
        if self.tokens < 1.0 { return false; }
        self.tokens -= 1.0; true
    }
}
struct Here { name: String, color: u8, may: Vec<&'static str>, proved: Option<String>, out: bool, at: Option<(f64, f64, u64)>, points: Bucket, says: Bucket }

/// A name as it goes on a pointer: no line breaks, no hidden characters, at most MAX_NAME.
pub fn clean_name(v: &str) -> String {
    // The hidden ones (visible_tables.rs) but the joiner of an accent and the picture selectors, which change how a sign looks.
    let hidden = |c: char| { let n = c as u32; c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || (n != 0x34F && !(0xFE00..=0xFE0F).contains(&n) && crate::visible_tables::SUSPECT.iter().any(|(a, b)| (*a..=*b).contains(&n))) };
    let words = v.chars().map(|c| if hidden(c) { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
    if words.chars().count() <= MAX_NAME { return words; }
    format!("{}…", words.chars().take(MAX_NAME - 1).collect::<String>().trim())
}
/// A seat's colour: its own of the eight, else the next one nobody here has.
fn color_for(seat: u8, used: &[u8]) -> u8 {
    let own = seat.saturating_sub(1) % COLORS;
    (0..COLORS).map(|i| (own + i) % COLORS).find(|c| !used.contains(c)).unwrap_or(own)
}
fn unit(v: &Value) -> Option<f64> { v.as_f64().filter(|n| (0.0..=1.0).contains(n)).map(|n| (n * 10_000.0).round() / 10_000.0) }
/// A side of a mark: nothing said is 0, anything else must be from 0 to 1.
fn side(v: &Value) -> Option<f64> { if v.is_null() { Some(0.0) } else { unit(v) } }
/// Whole numbers go as whole numbers ("1", never "1.0"), as the other side writes them.
fn num(v: f64) -> Value { if v.fract() == 0.0 { json!(v as i64) } else { json!(v) } }
fn seat_in(v: &Value) -> Option<u8> { v.as_u64().filter(|n| (1..=255).contains(n)).map(|n| n as u8) }

#[derive(Default)]
pub struct Crowd {
    here: BTreeMap<u8, Here>, asks: Vec<u8>, hand: Option<u8>, who_due: bool, pt_due: bool, pt_sent: Option<u64>,
    pt_last: BTreeMap<u8, String>, once: Vec<(u8, Value)>,
}
impl Crowd {
    /// Who a seat is, in the relay's words. `proved`: the name this computer's own key list has for the device that signed.
    pub fn who(&mut self, seat: u8, told: &Value, proved: Option<&str>) {
        let out = told["out"] == true;
        let used: Vec<u8> = self.here.values().filter(|h| !h.out).map(|h| h.color).collect();
        let was = self.here.remove(&seat);
        let proved = proved.map(clean_name).filter(|n| !n.is_empty()).or_else(|| was.as_ref().and_then(|w| w.proved.clone()));
        let said = clean_name(told["name"].as_str().unwrap_or_default());
        let name = if out { String::new() } else { proved.clone().unwrap_or(if said.is_empty() { "A member".into() } else { said }) };
        let may: Vec<&'static str> = if out { vec!["watch"] } else { MAY.into_iter().filter(|m| told["may"].as_array().is_some_and(|l| l.iter().any(|x| x == m))).collect() };
        if !was.as_ref().is_some_and(|w| w.name == name && w.may == may && w.out == out && w.proved == proved) { self.who_due = true; }
        if !may.contains(&"control") { self.asks.retain(|n| *n != seat); }
        let h = match was { Some(w) => Here { name, may, proved, out, ..w },
            None => Here { name, color: color_for(seat, &used), may, proved, out, at: None, points: Bucket::new(POINTS_PER_S, POINTS_PER_S), says: Bucket::new(SAYS_PER_S, SAYS_BURST) } };
        self.here.insert(seat, h);
    }
    pub fn left(&mut self, seat: u8) {
        let Some(h) = self.here.remove(&seat) else { return };
        self.pt_last.remove(&seat); self.asks.retain(|n| *n != seat);
        if self.hand == Some(seat) { self.hand = None; }
        self.who_due = true; if h.at.is_some() { self.pt_due = true; }
    }
    /// The hand came to a seat, or left it. Said only once it is really theirs here: after the person at the computer allowed it.
    pub fn gave(&mut self, seat: u8, on: bool) {
        if on { self.hand = Some(seat); self.asks.retain(|n| *n != seat); } else if self.hand == Some(seat) { self.hand = None; } else { return; }
        self.who_due = true;
    }
    /// A pointer's place, opened with that seat's own key.
    pub fn point(&mut self, seat: u8, p: &Value, now: u64) {
        let Some(h) = self.here.get_mut(&seat) else { return };
        if h.out || !p.is_object() || !h.points.take(now) { return; }
        if p["off"] == true { if h.at.take().is_some() { self.pt_due = true; } return; }
        if let (Some(x), Some(y)) = (unit(&p["x"]), unit(&p["y"])) { h.at = Some((x, y, now)); self.pt_due = true; }
    }
    /// What a seat says about the hand, or where it commented, opened with that seat's own key. Some((to, by)): pass the
    /// hand to `to`; the relay asks the pavilion, which decides.
    pub fn say(&mut self, seat: u8, p: &Value, now: u64) -> Option<(u8, u8)> {
        let h = self.here.get_mut(&seat)?;
        if h.out || !p.is_object() || !h.says.take(now) { return None; }
        let (control, passes, comment) = (h.may.contains(&"control"), h.may.contains(&"pass"), h.may.contains(&"comment"));
        let holds = self.hand == Some(seat);
        if p["ask"] == true { if control && !holds && !self.asks.contains(&seat) { self.asks.push(seat); self.who_due = true; } return None; }
        if p["ask"] == false { if self.asks.contains(&seat) { self.asks.retain(|n| *n != seat); self.who_due = true; } return None; }
        // Only the one who holds the hand, or an Owner, passes it: to someone who asked, or an Owner to themself.
        if !p["pass"].is_null() {
            let to = seat_in(&p["pass"])?;
            return ((holds || passes) && self.hand != Some(to) && (self.asks.contains(&to) || (to == seat && passes && control))).then_some((to, seat));
        }
        if !p["refuse"].is_null() {
            let n = seat_in(&p["refuse"])?;
            if (holds || passes) && self.asks.contains(&n) { self.asks.retain(|x| *x != n); self.who_due = true; self.once.push((n, json!({ "no": seat }))); }
            return None;
        }
        let m = &p["mark"];
        if comment && m.is_object() {
            let (x, y, w, h) = (unit(&m["x"])?, unit(&m["y"])?, side(&m["w"])?, side(&m["h"])?);
            for n in self.readers() { if n != seat { self.once.push((n, json!({ "mark": { "seat": seat, "x": num(x), "y": num(y), "w": num(w), "h": num(h) } }))); } }
        }
        None
    }
    fn readers(&self) -> Vec<u8> { self.here.iter().filter(|(_, h)| !h.out).map(|(n, _)| *n).collect() }
    fn people(&self) -> Value {
        Value::Array(self.here.iter().map(|(n, h)| {
            let mut p = json!({ "seat": n, "name": h.name, "color": h.color, "may": h.may, "hand": self.hand == Some(*n), "proved": h.proved.is_some() });
            if h.out { p["out"] = json!(true); }
            p
        }).collect())
    }
    /// What to send now, each to one seat; `seats` are the ones with a key.
    pub fn take(&mut self, now: u64, seats: impl Fn(u8) -> bool) -> Vec<(u8, Value)> {
        let mut out: Vec<(u8, Value)> = std::mem::take(&mut self.once).into_iter().filter(|(n, _)| seats(*n)).collect();
        let to: Vec<u8> = self.readers().into_iter().filter(|n| seats(*n)).collect();
        if std::mem::take(&mut self.who_due) { let who = self.people(); for n in &to { out.push((*n, json!({ "who": who, "you": n, "asks": self.asks }))); } }
        for h in self.here.values_mut() { if h.at.is_some_and(|a| now.saturating_sub(a.2) >= REST_MS) { h.at = None; self.pt_due = true; } }
        if self.pt_due && self.pt_sent.is_none_or(|t| now.saturating_sub(t) >= POINT_EVERY_MS) {
            self.pt_due = false; self.pt_sent = Some(now);
            for n in &to {
                let pt = Value::Array(self.here.iter().filter(|(m, _)| *m != n).filter_map(|(m, h)| h.at.map(|(x, y, _)| json!([m, num(x), num(y)]))).collect());
                let s = pt.to_string();
                if s != self.pt_last.get(n).map_or("[]", String::as_str) { self.pt_last.insert(*n, s); out.push((*n, json!({ "pt": pt }))); }
            }
        }
        out
    }
    /// A viewer has its key only now: it is told who is here.
    pub fn greet(&mut self) { self.who_due = true; }
    /// When `take` has something again by itself, in ms from now; None: only after a change.
    pub fn next(&self, now: u64) -> Option<u64> {
        if self.who_due || !self.once.is_empty() { return Some(0); }
        if self.pt_due { return Some(self.pt_sent.map_or(0, |t| (t + POINT_EVERY_MS).saturating_sub(now))); }
        self.here.values().filter_map(|h| h.at).map(|a| (a.2 + REST_MS).saturating_sub(now)).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The other side's steps, one by one: the same people, pointers and refusals come out (the file is in Cloud
    /// Pavilion's repository; the public copy of the node has none, and skips this).
    #[test]
    fn the_shared_steps_come_out_the_same() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../gate/test/fixtures/shared-screen-vectors.json");
        let Ok(text) = std::fs::read_to_string(&p) else { return };
        let v: Value = serde_json::from_str(&text).unwrap();
        let mut c = Crowd::default();
        for (i, s) in v["steps"].as_array().unwrap().iter().enumerate() {
            let (seat, at) = (s["seat"].as_u64().unwrap_or(0) as u8, s["at"].as_u64().unwrap());
            let mut passed = None;
            match s["do"].as_str().unwrap() {
                "who" => c.who(seat, &s["told"], None), "left" => c.left(seat), "gave" => c.gave(seat, s["on"] == true),
                "point" => c.point(seat, &s["p"], at), "say" => passed = c.say(seat, &s["p"], at), _ => {}
            }
            assert_eq!(passed, s["hand_to"].as_u64().map(|n| (n as u8, s["by"].as_u64().unwrap() as u8)), "step {i}");
            // The keys: every seat has one in the file. Order between seats doesn't matter to a viewer.
            let mut got: Vec<Value> = c.take(at, |_| true).into_iter().map(|(n, m)| json!([n, m])).collect();
            let mut want: Vec<Value> = s["out"].as_array().unwrap().clone();
            got.sort_by_key(|x| x.to_string()); want.sort_by_key(|x| x.to_string());
            assert_eq!(got, want, "step {i}: {s}");
        }
    }
    #[test]
    fn a_name_this_computer_proved_wins_over_the_relays() {
        let mut c = Crowd::default();
        c.who(1, &json!({ "name": "Mallory", "may": ["watch"] }), Some("Ana"));
        let m = c.take(0, |_| true);
        assert_eq!((m[0].1["who"][0]["name"].clone(), m[0].1["who"][0]["proved"].clone()), (json!("Ana"), json!(true)));
        c.who(1, &json!({ "name": "Mallory", "may": ["watch", "control"] }), None); // the pavilion looked again: still Ana
        assert_eq!(c.take(1, |_| true)[0].1["who"][0]["name"], "Ana");
    }
    #[test]
    fn a_name_is_one_plain_line() {
        assert_eq!(clean_name("  Rui\n\u{202e} Costa\u{200b} "), "Rui Costa");
        assert_eq!(clean_name(&"é".repeat(60)).chars().count(), 40);
    }
}
