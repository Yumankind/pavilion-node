//! What Pavilion Accounts shows, built from pavilion-node's JSON (docs/ACCOUNTS-APP.md): the node's own list of this
//! computer's accounts (`accounts --json`) and, when the person is signed in here, their order and their accounts on every
//! machine (`accounts order`). Words, meters and the order are made here once, so the Linux and Windows windows only draw
//! them; the macOS app (SwiftUI) follows the same rules (node/macos/accounts/AccountsModel.swift), and both are tested
//! against the same fixtures (desktop/testdata).
use serde_json::{json, Value};

/// How a state or a meter reads: the colour family each platform draws it in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone { Ok, Busy, Warn, Bad, Off }

#[derive(Clone, Debug, PartialEq)]
pub struct Meter {
    /// "5 h", "week", or a Gemini model's name.
    pub name: String,
    /// 0–100, or None when its window started again since it was read (nothing to show until the next answer).
    pub pct: Option<f64>,
    pub tone: Tone,
    /// "resets in 2 h 10 min", "started again at 14:00".
    pub resets: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub harness: String,
    pub label: String,
    /// "Claude", "Codex", "Gemini".
    pub provider: String,
    /// "Anthropic", "OpenAI", "Google".
    pub vendor: String,
    /// "plan" or "api-key".
    pub auth: String,
    /// One of this computer's own slots (it can be turned off or signed out here).
    pub here: bool,
    /// Other machines it is signed in on, by name.
    pub elsewhere: Vec<String>,
    /// ready, in-use, limited, needs-attention, signed-out, disabled.
    pub state: String,
    /// "Ready", "Limited until 14:00", …
    pub words: String,
    pub tone: Tone,
    pub meters: Vec<Meter>,
    /// "read 3 min ago · 412 880 tokens today through the pavilion", or empty.
    pub detail: String,
    /// The pavilion hasn't seen it yet (the node isn't running, or hasn't reported it).
    pub unseen: bool,
}
impl Row {
    /// "Claude · work"
    pub fn title(&self) -> String { format!("{} · {}", self.provider, self.label) }
    /// "Plan" or "API key", and where: "Plan · this computer", "API key · this computer and Mac mini".
    pub fn kind_line(&self) -> String {
        let kind = if self.auth == "api-key" { format!("{} API key", self.vendor) } else { "Plan".to_string() };
        let mut at: Vec<String> = vec![];
        if self.here { at.push("this computer".into()); }
        at.extend(self.elsewhere.iter().cloned());
        if at.is_empty() { kind } else { format!("{kind} · {}", join_and(&at)) }
    }
    pub fn key(&self) -> Key { Key::Account { harness: self.harness.clone(), label: self.label.clone() } }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Place { Account(Row), Credits }
/// A place in the order, as it is saved: an account by provider and label, or pavilion credits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key { Account { harness: String, label: String }, Credits }
impl Place { pub fn key(&self) -> Key { match self { Place::Account(r) => r.key(), Place::Credits => Key::Credits } } }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node { NotJoined, NotRunning, Running }

/* ---------------------------------------------------------------- the node's buttons */

/// What the node's button does. The macOS monitor chooses the same way (node/macos/monitor/MonitorApp.swift).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Start, Resume, Pause, Restart }
/// A command the buttons run: these argument lists of pavilion-node only, never a shell, nothing anyone types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step { ServiceStart, ServiceRestart, Pause, Resume }
impl Step {
    pub fn args(self) -> &'static [&'static str] {
        match self { Step::ServiceStart => &["service", "start"], Step::ServiceRestart => &["service", "restart"], Step::Pause => &["pause"], Step::Resume => &["resume"] }
    }
}
pub const PAUSE_BODY: &str = "Agents can't use it until you resume.";
pub const JOIN_COMMAND: &str = "pavilion-node join";
impl Action {
    pub fn label(self) -> &'static str { match self { Action::Start => "Start", Action::Resume => "Resume", Action::Pause => "Pause", Action::Restart => "Restart" } }
    pub fn busy(self) -> &'static str { match self { Action::Start => "Starting…", Action::Resume => "Resuming…", Action::Pause => "Pausing…", Action::Restart => "Restarting…" } }
    pub fn failed(self) -> &'static str { match self { Action::Start => "Couldn't start", Action::Resume => "Couldn't resume", Action::Pause => "Couldn't pause", Action::Restart => "Couldn't restart" } }
    /// Pause and Restart stop what agents are doing here: they ask first, with these words.
    pub fn question(self) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Action::Pause => Some(("Pause this computer?", PAUSE_BODY, "Pause")),
            Action::Restart => Some(("Restart the node?", "Work running on this computer stops and is reported as cut short.", "Restart")),
            _ => None,
        }
    }
    pub fn asks_first(self) -> bool { self.question().is_some() }
    /// The commands, in order. Resuming a computer whose node isn't running also starts it (resume first, so the
    /// start isn't held back by the pause).
    pub fn steps(self, running: bool) -> Vec<Step> {
        match self {
            Action::Start => vec![Step::ServiceStart],
            Action::Resume if running => vec![Step::Resume],
            Action::Resume => vec![Step::Resume, Step::ServiceStart],
            Action::Pause => vec![Step::Pause],
            Action::Restart => vec![Step::ServiceRestart],
        }
    }
}
/// The main button for the node's state, and the quiet one beside it (Restart, while it runs). Not joined: none, the
/// window shows how to join instead.
pub fn actions(node: Node, paused: bool) -> (Option<Action>, Option<Action>) {
    match node {
        Node::NotJoined => (None, None),
        _ if paused => (Some(Action::Resume), None),
        Node::NotRunning => (Some(Action::Start), None),
        Node::Running => (Some(Action::Pause), Some(Action::Restart)),
    }
}
/// The node's state in words, with its colour.
pub fn node_words(node: Node, paused: bool) -> (Tone, &'static str) {
    match node {
        Node::NotJoined => (Tone::Off, "Not joined to a pavilion. To join, run in a terminal:"),
        _ if paused => (Tone::Warn, if node == Node::Running { "Paused: agents can't use this computer" } else { "Paused, and not running" }),
        Node::NotRunning => (Tone::Warn, "Not running"),
        Node::Running => (Tone::Ok, "Running"),
    }
}
/// What the window says when a button's command failed: "Couldn't start: Permission denied (os error 13)".
pub fn failure(a: Action, said: &str) -> String {
    let why = said.strip_prefix("It didn't start: ").or_else(|| said.strip_prefix("it didn't start: ")).unwrap_or(said).trim();
    let mut c = why.chars();
    let why: String = match c.next() { Some(f) => f.to_uppercase().chain(c).collect(), None => "it didn't work".into() };
    format!("{}: {why}", a.failed())
}
/// Why a command failed, in its own words, as one line: its last `error: …` line, else the last line it said.
pub fn plain_error(said: &str) -> String {
    let lines: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let l = lines.iter().rev().find(|l| l.starts_with("error:")).or(lines.last()).copied().unwrap_or("");
    let l: String = l.strip_prefix("error:").unwrap_or(l).trim().chars().map(|c| if c.is_control() { ' ' } else { c }).take(300).collect();
    let mut c = l.chars();
    match c.next() { Some(f) => f.to_uppercase().chain(c).collect(), None => "pavilion-node said nothing".into() }
}

#[derive(Clone, Debug, PartialEq)]
pub struct View {
    pub node: Node,
    /// The owner paused this computer (`pavilion-node pause`): it takes no work until resumed.
    pub paused: bool,
    /// "Bruno's Mac · acme", or "Not joined to a pavilion yet".
    pub where_line: String,
    /// The person signed in here for the order: (name, role).
    pub person: Option<(String, String)>,
    /// In order when the person is signed in; this computer's accounts by provider otherwise.
    pub places: Vec<Place>,
    /// Whether the places are the person's order (drag to change it) or only this computer's accounts.
    pub ordered: bool,
    /// The person chose this order (false: the usual one, by provider).
    pub order_set: bool,
    /// "4 accounts · 1 out · 1 near its limit"
    pub summary: String,
    /// Which providers' plans this node can sign in, for Add a plan: claude-code, codex, gemini-cli (an API key only).
    pub plans: [bool; 3],
    pub terms: String,
    /// Pavilion credits for your own work on this computer: off unless turned on here (WORK-ROUTING §21e).
    pub credits_here: bool,
    /// Your other machines where they are on, by name (from the pavilion).
    pub credits_elsewhere: Vec<String>,
}
impl View {
    /// What the credits row says, for this computer.
    pub fn credits_words(&self) -> String {
        let others = self.credits_elsewhere.iter().filter(|n| **n != self.machine_name()).cloned().collect::<Vec<_>>();
        let also = if others.is_empty() { String::new() } else { format!(" On for {}.", join_and(&others)) };
        if self.credits_here && self.credits_in() { format!("On for this computer: when all of yours are out, the pavilion's own model accounts take over, paid from its credits.{also}") }
        else if self.credits_here && self.ordered { "On for this computer, but not in your order: turn it off and on to put it last.".into() }
        else if self.credits_here { "On for this computer. Sign in to put it in your order.".into() }
        else { format!("Off for this computer: when all of yours are out, work here waits for the first one back.{also}") }
    }
    fn machine_name(&self) -> String { self.where_line.split(" · ").next().unwrap_or("").to_string() }
    pub fn keys(&self) -> Vec<Key> { self.places.iter().map(Place::key).collect() }
    pub fn credits_in(&self) -> bool { self.places.iter().any(|p| matches!(p, Place::Credits)) }
}

pub const PROVIDERS: [&str; 3] = ["claude-code", "codex", "gemini-cli"];
pub fn provider_name(h: &str) -> &'static str { match h { "codex" => "Codex", "gemini-cli" => "Gemini", _ => "Claude" } }
pub fn vendor_name(h: &str) -> &'static str { match h { "codex" => "OpenAI", "gemini-cli" => "Google", _ => "Anthropic" } }
/// What the node's commands take for a provider: claude, codex, gemini.
pub fn provider_arg(h: &str) -> &'static str { match h { "codex" => "codex", "gemini-cli" => "gemini", _ => "claude" } }
/// What `accounts key` takes for an API key's vendor: anthropic, openai, google.
pub fn vendor_arg(h: &str) -> &'static str { match h { "codex" => "openai", "gemini-cli" => "google", _ => "anthropic" } }

/* ---------------------------------------------------------------- time */

/// Milliseconds since 1970 from ISO 8601 UTC (`2026-12-01T14:00Z`, `…:05Z`, `…:05.123Z`), or a number of ms.
pub fn time_ms(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() { return Some(n); }
    let s = v.as_str()?;
    let b = s.as_bytes();
    if b.len() < 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || !s.ends_with('Z') { return None; }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?);
    let sec = if b.len() >= 19 && b[16] == b':' { n(17..19)? } else { 0 };
    let ms = if b.len() >= 23 && b[19] == b'.' { n(20..23).unwrap_or(0) } else { 0 };
    // Days from civil (Howard Hinnant).
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400); let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1; let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = ((days * 86_400 + h * 3600 + mi * 60 + sec) * 1000 + ms) as i64;
    (t >= 0).then_some(t as u64)
}
/// "14:00": the local 24-hour clock time (`offset_s` east of UTC), with the date when it isn't today.
pub fn clock(ms: u64, now: u64, offset_s: i64) -> String {
    let local = |m: u64| (m as i64 / 1000 + offset_s).max(0) as u64;
    let (t, n) = (local(ms), local(now));
    let hm = format!("{:02}:{:02}", t % 86_400 / 3600, t % 3600 / 60);
    let day = |x: u64| x / 86_400;
    if day(t) == day(n) { hm } else if day(t) == day(n) + 1 { format!("tomorrow {hm}") } else {
        let (y, m, d) = civil(day(t) as i64);
        let _ = y;
        format!("{} {d} {hm}", ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m - 1) as usize])
    }
}
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468; let era = z.div_euclid(146_097); let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}
/// "2 h 10 min", "3 d 4 h", "45 min", "under a minute".
pub fn span(ms: u64) -> String {
    let m = ms / 60_000;
    if m < 1 { "under a minute".into() } else if m < 60 { format!("{m} min") } else if m < 48 * 60 {
        if m % 60 == 0 { format!("{} h", m / 60) } else { format!("{} h {} min", m / 60, m % 60) }
    } else if m / 60 % 24 == 0 { format!("{} d", m / 1440) } else { format!("{} d {} h", m / 1440, m / 60 % 24) }
}
fn ago(ms: u64, now: u64) -> String { if now <= ms + 60_000 { "just now".into() } else { format!("{} ago", span(now - ms)) } }
/// 412 880 (SI: a thin space between groups of three; written as a plain space here).
pub fn number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() { if i > 0 && (s.len() - i) % 3 == 0 { out.push(' '); } out.push(c); }
    out
}
fn join_and(xs: &[String]) -> String {
    match xs.len() { 0 => String::new(), 1 => xs[0].clone(), _ => format!("{} and {}", xs[..xs.len() - 1].join(", "), xs[xs.len() - 1]) }
}

/* ---------------------------------------------------------------- words */

pub fn state_tone(state: &str) -> Tone {
    match state { "ready" => Tone::Ok, "in-use" => Tone::Busy, "limited" => Tone::Warn, "disabled" => Tone::Off, _ => Tone::Bad }
}
/// A state in words, as the console says it (console/work.js).
pub fn state_words(state: &str, until: Option<u64>, auth: &str, now: u64, offset_s: i64) -> String {
    match state {
        "ready" => "Ready".into(),
        "in-use" => "In use".into(),
        "limited" => match until.filter(|u| *u > now) { Some(u) => format!("Limited until {}", clock(u, now, offset_s)), None => "Limited".into() },
        "needs-attention" => "Needs attention: limited for a day".into(),
        "signed-out" => if auth == "api-key" { "Key refused: add it again".into() } else { "Signed out: sign in again".into() },
        "disabled" => "Turned off".into(),
        other => other.to_string(),
    }
}
/// A window's name: `PT5H` → "5 h", `P7D` → "week", `P1D` → "day", else its model, else "usage".
pub fn window_name(window: &Value, model: &Value) -> String {
    match window.as_str() {
        Some("P7D") | Some("P1W") => "week".into(),
        Some("P1D") | Some("PT24H") => "day".into(),
        Some(w) if w.starts_with("PT") && w.ends_with('H') => format!("{} h", &w[2..w.len() - 1]),
        Some(w) if w.starts_with("PT") && w.ends_with('M') => format!("{} min", &w[2..w.len() - 1]),
        Some(w) if w.starts_with('P') && w.ends_with('D') => format!("{} d", &w[1..w.len() - 1]),
        _ => model.as_str().map(String::from).unwrap_or_else(|| "usage".into()),
    }
}
pub fn meter_tone(pct: f64) -> Tone { if pct >= 100.0 { Tone::Bad } else if pct >= 80.0 { Tone::Warn } else { Tone::Ok } }
/// A plan reading (`{read_at, status, windows: [{window, model, used_pct, resets_at}]}`) as meters.
pub fn meters(plan: &Value, now: u64, offset_s: i64) -> Vec<Meter> {
    plan["windows"].as_array().map(|ws| ws.iter().take(8).filter_map(|w| {
        let pct = w["used_pct"].as_f64()?.clamp(0.0, 100.0);
        let name = window_name(&w["window"], &w["model"]);
        let reset = time_ms(&w["resets_at"]);
        Some(match reset {
            Some(r) if r <= now => Meter { name, pct: None, tone: Tone::Ok, resets: format!("started again at {}", clock(r, now, offset_s)) },
            Some(r) => Meter { name, pct: Some(pct), tone: meter_tone(pct), resets: format!("resets in {}", span(r - now)) },
            None => Meter { name, pct: Some(pct), tone: meter_tone(pct), resets: String::new() },
        })
    }).collect()).unwrap_or_default()
}
fn detail(plan: &Value, used_today: u64, now: u64) -> String {
    let mut bits = vec![];
    if used_today > 0 { bits.push(format!("{} tokens today through the pavilion", number(used_today))); }
    if let Some(r) = time_ms(&plan["read_at"]) { bits.push(format!("read {}", ago(r, now))); }
    bits.join(" · ")
}

/* ---------------------------------------------------------------- the view */

/// Builds what the window shows. `local` is `accounts --json`; `order` is `accounts order` (None: not signed in, or not
/// read yet); `now` and `offset_s` (seconds east of UTC) for words.
pub fn build(local: &Value, order: Option<&Value>, now: u64, offset_s: i64) -> View {
    let node = if local["node"].is_null() { Node::NotJoined } else if local["node"]["running"] == true { Node::Running } else { Node::NotRunning };
    let this_machine = local["node"]["machine"].as_str().unwrap_or("");
    let where_line = if node == Node::NotJoined { "Not joined to a pavilion yet".into() } else {
        format!("{} · {}", local["node"]["name"].as_str().unwrap_or("this computer"), local["node"]["pavilion"].as_str().unwrap_or(""))
    };
    let person = local["person"].as_object().map(|p| (p.get("member").and_then(Value::as_str).unwrap_or("").to_string(), p.get("role").and_then(Value::as_str).unwrap_or("").to_string()));
    let empty = vec![];
    // A service key (Prson's) isn't an account work runs on: never a row in the order. The terminal lists and removes it.
    let slots: &Vec<Value> = &local["slots"].as_array().unwrap_or(&empty).iter().filter(|s| s["auth"] != "service-key").cloned().collect();
    let local_row = |s: &Value| -> Row {
        let h = s["harness"].as_str().unwrap_or("claude-code").to_string();
        let auth = s["auth"].as_str().unwrap_or("plan").to_string();
        let state = s["state"].as_str().unwrap_or("signed-out").to_string();
        Row {
            provider: provider_name(&h).into(), vendor: s["vendor"].as_str().unwrap_or(vendor_name(&h)).into(), label: s["label"].as_str().unwrap_or("").into(), here: true, elsewhere: vec![],
            words: state_words(&state, time_ms(&s["limited_until"]), &auth, now, offset_s), tone: state_tone(&state),
            meters: meters(&s["plan"], now, offset_s), detail: detail(&s["plan"], s["used_today"].as_u64().unwrap_or(0), now),
            state, auth, harness: h, unseen: false,
        }
    };
    let order_v = order.map(|o| &o["order"]).filter(|o| o["order"].is_array());
    let (places, ordered, order_set) = match (order_v, &person) {
        (Some(o), Some(_)) => {
            let gate_slots = order.and_then(|o| o["slots"].as_array()).unwrap_or(&empty);
            let mut out: Vec<Place> = vec![];
            for e in o["order"].as_array().unwrap_or(&empty) {
                if e["credits"] == true { out.push(Place::Credits); continue; }
                let (h, l) = (e["harness"].as_str().unwrap_or(""), e["label"].as_str().unwrap_or(""));
                if h.is_empty() || l.is_empty() { continue; }
                let mine = slots.iter().find(|s| s["harness"] == h && s["label"] == l);
                let theirs: Vec<&Value> = e["slots"].as_array().map(|a| a.iter().collect()).unwrap_or_default();
                let elsewhere: Vec<String> = theirs.iter().filter(|s| s["machine"].as_str() != Some(this_machine)).filter_map(|s| s["machine_name"].as_str().map(String::from)).collect();
                let mut row = match mine {
                    Some(s) => local_row(s),
                    None => {
                        // On another machine only: the pavilion's word for its state, and its reading from /work/slots.
                        let best = theirs.iter().map(|s| s["state"].as_str().unwrap_or("signed-out")).min_by_key(|st| ["ready", "in-use", "limited", "needs-attention", "signed-out", "disabled"].iter().position(|x| x == st).unwrap_or(9)).unwrap_or("signed-out").to_string();
                        let g = gate_slots.iter().find(|s| s["harness"] == h && s["label"] == l && s["mine"] != false);
                        let plan = g.map(|g| g["plan"].clone()).unwrap_or(Value::Null);
                        let auth = theirs.first().and_then(|s| s["auth"].as_str()).or(g.and_then(|g| g["auth"].as_str())).unwrap_or("plan").to_string();
                        Row { harness: h.into(), label: l.into(), provider: provider_name(h).into(), vendor: vendor_name(h).into(), here: false, elsewhere: vec![],
                            words: state_words(&best, g.and_then(|g| time_ms(&g["limited_until"])), &auth, now, offset_s), tone: state_tone(&best), meters: meters(&plan, now, offset_s),
                            detail: detail(&plan, g.and_then(|g| g["tokens_today"].as_u64()).unwrap_or(0), now), state: best, auth, unseen: false }
                    }
                };
                row.elsewhere = elsewhere;
                out.push(Place::Account(row));
            }
            // This computer's accounts the pavilion hasn't seen yet go last (before credits): they can be ordered once seen.
            let at = out.iter().position(|p| matches!(p, Place::Credits)).unwrap_or(out.len());
            let unseen: Vec<Place> = slots.iter().filter(|s| !out.iter().any(|p| matches!(p, Place::Account(r) if s["harness"] == r.harness.as_str() && s["label"] == r.label.as_str())))
                .map(|s| { let mut r = local_row(s); r.unseen = true; Place::Account(r) }).collect();
            out.splice(at..at, unseen);
            (out, true, o["set"] == true)
        }
        _ => {
            let mut rows: Vec<Row> = slots.iter().map(local_row).collect();
            rows.sort_by_key(|r| (PROVIDERS.iter().position(|p| *p == r.harness).unwrap_or(9), r.label.clone()));
            (rows.into_iter().map(Place::Account).collect(), false, false)
        }
    };
    let accounts: Vec<&Row> = places.iter().filter_map(|p| if let Place::Account(r) = p { Some(r) } else { None }).collect();
    let out_n = accounts.iter().filter(|r| ["limited", "needs-attention", "signed-out"].contains(&r.state.as_str())).count();
    let near = accounts.iter().filter(|r| r.meters.iter().any(|m| m.pct.is_some_and(|p| (80.0..100.0).contains(&p)))).count();
    let mut summary = match accounts.len() { 0 => "No accounts yet".to_string(), 1 => "1 account".into(), n => format!("{n} accounts") };
    if out_n > 0 { summary.push_str(&format!(" · {out_n} out")); }
    if near > 0 { summary.push_str(&format!(" · {near} near {}", if near == 1 { "its limit" } else { "their limits" })); }
    let plan = |k: &str| local["plans"].as_array().is_some_and(|a| a.iter().any(|p| p == k));
    let credits_elsewhere = order.and_then(|o| o["order"]["credits_on"].as_array()).map(|a| a.iter().filter_map(|n| n.as_str().map(String::from)).collect()).unwrap_or_default();
    View { node, paused: local["node"]["paused"] == true, where_line, person, places, ordered, order_set, summary, plans: [plan("claude-code"), plan("codex"), plan("gemini-cli")],
        terms: local["terms"].as_str().unwrap_or("Use your own accounts, within each plan's terms.").into(), credits_here: local["credits"] == true, credits_elsewhere }
}

/* ---------------------------------------------------------------- changing the order */

/// Moves the place at `from` to `to` (both indexes in the list before the move).
pub fn move_key(keys: &mut Vec<Key>, from: usize, to: usize) {
    if from >= keys.len() || to >= keys.len() || from == to { return; }
    let k = keys.remove(from);
    keys.insert(to, k);
}
/// Pavilion credits last in the order, or out of it.
pub fn set_credits(keys: &mut Vec<Key>, on: bool) {
    keys.retain(|k| *k != Key::Credits);
    if on { keys.push(Key::Credits); }
}
/// What `accounts order set` reads: `{"order": [...]}`, or `{"order": null}` for the usual order.
pub fn order_body(keys: Option<&[Key]>) -> String {
    match keys {
        None => json!({ "order": null }).to_string(),
        Some(k) => json!({ "order": k.iter().map(|k| match k { Key::Credits => json!({ "credits": true }), Key::Account { harness, label } => json!({ "harness": harness, "label": label }) }).collect::<Vec<_>>() }).to_string(),
    }
}

/// What a label may be (the node's rule): a short lower-case name, letters, digits, - and _.
pub fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 31 && l.as_bytes()[0].is_ascii_alphanumeric() && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name: &str) -> Value { serde_json::from_str(&std::fs::read_to_string(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap() }
    const NOW: u64 = 1_796_133_600_000; // 2026-12-01T14:00:00Z

    #[test]
    fn times_and_words() {
        assert_eq!(time_ms(&json!("2026-12-01T14:00:00Z")), Some(NOW));
        assert_eq!(time_ms(&json!("2026-12-01T14:00Z")), Some(NOW));
        assert_eq!(time_ms(&json!("2026-12-01T14:00:00.500Z")), Some(NOW + 500));
        assert_eq!(time_ms(&json!("yesterday")), None);
        assert_eq!(clock(NOW + 3_600_000, NOW, 0), "15:00");
        assert_eq!(clock(NOW + 3_600_000, NOW, 3600), "16:00");
        assert_eq!(clock(NOW + 11 * 3_600_000, NOW, 0), "tomorrow 01:00");
        assert_eq!(clock(NOW + 4 * 86_400_000, NOW, 0), "Dec 5 14:00");
        assert_eq!(span(130 * 60_000), "2 h 10 min");
        assert_eq!(span(3 * 86_400_000 + 4 * 3_600_000), "3 d 4 h");
        assert_eq!(number(412_880), "412 880");
        assert_eq!(number(999), "999");
        assert_eq!(state_words("limited", Some(NOW + 3_600_000), "plan", NOW, 0), "Limited until 15:00");
        assert_eq!(state_words("signed-out", None, "api-key", NOW, 0), "Key refused: add it again");
        assert_eq!(window_name(&json!("PT5H"), &Value::Null), "5 h");
        assert_eq!(window_name(&json!("P7D"), &Value::Null), "week");
        assert_eq!(window_name(&json!("PT90M"), &Value::Null), "90 min");
        assert_eq!(window_name(&Value::Null, &json!("gemini-2.5-pro")), "gemini-2.5-pro");
    }

    #[test]
    fn not_signed_in_shows_this_computers_accounts_by_provider() {
        let v = build(&fixture("local.json"), None, NOW, 0);
        assert_eq!(v.node, Node::Running);
        assert_eq!(v.where_line, "Bruno’s Mac mini · acme");
        assert!(!v.ordered);
        let titles: Vec<String> = v.places.iter().map(|p| match p { Place::Account(r) => r.title(), Place::Credits => "credits".into() }).collect();
        assert_eq!(titles, ["Claude · personal", "Claude · work", "Codex · team-key", "Gemini · personal"]);
        let Place::Account(work) = &v.places[1] else { panic!() };
        assert_eq!(work.words, "Limited until 16:30");
        assert_eq!(work.meters[0], Meter { name: "5 h".into(), pct: Some(100.0), tone: Tone::Bad, resets: "resets in 2 h 30 min".into() });
        assert_eq!(work.meters[1].name, "week");
        assert_eq!(work.meters[1].tone, Tone::Warn);
        let Place::Account(key) = &v.places[2] else { panic!() };
        assert_eq!(key.kind_line(), "OpenAI API key · this computer");
        assert!(key.meters.is_empty());
        assert_eq!(v.summary, "4 accounts · 1 out · 1 near its limit");
        assert_eq!(v.plans, [true, true, false]);
    }

    #[test]
    fn signed_in_shows_the_order_across_machines_and_unseen_ones_last() {
        let v = build(&fixture("local.json"), Some(&fixture("order.json")), NOW, 0);
        assert!(v.ordered && v.order_set);
        assert_eq!(v.person, Some(("Bruno".into(), "owner".into())));
        let keys = v.keys();
        assert_eq!(keys, vec![
            Key::Account { harness: "claude-code".into(), label: "work".into() },
            Key::Account { harness: "claude-code".into(), label: "laptop".into() },
            Key::Account { harness: "claude-code".into(), label: "personal".into() },
            Key::Account { harness: "codex".into(), label: "team-key".into() },
            Key::Account { harness: "gemini-cli".into(), label: "personal".into() },
            Key::Credits,
        ]);
        let Place::Account(laptop) = &v.places[1] else { panic!() };
        assert!(!laptop.here && laptop.elsewhere == ["Bruno’s laptop"]);
        assert_eq!(laptop.words, "In use");
        assert_eq!(laptop.meters.len(), 1, "its reading from /work/slots");
        assert_eq!(laptop.kind_line(), "Plan · Bruno’s laptop");
        let Place::Account(work) = &v.places[0] else { panic!() };
        assert_eq!(work.kind_line(), "Plan · this computer and Bruno’s laptop");
        let Place::Account(gem) = &v.places[4] else { panic!() };
        assert!(gem.unseen, "the pavilion hasn't seen it yet");
    }

    #[test]
    fn the_order_is_changed_and_saved_as_the_pavilion_reads_it() {
        let v = build(&fixture("local.json"), Some(&fixture("order.json")), NOW, 0);
        let mut k = v.keys();
        move_key(&mut k, 3, 0);
        set_credits(&mut k, false);
        assert_eq!(order_body(Some(&k[..2])), r#"{"order":[{"harness":"codex","label":"team-key"},{"harness":"claude-code","label":"work"}]}"#);
        set_credits(&mut k, true);
        assert_eq!(k.last(), Some(&Key::Credits));
        assert_eq!(order_body(None), r#"{"order":null}"#);
        assert!(label_ok("work-2") && !label_ok("Work") && !label_ok("-x") && !label_ok(""));
    }

    /// Credits are this computer's setting (§21e): its own words, and where else they are on.
    #[test]
    fn credits_are_this_computers_setting() {
        let mut local = fixture("local.json");
        let mut order = fixture("order.json");
        order["order"]["credits_on"] = json!(["Bruno’s Mac mini", "Bruno’s laptop"]);
        let v = build(&local, Some(&order), NOW, 0);
        assert!(!v.credits_here && v.credits_in());
        assert_eq!(v.credits_words(), "Off for this computer: when all of yours are out, work here waits for the first one back. On for Bruno’s laptop.");
        local["credits"] = json!(true);
        let v = build(&local, Some(&order), NOW, 0);
        assert!(v.credits_words().starts_with("On for this computer: when all of yours are out"));
        local["person"] = Value::Null;
        assert_eq!(build(&local, None, NOW, 0).credits_words(), "On for this computer. Sign in to put it in your order.");
    }

    #[test]
    fn the_node_button_fits_its_state() {
        let st = |node: Value| build(&json!({ "v": 1, "node": node, "person": null, "slots": [] }), None, NOW, 0);
        let not_joined = st(Value::Null);
        assert_eq!(actions(not_joined.node, not_joined.paused), (None, None), "not joined: how to join, no button");
        assert!(node_words(not_joined.node, false).1.contains("join"));
        let stopped = st(json!({ "pavilion": "acme", "name": "mini", "running": false }));
        assert_eq!((stopped.node, stopped.paused), (Node::NotRunning, false));
        assert_eq!(actions(stopped.node, stopped.paused), (Some(Action::Start), None));
        assert_eq!(Action::Start.steps(false), vec![Step::ServiceStart]);
        let running = st(json!({ "pavilion": "acme", "name": "mini", "running": true, "paused": false }));
        assert_eq!(actions(running.node, running.paused), (Some(Action::Pause), Some(Action::Restart)));
        assert!(Action::Pause.asks_first() && Action::Restart.asks_first() && !Action::Start.asks_first() && !Action::Resume.asks_first());
        assert_eq!(Action::Pause.question().map(|q| (q.0, q.1)), Some(("Pause this computer?", "Agents can't use it until you resume.")));
        assert_eq!(Action::Pause.steps(true), vec![Step::Pause]);
        assert_eq!(Action::Restart.steps(true), vec![Step::ServiceRestart]);
        let paused = st(json!({ "pavilion": "acme", "name": "mini", "running": true, "paused": true }));
        assert_eq!(actions(paused.node, paused.paused), (Some(Action::Resume), None));
        assert_eq!(Action::Resume.steps(true), vec![Step::Resume]);
        let paused_off = st(json!({ "pavilion": "acme", "name": "mini", "running": false, "paused": true }));
        assert_eq!(actions(paused_off.node, paused_off.paused), (Some(Action::Resume), None), "paused wins: Start would run a node that takes no work");
        assert_eq!(Action::Resume.steps(false), vec![Step::Resume, Step::ServiceStart], "resumed, then started");
        assert_eq!(node_words(Node::Running, true), (Tone::Warn, "Paused: agents can't use this computer"));
        // An older node says nothing about pausing: read as not paused.
        assert!(!st(json!({ "pavilion": "acme", "running": true })).paused);
    }

    #[test]
    fn the_buttons_run_only_these_argument_lists() {
        assert_eq!(Step::ServiceStart.args(), ["service", "start"]);
        assert_eq!(Step::ServiceRestart.args(), ["service", "restart"]);
        assert_eq!(Step::Pause.args(), ["pause"]);
        assert_eq!(Step::Resume.args(), ["resume"]);
    }

    #[test]
    fn a_failed_command_says_why_in_one_line() {
        assert_eq!(plain_error("error: it didn't start: Permission denied (os error 13)\n"), "It didn't start: Permission denied (os error 13)");
        assert_eq!(plain_error("Starting\nerror: This computer hasn't joined a pavilion yet\nmore\n"), "This computer hasn't joined a pavilion yet");
        assert_eq!(plain_error("couldn't run\n"), "Couldn't run");
        assert_eq!(plain_error(""), "pavilion-node said nothing");
        assert!(!plain_error("error: a\x1b]0;x\x07b").contains('\x1b'));
        assert_eq!(failure(Action::Start, &plain_error("error: it didn't start: Permission denied (os error 13)")), "Couldn't start: Permission denied (os error 13)");
        assert_eq!(failure(Action::Pause, "Couldn't run pavilion-node (not found)"), "Couldn't pause: Couldn't run pavilion-node (not found)");
    }

    #[test]
    fn not_joined_and_empty() {
        let v = build(&json!({ "v": 1, "node": null, "person": null, "slots": [], "plans": [] }), None, NOW, 0);
        assert_eq!(v.node, Node::NotJoined);
        assert_eq!(v.where_line, "Not joined to a pavilion yet");
        assert_eq!(v.summary, "No accounts yet");
    }
}
