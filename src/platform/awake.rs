//! Keeping this computer awake for the pavilion, when the person at it chose so (Pavilion Monitor's Settings, or
//! `pavilion-node keep-awake off|working|always`). Off unless they did: the machine sleeps when its owner wants
//! (sleep.rs), and the pavilion can't set this; it lives in this user's `config.json` only.
//!
//! - `working`: while sandboxes run or work is in progress here, so a job isn't cut off by idle sleep.
//! - `always`: while the node runs, so the machine stays reachable for turns and jobs.
//!
//! Either way only on mains power, and never while the node is paused: on macOS it is `caffeinate -s -w <node pid>`,
//! whose assertion counts on AC power only (on battery the Mac sleeps as usual) and ends with this process however it
//! ends. The display still sleeps; closing a laptop's lid still sleeps it unless macOS keeps it awake for an external
//! display. Other systems: the setting is kept and shown, nothing is held (their service managers decide).
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { Off, Working, Always }

impl Mode {
    pub fn word(self) -> &'static str { match self { Mode::Off => "off", Mode::Working => "working", Mode::Always => "always" } }
    pub fn parse(s: &str) -> Option<Mode> { match s { "off" => Some(Mode::Off), "working" => Some(Mode::Working), "always" => Some(Mode::Always), _ => None } }
}

/// The person's choice: anything missing or unknown is off.
pub fn mode() -> Mode { crate::state::config()["keep_awake"].as_str().and_then(Mode::parse).unwrap_or(Mode::Off) }

/// Whether to hold the computer awake now.
pub fn wanted(mode: Mode, busy: bool, paused: bool) -> bool {
    !paused && match mode { Mode::Off => false, Mode::Working => busy, Mode::Always => true }
}

static HOLD: Mutex<Option<std::process::Child>> = Mutex::new(None);

/// Called by `run` every few seconds with whether work is in progress: starts or ends the hold.
pub fn tick(busy: bool) {
    let want = wanted(mode(), busy, crate::state::paused());
    let mut h = HOLD.lock().unwrap_or_else(|p| p.into_inner());
    // A hold whose caffeinate ended (killed by someone) counts as none, and is started again if still wanted.
    if let Some(c) = h.as_mut() { if !matches!(c.try_wait(), Ok(None)) { *h = None; } }
    match (want, h.is_some()) {
        (true, false) => { *h = start(); }
        (false, true) => { if let Some(mut c) = h.take() { let _ = c.kill(); let _ = c.wait(); } }
        _ => {}
    }
}

/// Whether this process holds the computer awake now.
pub fn holding() -> bool { HOLD.lock().unwrap_or_else(|p| p.into_inner()).is_some() }

#[cfg(target_os = "macos")]
fn start() -> Option<std::process::Child> {
    // A fixed system program, fixed arguments: -s (system sleep, on AC power only), -w (until this process ends).
    std::process::Command::new("/usr/bin/caffeinate").args(["-s", "-w", &std::process::id().to_string()])
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn().map_err(|e| eprintln!("keep awake: can't start caffeinate: {e}")).ok()
}
#[cfg(not(target_os = "macos"))]
fn start() -> Option<std::process::Child> { None }

/// For the Settings page.
pub fn state(live: &Value) -> Value { json!({ "mode": mode().word(), "holding": live["awake"].as_bool().unwrap_or(false) }) }

/// `pavilion-node keep-awake [off|working|always]`.
pub fn cli(args: &[String]) -> anyhow::Result<()> {
    match args.first().map(|s| s.as_str()) {
        None => { println!("keep awake: {}", explain(mode())); Ok(()) }
        Some(w) => {
            let m = Mode::parse(w).ok_or_else(|| anyhow::anyhow!("usage: pavilion-node keep-awake off|working|always"))?;
            crate::state::set_config("keep_awake", json!(m.word()))?;
            println!("keep awake: {} (the running node picks it up within 10 s)", explain(m));
            Ok(())
        }
    }
}

pub fn explain(m: Mode) -> &'static str {
    match m {
        Mode::Off => "off: this computer sleeps as usual",
        Mode::Working => "while work runs here, on mains power",
        Mode::Always => "always while the node runs, on mains power",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeping_awake_is_the_persons_choice_and_a_pause_lets_it_sleep() {
        assert!(!wanted(Mode::Off, true, false), "off never holds, busy or not");
        assert!(wanted(Mode::Working, true, false) && !wanted(Mode::Working, false, false), "working: only while busy");
        assert!(wanted(Mode::Always, false, false), "always: busy or not");
        for m in [Mode::Off, Mode::Working, Mode::Always] { assert!(!wanted(m, true, true), "paused: never"); }
        assert_eq!(Mode::parse("always"), Some(Mode::Always));
        assert_eq!(Mode::parse("on"), None, "only the three words");
        for m in [Mode::Off, Mode::Working, Mode::Always] { assert_eq!(Mode::parse(m.word()), Some(m)); }
    }
}
