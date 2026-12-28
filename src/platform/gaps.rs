//! What this node does on one system and not on another, in words for the person at the computer (audit of 21 Dec 2026).
//! Each of these used to be silent: a setting that was taken and did nothing, a list that was empty because nobody looked,
//! a 0 that was never measured. Said where they would look: the start of `run`, `settings`, `keep-awake`, `inventory`,
//! `devices status` and a media job's line. Local only: no message to the Gate carries them, so the console can't tell yet.
//! When a system learns to do one of these, its line goes here and nowhere else.
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System { Mac, Linux, Windows }
pub const HERE: System = if cfg!(target_os = "macos") { System::Mac } else if cfg!(windows) { System::Windows } else { System::Linux };

/// Why a keep-awake choice has no effect here; None where it is held (awake.rs `start`).
pub fn keep_awake(s: System) -> Option<&'static str> {
    (s != System::Mac).then_some("this system isn't kept awake by the node yet: the choice is saved and does nothing. Its own power settings decide when it sleeps")
}
/// What the inventory leaves out because nothing here reads it (hardware.rs, software.rs): empty then doesn't mean none.
pub fn hardware(s: System) -> &'static [&'static str] {
    match s {
        System::Windows => &[
            "USB devices, disks, cameras, printers and network links aren't looked for on Windows yet: their lists are empty even when some are connected",
            "Android emulators and phones aren't found on Windows yet: they can't be listed, started or watched from the pavilion",
        ],
        _ => &[],
    }
}
/// What happens to a device action that needs the person's yes, where nothing can ask them (devices/mod.rs `platform_ask`).
pub fn asking(s: System) -> Option<&'static str> {
    (s == System::Linux).then_some("nobody can be asked on Linux yet: every device action that needs a yes here is refused")
}
/// A media job's peak memory: a number only where it is measured (media/mod.rs `group_footprint_mib`).
pub fn peak(s: System, mib: u64) -> String { if s == System::Mac { format!("peak {mib} MiB") } else { "peak memory not measured on this system".into() } }

/// All of it as the start of `run` and `settings` show it: what, and the line. Keep-awake only for someone who chose it.
pub fn all(s: System, awake_chosen: bool) -> Vec<(&'static str, &'static str)> {
    let mut v = vec![];
    if awake_chosen { v.extend(keep_awake(s).map(|l| ("keep_awake", l))); }
    v.extend(hardware(s).iter().map(|l| ("inventory", *l)));
    v.extend(asking(s).map(|l| ("devices", l)));
    if s != System::Mac { v.push(("media", "the peak memory of media jobs isn't measured on this system")); }
    v
}
pub fn as_json(v: Vec<(&str, &str)>) -> Value { v.into_iter().map(|(what, line)| json!({ "what": what, "line": line })).collect() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_system_doesnt_do_is_said_and_nothing_is_said_of_what_it_does() {
        assert!(all(System::Mac, true).is_empty() && keep_awake(System::Mac).is_none() && asking(System::Mac).is_none(), "a Mac does all of these");
        let whats = |s, chosen| all(s, chosen).iter().map(|l| l.0).collect::<Vec<_>>();
        assert_eq!(whats(System::Linux, true), ["keep_awake", "devices", "media"]);
        assert_eq!(whats(System::Windows, true), ["keep_awake", "inventory", "inventory", "media"]);
        assert_eq!(whats(System::Linux, false), ["devices", "media"], "nobody who left keep-awake off is told about it");
        let w = hardware(System::Windows).join("\n");
        for part in ["USB", "disks", "cameras", "printers", "network links", "emulators", "phones"] { assert!(w.contains(part), "{part}"); }
        assert_eq!(as_json(all(System::Linux, false))[0]["what"], "devices");
    }

    #[test]
    fn a_memory_that_wasnt_measured_is_never_shown_as_none() {
        assert_eq!(peak(System::Mac, 512), "peak 512 MiB");
        for s in [System::Linux, System::Windows] { let p = peak(s, 0); assert!(p.contains("not measured") && !p.contains('0'), "{p}"); }
    }

    /// Every place a person would look says it. (Read as text: on a Mac, where the tests run, these places say nothing.)
    #[test]
    fn each_place_a_person_looks_says_it() {
        for (place, text, call) in [
            ("run", include_str!("../main.rs"), "in platform::gaps::all(platform::gaps::HERE,"),
            ("settings", include_str!("../monitor.rs"), "\"not_on_this_system\": crate::platform::gaps::as_json("),
            ("inventory", include_str!("../inventory.rs"), "in crate::platform::gaps::hardware(crate::platform::gaps::HERE)"),
            ("devices status", include_str!("../devices/mod.rs"), "if let Some(l) = asking_line(crate::platform::gaps::HERE)"),
            ("devices status --json", include_str!("../devices/mod.rs"), "\"asking\": crate::platform::gaps::asking("),
        ] { assert!(text.contains(call), "{place} no longer says what isn't here"); }
        let media = include_str!("../media/mod.rs");
        assert_eq!(media.matches("crate::platform::gaps::peak(crate::platform::gaps::HERE,").count(), 2, "a media job's line, and a model's test");
        assert!(!media.contains("peak {} MiB") && !media.contains("peak {peak} MiB"));
    }

    /// The lines stay true: where the code for a system is written, its line must go, and the other way round.
    #[test]
    fn the_lines_follow_the_code() {
        let part = |t: &str, from: &str, to: &str| -> String { let a = t.split_once(from).unwrap_or_else(|| panic!("no {from}")).1; a.split_once(to).unwrap_or_else(|| panic!("no {to}")).0.to_string() };
        assert!(include_str!("awake.rs").contains("#[cfg(not(target_os = \"macos\"))]\nfn start() -> Option<std::process::Child> { None }"), "keep-awake outside a Mac: change keep_awake()");
        assert!(include_str!("../media/mod.rs").contains("#[cfg(not(target_os = \"macos\"))]\npub fn group_footprint_mib(_pgid: i32) -> u64 { 0 }"), "peak memory outside a Mac: change peak()");
        assert!(include_str!("../devices/mod.rs").contains("#[cfg(not(any(target_os = \"macos\", windows)))]\npub(crate) async fn platform_ask(_a: &Ask) -> Result<Decision, String> { Err("), "asking on Linux: change asking()");
        let hw = part(include_str!("../hardware.rs"), "/// An AVD's", "#[cfg(test)]");
        assert!(!hw.contains("windows"), "hardware.rs reads something on Windows: change hardware()");
    }
}
