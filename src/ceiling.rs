//! The local ceiling (docs/MACHINES.md §3): limits set by whoever installed the node, which the cloud can never raise.
//! The file is owned by root (Administrators on Windows): the node reads it, and refuses to trust it if anyone else
//! could have written it. Two sections are read here, each on its own, so a mistake in one never changes the other:
//! `devices:` (docs/DEVICES.md §3b), `jobs:` (docs/MACHINES.md §3) and `screen:` (docs/STREAMS.md step 4); `remote:`
//! (MACHINES.md §5e) and the one-line `h264: local-only` (docs/STREAMS.md step 7) and `supervised: no`
//! (docs/MACHINE-ACCESS.md §14) below them.
//!
//! ```text
//! # /Library/Application Support/pavilion-node/ceiling   (macOS; /etc/pavilion-node/ceiling on Linux,
//! #  %ProgramData%\pavilion-node\ceiling on Windows)
//! devices:
//!   capabilities: camera, mic, ble, lan     # each one is off until it's listed here
//!   agents: [agt_linkcheck, agt_doorwatch]  # which agents may ask at all (by id)
//!   quiet: 22:00-07:00                      # no requests at night (this computer's local time)
//!   unattended: look, read                  # kinds this computer may allow with nobody here (never captures or acts)
//! jobs:
//!   kinds: command, agent, media            # job kinds this computer runs; no kinds line means all four
//!   images:                                 # the only images a sandbox may run; no images line means any
//!     - pavilion-dev:1
//!     - docker.io/library/alpine@sha256:…   # pinned by digest: what the docs recommend
//! screen:
//!   watch: on                               # the pavilion's owners may watch this computer's own screen live
//!   control: off                            # and drive it (mouse and keys); needs `watch: on`
//! ```
//!
//! Devices: no file, `devices: none`, an unreadable or untrusted file, or any mistake in the section all mean no devices.
//! Jobs: no file, no `jobs:` section or no `kinds:` line means the node's default kinds: on a machine in signed mode
//! (orders.rs, every machine joined since 3 Dec 2026) `DEFAULT_KINDS` (command, agent, cli: the sandboxed ones), on a
//! machine still in the mode it had before, every kind; images default to the node's own (`NODE_IMAGES`). `jobs: none`
//! means no jobs; a `jobs:` section the node can't trust or read, or with any mistake, means no jobs at all.
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// The capability names the Gate and the phones use (docs/DEVICES-PROTOCOL.md §4b).
/// `obd`, `home`, `cast`, `print` and `industrial` switch on the first set of standards (DEVICES.md §4b); `serial` is
/// for the serial tools that come later (an OBD-II adapter on a serial port needs only `obd`).
pub const CAPABILITIES: &[&str] = &["camera", "mic", "speaker", "screen", "ble", "lan", "location", "sensors", "nfc", "usb", "midi", "home", "cast", "serial", "obd", "print", "health", "industrial"];
/// Kinds this computer may allow by itself, when the ceiling says so. Captures and acts always need the person here.
pub const UNATTENDED_KINDS: &[&str] = &["look", "read"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Devices {
    pub capabilities: BTreeSet<String>,
    pub agents: BTreeSet<String>,
    /// Minutes after local midnight: (from, to). `to` may be before `from` (over midnight).
    pub quiet: Option<(u16, u16)>,
    pub unattended: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct Ceiling {
    pub devices: Devices,
    /// Where it came from, in words for `pavilion-node devices status`.
    pub source: String,
    /// Why the file was set aside (devices are then all off).
    pub problem: Option<String>,
}

#[cfg_attr(windows, allow(unreachable_code))]
pub fn path() -> PathBuf {
    // Development and test builds only: in a release, anything that can set this process's environment (a LaunchAgent
    // the user can edit) could point the root-owned ceiling at nothing (security audit 23 Nov 2026).
    if cfg!(debug_assertions) || cfg!(test) { if let Ok(p) = std::env::var("PAVILION_CEILING") { return PathBuf::from(p); } }
    #[cfg(windows)]
    return crate::platform::windows::program_data().join("pavilion-node").join("ceiling");
    if cfg!(target_os = "macos") { PathBuf::from("/Library/Application Support/pavilion-node/ceiling") } else { PathBuf::from("/etc/pavilion-node/ceiling") }
}

/// The file's text. Windows tools may write UTF-8 with a mark in front, or UTF-16 ("Unicode" in Notepad): the mark alone
/// made the first section (`jobs: none`, say) go unread, so less was refused than its owner wrote.
pub(crate) fn read(p: &std::path::Path) -> std::io::Result<String> { std::fs::read(p).and_then(decode) }
fn decode(b: Vec<u8>) -> std::io::Result<String> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "it isn't plain text (save it as UTF-8)");
    let wide = |of: fn([u8; 2]) -> u16| String::from_utf16(&b[2..].chunks(2).map(|c| of([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>()).map_err(|_| bad());
    match b.as_slice() {
        [0xFF, 0xFE, ..] => wide(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => wide(u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).map_err(|_| bad()),
        _ => String::from_utf8(b).map_err(|_| bad()),
    }
}

/// The ceiling as it is on disk now. Never fails: anything wrong reads as `devices: none`, with the reason.
pub fn load() -> Ceiling {
    let p = path();
    let none = |problem: Option<String>| Ceiling { devices: Devices::default(), source: p.display().to_string(), problem };
    let text = match read(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ceiling { devices: Devices::default(), source: format!("no ceiling file at {} (devices: none)", p.display()), problem: None },
        Err(e) => return none(Some(format!("can't read {}: {e}", p.display()))),
    };
    if let Err(why) = trusted(&p) { return none(Some(why)); }
    match parse(&text) {
        Ok(d) => Ceiling { devices: d, source: p.display().to_string(), problem: None },
        Err(why) => none(Some(format!("{}: {why}; devices are off until it's fixed", p.display()))),
    }
}

/// Only root (or an administrator) may have written it: owned by root, not writable by group or others.
#[cfg(unix)]
pub(crate) fn trusted(p: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if cfg!(test) { return Ok(()); }
    let m = std::fs::metadata(p).map_err(|e| e.to_string())?;
    if m.uid() != 0 { return Err(format!("{} isn't owned by root, so the node can't trust it (sudo chown root:wheel it)", p.display())); }
    if m.mode() & 0o022 != 0 { return Err(format!("{} can be changed by others than root (sudo chmod 644 it)", p.display())); }
    // Its folder too: whoever can write the folder can swap the file.
    if let Some(d) = p.parent() {
        let dm = std::fs::metadata(d).map_err(|e| e.to_string())?;
        if dm.uid() != 0 || dm.mode() & 0o022 != 0 { return Err(format!("{} must be owned by root and writable only by root", d.display())); }
    }
    Ok(())
}
#[cfg(windows)]
pub(crate) fn trusted(p: &std::path::Path) -> Result<(), String> {
    if cfg!(test) { return Ok(()); }
    crate::platform::windows::admin_owned(p)
}

fn list(v: &str) -> Vec<String> {
    v.trim().trim_start_matches('[').trim_end_matches(']').split(',').map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string()).filter(|s| !s.is_empty()).collect()
}

fn hhmm(s: &str) -> Result<u16, String> {
    let (h, m) = s.trim().split_once(':').ok_or_else(|| format!("{s:?} isn't a time like 22:00"))?;
    let (h, m): (u16, u16) = (h.parse().map_err(|_| format!("{s:?} isn't a time"))?, m.parse().map_err(|_| format!("{s:?} isn't a time"))?);
    if h > 23 || m > 59 || s.trim().len() != 5 { return Err(format!("{s:?} isn't a time like 07:30")); }
    Ok(h * 60 + m)
}

/// Reads the `devices:` section. Strict: an unknown key or name is an error, so a typo can't switch something on.
pub fn parse(text: &str) -> Result<Devices, String> {
    let mut d = Devices::default();
    let mut in_devices = false;
    let mut seen_devices = false;
    let mut current: Option<String> = None; // a key whose list continues on "- item" lines
    let set = |d: &mut Devices, key: &str, items: Vec<String>| -> Result<(), String> {
        match key {
            "capabilities" => for c in items {
                if !CAPABILITIES.contains(&c.as_str()) { return Err(format!("{c:?} isn't a capability (one of {})", CAPABILITIES.join(", "))); }
                d.capabilities.insert(c);
            },
            "agents" => for a in items {
                if a.len() > 64 || !a.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { return Err(format!("{a:?} isn't an agent id")); }
                d.agents.insert(a);
            },
            "unattended" => for k in items {
                if !UNATTENDED_KINDS.contains(&k.as_str()) { return Err(format!("unattended can only list look and read, not {k:?}: captures and acts always ask the person here")); }
                d.unattended.insert(k);
            },
            "quiet" => {
                let v = items.join(",");
                if v == "none" || v == "off" { d.quiet = None; return Ok(()); }
                let (a, b) = v.split_once('-').ok_or_else(|| format!("quiet: {v:?} should look like 22:00-07:00"))?;
                d.quiet = Some((hhmm(a)?, hhmm(b)?));
            }
            k => return Err(format!("{k:?} isn't a devices setting (capabilities, agents, quiet, unattended)")),
        }
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("");
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        if line.trim().is_empty() { continue; }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented {
            current = None;
            let (k, v) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line.trim(), ""));
            in_devices = k == "devices";
            if in_devices {
                if seen_devices { return Err("devices: appears twice".into()); }
                seen_devices = true;
                if v == "none" { in_devices = false; }
                else if !v.is_empty() { return Err(format!("devices: {v:?}: write `devices: none` or a section below it")); }
            }
            continue;
        }
        if !in_devices { continue; }
        let t = line.trim();
        if let Some(item) = t.strip_prefix("- ").or_else(|| (t == "-").then_some("")) {
            let key = current.clone().ok_or_else(|| format!("{t:?} isn't under a setting"))?;
            set(&mut d, &key, list(item))?;
            continue;
        }
        let (k, v) = t.split_once(':').ok_or_else(|| format!("{t:?} should be `setting: value`"))?;
        let (k, v) = (k.trim(), v.trim());
        if k == "quiet" { set(&mut d, k, vec![v.to_string()])?; current = None; continue; }
        if v.is_empty() { set(&mut d, k, vec![])?; current = Some(k.to_string()); } else { set(&mut d, k, list(v))?; current = None; }
    }
    Ok(d)
}

/// The ceiling capability a tool needs (DEVICES-PROTOCOL.md §5).
pub fn capability_of(tool: &str) -> Option<&'static str> {
    Some(match tool {
        "camera_snapshot" | "camera_clip" | "live_video_start" => "camera",
        "record_audio" => "mic",
        "play_audio" => "speaker",
        "screen_capture" => "screen",
        "ble_scan" | "ble_read" | "ble_write" | "ble_subscribe" => "ble",
        "lan_discover" | "lan_request" => "lan",
        "location" => "location",
        "sensor_read" => "sensors",
        "nfc_read" | "nfc_write" => "nfc",
        // The first set of standards. MQTT counts as home automation; IP camera snapshots are the camera.
        "obd_info" | "obd_read" | "obd_codes" | "obd_monitor" | "obd_clear_codes" => "obd",
        "home_list" | "home_state" | "home_command" | "mqtt_read" | "mqtt_publish" => "home",
        "cast_media" | "media_control" => "cast",
        "print" => "print",
        "modbus_read" | "modbus_write" => "industrial",
        _ => return None,
    })
}

impl Devices {
    pub fn is_none(&self) -> bool { self.capabilities.is_empty() }
    /// Whether `minute` (after local midnight) falls in quiet hours.
    pub fn quiet_at(&self, minute: u16) -> bool {
        match self.quiet { None => false, Some((a, b)) if a <= b => minute >= a && minute < b, Some((a, b)) => minute >= a || minute < b }
    }
    /// Whether this action fits the ceiling, and why not.
    pub fn allows(&self, tool: &str, agent: &str, local_minute: u16) -> Result<(), String> {
        if self.is_none() { return Err("this computer's ceiling allows no devices (devices: none)".into()); }
        let cap = capability_of(tool).ok_or_else(|| format!("{tool} isn't a device tool this computer knows"))?;
        if !self.capabilities.contains(cap) { return Err(format!("{cap} is switched off in this computer's ceiling")); }
        if !self.agents.contains(agent) { return Err(format!("the agent {agent} isn't one this computer's ceiling lets ask")); }
        if self.quiet_at(local_minute) { return Err("it's quiet hours on this computer".into()); }
        Ok(())
    }
    /// What `PUT …/node/devices/ceiling` sends (DEVICES-PROTOCOL.md §4b).
    pub fn mirror(&self) -> Value {
        let hm = |m: u16| format!("{:02}:{:02}", m / 60, m % 60);
        json!({ "capabilities": self.capabilities, "agents": self.agents,
            "quiet": self.quiet.map(|(a, b)| json!({ "from": hm(a), "to": hm(b), "tz": local_tz() })), "dedicated": false })
    }
}

/* ---------- jobs: which kinds of job this computer runs, and in which images ---------- */

/// The job kinds the node knows: commands, agent jobs (agent.rs), CLI connector jobs (cli.rs), media jobs (media/).
/// `host`: the long-lived sandboxes of a role this machine hosts (the Steward, an orchestrator; roles.rs).
/// `remote`: work a member's own agent sent (remote.rs, MACHINES.md §5e): always in a fresh VM in the node's own image.
/// `ios-build` and `ios-release`: a client's iOS app built in a macOS VM, and signed and sent to TestFlight (ios.rs).
pub const JOB_KINDS: &[&str] = &["command", "agent", "cli", "media", "host", "remote", "ios-build", "ios-release", "live"];
/// The kinds a machine in signed mode runs when its ceiling names none (security audit 3 Dec 2026, H2): the three that
/// run in a fresh sandbox with no host folders and only the broker for a network, a command only when a person signed
/// it. The rest run models or signing on the host (`media`, `ios-release`), keep long-lived sandboxes for the pavilion
/// (`host`, `live`), or take work from members' own agents (`remote`) or a client's builds (`ios-build`): each is the
/// owner's choice, written in the root-owned ceiling (`pavilion-node ceiling jobs …` prints the lines).
pub const DEFAULT_KINDS: &[&str] = &["command", "agent", "cli"];

/// The `jobs:` section. `None` means no limit from the ceiling; an empty set means nothing is allowed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Jobs {
    pub kinds: Option<BTreeSet<String>>,
    pub images: Option<BTreeSet<String>>,
    /// `kinds` is `DEFAULT_KINDS` because the ceiling names none (signed mode), not because someone wrote them.
    pub defaulted: bool,
}

/// The node's own rule for an image name, whatever the ceiling says: 3 to 200 characters, lowercase letters, digits and
/// `. / _ : @ -`, starting with a letter or digit (so it can never be read as an option by the sandbox's command line).
pub fn image_shape_ok(i: &str) -> bool {
    (3..=200).contains(&i.len()) && i.as_bytes()[0].is_ascii_alphanumeric()
        && i.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_:@-".contains(&b))
}

/// Whether an image is pinned by digest (`name@sha256:<64 hex>`), so it always means the same bytes.
pub fn pinned(i: &str) -> bool {
    i.split_once("@sha256:").map_or(false, |(name, h)| !name.is_empty() && h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Reads the `jobs:` section: `None` when the file has none. Strict like `devices:`: an unknown setting, kind or image
/// name is an error, so a typo can't let more through. `kinds:` or `images:` written at the left edge (outside the
/// section) is a mistake too: whoever wrote it meant a limit.
pub fn parse_jobs(text: &str) -> Result<Option<Jobs>, String> {
    let mut j = Jobs::default();
    let (mut in_jobs, mut seen) = (false, false);
    let mut current: Option<String> = None; // a key whose list continues on "- item" lines
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let add = |j: &mut Jobs, key: &str, items: Vec<String>| -> Result<(), String> {
        match key {
            "kinds" => {
                let k = j.kinds.get_or_insert_with(BTreeSet::new);
                for x in items {
                    if !JOB_KINDS.contains(&x.as_str()) { return Err(format!("{x:?} isn't a job kind (one of {})", JOB_KINDS.join(", "))); }
                    k.insert(x);
                }
            }
            "images" => {
                let s = j.images.get_or_insert_with(BTreeSet::new);
                for x in items {
                    if !image_shape_ok(&x) { return Err(format!("{x:?} isn't an image name (lowercase letters, digits and . / _ : @ -)")); }
                    if x.contains('@') && !pinned(&x) { return Err(format!("{x:?}: a digest is written name@sha256: and 64 hex characters")); }
                    s.insert(x);
                }
            }
            k => return Err(format!("{k:?} isn't a jobs setting (kinds, images)")),
        }
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("");
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        if line.trim().is_empty() { continue; }
        if !(line.starts_with(' ') || line.starts_with('\t')) {
            current = None;
            let (k, v) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line.trim(), ""));
            if k == "kinds" || k == "images" { return Err(format!("{k}: belongs under jobs:, indented")); }
            in_jobs = k == "jobs";
            if in_jobs {
                if seen { return Err("jobs: appears twice".into()); }
                seen = true;
                if v == "none" { j.kinds = Some(BTreeSet::new()); in_jobs = false; }
                else if !v.is_empty() { return Err(format!("jobs: {v:?}: write `jobs: none` or a section below it")); }
            }
            continue;
        }
        if !in_jobs { continue; }
        let t = line.trim();
        if let Some(item) = t.strip_prefix("- ").or_else(|| (t == "-").then_some("")) {
            let key = current.clone().ok_or_else(|| format!("{t:?} isn't under a setting"))?;
            add(&mut j, &key, list(item))?;
            continue;
        }
        let (k, v) = t.split_once(':').ok_or_else(|| format!("{t:?} should be `setting: value`"))?;
        let (k, v) = (k.trim(), v.trim());
        if !keys.insert(k.to_string()) { return Err(format!("{k}: appears twice under jobs:")); }
        add(&mut j, k, list(v))?;
        current = v.is_empty().then(|| k.to_string());
    }
    Ok(seen.then_some(j))
}

/// The job limits on disk now. No file, or a file without a `jobs:` section: every kind, but only the images this node
/// itself uses (`Jobs::node_default`), since the pavilion names the image of a command job or a hosted role. Err, with
/// the reason, when the node can't use what someone wrote, or the owner paused it: every job is then refused.
pub fn load_jobs() -> Result<Jobs, String> {
    if crate::state::paused() { return Err("this computer's owner paused pavilion-node (pavilion-node resume, on the machine, starts it again)".into()); }
    let p = path();
    let signed = crate::orders::mode() == crate::orders::Mode::Signed;
    let text = match read(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Jobs::node_default().with_default_kinds(signed)),
        // It may hold a jobs: section the node can't see; run nothing rather than guess.
        Err(e) => return Err(format!("the node can't read this computer's ceiling file {} ({e}), so it runs no jobs until it can", p.display())),
    };
    jobs_from(&p, &text, trusted(&p)).map(|j| j.with_default_kinds(signed))
}

/// `load_jobs` once the file is read: only a file that has a `jobs:` section can stop jobs.
fn jobs_from(p: &std::path::Path, text: &str, trust: Result<(), String>) -> Result<Jobs, String> {
    let parsed = parse_jobs(text);
    if let Ok(None) = parsed { return Ok(Jobs::node_default()); }
    if let Err(why) = trust { return Err(format!("{why}; until then it runs no jobs, since the file sets job limits")); }
    match parsed {
        Ok(j) => Ok(j.unwrap_or_default()),
        Err(why) => Err(format!("the jobs: section of {} has a mistake ({why}), so this computer runs no jobs until it's fixed", p.display())),
    }
}

/// The images a node runs without a `jobs: images:` list (security audit 23 Nov 2026 #4): what it uses itself. Command
/// jobs get Alpine unless the person named another; agent jobs and hosted roles the worker image; CLI jobs the image the
/// owner set for each tool. Anything else needs the owner to list it in the ceiling file.
pub const NODE_IMAGES: &[&str] = &["docker.io/library/alpine:3.22", "docker.io/library/node:24-bookworm-slim", "pavilion-dev:3", "pavilion-dev:2", "pavilion-dev:1"];

impl Jobs {
    /// No `jobs:` section: every kind, the node's own images (and those this machine's owner configured) only.
    pub fn node_default() -> Jobs {
        let mut images: BTreeSet<String> = NODE_IMAGES.iter().map(|s| s.to_string()).collect();
        images.insert(crate::agent::image());
        let cfg = crate::state::config();
        if let Some(h) = cfg["host_image"].as_str().filter(|i| image_shape_ok(i)) { images.insert(h.into()); }
        images.insert(crate::live_agent::image_from(&cfg)); // a live session's agent (live_agent.rs)
        for t in crate::cli::tools_from(&cfg) { images.insert(t.image); }
        Jobs { kinds: None, images: Some(images), defaulted: false }
    }
    /// No `kinds:` written: on a machine in signed mode, `DEFAULT_KINDS` (said so in its refusals); else as it was.
    pub fn with_default_kinds(mut self, signed: bool) -> Jobs {
        if signed && self.kinds.is_none() { self.kinds = Some(DEFAULT_KINDS.iter().map(|s| s.to_string()).collect()); self.defaulted = true; }
        self
    }
    /// Whether the ceiling lets this computer run a job of this kind, and why not.
    pub fn allows_kind(&self, kind: &str) -> Result<(), String> {
        match &self.kinds {
            None => Ok(()),
            Some(k) if k.is_empty() => Err("this computer's ceiling allows no jobs (jobs: none)".into()),
            Some(k) if k.contains(kind) => Ok(()),
            Some(k) if self.defaulted => Err(format!("this machine runs {} jobs only unless its ceiling lists more, and it lists no kinds: whoever installed it adds {kind} (`pavilion-node ceiling jobs` prints the lines for {})",
                k.iter().cloned().collect::<Vec<_>>().join(", "), path().display())),
            Some(k) => Err(format!("this computer's ceiling doesn't allow {kind} jobs (jobs: kinds: {})", k.iter().cloned().collect::<Vec<_>>().join(", "))),
        }
    }
    /// Whether a sandbox may run this image: always a sane name, and on the list when there is one (compared exactly).
    pub fn allows_image(&self, image: &str) -> Result<(), String> {
        if image.is_empty() { return Err("the job names no image".into()); }
        if !image_shape_ok(image) { return Err(format!("{image:?} isn't an image name this computer will run (lowercase letters, digits and . / _ : @ -, starting with a letter or digit)")); }
        match &self.images {
            Some(list) if !list.contains(image) => Err(format!("the image {image} isn't on this computer's image list (jobs: images); its owner adds it to the ceiling file")),
            _ => Ok(()),
        }
    }
    /// In words, for `pavilion-node status`.
    pub fn describe(&self) -> String {
        let kinds = match &self.kinds {
            None => "job kinds: all".to_string(),
            Some(k) if k.is_empty() => return "jobs: none (this computer runs no jobs)".into(),
            Some(k) => format!("job kinds: {} only{}", k.iter().cloned().collect::<Vec<_>>().join(", "), if self.defaulted { " (signed mode's default: the ceiling lists none)" } else { "" }),
        };
        let images = match &self.images {
            None => "images: any, if the name is sane".to_string(),
            Some(l) if l.is_empty() => "images: none listed, so no command, agent or cli job can run".to_string(),
            Some(l) => {
                let tags = l.iter().filter(|i| !pinned(i)).count();
                format!("images: only the {} listed{}", l.len(), match tags {
                    0 => " (all pinned by digest)".to_string(),
                    n => format!(" ({n} by tag, which whoever publishes it can point at a different image; a digest can't change)"),
                })
            }
        };
        format!("{kinds} · {images}")
    }
}

/* ---------- screen: whether this computer's own screen may be watched live, and driven ---------- */

/// The `screen:` section (docs/STREAMS.md step 4, D3). Both off unless the file says so: no file, no section, a file
/// the node can't trust, or any mistake in the section all mean off. `control: on` asks the person at the computer
/// before each new control session (Allow / Deny on its screen; security audit 3 Dec 2026, M3); `control:
/// without-asking` is for a computer nobody sits at, and grants it at once as before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Screen { pub watch: bool, pub control: bool, pub without_asking: bool }

/// Reads the `screen:` section. Strict: only `watch` (`on` or `off`) and `control` (`on`, `without-asking` or `off`),
/// each once; control needs `watch: on`; `screen: off` is the same as no section.
pub fn parse_screen(text: &str) -> Result<Screen, String> {
    let (mut sc, mut inside, mut seen) = (Screen::default(), false, false);
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("");
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        if line.trim().is_empty() { continue; }
        if !(line.starts_with(' ') || line.starts_with('\t')) {
            let (k, v) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line.trim(), ""));
            if k == "watch" || k == "control" { return Err(format!("{k}: belongs under screen:, indented")); }
            inside = k == "screen";
            if inside {
                if seen { return Err("screen: appears twice".into()); }
                seen = true;
                if v == "off" || v == "none" { inside = false; } else if !v.is_empty() { return Err(format!("screen: {v:?}: write `screen: off` or a section below it")); }
            }
            continue;
        }
        if !inside { continue; }
        let (k, v) = line.trim().split_once(':').ok_or_else(|| format!("{:?} should be `setting: on` or `off`", line.trim()))?;
        let (k, v) = (k.trim(), v.trim());
        if !keys.insert(k.to_string()) { return Err(format!("{k}: appears twice under screen:")); }
        match (k, v) {
            ("watch", "on") => sc.watch = true,
            ("watch", "off") => sc.watch = false,
            ("control", "on") => sc.control = true,
            ("control", "without-asking") => { sc.control = true; sc.without_asking = true; }
            ("control", "off") => sc.control = false,
            ("watch", _) => return Err(format!("watch: {v:?} should be on or off")),
            ("control", _) => return Err(format!("control: {v:?} should be on (asks the person here first), without-asking (a computer nobody sits at) or off")),
            _ => return Err(format!("{k:?} isn't a screen setting (watch, control)")),
        }
    }
    if sc.control && !sc.watch { return Err("control: on needs watch: on".into()); }
    Ok(sc)
}

/// This computer's screen switches now, or why they're off when the file couldn't be used.
pub fn load_screen() -> (Screen, Option<String>) {
    let p = path();
    let Ok(text) = read(&p) else { return (Screen::default(), None) };
    let parsed = parse_screen(&text);
    if matches!(parsed, Ok(Screen { watch: false, .. })) { return (Screen::default(), None); }
    if let Err(why) = trusted(&p) { return (Screen::default(), Some(why)); }
    match parsed { Ok(s) => (s, None), Err(why) => (Screen::default(), Some(format!("the screen: section of {} has a mistake ({why}), so the screen is off", p.display()))) }
}

/* ---------- remote: work from members' own agents on a machine nobody operates (MACHINES.md §5e) ---------- */

/// The `remote:` section. Set only here, by whoever installed the node (the Gate and the console can't): whether nobody
/// operates this computer, and if so, after how long a request to its owner that nobody answered is approved by itself —
/// for sandboxed work, and separately for media work that runs a model on the host. All off unless written here.
/// ```text
/// remote:
///   unattended: on                  # nobody operates this computer
///   auto_approve: 15m               # members' agents' sandboxed work, unanswered this long (5m to 24h)
///   auto_approve_media_on_host: 1h  # their media work, whose model runs on the host (5m to 24h)
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Remote { pub unattended: bool, pub work_after_s: Option<u64>, pub media_after_s: Option<u64>,
    /// Whether a member's agent's media work may run its model on this computer's host at all (the machine's own consent,
    /// besides its owner's switch in the console): off unless written here.
    pub media_on_host: bool }
pub const AUTO_MIN_S: u64 = 300;
pub const AUTO_MAX_S: u64 = 86_400;
impl Remote {
    /// The auto-approval that counts: only on an unattended machine.
    pub fn after(&self, media: bool) -> Option<u64> { if !self.unattended { return None; } if media { self.media_after_s } else { self.work_after_s } }
    pub fn to_json(&self) -> Value { json!({ "unattended": self.unattended, "work_after_s": self.after(false), "media_after_s": self.after(true), "media_on_host": self.media_on_host }) }
}
/// `15m`, `2h`: 5 minutes to 24 hours.
pub fn parse_duration(v: &str) -> Result<u64, String> {
    let (n, unit) = if let Some(n) = v.strip_suffix('m') { (n, 60) } else if let Some(n) = v.strip_suffix('h') { (n, 3600) } else { ("", 0) };
    let s = n.parse::<u64>().ok().and_then(|n| n.checked_mul(unit)).ok_or_else(|| format!("{v:?} should be minutes or hours, like 15m or 2h"))?;
    if !(AUTO_MIN_S..=AUTO_MAX_S).contains(&s) { return Err(format!("{v}: auto-approval is 5m to 24h")); }
    Ok(s)
}
/// Reads the `remote:` section. Strict, like `screen:`: only its three settings, each once.
pub fn parse_remote(text: &str) -> Result<Remote, String> {
    let (mut r, mut inside, mut seen) = (Remote::default(), false, false);
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("");
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        if line.trim().is_empty() { continue; }
        if !(line.starts_with(' ') || line.starts_with('\t')) {
            let (k, v) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line.trim(), ""));
            if ["auto_approve", "auto_approve_media_on_host", "media_on_host"].contains(&k) { return Err(format!("{k}: belongs under remote:, indented")); }
            inside = k == "remote";
            if inside {
                if seen { return Err("remote: appears twice".into()); }
                seen = true;
                if v == "off" || v == "none" { inside = false; } else if !v.is_empty() { return Err(format!("remote: {v:?}: write `remote: off` or a section below it")); }
            }
            continue;
        }
        if !inside { continue; }
        let (k, v) = line.trim().split_once(':').ok_or_else(|| format!("{:?} should be `setting: value`", line.trim()))?;
        let (k, v) = (k.trim(), v.trim());
        if !keys.insert(k.to_string()) { return Err(format!("{k}: appears twice under remote:")); }
        match k {
            "unattended" => r.unattended = match v { "on" | "true" => true, "off" | "false" => false, _ => return Err(format!("unattended: {v:?} should be on or off")) },
            "auto_approve" => r.work_after_s = Some(parse_duration(v)?),
            "auto_approve_media_on_host" => r.media_after_s = Some(parse_duration(v)?),
            "media_on_host" => r.media_on_host = match v { "on" | "true" => true, "off" | "false" => false, _ => return Err(format!("media_on_host: {v:?} should be on or off")) },
            _ => return Err(format!("{k:?} isn't a remote setting (unattended, auto_approve, media_on_host, auto_approve_media_on_host)")),
        }
    }
    if (r.work_after_s.is_some() || r.media_after_s.is_some()) && !r.unattended { return Err("auto_approve needs unattended: on (nobody operates this computer)".into()); }
    if r.media_after_s.is_some() && !r.media_on_host { return Err("auto_approve_media_on_host needs media_on_host: on".into()); }
    Ok(r)
}
/// This computer's `remote:` settings now: all off when there's no file, no section, a file the node can't trust, or a mistake.
pub fn load_remote() -> (Remote, Option<String>) {
    let p = path();
    let Ok(text) = read(&p) else { return (Remote::default(), None) };
    let parsed = parse_remote(&text);
    if matches!(parsed, Ok(r) if r == Remote::default()) { return (Remote::default(), None); }
    if let Err(why) = trusted(&p) { return (Remote::default(), Some(why)); }
    match parsed { Ok(r) => (r, None), Err(why) => (Remote::default(), Some(format!("the remote: section of {} has a mistake ({why}), so nothing is approved by itself", p.display()))) }
}
/// The lines to add to the ceiling for `pavilion-node ceiling remote …`: printed, never written (the file is root's).
pub fn remote_lines(args: &[String]) -> Result<String, String> {
    let (mut unattended, mut work, mut media, mut on_host) = (false, None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--unattended" => unattended = true,
            "--media-on-host" => on_host = true,
            "--auto-approve-after" => work = Some(it.next().ok_or("--auto-approve-after takes a time, like 15m")?.clone()),
            "--auto-approve-media-on-host-after" => media = Some(it.next().ok_or("--auto-approve-media-on-host-after takes a time, like 1h")?.clone()),
            x => return Err(format!("{x:?}: use --unattended, --auto-approve-after <5m–24h>, --media-on-host, --auto-approve-media-on-host-after <5m–24h>")),
        }
    }
    for d in [&work, &media].into_iter().flatten() { parse_duration(d)?; }
    if (work.is_some() || media.is_some()) && !unattended { return Err("auto-approval is for a machine nobody operates: add --unattended".into()); }
    let mut s = String::from("remote:\n");
    s.push_str(&format!("  unattended: {}\n", if unattended { "on" } else { "off" }));
    if let Some(w) = work { s.push_str(&format!("  auto_approve: {w}\n")); }
    if on_host { s.push_str("  media_on_host: on\n"); }
    if let Some(m) = media { s.push_str(&format!("  auto_approve_media_on_host: {m}\n")); }
    let check = parse_remote(&s)?;
    let _ = check;
    Ok(s)
}

/// The lines for `pavilion-node ceiling jobs <kind>…`: printed, never written (the file is root's). With no kinds, the
/// default (`DEFAULT_KINDS`) written out, so a machine in signed mode and one before it read the same.
pub fn jobs_lines(args: &[String]) -> Result<String, String> {
    let kinds: Vec<String> = if args.is_empty() { DEFAULT_KINDS.iter().map(|s| s.to_string()).collect() } else { args.iter().flat_map(|a| list(a)).collect() };
    let s = format!("jobs:\n  kinds: {}\n", kinds.join(", "));
    parse_jobs(&s)?;
    Ok(s)
}

/* ---------- h264: whether the console may switch on Cisco's openh264 here (docs/STREAMS.md step 7) ---------- */

/// The `h264:` line: `local-only` refuses the console's "on" (the owner switches it on at this computer, with
/// `pavilion-node h264 on`); `remote`, or no line, lets the machine's owner switch it on from its page in the console,
/// after accepting Cisco's licence there. "Off" always works from both. Returns (local only, a mistake to report).
pub fn parse_h264(text: &str) -> (bool, Option<String>) {
    match crate::orders::ceiling_line(text, "h264").as_deref() {
        None | Some("remote") => (false, None),
        Some("local-only") => (true, None),
        // A mistake can only make it stricter: whoever wrote the line meant something other than the default.
        Some(v) => (true, Some(format!("the ceiling's h264: {v:?} is neither local-only nor remote, so the console can't switch H.264 on here"))),
    }
}
/// This computer's `h264:` line now. Read even from a file the node wouldn't otherwise trust: it can only refuse more
/// (as `commands: signed`). No file means the console may switch it.
pub fn h264_local_only() -> (bool, Option<String>) {
    read(&path()).map(|t| parse_h264(&t)).unwrap_or((false, None))
}

/* ---------- supervised: whether this machine shares everything with its pavilion (docs/MACHINE-ACCESS.md §14) ---------- */

/// The `supervised:` line. Only exactly `no` makes a machine unsupervised: it then shares everything it can do with the
/// whole pavilion. No line, `yes` or a mistake is supervised. Said when the machine joins and kept by the Gate for that
/// enrolment: changing the line later changes nothing until the node is installed and joined again.
pub fn parse_supervised(text: &str) -> bool { crate::orders::ceiling_line(text, "supervised").as_deref() != Some("no") }
/// This computer's choice. `no` opens the machine, so it counts only from a file nobody but root could have written.
pub fn supervised() -> bool {
    let p = path();
    if trusted(&p).is_err() { return true; }
    read(&p).map(|t| parse_supervised(&t)).unwrap_or(true)
}

/* ---------- network: private destinations, and how this node itself gets out (docs/PRIVATE-NETWORKS.md) ---------- */

/// The `network:` section. Set only here, by whoever installed the node: the cloud and the console can never add a
/// destination, a proxy or a certificate. Nothing is open unless written; a mistake anywhere in the section means none
/// of it is used (no destination is open, and the proxy and CA lines are ignored too).
/// ```text
/// network:
///   private:                       # what jobs on this computer may reach inside this network, one host:port each
///     - git.corp.example:443
///     - 10.2.0.15:5432             # the reporting database
///   relay_from_cloud: off          # the pavilion's cloud computers may not use this door (the default)
///   proxy: http://proxy.corp.example:3128   # how this node reaches the pavilion (else HTTPS_PROXY); `none`: direct
///   no_proxy: .corp.example, 10.0.0.0/8     # hosts reached directly, besides loopback and private addresses
///   extra_ca: /Library/Application Support/pavilion-node/corp-root.pem   # a TLS-inspecting proxy's root, root-owned
/// ```
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub private: Vec<crate::private_net::Dest>,
    pub relay_from_cloud: bool,
    /// `None`: not written (the environment's HTTPS_PROXY counts); `Some("")`: `proxy: none`; else the proxy's URL.
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
    pub extra_ca: Option<PathBuf>,
}

/// The settings `network:` takes, which are mistakes when written at the left edge.
const NETWORK_KEYS: &[&str] = &["private", "relay_from_cloud", "proxy", "no_proxy", "extra_ca"];

/// Reads the `network:` section. Strict like the others: an unknown setting, a destination that isn't one, a setting
/// twice, or the section twice is an error. `network: none` (or `off`) is the same as no section.
pub fn parse_network(text: &str) -> Result<Network, String> {
    use crate::private_net::{Dest, MAX_DESTS};
    let (mut n, mut inside, mut seen) = (Network::default(), false, false);
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut in_private = false;
    let add = |n: &mut Network, item: &str| -> Result<(), String> {
        let d = Dest::parse(item)?;
        if n.private.contains(&d) { return Err(format!("{d} is listed twice")); }
        if n.private.len() >= MAX_DESTS { return Err(format!("private: lists more than {MAX_DESTS} destinations")); }
        n.private.push(d);
        Ok(())
    };
    for raw in text.lines() {
        let line = raw.split(" #").next().unwrap_or("");
        let line = if line.trim_start().starts_with('#') { "" } else { line };
        if line.trim().is_empty() { continue; }
        if !(line.starts_with(' ') || line.starts_with('\t')) {
            in_private = false;
            let (k, v) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line.trim(), ""));
            if NETWORK_KEYS.contains(&k) { return Err(format!("{k}: belongs under network:, indented")); }
            inside = k == "network";
            if inside {
                if seen { return Err("network: appears twice".into()); }
                seen = true;
                if v == "none" || v == "off" { inside = false; } else if !v.is_empty() { return Err(format!("network: {v:?}: write `network: none` or a section below it")); }
            }
            continue;
        }
        if !inside { continue; }
        let t = line.trim();
        if let Some(item) = t.strip_prefix("- ").or_else(|| (t == "-").then_some("")) {
            if !in_private { return Err(format!("{t:?} isn't under private:")); }
            add(&mut n, item.trim().trim_matches('"').trim_matches('\''))?;
            continue;
        }
        in_private = false;
        let (k, v) = t.split_once(':').ok_or_else(|| format!("{t:?} should be `setting: value`"))?;
        let (k, v) = (k.trim(), v.trim());
        if !keys.insert(k.to_string()) { return Err(format!("{k}: appears twice under network:")); }
        match k {
            "private" => {
                if v.is_empty() { in_private = true; }
                else if v == "none" || v == "[]" {}
                else { for item in list(v) { add(&mut n, &item)?; } }
            }
            "relay_from_cloud" => n.relay_from_cloud = match v { "on" => true, "off" => false, _ => return Err(format!("relay_from_cloud: {v:?} should be on or off")) },
            "proxy" => {
                if v == "none" || v == "off" { n.proxy = Some(String::new()); }
                else { crate::proxy::ProxyUrl::parse(v).map_err(|e| format!("proxy: {e}"))?; n.proxy = Some(v.to_string()); }
            }
            "no_proxy" => { crate::proxy::NoProxy::parse(v).map_err(|e| format!("no_proxy: {e}"))?; n.no_proxy = Some(v.to_string()); }
            "extra_ca" => {
                let p = PathBuf::from(v.trim_matches('"').trim_matches('\''));
                if !p.is_absolute() { return Err(format!("extra_ca: {v:?} should be the full path of a PEM file")); }
                n.extra_ca = Some(p);
            }
            _ => return Err(format!("{k:?} isn't a network setting ({})", NETWORK_KEYS.join(", "))),
        }
    }
    Ok(n)
}

/// This computer's `network:` section now: nothing open when there's no file, no section, a file the node can't trust,
/// or a mistake (with the reason). Read again at every private connection, so removing a line closes it at once.
pub fn load_network() -> (Network, Option<String>) {
    let p = path();
    let Ok(text) = read(&p) else { return (Network::default(), None) };
    network_from(&p, &text, || trusted(&p))
}
fn network_from(p: &std::path::Path, text: &str, trust: impl FnOnce() -> Result<(), String>) -> (Network, Option<String>) {
    let parsed = parse_network(text);
    if matches!(parsed, Ok(ref n) if *n == Network::default()) { return (Network::default(), None); }
    if let Err(why) = trust() { return (Network::default(), Some(format!("{why}; until then no private destination is open and its proxy lines are ignored"))); }
    match parsed {
        Ok(n) => (n, None),
        Err(why) => (Network::default(), Some(format!("the network: section of {} has a mistake ({why}), so no private destination is open until it's fixed", p.display()))),
    }
}

/// The lines for `pavilion-node ceiling network <host:port>…`: printed, never written (the file is root's).
pub fn network_lines(args: &[String]) -> Result<String, String> {
    if args.is_empty() { return Err("name each destination: pavilion-node ceiling network git.corp.example:443 10.2.0.15:5432".into()); }
    let mut s = String::from("network:\n  private:\n");
    for a in args { for d in list(a) { s.push_str(&format!("    - {d}\n")); } }
    s.push_str("  relay_from_cloud: off\n");
    parse_network(&s)?;
    Ok(s)
}

/// What the network of a job's sandbox is (sandbox.rs). The ceiling can't change this; `network: private:` opens named
/// destinations through the broker only.
pub const NETWORK: &str = "network: each sandbox gets a host-only network of its own, no DNS, and only this node's broker to talk to, which passes on just what the job's grants allow, through the Gate (cli jobs get no network at all), and the private destinations this ceiling lists, from this computer, for jobs granted them; no LAN and no direct internet otherwise; jobs wait until a check finds none of this computer's own services reachable from a sandbox";

/// The ceiling in one line, for `pavilion-node status`: the job limits, the network, the devices.
pub fn status_line() -> String {
    let jobs = match load_jobs() {
        Ok(j) => format!("{}{}", j.describe(), if j == Jobs::default() { " (no jobs: limits in the ceiling)" } else { "" }),
        Err(why) => format!("jobs: ALL REFUSED: {why}"),
    };
    let c = load();
    let devices = match (&c.problem, c.devices.is_none()) {
        (Some(p), _) => format!("devices: none ({p})"),
        (None, true) => "devices: none".to_string(),
        (None, false) => format!("devices: {} (pavilion-node devices status)", c.devices.capabilities.iter().cloned().collect::<Vec<_>>().join(", ")),
    };
    let file = if path().exists() { path().display().to_string() } else { format!("no file at {}", path().display()) };
    let screen = match load_screen() {
        (_, Some(p)) => format!("screen: off ({p})"),
        (Screen { watch: true, control: true, without_asking: true }, None) => "screen: owners may watch and drive it, WITHOUT asking the person here (control: without-asking)".into(),
        (Screen { watch: true, control: true, .. }, None) => "screen: owners may watch it, and drive it once the person here allows each new control session".into(),
        (Screen { watch: true, .. }, None) => "screen: owners may watch it".into(),
        _ => "screen: off".into(),
    };
    let h264 = match h264_local_only() {
        (_, Some(why)) => format!("h264: only switched on here ({why})"),
        (true, None) => "h264: only switched on here (local-only)".into(),
        (false, None) => "h264: its owner may switch it from the console too".into(),
    };
    format!("ceiling ({file}): {jobs} · {NETWORK} · {} · {devices} · {screen} · {h264}", crate::private_net::status_line())
}

/// Minutes after midnight, this computer's local time.
pub fn local_minute() -> u16 {
    #[cfg(unix)]
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        (tm.tm_hour * 60 + tm.tm_min) as u16
    }
    #[cfg(windows)]
    { crate::platform::windows::local_minute() }
}

/// The IANA name of this computer's time zone where it can be read (macOS, Linux), else "local".
pub fn local_tz() -> String {
    if let Ok(tz) = std::env::var("TZ") { if !tz.is_empty() { return tz.trim_start_matches(':').to_string(); } }
    std::fs::read_link("/etc/localtime").ok().and_then(|p| p.to_string_lossy().split("zoneinfo/").nth(1).map(String::from)).unwrap_or_else(|| "local".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_auto_approval_is_set_only_here_and_only_for_an_unattended_machine() {
        let r = parse_remote("remote:\n  unattended: on\n  auto_approve: 15m\n  media_on_host: on\n  auto_approve_media_on_host: 2h\n").unwrap();
        assert_eq!(r, Remote { unattended: true, work_after_s: Some(900), media_after_s: Some(7200), media_on_host: true });
        assert_eq!((r.after(false), r.after(true)), (Some(900), Some(7200)));
        assert_eq!(parse_remote("").unwrap(), Remote::default());
        assert_eq!(parse_remote("remote: off\n").unwrap(), Remote::default());
        // An operator present: nothing is approved by itself, and auto_approve without unattended is a mistake.
        assert_eq!(parse_remote("remote:\n  unattended: off\n").unwrap().after(false), None);
        assert!(parse_remote("remote:\n  auto_approve: 15m\n").unwrap_err().contains("unattended"));
        for bad in ["remote:\n  unattended: on\n  auto_approve: 1m\n", "remote:\n  unattended: on\n  auto_approve: 25h\n", "remote:\n  unattended: on\n  auto_approve: soon\n",
            "remote:\n  unattended: maybe\n", "remote:\n  auto: 15m\n", "auto_approve: 15m\n", "remote:\n  unattended: on\n  unattended: on\n"] {
            assert!(parse_remote(bad).is_err(), "{bad:?}");
        }
        assert_eq!(Remote { unattended: false, work_after_s: Some(900), media_after_s: None, media_on_host: false }.to_json(), json!({ "unattended": false, "work_after_s": null, "media_after_s": null, "media_on_host": false }));
        // `pavilion-node ceiling remote …` prints what to add, checked the same way.
        let a = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(remote_lines(&a(&["--unattended", "--auto-approve-after", "15m"])).unwrap(), "remote:\n  unattended: on\n  auto_approve: 15m\n");
        assert!(remote_lines(&a(&["--auto-approve-after", "15m"])).unwrap_err().contains("--unattended"));
        assert!(remote_lines(&a(&["--unattended", "--auto-approve-media-on-host-after", "3m"])).is_err());
        // Media on the host is the machine's own consent too (review M-C): off unless written, and its auto-approval needs it.
        assert!(!parse_remote("remote:\n  unattended: on\n").unwrap().media_on_host);
        assert!(parse_remote("remote:\n  media_on_host: on\n").unwrap().media_on_host);
        assert!(parse_remote("remote:\n  unattended: on\n  auto_approve_media_on_host: 1h\n").unwrap_err().contains("media_on_host: on"));
        assert_eq!(remote_lines(&a(&["--media-on-host"])).unwrap(), "remote:\n  unattended: off\n  media_on_host: on\n");
        // The example's remote: section is commented out (nothing by itself); uncommented, it parses.
        let text = include_str!("../macos/ceiling.example");
        assert_eq!(parse_remote(text).unwrap(), Remote::default());
        let at = text.find("\n#remote:").unwrap() + 1;
        let on: String = text[at..].lines().map(|l| l.strip_prefix('#').unwrap_or(l)).collect::<Vec<_>>().join("\n");
        assert_eq!(parse_remote(&on).unwrap(), Remote { unattended: true, work_after_s: Some(900), media_after_s: Some(3600), media_on_host: true });
    }
    use std::path::Path;

    #[test]
    fn no_section_or_none_means_no_devices() {
        assert!(parse("").unwrap().is_none());
        assert!(parse("lan: never\nimages: []\n").unwrap().is_none());
        assert!(parse("devices: none\n").unwrap().is_none());
        assert!(parse("devices: none\n").unwrap().allows("lan_discover", "agt_a", 600).unwrap_err().contains("devices: none"));
    }

    #[test]
    fn a_section_in_both_list_styles() {
        let d = parse("lan: never\ndevices:\n  capabilities: [camera, ble]   # the camera and Bluetooth\n  agents:\n    - agt_linkcheck\n    - agt_doorwatch\n  quiet: 22:00-07:00\n  unattended: look\nimages: []\n").unwrap();
        assert_eq!(d.capabilities, ["ble", "camera"].iter().map(|s| s.to_string()).collect());
        assert_eq!(d.agents.len(), 2);
        assert_eq!(d.quiet, Some((22 * 60, 7 * 60)));
        assert!(d.unattended.contains("look"));
        assert_eq!(d.mirror()["quiet"]["from"], "22:00");
        assert_eq!(d.mirror()["dedicated"], false);
    }

    #[test]
    fn refusals_say_why() {
        let d = parse("devices:\n  capabilities: lan, ble\n  agents: agt_a\n  quiet: 22:00-07:00\n").unwrap();
        assert!(d.allows("lan_discover", "agt_a", 12 * 60).is_ok());
        assert!(d.allows("camera_snapshot", "agt_a", 12 * 60).unwrap_err().contains("camera is switched off"));
        assert!(d.allows("screen_capture", "agt_a", 12 * 60).unwrap_err().contains("screen is switched off"));
        assert!(d.allows("lan_discover", "agt_b", 12 * 60).unwrap_err().contains("agt_b"));
        assert!(d.allows("lan_discover", "agt_a", 23 * 60).unwrap_err().contains("quiet"));
        assert!(d.allows("lan_discover", "agt_a", 3 * 60).unwrap_err().contains("quiet"));
        assert!(d.allows("lan_discover", "agt_a", 7 * 60).is_ok());
        assert!(d.allows("shell", "agt_a", 12 * 60).is_err());
    }

    #[test]
    fn mistakes_switch_everything_off() {
        assert!(parse("devices:\n  capabilites: camera\n").is_err()); // typo
        assert!(parse("devices:\n  capabilities: camera, everything\n").is_err());
        assert!(parse("devices:\n  unattended: capture\n").is_err()); // captures always ask
        assert!(parse("devices:\n  quiet: 25:00-07:00\n").is_err());
        assert!(parse("devices: all\n").is_err());
        assert!(parse("devices:\n  capabilities: lan\ndevices:\n  capabilities: camera\n").is_err());
        assert!(parse("devices:\n  agents: agt a\n").is_err());
    }

    #[test]
    fn standards_need_their_own_capability() {
        let d = parse("devices:\n  capabilities: lan, home, obd\n  agents: agt_a\n").unwrap();
        assert!(d.allows("home_command", "agt_a", 600).is_ok());
        assert!(d.allows("mqtt_publish", "agt_a", 600).is_ok());
        assert!(d.allows("obd_clear_codes", "agt_a", 600).is_ok());
        assert!(d.allows("print", "agt_a", 600).unwrap_err().contains("print is switched off"));
        assert!(d.allows("modbus_read", "agt_a", 600).unwrap_err().contains("industrial is switched off"));
        assert!(d.allows("cast_media", "agt_a", 600).unwrap_err().contains("cast is switched off"));
        assert!(parse("devices:\n  capabilities: serial, print, industrial, cast\n").is_ok());
        assert!(parse("devices:\n  capabilities: modbus\n").is_err()); // the capability is industrial
    }

    #[test]
    fn the_example_file_parses() {
        let d = parse(include_str!("../macos/ceiling.example")).unwrap();
        assert_eq!(d.capabilities.len(), 2);
        assert!(d.agents.is_empty() && d.unattended.is_empty());
        assert!(d.allows("lan_discover", "agt_x", 12 * 60).unwrap_err().contains("agt_x"));
        // Its jobs: section is commented out (installing the example keeps today's defaults); uncommented, it parses.
        let text = include_str!("../macos/ceiling.example");
        assert_eq!(parse_jobs(text).unwrap(), None);
        let at = text.find("\n#jobs:").unwrap() + 1;
        let end = text.find("\n# This Mac's own screen").unwrap_or(text.len()); // the screen: section after it has its own test
        let on = format!("{}{}", &text[..at], text[at..end].lines().map(|l| l.strip_prefix('#').unwrap_or(l)).collect::<Vec<_>>().join("\n"));
        let j = parse_jobs(&on).unwrap().unwrap();
        assert_eq!(j.kinds, Some(set(&["agent", "command", "media"])));
        assert!(j.allows_image("pavilion-dev:1").is_ok() && j.allows_image("docker.io/library/alpine:3.22").is_err());
        assert_eq!(parse(&on).unwrap(), d);
    }

    const DIGEST: &str = "docker.io/library/alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    fn set(xs: &[&str]) -> BTreeSet<String> { xs.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn jobs_in_both_list_styles() {
        let j = parse_jobs(&format!("jobs:\n  kinds: [command, cli]   # no agents here\n  images:\n    - pavilion-dev:1\n    - {DIGEST}\n")).unwrap().unwrap();
        assert_eq!(j.kinds, Some(set(&["cli", "command"])));
        assert_eq!(j.images, Some(set(&["pavilion-dev:1", DIGEST])));
        let j = parse_jobs("jobs:\n  kinds:\n    - media\n  images: pavilion-dev:1, 'local/exiftool:12.76'\n").unwrap().unwrap();
        assert_eq!(j.kinds, Some(set(&["media"])));
        assert_eq!(j.images, Some(set(&["local/exiftool:12.76", "pavilion-dev:1"])));
    }

    #[test]
    fn jobs_mistakes_are_errors() {
        assert!(parse_jobs("jobs:\n  kind: command\n").unwrap_err().contains("isn't a jobs setting")); // typo
        assert!(parse_jobs("jobs:\n  kinds: command, shell\n").unwrap_err().contains("isn't a job kind"));
        assert!(parse_jobs("jobs:\n  images: Alpine:latest\n").is_err()); // uppercase
        assert!(parse_jobs("jobs:\n  images: --privileged\n").is_err()); // would read as an option
        assert!(parse_jobs("jobs:\n  images: alpine@sha256:abc\n").unwrap_err().contains("digest"));
        assert!(parse_jobs("jobs:\n  kinds: command\njobs:\n  kinds: agent\n").unwrap_err().contains("twice"));
        assert!(parse_jobs("jobs:\n  kinds: command\n  kinds: agent\n").unwrap_err().contains("twice"));
        assert!(parse_jobs("jobs: all\n").is_err());
        assert!(parse_jobs("images: [pavilion-dev:1]\n").unwrap_err().contains("under jobs:")); // meant a limit
        assert!(parse_jobs("jobs:\n  - command\n").is_err());
    }

    #[test]
    fn jobs_none_and_the_defaults() {
        let none = parse_jobs("jobs: none\n").unwrap().unwrap();
        for k in JOB_KINDS { assert_eq!(none.allows_kind(k).unwrap_err(), "this computer's ceiling allows no jobs (jobs: none)"); }
        assert!(none.describe().contains("runs no jobs"));
        // No section: None, which load_jobs turns into the node's defaults (every kind, its own images: node_default).
        assert_eq!(parse_jobs("").unwrap(), None);
        let nd = Jobs::node_default();
        for k in JOB_KINDS { assert!(nd.allows_kind(k).is_ok()); }
        assert!(nd.allows_image("docker.io/library/alpine:3.22").is_ok() && nd.allows_image("pavilion-dev:2").is_ok());
        assert!(nd.allows_image("10.0.0.5:5000/x").is_err() && nd.allows_image("evil/miner:latest").is_err());
        let d = Jobs::default();
        for k in JOB_KINDS { assert!(d.allows_kind(k).is_ok()); }
        assert!(d.allows_image("docker.io/library/alpine:3.22").is_ok());
        assert!(d.allows_image("--privileged").unwrap_err().contains("isn't an image name"));
        assert_eq!(d.allows_image("").unwrap_err(), "the job names no image");
        assert_eq!(d.describe(), "job kinds: all · images: any, if the name is sane");
        // An empty section limits nothing.
        assert_eq!(parse_jobs("jobs:\n").unwrap(), Some(Jobs::default()));
    }

    #[test]
    fn jobs_refusals_say_why() {
        let j = parse_jobs(&format!("jobs:\n  kinds: command, cli\n  images: [pavilion-dev:1, {DIGEST}]\n")).unwrap().unwrap();
        assert!(j.allows_kind("command").is_ok() && j.allows_kind("cli").is_ok());
        assert_eq!(j.allows_kind("agent").unwrap_err(), "this computer's ceiling doesn't allow agent jobs (jobs: kinds: cli, command)");
        assert!(j.allows_kind("media").is_err());
        assert!(j.allows_image(DIGEST).is_ok());
        assert_eq!(j.allows_image("docker.io/library/alpine:3.22").unwrap_err(),
            "the image docker.io/library/alpine:3.22 isn't on this computer's image list (jobs: images); its owner adds it to the ceiling file");
        // Compared exactly: the short spelling of a listed image is another name.
        assert!(j.allows_image("alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").is_err());
        assert!(j.describe().contains("1 by tag"));
        let empty = parse_jobs("jobs:\n  images: []\n").unwrap().unwrap();
        assert!(empty.allows_kind("media").is_ok());
        assert!(empty.allows_image("pavilion-dev:1").is_err());
    }

    #[test]
    fn devices_and_jobs_dont_touch_each_other() {
        // A devices-only file leaves jobs at their defaults.
        let devices_only = "devices:\n  capabilities: lan\n  agents: agt_a\n";
        assert_eq!(parse_jobs(devices_only).unwrap(), None);
        assert_eq!(jobs_from(Path::new("/c"), devices_only, Ok(())).unwrap(), Jobs::node_default());
        // A jobs-only file leaves devices off.
        let jobs_only = "jobs:\n  kinds: command\n";
        assert!(parse(jobs_only).unwrap().is_none());
        // A mistake in one section doesn't change the other.
        let bad_devices = "devices:\n  capabilites: lan\njobs:\n  kinds: command\n";
        assert!(parse(bad_devices).is_err());
        assert_eq!(parse_jobs(bad_devices).unwrap().unwrap().kinds, Some(set(&["command"])));
        let bad_jobs = "devices:\n  capabilities: lan\njobs:\n  kinds: comand\n";
        assert!(parse_jobs(bad_jobs).is_err());
        assert!(parse(bad_jobs).unwrap().capabilities.contains("lan"));
    }

    #[test]
    fn a_jobs_section_the_node_cant_use_stops_every_job() {
        let untrusted = || Err("/c isn't owned by root, so the node can't trust it (sudo chown root:wheel it)".to_string());
        // Untrusted with job limits in it: no jobs, and why.
        let why = jobs_from(Path::new("/c"), "jobs:\n  kinds: command\n", untrusted()).unwrap_err();
        assert!(why.contains("isn't owned by root") && why.contains("runs no jobs"));
        // Untrusted without a jobs: section: nothing to enforce, so the defaults (it can't be used to stop jobs either).
        assert_eq!(jobs_from(Path::new("/c"), "devices: none\n", untrusted()).unwrap(), Jobs::node_default());
        // A mistake: no jobs.
        assert!(jobs_from(Path::new("/c"), "jobs:\n  kinds: everything\n", Ok(())).unwrap_err().contains("has a mistake"));
    }

    #[test]
    fn a_missing_file_means_no_devices() {
        std::env::set_var("PAVILION_CEILING", "/nonexistent/pavilion-ceiling");
        let (c, j, line) = (load(), load_jobs(), status_line());
        std::env::remove_var("PAVILION_CEILING");
        assert!(c.devices.is_none() && c.problem.is_none());
        assert_eq!(j, Ok(Jobs::node_default()));
        println!("{line}");
        assert!(line.starts_with("ceiling (no file at /nonexistent/pavilion-ceiling): job kinds: all · images: "), "{line}");
        assert!(!line.contains("images: any"), "{line}");
        assert!(line.contains(NETWORK) && line.contains("private destinations: none (network: private: lists none) · devices: none · ") && line.ends_with("screen: off · h264: its owner may switch it from the console too"));
    }

    #[test]
    fn signed_mode_runs_the_short_list_unless_the_ceiling_names_kinds() {
        // H2, 3 Dec 2026: no kinds written means command, agent and cli on a machine in signed mode; all as before.
        let d = Jobs::node_default().with_default_kinds(true);
        for k in DEFAULT_KINDS { assert!(d.allows_kind(k).is_ok(), "{k}"); }
        for k in ["media", "host", "remote", "ios-build", "ios-release", "live"] {
            let why = d.allows_kind(k).unwrap_err();
            assert!(why.contains("lists no kinds") && why.contains(k) && why.contains("pavilion-node ceiling jobs"), "{why}");
        }
        assert!(d.describe().contains("signed mode's default"));
        let before = Jobs::node_default().with_default_kinds(false);
        for k in JOB_KINDS { assert!(before.allows_kind(k).is_ok()); }
        // What the owner wrote wins, in both modes: more kinds, fewer, or none.
        let wrote = parse_jobs("jobs:\n  kinds: command, media, host\n").unwrap().unwrap().with_default_kinds(true);
        assert!(wrote.allows_kind("media").is_ok() && wrote.allows_kind("host").is_ok() && wrote.allows_kind("agent").is_err() && !wrote.defaulted);
        let none = parse_jobs("jobs: none\n").unwrap().unwrap().with_default_kinds(true);
        assert!(none.allows_kind("command").is_err());
        // An images list with no kinds line: the default kinds still hold in signed mode.
        let imgs = parse_jobs("jobs:\n  images: pavilion-dev:3\n").unwrap().unwrap().with_default_kinds(true);
        assert!(imgs.allows_kind("media").is_err() && imgs.allows_kind("agent").is_ok());
        // `pavilion-node ceiling jobs` prints lines that parse, and refuses a kind that isn't one.
        assert_eq!(jobs_lines(&[]).unwrap(), "jobs:\n  kinds: command, agent, cli\n");
        assert_eq!(jobs_lines(&["command,".into(), "agent".into(), "media".into()]).unwrap(), "jobs:\n  kinds: command, agent, media\n");
        assert!(jobs_lines(&["shell".into()]).is_err());
    }

    #[test]
    fn the_screen_is_off_unless_the_file_says_so() {
        assert_eq!(parse_screen(""), Ok(Screen::default()));
        assert_eq!(parse_screen("devices: none\n"), Ok(Screen::default()));
        assert_eq!(parse_screen("screen:\n  watch: on\n"), Ok(Screen { watch: true, control: false, without_asking: false }));
        // `control: on` asks the person at the computer first (M3, 3 Dec 2026); `without-asking` is said in so many words.
        assert_eq!(parse_screen("screen:\n  watch: on   # mine\n  control: on\njobs: none\n"), Ok(Screen { watch: true, control: true, without_asking: false }));
        assert_eq!(parse_screen("screen:\n  watch: on\n  control: without-asking\n"), Ok(Screen { watch: true, control: true, without_asking: true }));
        assert!(parse_screen("screen:\n  watch: on\n  control: yes\n").unwrap_err().contains("without-asking"));
        assert!(parse_screen("screen:\n  watch: without-asking\n").is_err());
        assert!(parse_screen("screen:\n  control: without-asking\n").is_err(), "control needs watch: on");
        assert_eq!(parse_screen("screen: off\n"), Ok(Screen::default()));
        for bad in ["screen:\n  control: on\n", "screen:\n  watch: yes\n", "screen:\n  watch: on\n  watch: on\n", "screen:\n  look: on\n", "watch: on\n", "screen: on\n", "screen:\n  watch: on\nscreen:\n  watch: on\n"] {
            assert!(parse_screen(bad).is_err(), "{bad}");
        }
        // The example file has it commented out: off.
        assert_eq!(parse_screen(include_str!("../macos/ceiling.example")), Ok(Screen::default()));
    }

    #[test]
    fn the_network_section_opens_only_what_it_names() {
        use crate::private_net::Dest;
        // Nothing written: nothing open, no relay, the environment's proxy.
        assert_eq!(parse_network("").unwrap(), Network::default());
        assert_eq!(parse_network("network: none\n").unwrap(), Network::default());
        assert_eq!(parse_network("devices: none\njobs:\n  kinds: command\n").unwrap(), Network::default());
        let n = parse_network("network:\n  private:\n    - git.corp.example:443\n    - 10.2.0.15:5432   # the reporting database\n  relay_from_cloud: off\n").unwrap();
        assert_eq!(n.private, vec![Dest::parse("git.corp.example:443").unwrap(), Dest::parse("10.2.0.15:5432").unwrap()]);
        assert!(!n.relay_from_cloud && n.proxy.is_none() && n.extra_ca.is_none());
        // The inline list, a range, the relay switch, a proxy, its exceptions and a CA.
        let n = parse_network("network:\n  private: [git.corp.example:22, 10.2.0.0/28:5432]\n  relay_from_cloud: on\n  proxy: http://proxy.corp.example:3128\n  no_proxy: .corp.example, 10.0.0.0/8\n  extra_ca: /etc/pavilion-node/corp.pem\n").unwrap();
        assert_eq!(n.private.len(), 2);
        assert!(n.private[1].is_range() && n.relay_from_cloud);
        assert_eq!(n.proxy.as_deref(), Some("http://proxy.corp.example:3128"));
        assert_eq!(n.extra_ca, Some(PathBuf::from("/etc/pavilion-node/corp.pem")));
        assert_eq!(parse_network("network:\n  proxy: none\n").unwrap().proxy.as_deref(), Some(""));
        assert!(parse_network("network:\n  private: none\n").unwrap().private.is_empty());
    }

    #[test]
    fn any_mistake_in_network_means_nothing_is_open() {
        for bad in [
            "network:\n  privat:\n    - git.corp.example:443\n",                  // typo
            "network:\n  private:\n    - git.corp.example\n",                      // no port
            "network:\n  private:\n    - git.corp.example:443\n    - nope\n",     // one bad line spoils the list
            "network:\n  private:\n    - 10.0.0.0/8:22\n",                         // a range wider than /16
            "network:\n  private:\n    - git.corp.example:443\n    - git.corp.example:443\n", // twice
            "network:\n  private: [a.example:1]\n  private: [b.example:1]\n",      // the setting twice
            "network:\n  relay_from_cloud: yes\n",
            "network:\n  proxy: socks5://proxy:1080\n",
            "network:\n  proxy: https://proxy:3128\n",
            "network:\n  extra_ca: corp.pem\n",                                     // not a full path
            "network:\n  - git.corp.example:443\n",                                 // not under private:
            "network: all\n",
            "private:\n  - git.corp.example:443\n",                                 // meant to be under network:
            "network:\n  private: [a.example:1]\nnetwork:\n  private: [b.example:1]\n",
        ] {
            assert!(parse_network(bad).is_err(), "{bad:?}");
        }
        let too_many: String = (0..=crate::private_net::MAX_DESTS).map(|i| format!("    - h{i}.corp.example:443\n")).collect();
        assert!(parse_network(&format!("network:\n  private:\n{too_many}")).unwrap_err().contains("more than"));
        // load: a mistake or a file the node can't trust opens nothing, and says why.
        let p = Path::new("/c");
        let (n, why) = network_from(p, "network:\n  private:\n    - git.corp.example\n", || Ok(()));
        assert_eq!(n, Network::default());
        assert!(why.unwrap().contains("has a mistake"));
        let (n, why) = network_from(p, "network:\n  private:\n    - git.corp.example:443\n", || Err("/c isn't owned by root".into()));
        assert_eq!(n, Network::default());
        assert!(why.unwrap().contains("isn't owned by root"));
        // No section: no trust needed, nothing to say.
        assert_eq!(network_from(p, "devices: none\n", || Err("untrusted".into())), (Network::default(), None));
        // A mistake in network: leaves the other sections as they were, and the other way round.
        let mixed = "devices:\n  capabilities: lan\njobs:\n  kinds: command\nnetwork:\n  private:\n    - nope\n";
        assert!(parse(mixed).unwrap().capabilities.contains("lan"));
        assert_eq!(parse_jobs(mixed).unwrap().unwrap().kinds, Some(set(&["command"])));
        let bad_jobs = "jobs:\n  kinds: comand\nnetwork:\n  private: [git.corp.example:443]\n";
        assert_eq!(parse_network(bad_jobs).unwrap().private.len(), 1);
    }

    #[test]
    fn ceiling_network_prints_lines_that_parse() {
        let a = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(network_lines(&a(&["git.corp.example:443", "10.2.0.15:5432"])).unwrap(),
            "network:\n  private:\n    - git.corp.example:443\n    - 10.2.0.15:5432\n  relay_from_cloud: off\n");
        assert!(network_lines(&a(&["git.corp.example"])).is_err());
        assert!(network_lines(&[]).is_err());
        // The example file has it commented out: nothing open. Uncommented, it parses.
        let text = include_str!("../macos/ceiling.example");
        assert_eq!(parse_network(text).unwrap(), Network::default());
        let at = text.find("\n#network:").unwrap() + 1;
        let end = text[at..].find("\n\n").map(|e| at + e).unwrap_or(text.len());
        let on: String = text[at..end].lines().map(|l| l.strip_prefix('#').unwrap_or(l)).collect::<Vec<_>>().join("\n");
        let n = parse_network(&on).unwrap();
        assert_eq!(n.private.len(), 2);
        assert!(!n.relay_from_cloud);
    }

    /// `h264: local-only` keeps the console's "on" away; no line, or `remote`, lets the owner switch it from there; a
    /// mistake only refuses more. Other sections never read the line.
    #[test]
    fn only_a_plain_no_is_unsupervised() {
        for t in ["", "supervised: yes\n", "supervised: false\n", "supervised: No\n", "supervised:\n", "#supervised: no\n", "remote:\n  supervised: no\n"] { assert!(parse_supervised(t), "{t:?}"); }
        assert!(!parse_supervised("devices: none\nsupervised: no   # a server nobody sits at\n"));
        // The line changes no other section: devices and jobs read as they did.
        let with = "supervised: no\ndevices:\n  capabilities: lan\njobs:\n  kinds: command\nsupervised: no\n";
        let without = "devices:\n  capabilities: lan\njobs:\n  kinds: command\n";
        assert_eq!(parse(with), parse(without));
        assert_eq!(parse_jobs(with), parse_jobs(without));
    }
    #[test]
    fn h264_local_only_or_not() {
        assert_eq!(parse_h264(""), (false, None));
        assert_eq!(parse_h264("h264: remote\n"), (false, None));
        assert_eq!(parse_h264("devices: none\nh264: local-only   # here only\n"), (true, None));
        let (lo, why) = parse_h264("h264: local\n");
        assert!(lo && why.unwrap().contains("local-only"));
        // Indented under another section, or commented out, it isn't the line.
        assert_eq!(parse_h264("remote:\n  h264: local-only\n#h264: local-only\n"), (false, None));
        let text = include_str!("../macos/ceiling.example");
        assert_eq!(parse_h264(text), (false, None));
        let on = text.replace("#h264: local-only", "h264: local-only");
        assert_eq!(parse_h264(&on), (true, None));
        assert_eq!(parse(&on).unwrap(), parse(text).unwrap());
        assert_eq!(parse_jobs(&on), parse_jobs(text));
        assert_eq!(parse_screen(&on), parse_screen(text));
        assert_eq!(parse_remote(&on), parse_remote(text));
    }

    #[test]
    fn a_file_saved_by_a_windows_editor_counts_in_full() {
        let t = "jobs: none\r\ndevices: none\r\n";
        let mark = [&[0xEF, 0xBB, 0xBF], t.as_bytes()].concat();
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(t.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(t.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        for b in [t.as_bytes().to_vec(), mark, le, be] { assert_eq!(decode(b).unwrap(), t); }
        assert!(parse_jobs(t).unwrap().is_some());
        assert!(decode(vec![0x80, 0x81]).is_err());
    }

    #[test]
    fn odd_durations_are_refused_and_never_panic() {
        for bad in ["", "m", "é", "5é", "15", "99999999999999999999h", "18446744073709551615h", "-5m", "1m"] { assert!(parse_duration(bad).is_err(), "{bad}"); }
        assert_eq!((parse_duration("15m"), parse_duration("2h")), (Ok(900), Ok(7200)));
    }
}
