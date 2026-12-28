//! This computer's own packages, kept up to date when its root-owned ceiling says so (docs/MACHINES.md §4b point 7):
//! `updates: security-packages` and `updates: all`. Everything is decided here, on a schedule of its own. Nothing the
//! pavilion sends starts it, names a package, a version or a source, or is read by it.
//!
//! - **Linux:** the node isn't root. A root-owned script an administrator installs on purpose does it (linux/updates.sh,
//!   its rules are there); it takes nothing from the node. The node only shows what it last did.
//! - **macOS:** only the node is updated, with `all` too. Homebrew doesn't say which updates are security fixes, and
//!   upgrading formulae one by one moves libraries under programs that aren't upgraded with them (QEMU, pinned ones,
//!   taps). So the node says how many are out of date, and the person runs `brew upgrade`.
//! - **Windows:** not offered.
//!
//! Only while no work runs; while the script installs, the node takes no new work (`busy`). Nothing is ever restarted.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use crate::selfupdate::Level;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The script an administrator installs on Linux. It is in the binary, so it always fits this version.
pub const HELPER: &str = include_str!("../linux/updates.sh");
const HELPER_AT: &str = "/etc/pavilion-node/updates.sh";
const RESULT_AT: &str = "/var/lib/pavilion-updates/result.json";
const DAY: u64 = 86_400;
/// The script says `running` from its last look until it is done. One that says so for longer was cut short, or hangs.
const RUNNING_MAX: u64 = 4 * 3600;
/// How long updates may wait for a quiet moment before it is a warning.
const LATE_DAYS: u64 = 3;

/// Packages are being installed now (the Linux script's result): no new work starts here (guard.rs `admit`, link.rs).
pub fn busy() -> bool { cfg!(target_os = "linux") && root_json(Path::new(RESULT_AT)).is_some_and(|r| installing(&r, now_s())) }
fn installing(r: &Value, now: u64) -> bool { r["state"] == "running" && r["at"].as_u64().is_some_and(|t| t <= now + 60 && now.saturating_sub(t) < RUNNING_MAX) }
fn file() -> PathBuf { crate::state::root().join("packages.json") }
fn now_s() -> u64 { crate::orders::now_ms() / 1000 }

/* ================================================================ what is said about it */

/// For `self_update` (the console's Software tab, Pavilion Monitor, `pavilion-node status`): None below `security-packages`.
/// `state`: `none` (nothing happens at this level here), `helper` (Linux, not installed), `waiting` (until `from`), `busy`,
/// `on`. `what` says it in words; `last` is the last run.
pub fn status(l: Level) -> Option<Value> {
    if l < Level::SecurityPackages { return None; }
    Some(if cfg!(target_os = "macos") { mac_status(l, &load(&file())) }
        else if cfg!(target_os = "linux") { {
            let mut s = linux_status(l, root_file(Path::new(HELPER_AT)).then(|| root_json(Path::new(RESULT_AT))), now_s());
            if s["state"] != "helper" && crate::probe::read_small(Path::new(HELPER_AT), 64_000).is_some_and(|t| t != HELPER) { s["what"] = json!(format!("{} This node brings another version of its helper: run pavilion-node update helper.", s["what"].as_str().unwrap_or_default())); }
            s
        } }
        else { json!({ "state": "none", "what": "The node doesn't update other software on Windows. Windows Update and your apps do." }) })
}
fn mac_status(l: Level, st: &Value) -> Value {
    if l == Level::SecurityPackages { return json!({ "state": "none", "what": "On a Mac this updates only the node. Homebrew doesn't say which updates are security fixes." }); }
    let out = match st["outdated"].as_u64() { Some(1) => " 1 Homebrew formula is out of date.".into(), Some(n) if n > 1 => format!(" {n} Homebrew formulae are out of date."), _ => String::new() };
    json!({ "state": "none", "what": format!("On a Mac this updates only the node. Homebrew, apps and macOS are yours to update.{out}") })
}
/// `said`: None, the helper isn't installed; Some(None), it hasn't run yet.
fn linux_status(l: Level, said: Option<Option<Value>>, now: u64) -> Value {
    let what = if l == Level::All { "Every package update is installed by itself, once a day while no work runs. Never the kernel or a restart." } else { "This distribution's security fixes are installed by themselves, once a day while no work runs. Never the kernel or a restart." };
    let Some(said) = said else { return json!({ "state": "helper", "what": "Only the node is updated. Updating packages needs a helper an administrator installs: run pavilion-node update helper." }) };
    let r = said.unwrap_or_default();
    let why = words(&r["why"]);
    let last = last_from(&r["last"]);
    if r["level"] != l.word() { return json!({ "state": "waiting", "what": what, "last": last }); } // it looks every hour
    let held = r["held"].as_u64().filter(|t| *t > 0).map_or(0, |t| now.saturating_sub(t) / DAY);
    let mut s = match r["state"].as_str() {
        Some("none") => json!({ "state": "none", "what": format!("No package is updated: {}.", why.unwrap_or_else(|| "this distribution isn't supported".into())) }),
        Some("busy") => json!({ "state": "busy", "what": what, "why": why, "last": last }),
        Some("running") if !installing(&r, now) => json!({ "state": "on", "what": what, "last": { "at": r["at"], "ok": false, "why": "it didn't finish", "count": 0, "names": [], "left": [], "restart": false } }),
        Some("waiting") => json!({ "state": "waiting", "what": what, "from": r["from"].as_u64(), "last": last }),
        _ => json!({ "state": "on", "what": what, "last": last }),
    };
    if s["state"] == "busy" && held >= LATE_DAYS { s["late_days"] = json!(held); }
    s
}
fn words(v: &Value) -> Option<String> { v.as_str().map(|s| s.chars().filter(|c| !c.is_control()).take(160).collect::<String>()).filter(|s| !s.is_empty()) }
fn last_from(v: &Value) -> Value {
    if !v.is_object() { return Value::Null; }
    let list = |k: &str| v[k].as_array().into_iter().flatten().filter_map(|x| x.as_str()).filter(|n| name_ok(n)).take(20).collect::<Vec<_>>();
    json!({ "at": v["at"].as_u64(), "ok": v["ok"] == true, "why": words(&v["why"]), "count": v["count"].as_u64().unwrap_or(0), "names": list("names"), "left": list("left"), "restart": v["restart"] == true })
}
fn name_ok(n: &str) -> bool { (1..=80).contains(&n.len()) && n.as_bytes()[0].is_ascii_alphanumeric() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"@.+:~_-".contains(&b)) }
#[cfg(unix)]
fn root_file(p: &Path) -> bool { use std::os::unix::fs::MetadataExt; std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0) }
#[cfg(not(unix))]
fn root_file(_: &Path) -> bool { false }
fn root_json(p: &Path) -> Option<Value> { if !root_file(p) { return None; } serde_json::from_str(&crate::probe::read_small(p, 16_000)?).ok() }

/// For the pavilion: how many, never which. Which packages were left is for this computer's own people (like the software
/// list, which the Gate shows members only); the inventory is seen by more.
pub fn without_names(mut s: Value) -> Value {
    if let Some(l) = s.pointer_mut("/packages/last").and_then(|l| l.as_object_mut()) { l.remove("names"); let n = l.remove("left").and_then(|v| v.as_array().map(Vec::len)); l.insert("left".into(), json!(n.unwrap_or(0))); }
    s
}

/// The same in one line, for a terminal.
pub fn line(s: &Value) -> String {
    let l = &s["last"];
    let mut o = format!("packages: {}", s["what"].as_str().unwrap_or_default());
    if let Some(w) = s["why"].as_str() { o += &format!(" Waiting: {w}."); }
    if let Some(d) = s["late_days"].as_u64() { o += &format!(" WARNING: updates have waited {d} days for a quiet moment. Pause the node for two hours to let them in."); }
    if let (Some("waiting"), Some(f)) = (s["state"].as_str(), s["from"].as_u64()) { o += &format!(" Not before {}.", crate::monitor::iso(f * 1000)); }
    if let Some(at) = l["at"].as_u64() {
        o += &format!(" Last: {}, {} updated", crate::monitor::iso(at * 1000), l["count"]);
        if let Some(w) = l["why"].as_str() { o += &format!(", {w}"); }
        o += if l["restart"] == true { ". A restart is needed." } else { "." };
    }
    o
}

/// `pavilion-node update helper` (Linux): writes the script and says where the command that installs it is. The command
/// and its SHA-256 aren't printed here: whoever can change this user's files could change what this program prints.
pub fn helper_cli() -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") { anyhow::bail!("the package helper is for Linux"); }
    let p = crate::state::make_dir()?.join("updates.sh");
    crate::state::write_private(&p, HELPER.as_bytes())?;
    println!("Wrote {}\n\nIt will run as root, so an administrator checks it first. The command that does both is in this release's README,\nunder \"Package updates on Linux\". Take it from there, not from this computer:\n\n  https://github.com/Yumankind/pavilion-node/blob/v{}/README.md", p.display(), env!("CARGO_PKG_VERSION"));
    Ok(())
}

/* ================================================================ Homebrew, on a Mac */

/// Homebrew's folder, when this very user owns it (and isn't root): it isn't run for anybody else, and never with sudo.
fn prefix() -> Option<PathBuf> { ["/opt/homebrew", "/usr/local"].iter().map(PathBuf::from).find(|p| p.join("bin/brew").exists() && p.join("Cellar").is_dir()).filter(|p| own(p)) }
#[cfg(unix)]
fn own(p: &Path) -> bool { use std::os::unix::fs::MetadataExt; let me = unsafe { libc::geteuid() }; me != 0 && std::fs::metadata(p.join("Cellar")).is_ok_and(|m| m.uid() == me) }
#[cfg(not(unix))]
fn own(_: &Path) -> bool { false }

fn load(p: &Path) -> Value { std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default() }

/// `brew outdated`, as this user, with an environment of its own. It reads: no update of Homebrew itself, no upgrade.
#[cfg(unix)]
fn outdated(prefix: &Path, most: Duration) -> Option<usize> {
    use std::os::unix::process::CommandExt;
    let out_at = std::env::temp_dir().join(format!("pavilion-brew-{}", rand::random::<u64>()));
    let out = std::fs::OpenOptions::new().create_new(true).write(true).open(&out_at).ok()?;
    let c = std::process::Command::new(prefix.join("bin/brew")).args(["outdated", "--formula", "--json=v2"]).env_clear()
        .env("HOME", crate::probe::home()?).env("PATH", format!("{}/bin:/usr/bin:/bin:/usr/sbin:/sbin", prefix.display())).env("LC_ALL", "en_US.UTF-8").env("TMPDIR", std::env::temp_dir())
        .envs(["HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_ENV_HINTS", "NONINTERACTIVE"].map(|k| (k, "1"))).env("SUDO_ASKPASS", "/usr/bin/false")
        .current_dir("/").stdin(std::process::Stdio::null()).stdout(out).stderr(std::process::Stdio::null()).process_group(0).spawn();
    let ok = c.ok().is_some_and(|mut c| {
        let end = Instant::now() + most;
        loop {
            match c.try_wait() { Ok(Some(s)) => break s.success(), Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)), _ => { unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL); } let _ = c.wait(); break false } }
        }
    });
    let text = std::fs::read(&out_at).ok().filter(|b| ok && b.len() < 4_000_000);
    let _ = std::fs::remove_file(&out_at);
    Some(serde_json::from_slice::<Value>(&text?).ok()?["formulae"].as_array()?.len())
}

/// Started with `run`. On a Mac whose ceiling says `all`: counts what is out of date, once a day. Elsewhere nothing.
pub async fn run_loop() {
    if !cfg!(target_os = "macos") { return; }
    tokio::time::sleep(Duration::from_secs(900)).await;
    loop {
        #[cfg(unix)]
        if crate::selfupdate::level().0 == Level::All {
            let _ = tokio::task::spawn_blocking(|| {
                let n = prefix().and_then(|p| outdated(&p, Duration::from_secs(300)));
                if let Err(e) = crate::state::write_private(&file(), json!({ "outdated": n }).to_string().as_bytes()) { eprintln!("packages: {e}"); }
            }).await;
        }
        tokio::time::sleep(Duration::from_secs(DAY)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_system_says_plainly_what_its_setting_does() {
        for l in [Level::Notify, Level::NodeOnly] { assert!(status(l).is_none()); }
        assert!(mac_status(Level::SecurityPackages, &json!({ "outdated": 3 }))["what"].as_str().unwrap().contains("only the node"));
        let m = |v: Value| mac_status(Level::All, &v)["what"].as_str().unwrap().to_string();
        assert!(m(json!({})).ends_with("yours to update.") && m(json!({ "outdated": 0 })).ends_with("yours to update.") && m(json!({ "outdated": 1 })).ends_with(" 1 Homebrew formula is out of date.") && m(json!({ "outdated": 12 })).contains("only the node") && m(json!({ "outdated": 12 })).ends_with(" 12 Homebrew formulae are out of date."));
        let l = |said, now| linux_status(Level::SecurityPackages, said, now);
        assert_eq!(l(None, 0)["state"], "helper");
        assert_eq!(l(Some(None), 0)["state"], "waiting");
        let r = |v: Value| { let mut b = json!({ "level": "security-packages", "at": 100, "from": 50 }); b.as_object_mut().unwrap().extend(v.as_object().unwrap().clone()); Some(Some(b)) };
        assert_eq!(l(r(json!({ "state": "waiting" })), 0)["from"], 50);
        assert!(l(r(json!({ "state": "none", "why": "no such thing" })), 0)["what"].as_str().unwrap().contains("No package is updated: no such thing."));
        let on = l(r(json!({ "state": "on", "last": { "at": 90, "ok": true, "why": "", "count": 2, "names": ["openssl", "<b>", "-o"], "left": ["linux-image-6"], "restart": true } })), 0);
        assert_eq!(on["last"], json!({ "at": 90, "ok": true, "why": null, "count": 2, "names": ["openssl"], "left": ["linux-image-6"], "restart": true }));
        assert!(line(&on).ends_with("2 updated. A restart is needed."));
        assert_eq!(l(r(json!({ "state": "running" })), 100 + 5 * 3600)["last"]["why"], "it didn't finish");
        // Held off: a warning after three days, gone once it isn't waiting.
        let h = |state: &str, days: u64| l(r(json!({ "state": state, "why": "pavilion work is running", "held": 100 })), 100 + days * DAY);
        assert!(h("busy", 2)["late_days"].is_null() && h("on", 9)["late_days"].is_null());
        assert_eq!(h("busy", 5)["late_days"], 5); assert!(line(&h("busy", 5)).contains("waited 5 days"));
        // New work waits while it says `running`, four hours at most, and not for a time that hasn't come.
        let i = |state: &str, at: u64| installing(&json!({ "state": state, "at": at }), 100_000);
        assert!(i("running", 99_000) && i("running", 100_000) && !i("running", 100_000 - 4 * 3600) && !i("running", 200_000) && !i("on", 99_000) && !installing(&json!({ "state": "running" }), 5));
        assert_eq!(linux_status(Level::All, r(json!({ "state": "on" })), 0)["state"], "waiting", "the script hasn't read the new level yet");
        // The pavilion learns how many, never which.
        assert_eq!(without_names(json!({ "level": "all", "packages": on }))["packages"]["last"], json!({ "at": 90, "ok": true, "why": null, "count": 2, "left": 1, "restart": true }));
        assert_eq!(without_names(json!({ "level": "notify" })), json!({ "level": "notify" }));
    }

    #[cfg(unix)]
    fn script(p: &Path, text: &str) { use std::os::unix::fs::PermissionsExt; std::fs::write(p, text).unwrap(); std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap(); }
    fn temp(n: &str) -> PathBuf { let d = std::env::temp_dir().join(format!("pavilion-packages-{n}-{}", rand::random::<u64>())); std::fs::create_dir_all(&d).unwrap(); d }

    /// With a stand-in `brew` in a temporary folder: it writes down what it was asked, and its environment.
    #[cfg(unix)]
    #[test]
    fn homebrew_is_only_asked_what_is_out_of_date() {
        let d = temp("brew"); std::fs::create_dir_all(d.join("bin")).unwrap();
        script(&d.join("bin/brew"), &format!("#!/bin/sh\necho \"$*\" >> {0}/asked\nenv > {0}/env\ncat {0}/list\n", d.display()));
        std::fs::write(d.join("list"), r#"{"formulae":[{"name":"jq"},{"name":"wget"}],"casks":[{"name":"x"}]}"#).unwrap();
        let most = Duration::from_secs(20);
        assert_eq!(outdated(&d, most), Some(2));
        assert_eq!(std::fs::read_to_string(d.join("asked")).unwrap(), "outdated --formula --json=v2\n");
        let env = std::fs::read_to_string(d.join("env")).unwrap();
        assert!(env.contains("HOMEBREW_NO_AUTO_UPDATE=1") && env.contains("SUDO_ASKPASS=/usr/bin/false") && !env.contains("CARGO"), "{env}");
        std::fs::write(d.join("list"), "Error").unwrap(); assert_eq!(outdated(&d, most), None);
        script(&d.join("bin/brew"), "#!/bin/sh\nexec sleep 30\n");
        let t = Instant::now(); assert_eq!(outdated(&d, Duration::from_millis(200)), None); assert!(t.elapsed() < Duration::from_secs(10), "one that hangs is stopped");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The Linux script, run with stand-in package managers in a temporary root.
    #[cfg(unix)]
    struct Linux { d: PathBuf, sh: PathBuf }
    #[cfg(unix)]
    impl Linux {
        fn new(os: &str, managers: &[&str], ceiling: &str) -> Linux {
            let d = temp("linux").canonicalize().unwrap(); // macOS: /var is a link, and the script takes none
            for x in ["bin", "run", "etc/pavilion-node", "etc/apt", "etc/systemd/system", "var/log", "var/lib"] { std::fs::create_dir_all(d.join(x)).unwrap(); }
            std::fs::write(d.join("etc/os-release"), format!("NAME=x\nID=\"{os}\"\n")).unwrap();
            std::fs::write(d.join("etc/apt/preferences"), "Package: nginx\nPin: version 1.*\nPin-Priority: 1001\n").unwrap();
            let l = Linux { sh: d.join("updates.sh"), d };
            l.ceiling(ceiling);
            std::fs::write(&l.sh, HELPER.replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin\nR=\n", &format!("PATH={0}/bin:/usr/bin:/bin\nR={0}\n", l.d.display()))).unwrap();
            let put = |n: &str, t: &str| script(&l.d.join("bin").join(n), &format!("#!/bin/sh\nD={}\n{t}\n", l.d.display()));
            put("id", "echo 0"); put("stat", "for a; do :; done; case $a in $D/home*) echo '1000 755' ;; *) cat $D/stat 2>/dev/null || echo '0 644' ;; esac"); put("sha256sum", "exec shasum -a 256 \"$@\""); put("sudo", "exec \"$@\""); put("flock", "[ ! -e $D/locked ]"); put("sleep", ":"); put("systemctl", "echo \"systemctl $*\" >> $D/asked");
            put("install", "for a; do :; done; mkdir -p \"$a\""); put("date", "case \"$*\" in +%s) cat $D/now ;; *) echo 2026-12-08T00:00:00Z ;; esac");
            put("timeout", "while :; do case \"$1\" in -k) shift 2 ;; [0-9]*) shift; break ;; *) break ;; esac; done; exec \"$@\"");
            // What runs: each line of $D/ps is a command line; a node's own child is the line "child".
            put("pgrep", "case \"$1\" in -f) grep -E -- \"$2\" $D/ps ;; -x) grep -qx child $D/ps && echo 7 ;; -P) echo 8 ;; esac");
            put("rpm", "cat $D/installed"); put("dpkg-query", "cat $D/installed"); put("dpkg", "echo \"dpkg $*\" >> $D/asked; [ ! -e $D/dpkg-locked ] || { rm $D/dpkg-locked; exit 2; }");
            put("apt-cache", "cat $D/policy");
            for m in managers {
                put(m, &format!("echo \"{m} $*\" >> $D/asked\ncase \" $* \" in *' -s upgrade '*) cat $D/plan; for a; do case $a in Dir::Etc::Preferences=*) cat ${{a#*=}} > $D/pref ;; esac; done ;; *' -s install '*) cat $D/try 2>/dev/null || : ;; *' -d '*|*' --downloadonly '*|*' --download-only '*) [ ! -e $D/starts ] || cat $D/starts > $D/ps ;; *' install '*|*' upgrade '*|*' patch '*) cat $D/var/lib/pavilion-updates/result.json > $D/while; [ ! -e $D/term ] || kill -TERM $PPID; [ ! -e $D/fails ] || exit 1; echo 'openssl 2' >> $D/installed ;; *' needs-restarting '*) echo 'Reboot is required to fully utilize these updates.' ;; esac"));
            }
            for (f, t) in [("now", "1000000"), ("ps", ""), ("installed", "bash 1\nopenssl 1\n"), ("policy", " 500 http://x noble-security/main\n     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64\n"), ("plan", PLAN)] { l.put(f, t); }
            l
        }
        fn put(&self, f: &str, t: &str) { std::fs::write(self.d.join(f), t).unwrap(); }
        fn ceiling(&self, t: &str) { self.put("etc/pavilion-node/ceiling", t) }
        /// Runs it at a time; what the package managers were asked, and the result file.
        fn run(&self, now: u64) -> (Vec<String>, Value) {
            self.put("now", &now.to_string());
            let _ = std::fs::remove_file(self.d.join("asked"));
            let o = std::process::Command::new("sh").arg(&self.sh).arg("run").output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            (self.asked(), std::fs::read(self.d.join("var/lib/pavilion-updates/result.json")).ok().map(|b| serde_json::from_slice(&b).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&b)))).unwrap_or_default())
        }
        fn asked(&self) -> Vec<String> { std::fs::read_to_string(self.d.join("asked")).unwrap_or_default().lines().map(String::from).collect() }
    }
    #[cfg(unix)]
    impl Drop for Linux { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.d); } }
    const PLAN: &str = "Reading package lists...\nInst openssl [3.0.1] (3.0.2-0ubuntu1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\nInst g++ [4:13.1] (4:13.2 Ubuntu:24.04/noble-updates [amd64])\n\
        Inst linux-base [4] (5 Ubuntu:24.04/noble-security [all])\nInst podman [4.9] (4.10 Ubuntu:24.04/noble-security [amd64])\nInst evil [1] (2 Other:1/noble [amd64])\nInst x;reboot [1] (2 Ubuntu:24.04/noble-security [amd64])\nConf openssl (3.0.2 Ubuntu:24.04/noble-security [amd64])\n";
    const T0: u64 = 1_000_000;

    #[cfg(unix)]
    #[test]
    fn the_linux_script_reads_the_ceiling_as_the_node_does_and_only_a_root_owned_one() {
        for t in ["updates: all\n", "updates: security-packages # why\r\n", "\u{feff}updates : all\n", "# updates: all\n", "  updates: all\n", "jobs:\n  updates: all\nupdates: node-only\nupdates: all\n", "updates: everything\n", "updates: all extra\n", "updates:all", "updatesx: all\n", "jobs: none\n", ""] {
            let l = Linux::new("ubuntu", &["apt-get"], t);
            let node = crate::orders::ceiling_line(t, "updates").and_then(|v| Level::parse(&v)).unwrap_or(Level::Notify);
            let (asked, r) = l.run(T0);
            assert_eq!(r["level"], node.word(), "{t:?}");
            assert_eq!(r["state"], if node >= Level::SecurityPackages { "waiting" } else { "off" }, "{t:?}");
            assert!(asked.is_empty());
        }
        for st in ["501 644", "0 664", "0 666", "0 777", "0 2775"] {
            let l = Linux::new("ubuntu", &["apt-get"], "updates: all\n"); l.put("stat", st);
            l.run(T0); let (asked, r) = l.run(T0 + 2 * DAY);
            assert_eq!((&r["state"], asked.len()), (&json!("off"), 0), "{st}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_linux_script_installs_only_security_fixes_a_day_after_the_setting_once_a_day() {
        let l = Linux::new("ubuntu", &["apt-get"], "updates: security-packages\n");
        assert_eq!(l.run(T0).1["from"], T0 + DAY);
        assert!(l.run(T0 + DAY - 1).0.is_empty());
        // Pavilion work, then a program of the node's: it waits, and says why.
        for ps in ["/usr/bin/conmon --api-version 1 -c abc -n pav-job_1 --exit-dir x\n", "child\n"] { l.put("ps", ps); let (a, r) = l.run(T0 + DAY); assert_eq!((a.len(), &r["state"], &r["why"]), (0, &json!("busy"), &json!("pavilion work is running")), "{ps}"); }
        l.put("ps", ""); l.put("locked", ""); assert!(l.run(T0 + DAY).0.is_empty(), "already running"); std::fs::remove_file(l.d.join("locked")).unwrap();
        l.put("run/reboot-required", "");
        let (asked, r) = l.run(T0 + DAY);
        // The kernel's package is left, and so is everything without a security source; podman goes, since nothing runs.
        let last = asked.last().unwrap();
        assert!(last.ends_with(" -y --no-download install --only-upgrade --no-remove openssl=3.0.2-0ubuntu1 podman=4.10"), "{asked:#?}");
        assert_eq!(asked.len(), 6, "{asked:#?}");
        assert!(asked[0] == "dpkg --force-confdef --force-confold --configure -a" && asked[1].ends_with(" update") && asked[2].ends_with(" -s upgrade") && asked[3].contains(" -s install ") && asked[4].contains(" -y -d install "), "{asked:#?}");
        assert_eq!((&r["state"], &r["last"]), (&json!("on"), &json!({ "at": T0 + DAY, "ok": true, "why": "", "count": 1, "names": ["openssl"], "left": ["linux-base"], "restart": true })));
        // Their own pins stay; the security suite's version is preferred.
        let pref = std::fs::read_to_string(l.d.join("pref")).unwrap();
        assert!(pref.starts_with("Package: nginx") && pref.contains("Pin: release a=*-security"), "{pref}");
        assert!(l.run(T0 + DAY + 3600).0.is_empty(), "once a day");
        // Any container runs: container programs are left too.
        l.put("ps", "/usr/bin/containerd-shim-runc-v2 -namespace moby\n");
        let (asked, r) = l.run(T0 + 2 * DAY);
        assert!(asked.last().unwrap().ends_with("--no-remove openssl=3.0.2-0ubuntu1"), "{asked:#?}");
        assert_eq!(r["last"]["left"], json!(["linux-base", "podman"]));
        // A plan that would remove something, or pull in what is left: nothing is installed.
        l.put("ps", "");
        for (i, t) in ["Remv nginx [1]\n", "Inst linux-base [4] (5 Ubuntu:24.04/noble [all])\n"].iter().enumerate() { l.put("try", t); let (asked, r) = l.run(T0 + (3 + i as u64) * DAY); assert!(!asked.iter().any(|a| a.contains(" -y ")), "{asked:#?}"); assert_eq!(r["last"]["ok"], false); }
        // No security source at all: said, and nothing upgraded instead.
        l.put("policy", " release o=Raspbian,a=stable\n");
        let (asked, r) = l.run(T0 + 6 * DAY);
        assert!(asked.len() == 2 && r["last"]["why"].as_str().unwrap().contains("no security source"), "{asked:#?}");
        // Everything, once chosen: a day's wait again, then every source this computer has.
        l.ceiling("updates: all\n"); std::fs::remove_file(l.d.join("try")).unwrap();
        assert_eq!(l.run(T0 + 7 * DAY).1["state"], "waiting");
        assert!(l.run(T0 + 8 * DAY).0.last().unwrap().ends_with("openssl=3.0.2-0ubuntu1 g++=4:13.2 podman=4.10 evil=2"));
        // Turned off: nothing.
        l.ceiling("updates: node-only\n"); let (a, r) = l.run(T0 + 10 * DAY); assert_eq!((a.len(), &r["state"]), (0, &json!("off")));
    }

    #[cfg(unix)]
    #[test]
    fn other_distributions_use_their_own_security_list_or_say_they_have_none() {
        let go = |os: &str, m: &[&str], c: &str, ps: &str| { let l = Linux::new(os, m, &format!("updates: {c}\n")); l.put("ps", ps); l.run(T0); l.run(T0 + DAY) };
        let (a, r) = go("fedora", &["dnf"], "security-packages", "");
        assert!(a[0].starts_with("dnf -y --refresh --setopt=*.gpgcheck=1 ") && a[0].contains("--exclude=linux-*,kernel*,") && a[0].contains(",grub*,") && a[0].ends_with(" upgrade --downloadonly --security") && !a[0].contains("podman"), "{a:?}");
        assert!(a[1].starts_with("dnf -y --setopt=*.gpgcheck=1 ") && a[1].contains(",*firmware*,") && a[1].ends_with(" upgrade --security"), "{a:?}");
        assert_eq!((&r["last"]["count"], &r["last"]["restart"]), (&json!(1), &json!(true)));
        assert!(go("fedora", &["dnf"], "all", "conmon -n other\n").0[1].ends_with("qemu* upgrade"));
        let (a, _) = go("opensuse-leap", &["zypper"], "security-packages", "");
        assert_eq!(a[..2], ["zypper --non-interactive patch --skip-interactive --no-recommends --download-only --category security", "zypper --non-interactive patch --skip-interactive --no-recommends --category security"]);
        assert_eq!(go("sles", &["zypper"], "all", "conmon -n other\n").1["state"], "busy");
        for (os, m, c) in [("centos", "dnf", "security-packages"), ("opensuse-tumbleweed", "zypper", "all"), ("arch", "pacman", "all"), ("alpine", "apk", "security-packages")] {
            let (a, r) = go(os, &[m], c, ""); assert_eq!((a.len(), &r["state"]), (0, &json!("none")), "{os}"); assert!(!r["why"].as_str().unwrap().is_empty());
        }
        // A failure is written down, and not tried again the same day.
        let l = Linux::new("fedora", &["dnf"], "updates: all\n"); l.put("fails", ""); l.run(T0);
        assert_eq!(l.run(T0 + DAY).1["last"]["why"], "the updates failed"); assert!(l.run(T0 + DAY + 7200).0.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_distributions_own_package_manager_is_used_when_another_is_installed_too() {
        // GitHub's Ubuntu runner has apt-get in /usr/bin: a Fedora or openSUSE never takes the apt path because of it.
        for (os, m) in [("fedora", "dnf"), ("opensuse-leap", "zypper"), ("ubuntu", "apt-get")] {
            let l = Linux::new(os, &["apt-get", "dnf", "zypper"], "updates: security-packages\n"); l.run(T0);
            let (a, _) = l.run(T0 + DAY);
            assert!(!a.is_empty() && a.iter().all(|c| c.starts_with(m) || (m == "apt-get" && c.starts_with("dpkg "))), "{os}: {a:#?}");
        }
        for os in ["arch", "alpine"] {
            let l = Linux::new(os, &["apt-get", "dnf", "zypper"], "updates: all\n"); l.run(T0);
            let (a, r) = l.run(T0 + DAY); assert_eq!((a.len(), &r["state"]), (0, &json!("none")), "{os}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn work_that_starts_during_the_download_goes_first_with_every_package_manager() {
        for (os, m) in [("ubuntu", "apt-get"), ("fedora", "dnf"), ("opensuse-leap", "zypper")] {
            for (starts, why) in [("/usr/bin/conmon -c x -n pav-job_9 --exit-dir y\n", "pavilion work is running"), ("child\n", "pavilion work is running"), ("/usr/bin/conmon -c x -n theirs\n", "containers were started meanwhile")] {
                let l = Linux::new(os, &[m], "updates: security-packages\n"); l.run(T0); l.put("starts", starts);
                let (a, r) = l.run(T0 + DAY);
                assert!(a.last().unwrap().contains("download") || a.last().unwrap().contains(" -d "), "{m}: {a:#?}");
                assert_eq!((&r["state"], &r["why"], &r["held"], &r["last"]), (&json!("busy"), &json!(why), &json!(T0 + DAY), &Value::Null), "{m}");
                // The next hour, with nothing running: installed, under the mark the node reads, and no longer held.
                l.put("ps", ""); std::fs::remove_file(l.d.join("starts")).unwrap();
                let (_, r) = l.run(T0 + DAY + 3600);
                assert_eq!((&r["state"], &r["held"], &r["last"]["ok"], &r["last"]["count"]), (&json!("on"), &json!(0), &json!(true), &json!(1)), "{m}");
                let during: Value = serde_json::from_slice(&std::fs::read(l.d.join("while")).unwrap()).unwrap();
                assert!(installing(&during, T0 + DAY + 3600), "{during}");
            }
        }
        // Busy for days: since when stays the first day.
        let l = Linux::new("ubuntu", &["apt-get"], "updates: all\n"); l.run(T0); l.put("ps", "child\n"); l.run(T0 + DAY);
        assert_eq!(l.run(T0 + 5 * DAY).1["held"], T0 + DAY);
    }

    #[cfg(unix)]
    #[test]
    fn an_install_outlives_a_shutdown_and_one_the_power_cut_is_put_right() {
        let l = Linux::new("ubuntu", &["apt-get"], "updates: all\n"); l.run(T0); l.put("term", "");
        // `kill $PPID` from inside the install: the script waits for it and writes the result.
        let (_, r) = l.run(T0 + DAY);
        assert_eq!((&r["state"], &r["last"]["ok"], &r["last"]["count"]), (&json!("on"), &json!(true), &json!(1)));
        l.put("var/lib/pavilion-updates/result.json", "{\"state\":\"running\"}"); std::fs::remove_file(l.d.join("term")).unwrap(); l.put("ps", "child\n");
        let (_, r) = l.run(T0 + DAY + 3600);
        assert_eq!((&r["state"], &r["last"]["why"]), (&json!("busy"), &json!("it was cut short")));
        // Another package manager holds dpkg's lock: asked again.
        l.put("ps", ""); l.put("dpkg-locked", "");
        let (a, r) = l.run(T0 + DAY + 7200);
        assert!(a[0] == a[1] && a[0].starts_with("dpkg ") && r["last"]["ok"] == true, "{a:#?}");
    }

    #[cfg(unix)]
    #[test]
    fn what_boots_the_computer_is_left_the_owners_pins_stay_whole_and_the_log_is_roots() {
        let l = Linux::new("debian", &["apt-get"], "updates: all\n");
        let boot = ["raspi-firmware", "rpi-eeprom", "raspberrypi-kernel", "raspberrypi-bootloader", "proxmox-kernel-6.8", "pve-kernel-6.2", "u-boot-rpi", "flash-kernel", "grub-pc", "linux-image-x", "firmware-brcm80211", "dracut", "initramfs-tools-core", "intel-microcode"];
        l.put("plan", &boot.iter().chain(&["jq"]).map(|p| format!("Inst {p} [1] (2 X:1/y [arm64])\n")).collect::<String>());
        l.put("etc/apt/preferences", "Package: nginx\nPin: version 1.*\nPin-Priority: 1001"); // no last newline
        l.put("secret", "root:x"); std::os::unix::fs::symlink(l.d.join("secret"), l.d.join("var/log/pavilion-updates.log")).unwrap();
        l.run(T0); let (a, r) = l.run(T0 + DAY);
        assert!(a.last().unwrap().ends_with(" --no-remove jq=2"), "{a:#?}");
        assert_eq!(r["last"]["left"].as_array().unwrap().len(), boot.len());
        l.ceiling("updates: security-packages\n"); l.run(T0 + 2 * DAY); l.run(T0 + 3 * DAY);
        assert!(std::fs::read_to_string(l.d.join("pref")).unwrap().contains("Pin-Priority: 1001\n\nPackage: *\n"));
        assert_eq!(std::fs::read_to_string(l.d.join("secret")).unwrap(), "root:x");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(l.d.join("var/lib/pavilion-updates/log")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// The README's own command, with the paths and the hash of the test's copy.
    #[cfg(unix)]
    #[test]
    fn the_published_command_runs_only_the_published_script_and_install_refuses_a_place_others_can_write() {
        use sha2::Digest;
        let hash = |b: &[u8]| sha2::Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect::<String>();
        let readme = include_str!("../README.md");
        let i = readme.find("sudo sh -c 'set -eu; d=$(mktemp").expect("the README has the command");
        let cmd = &readme[i..i + readme[i..].find("\n```").unwrap()];
        assert!(cmd.contains(&hash(HELPER.as_bytes())), "linux/updates.sh changed: its SHA-256 in node/README.md is now {}", hash(HELPER.as_bytes()));
        let l = Linux::new("ubuntu", &["apt-get"], "updates: all\n"); l.put("stat", "0 755");
        std::fs::create_dir_all(l.d.join("home")).unwrap();
        let (text, theirs, root) = (std::fs::read(&l.sh).unwrap(), l.d.join("home/updates.sh"), l.d.join("etc/pavilion-node/updates.sh"));
        let cmd = cmd.replace(&hash(HELPER.as_bytes()), &hash(&text)).replace("/run/", &format!("{}/run/", l.d.display())).replace("~/.local/share/pavilion-node/updates.sh", theirs.to_str().unwrap());
        let go = |c: &str| { let o = std::process::Command::new("sh").args(["-c", c]).env("PATH", format!("{}/bin:/usr/bin:/bin:/sbin", l.d.display())).output().unwrap(); (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)) };
        // Changed by the node's user: nothing of it runs.
        std::fs::write(&theirs, format!("#!/bin/sh\necho OWNED > {}/owned\n", l.d.display())).unwrap();
        let (ok, said) = go(&cmd); assert!(!ok && !l.d.join("owned").exists() && !root.exists(), "{said}");
        std::fs::write(&theirs, &text).unwrap();
        let (ok, said) = go(&format!("sh {} install", theirs.display())); assert!(!ok && said.contains("Not from here") && !root.exists(), "{said}");
        let (ok, said) = go(&format!("cd {} && sh updates.sh install", l.d.display())); assert!(!ok && said.contains("Not from here"), "{said}");
        let (ok, said) = go(&cmd); assert!(ok && said.contains("From tomorrow"), "{said}");
        assert_eq!(std::fs::read(&root).unwrap(), text);
        assert_eq!(std::fs::read_dir(l.d.join("run")).unwrap().count(), 0, "its copy is gone");
    }

    #[cfg(unix)]
    #[test]
    fn the_linux_script_is_installed_and_removed_on_purpose_and_starts_nothing_at_once() {
        let l = Linux::new("ubuntu", &["apt-get"], "updates: all\n"); l.put("stat", "0 755");
        let sh = |a: &str| { let o = std::process::Command::new("sh").arg(&l.sh).arg(a).output().unwrap(); (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string()) };
        let (ok, said) = sh("install");
        assert!(ok && said.contains("From tomorrow") && said.contains("every package update"), "{said}");
        assert_eq!(std::fs::read(l.d.join("etc/pavilion-node/updates.sh")).unwrap(), std::fs::read(&l.sh).unwrap());
        let unit = std::fs::read_to_string(l.d.join("etc/systemd/system/pavilion-updates.service")).unwrap();
        assert!(unit.contains("\nExecStart=/bin/sh /etc/pavilion-node/updates.sh run\n") && unit.contains("\nKillMode=mixed\n") && unit.contains("\nTimeoutStartSec=infinity\n"), "{unit}");
        assert_eq!(l.asked(), ["systemctl daemon-reload", "systemctl enable --now pavilion-updates.timer"]);
        assert!(sh("remove").0 && !l.d.join("etc/pavilion-node/updates.sh").exists() && l.d.join("etc/pavilion-node/ceiling").exists());
        assert!(!sh("upgrade").0);
    }
}
