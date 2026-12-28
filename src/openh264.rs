//! Cisco's openh264, for H.264 streams of this machine's sandboxes (docs/STREAMS.md step 7, D4).
//!
//! How does a sandbox's busy screen play smoothly? It goes as video (H.264) instead of pictures, and the browser plays
//! it with its own decoder. Encoding H.264 takes a codec, and on Linux the one we use is Cisco's openh264: Cisco gives
//! its prebuilt library away and pays the H.264 patent royalties for it, but only under its terms
//! (node/licenses/openh264-BINARY_LICENSE.txt), which this module follows:
//!   1. **The owner's own computer downloads it, from Cisco.** It is never in our releases or images: switching it on
//!      fetches it from Cisco's own address and checks it against the SHA-256 Cisco published (pinned below).
//!   2. **The owner switches it on and off**: at the computer (`pavilion-node h264 on|off`), or on the machine's page in
//!      the console, where they accept this licence first and confirm with their passkey. The Gate then sends only
//!      `{t: "h264.set", on, id}`, and this node does exactly what `h264 on|off` does (`incoming`): the address, the
//!      version and the hashes are this file's own, so nothing the Gate sends can change what is downloaded.
//!      `h264: local-only` in the root-owned ceiling refuses the console's "on" (ceiling.rs); "off" always works. It is
//!      off until they switch it on.
//!   3. **Where they switch it, it says** "OpenH264 Video Codec provided by Cisco Systems, Inc." (here, and the console).
//!   4. **The licence text** is shipped with the node (licenses/, `pavilion-node h264 license`) and printed when they
//!      switch it on (the console shows the same text before its switch). Its patent licence covers personal use and
//!      uses with no remuneration; the text says so, and the owner decides whether that fits theirs.
//!
//! The node never loads the library itself. stream.rs copies it into a sandbox with `pavilion-h264` (screen-h264/),
//! which loads it there, and checks every frame that comes back. Cloud computers don't use it: they run on Cloudflare,
//! which is not the end user's device that Cisco's licence asks for.
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The words Cisco's licence asks for where the codec is switched on and off.
pub const NOTICE: &str = "OpenH264 Video Codec provided by Cisco Systems, Inc.";
/// Cisco's binary licence, as published at http://www.openh264.org/BINARY_LICENSE.txt (v1.0).
pub const LICENSE: &str = include_str!("../licenses/openh264-BINARY_LICENSE.txt");
const BASE: &str = "https://ciscobinary.openh264.org/";
/// The version pinned in BUILDS.
const VERSION: &str = "2.7.0";

/// One of Cisco's Linux builds: the sandbox's processor (`uname -m`), Cisco's file, and both SHA-256s (the .bz2 as
/// downloaded; the library, as Cisco publishes it in `<file>.signed.sha256.txt`).
#[derive(Debug)]
pub struct Build { pub arch: &'static str, pub file: &'static str, pub bz2_sha256: &'static str, pub so_sha256: &'static str }
/// openh264 2.7.0 (22 Oct 2026), the hashes checked against Cisco's published ones on 30 Nov 2026.
pub static BUILDS: [Build; 2] = [
    Build { arch: "x86_64", file: "libopenh264-2.7.0-linux64.8.so", bz2_sha256: "44ad0dd2c5af2bac84d26f89f2eb4e268708b8739323d15d33837f7221ce4980", so_sha256: "1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3" },
    Build { arch: "aarch64", file: "libopenh264-2.7.0-linux-arm64.8.so", bz2_sha256: "74c7a1d02003d80daf2b4bc7bbb02f73e5548debd4c158b495e1f83d80ebd136", so_sha256: "9ac664b0154fd0868491c2a904397b8a05779874c0603b8b1f16ad15de1ffd82" },
];
/// Cisco's files are about 630 kB compressed and 1.7 MB as libraries.
const MAX_BZ2: usize = 4 << 20;
const MAX_SO: usize = 8 << 20;

fn dir() -> PathBuf { crate::state::root().join("openh264") }
fn on_file_in(d: &Path) -> PathBuf { d.join("on") }
/// Whether the owner switched it on.
pub fn enabled() -> bool { on_file_in(&dir()).is_file() }
/// The build for a sandbox's processor (`uname -m`).
pub fn build_for(uname_m: &str) -> Option<&'static Build> {
    let a = match uname_m.trim() { "aarch64" | "arm64" => "aarch64", "x86_64" | "amd64" => "x86_64", _ => return None };
    BUILDS.iter().find(|b| b.arch == a)
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn sha(b: &[u8]) -> String { hex(&crate::signing::sha256(b)) }

/// The library for a sandbox's processor, read and checked again: None when it's off, missing, or not Cisco's file.
pub fn library(uname_m: &str) -> Option<Vec<u8>> {
    if !enabled() { return None; }
    let b = build_for(uname_m)?;
    let bytes = std::fs::read(dir().join(b.file)).ok().filter(|x| x.len() <= MAX_SO)?;
    if sha(&bytes) != b.so_sha256 { eprintln!("openh264: {} isn't Cisco's file any more; H.264 is off until `pavilion-node h264 on` again", b.file); return None; }
    Some(bytes)
}

/// Cisco's .bz2 as downloaded, checked and opened: the library's bytes, or why not.
pub fn unpack(b: &Build, bz2: &[u8]) -> Result<Vec<u8>> {
    if sha(bz2) != b.bz2_sha256 { bail!("{}.bz2 isn't the file Cisco published (its SHA-256 differs)", b.file); }
    let so = crate::bzip2::decode(bz2, MAX_SO).map_err(|e| anyhow!("{}.bz2: {e}", b.file))?;
    if sha(&so) != b.so_sha256 { bail!("{} isn't the library Cisco published (its SHA-256 differs)", b.file); }
    Ok(so)
}

/// Cisco's address for a build: BASE and a file named in BUILDS, nothing else.
fn url_of(b: &Build) -> String { format!("{BASE}{}.bz2", b.file) }

/// One file from Cisco: no redirects, at most MAX_BZ2 bytes.
async fn fetch_cisco(http: reqwest::Client, url: String) -> Result<Vec<u8>> {
    use futures_util::StreamExt;
    let res = http.get(&url).send().await.with_context(|| format!("downloading {url}"))?;
    if !res.status().is_success() { bail!("{url}: {}", res.status()); }
    let mut body = Vec::new();
    let mut s = res.bytes_stream();
    while let Some(chunk) = s.next().await {
        body.extend_from_slice(&chunk.with_context(|| format!("downloading {url}"))?);
        if body.len() > MAX_BZ2 { bail!("{url} is bigger than Cisco's file"); }
    }
    Ok(body)
}
fn http() -> Result<reqwest::Client> {
    Ok(crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(120)).build()?)
}

/// Whether a build's library is in `d` and is Cisco's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Here { Checked, Missing, Mismatch }
fn here_in(d: &Path, b: &Build) -> Here {
    match std::fs::read(d.join(b.file)) {
        Err(_) => Here::Missing,
        Ok(x) if x.len() > MAX_SO || sha(&x) != b.so_sha256 => Here::Mismatch,
        Ok(_) => Here::Checked,
    }
}

/// Who switched it on: the person at this computer, or its owner on the machine's page in the console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By { Here, Console }

/// Switching on, the one way both doors share: each build fetched from Cisco's address (unless its checked file is
/// already here), checked against Cisco's SHA-256 and kept; on only once every build is here. Returns, per build, whether
/// it was downloaded now. `fetch` is only ever given Cisco's URLs (`url_of`); tests pass a stand-in.
async fn turn_on_in<F, Fut>(d: &Path, builds: &'static [Build], fetch: F, by: By) -> Result<Vec<(&'static Build, bool)>>
where F: Fn(String) -> Fut, Fut: std::future::Future<Output = Result<Vec<u8>>> {
    std::fs::create_dir_all(d)?;
    let mut done = Vec::new();
    for b in builds {
        if here_in(d, b) == Here::Checked { done.push((b, false)); continue; }
        let body = fetch(url_of(b)).await?;
        if body.len() > MAX_BZ2 { bail!("{} is bigger than Cisco's file", url_of(b)); }
        let so = tokio::task::spawn_blocking(move || unpack(b, &body)).await??;
        crate::state::write_private(&d.join(b.file), &so)?;
        done.push((b, true));
    }
    let who = match by { By::Here => "switched on by this computer's owner", By::Console => "switched on by this computer's owner, from the pavilion's console" };
    std::fs::write(on_file_in(d), format!("{who}\n{NOTICE}\n"))?;
    Ok(done)
}
/// Switching off: the switch and Cisco's library both removed.
fn turn_off_in(d: &Path, builds: &[Build]) {
    let _ = std::fs::remove_file(on_file_in(d));
    for b in builds { let _ = std::fs::remove_file(d.join(b.file)); }
}

/// Why this computer's sandboxes can't use it at all: they are Linux VMs on a Mac or on Linux, and the node runs no
/// sandboxes on Windows.
fn platform_why() -> Option<&'static str> {
    if cfg!(any(target_os = "macos", target_os = "linux")) { None } else { Some("this computer runs no sandboxes (H.264 for sandboxes needs a Mac or Linux)") }
}

/// What the inventory says (and the console shows): on or off, the version, each build's file, why it can't be used
/// when it can't, and whether the console may switch it on here (the ceiling's `h264:` line).
pub fn state() -> Value { let (lo, why) = crate::ceiling::h264_local_only(); state_in(&dir(), &BUILDS, platform_why(), lo, why) }
fn state_in(d: &Path, builds: &[Build], platform: Option<&str>, local_only: bool, local_why: Option<String>) -> Value {
    let on = on_file_in(d).is_file();
    // Hashed only when it's on or a file is there (two 1.7 MB files, a few milliseconds).
    let here: Vec<(&Build, Here)> = builds.iter().map(|b| (b, if on || d.join(b.file).exists() { here_in(d, b) } else { Here::Missing })).collect();
    let why = if let Some(p) = platform { Some(p.to_string()) }
        else if on && here.iter().any(|(_, h)| *h == Here::Mismatch) { Some("a file of Cisco's library here isn't Cisco's any more (its SHA-256 differs), so streams use pictures: switch it on again".to_string()) }
        else if on && here.iter().any(|(_, h)| *h == Here::Missing) { Some("Cisco's library isn't here any more, so streams use pictures: switch it on again".to_string()) }
        else { None };
    let by = if !on { Value::Null }
        else if std::fs::read_to_string(on_file_in(d)).unwrap_or_default().lines().next().unwrap_or("").contains("console") { json!("console") } else { json!("here") };
    json!({
        "on": on, "usable": on && why.is_none(), "why": why, "version": VERSION, "notice": NOTICE, "by": by,
        "builds": here.iter().map(|(b, h)| json!({ "arch": b.arch, "file": b.file, "state": match h { Here::Checked => "checked", Here::Missing => "missing", Here::Mismatch => "mismatch" } })).collect::<Vec<_>>(),
        // The console's switch here: `allowed`, or `local-only` (the ceiling says so, or its h264: line has a mistake).
        "remote": if local_only { "local-only" } else { "allowed" }, "remote_why": local_why,
    })
}

/* ---------- the console's switch (docs/STREAMS.md step 7): {t: "h264.set", on, id} from the Gate ---------- */

/// The least time between two downloads a signal starts: a Gate sending on, off, on… in a loop would otherwise have this
/// computer fetch Cisco's files again and again.
const SIGNAL_DOWNLOAD_EVERY_S: u64 = 300;
static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LAST_DOWNLOAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

/// What the console may do here, decided before anything is fetched.
fn remote_allowed(on: bool, platform: Option<&str>, local_only: bool, local_why: Option<&str>) -> Result<(), String> {
    if let Some(p) = platform { return Err(p.to_string()); }
    // Off only ever removes; it works from the console whatever the ceiling says.
    if on && local_only {
        return Err(match local_why {
            Some(w) => w.to_string(),
            None => "this computer's ceiling says `h264: local-only`: switch it on at the computer, with `pavilion-node h264 on`".to_string(),
        });
    }
    Ok(())
}
/// Whether a signal may start a download now, `last` being when the previous one did (0: never).
fn download_due(last: u64, now: u64) -> bool { last == 0 || now >= last + SIGNAL_DOWNLOAD_EVERY_S }

/// The Gate's signal. True when the message was one (done, or refused with why); the answer goes back on the socket as
/// `{t: "h264.state", id, ok, error?, h264}`, `h264` being `state()` afterwards.
pub fn incoming(v: &Value, out: &tokio::sync::mpsc::UnboundedSender<Value>) -> bool {
    if v["t"] != "h264.set" { return false; }
    let id = v["id"].as_str().filter(|s| (1..=40).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).map(str::to_string);
    let on = v["on"].as_bool();
    let out = out.clone();
    tokio::spawn(async move {
        let r = match on { Some(on) => remote_switch(on).await, None => Err("on is true or false".to_string()) };
        if let Err(e) = &r { eprintln!("h264: the console's switch was refused: {e}"); }
        let _ = out.send(json!({ "t": "h264.state", "id": id, "ok": r.is_ok(), "error": r.err(), "h264": state() }));
    });
    true
}
async fn remote_switch(on: bool) -> Result<(), String> {
    if !crate::state::first() { return Err("this switch is the whole computer's: use it from the first pavilion it joined, or on the computer (pavilion-node h264 on)".into()); }
    use std::sync::atomic::Ordering;
    let (lo, why) = crate::ceiling::h264_local_only();
    remote_allowed(on, platform_why(), lo, why.as_deref())?;
    if BUSY.swap(true, Ordering::SeqCst) { return Err("it is already switching; try again in a minute".into()); }
    struct Done;
    impl Drop for Done { fn drop(&mut self) { BUSY.store(false, std::sync::atomic::Ordering::SeqCst); } }
    let _done = Done;
    if !on {
        turn_off_in(&dir(), &BUILDS);
        eprintln!("h264: switched off from the console: Cisco's library is removed; streams that start from now on are sent as pictures. {NOTICE}");
        return Ok(());
    }
    if BUILDS.iter().any(|b| here_in(&dir(), b) != Here::Checked) {
        let now = now_s();
        if !download_due(LAST_DOWNLOAD.load(Ordering::SeqCst), now) { return Err("it downloaded Cisco's library less than 5 minutes ago; try again in a few minutes".into()); }
        LAST_DOWNLOAD.store(now, Ordering::SeqCst);
    }
    let http = http().map_err(|e| e.to_string())?;
    let done = turn_on_in(&dir(), &BUILDS, |u| fetch_cisco(http.clone(), u), By::Console).await.map_err(|e| format!("{e:#}"))?;
    eprintln!("h264: switched on from the console: Cisco's openh264 {VERSION} ({}), checked against Cisco's SHA-256. {NOTICE}",
        done.iter().map(|(b, d)| format!("{} {}", b.arch, if *d { "downloaded from Cisco" } else { "already here" })).collect::<Vec<_>>().join(", "));
    Ok(())
}

/// `pavilion-node h264 on|off|status|license`.
pub async fn cli(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("on") => {
            println!("H.264 for this machine's sandbox streams.\n{NOTICE}\n");
            println!("Downloading Cisco's openh264 {VERSION} from {BASE} (its licence: `pavilion-node h264 license`)…");
            let http = http()?;
            for (b, downloaded) in turn_on_in(&dir(), &BUILDS, |u| fetch_cisco(http.clone(), u), By::Here).await? {
                println!("  {} ({}): {}", b.file, b.arch, if downloaded { "checked against Cisco's SHA-256" } else { "already here, checked against Cisco's SHA-256" });
            }
            println!("\nOn. Streams that start from now on are sent as H.264 while every viewer's browser plays it.");
            println!("{LICENSE}");
            println!("Switch it off with `pavilion-node h264 off`.");
            Ok(())
        }
        Some("off") => {
            turn_off_in(&dir(), &BUILDS);
            println!("Off: Cisco's library is removed, and streams that start from now on are sent as pictures (tiles).\n{NOTICE}");
            Ok(())
        }
        Some("status") | None => {
            println!("H.264 for sandbox streams: {}\n{NOTICE}", if enabled() { "on" } else { "off (`pavilion-node h264 on` downloads Cisco's openh264)" });
            for b in &BUILDS {
                println!("  {} ({}): {}", b.file, b.arch, match here_in(&dir(), b) { Here::Checked => "here, checked", Here::Missing => "not here", Here::Mismatch => "here, but not Cisco's file" });
            }
            let (lo, why) = crate::ceiling::h264_local_only();
            println!("From the console: {}", match (lo, why) {
                (_, Some(w)) => format!("off works; on is refused ({w})"),
                (true, None) => "off works; on is refused (the ceiling says `h264: local-only`)".into(),
                (false, None) => "its owner may switch it on (after accepting Cisco's licence) or off".into(),
            });
            Ok(())
        }
        Some("license") => { println!("{LICENSE}"); Ok(()) }
        Some(other) => bail!("`pavilion-node h264 {other}`? It takes on, off, status or license"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn builds_for_each_processor() {
        assert_eq!(build_for("aarch64\n").unwrap().file, "libopenh264-2.7.0-linux-arm64.8.so");
        assert_eq!(build_for("x86_64").unwrap().file, "libopenh264-2.7.0-linux64.8.so");
        assert!(build_for("riscv64").is_none());
        for b in &BUILDS { assert!(b.bz2_sha256.len() == 64 && b.so_sha256.len() == 64); }
    }

    /// Only Cisco's exact file is taken: anything else fails before it is opened.
    #[test]
    fn only_cisco_s_file_is_taken() {
        let e = unpack(&BUILDS[0], b"BZh9 not cisco").unwrap_err().to_string();
        assert!(e.contains("SHA-256"), "{e}");
    }

    /// The licence's notice is the exact sentence it asks for, and its whole text ships with the node.
    #[test]
    fn the_notice_and_the_licence() {
        assert_eq!(NOTICE, "OpenH264 Video Codec provided by Cisco Systems, Inc.");
        assert!(LICENSE.contains(&format!("\"{NOTICE}\"")) && LICENSE.contains("AVC/H.264 Patent Portfolio License Conditions") && LICENSE.contains("Copyright © 2014 Cisco Systems, Inc."));
    }

    /// A stand-in for Cisco's file: "not really a library, a test stand-in\n", compressed by bzip2 -9.
    const FAKE_BZ2: &str = "425a6839314159265359b6f4df6900000cd1800010400636259c202000222313264f4214c001349c56c2da4394f2c41a50794731da6593bc2381f177245385090b6f4df690";
    static FAKE: [Build; 1] = [Build { arch: "aarch64", file: "libfake.so", bz2_sha256: "efdd5fe07225516ca97b47a0e4652a361e39eab841304593f6baa00ffe9a3983", so_sha256: "efb5335a4bd69faa4dae26548a9b06a481db4ea55f73709d9156316e06333ed1" }];
    fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pavilion-openh264-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Switching on fetches only Cisco's address for each build, keeps the file only when its hashes are the pinned ones,
    /// and reports it; a second "on" fetches nothing; "off" removes it all. The fetch is a stand-in: nothing is downloaded.
    #[tokio::test]
    async fn on_fetches_only_cisco_s_address_and_off_removes_it() {
        let d = tmp("on");
        let asked = std::sync::Mutex::new(Vec::<String>::new());
        let fetch = |u: String| { asked.lock().unwrap().push(u); async { Ok(unhex(FAKE_BZ2)) } };
        let done = turn_on_in(&d, &FAKE, &fetch, By::Console).await.unwrap();
        assert_eq!(done.len(), 1); assert!(done[0].1);
        assert_eq!(*asked.lock().unwrap(), vec!["https://ciscobinary.openh264.org/libfake.so.bz2".to_string()]);
        let s = state_in(&d, &FAKE, None, false, None);
        assert_eq!((s["on"].clone(), s["usable"].clone(), s["by"].clone(), s["builds"][0]["state"].clone()), (json!(true), json!(true), json!("console"), json!("checked")));
        assert_eq!(s["notice"], NOTICE); assert_eq!(s["version"], VERSION); assert_eq!(s["remote"], "allowed"); assert!(s["why"].is_null());
        // Already here and checked: nothing is fetched again.
        let n = AtomicUsize::new(0);
        let again = turn_on_in(&d, &FAKE, |_u| { n.fetch_add(1, Ordering::SeqCst); async { Ok(Vec::new()) } }, By::Here).await.unwrap();
        assert_eq!((n.load(Ordering::SeqCst), again[0].1), (0, false));
        assert_eq!(state_in(&d, &FAKE, None, false, None)["by"], "here");
        turn_off_in(&d, &FAKE);
        let s = state_in(&d, &FAKE, None, false, None);
        assert_eq!((s["on"].clone(), s["builds"][0]["state"].clone()), (json!(false), json!("missing")));
        assert!(!d.join("libfake.so").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A file that isn't Cisco's (a server or a path in between handing back something else) is never kept, and it stays off.
    #[tokio::test]
    async fn a_file_that_isn_t_cisco_s_leaves_it_off() {
        let d = tmp("bad");
        let e = turn_on_in(&d, &FAKE, |_u| async { Ok(b"BZh9 something else".to_vec()) }, By::Console).await.unwrap_err().to_string();
        assert!(e.contains("SHA-256"), "{e}");
        assert!(!on_file_in(&d).exists() && !d.join("libfake.so").exists());
        let e = turn_on_in(&d, &FAKE, |_u| async { Err(anyhow!("offline")) }, By::Console).await.unwrap_err().to_string();
        assert!(e.contains("offline"));
        assert_eq!(state_in(&d, &FAKE, None, false, None)["on"], false);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The inventory says why it can't be used: switched on but the file is gone, or no longer Cisco's; the wrong platform.
    #[tokio::test]
    async fn the_state_says_why_not() {
        let d = tmp("why");
        turn_on_in(&d, &FAKE, |_u| async { Ok(unhex(FAKE_BZ2)) }, By::Console).await.unwrap();
        std::fs::write(d.join("libfake.so"), b"changed").unwrap();
        let s = state_in(&d, &FAKE, None, false, None);
        assert_eq!((s["usable"].clone(), s["builds"][0]["state"].clone()), (json!(false), json!("mismatch")));
        assert!(s["why"].as_str().unwrap().contains("SHA-256"));
        std::fs::remove_file(d.join("libfake.so")).unwrap();
        assert!(state_in(&d, &FAKE, None, false, None)["why"].as_str().unwrap().contains("isn't here"));
        let s = state_in(&d, &FAKE, Some("this computer runs no sandboxes"), true, Some("a mistake".into()));
        assert_eq!((s["why"].clone(), s["remote"].clone(), s["remote_why"].clone()), (json!("this computer runs no sandboxes"), json!("local-only"), json!("a mistake")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The console may switch it off always, on only where the ceiling doesn't say `h264: local-only`; and a signal
    /// starts at most one download per five minutes.
    #[test]
    fn what_the_console_may_do() {
        assert!(remote_allowed(true, None, false, None).is_ok());
        assert!(remote_allowed(false, None, true, None).is_ok());
        assert!(remote_allowed(true, None, true, None).unwrap_err().contains("local-only"));
        assert_eq!(remote_allowed(true, None, true, Some("a mistake")).unwrap_err(), "a mistake");
        assert!(remote_allowed(false, Some("no sandboxes"), false, None).is_err());
        assert!(download_due(0, 1_000) && !download_due(1_000, 1_299) && download_due(1_000, 1_300));
    }

    /// A message that isn't the signal is left for others; the signal is taken whatever its id says.
    #[tokio::test]
    async fn only_the_signal_is_taken() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        assert!(!incoming(&json!({ "t": "node.update" }), &tx));
        // `on` missing: refused (on its own task), never guessed.
        assert!(incoming(&json!({ "t": "h264.set", "id": "../../x" }), &tx));
    }
}
