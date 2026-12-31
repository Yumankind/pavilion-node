//! The node updates itself, only with a release our release key signed (docs/MACHINES.md §4b point 4, §9 #13, §10,
//! docs/NODE-RELEASE.md "Two keys"). Off by default: the root-owned ceiling's `updates: node-only` (or higher) turns it
//! on; with `updates: notify`, the default, the node only says a newer one exists.
//!
//! Two keys, each able to do one thing:
//! - **the release key** says *what* to install: `release.json` (version, and each platform's file with its SHA-256 and
//!   size), signed once per release by a key in `release/release-keys.json` (release_keys.rs): the owner's YubiKey as
//!   `release.json.sig`, or, until it is retired, the minisign release key as `release.json.minisig`; and, once the list
//!   has a post-quantum key, `release.json.pq.sig` as well;
//! - **the freshness key** (`release/freshness.pub`, signed monthly by a workflow) says *that it is still current*:
//!   `freshness.json` names the exact release.json (version and SHA-256 of its bytes) and lasts at most 90 days. Stolen,
//!   it can only keep a machine on an older release a while; it can never make one install anything.
//!
//! What is checked, on this machine, before anything is replaced, in this order:
//! - `release.json` is signed by a release key built into this binary;
//! - it is for `pavilion-node`, with a version, a minimum version, `issued_at` (and, if it has one, an unexpired
//!   `expires_at` no more than 90 days after it);
//! - `freshness.json` is signed by the freshness key, for `pavilion-node`, for exactly this release.json, not expired,
//!   not issued in the future, and not older than freshness this machine has already seen;
//! - release.json isn't older than release metadata this machine has already seen (`release-seen.json`): so an old
//!   signed release can't be replayed to hold a machine back;
//! - the file for this platform is named, with a SHA-256 and a size;
//! - its version is newer than this one: never a downgrade, never the same version again;
//! - the downloaded file has that SHA-256 and size, and the new binary says it is that version; on a Mac, Pavilion
//!   Node.app's code signature verifies too.
//!
//! Then the version running now is kept in the state folder (rollback.rs), it is swapped in (one rename on Linux; an
//! atomic swap of the app on a Mac), and the node starts itself again with the same arguments, only once no job, hosted
//! role or media job is running. The new version is on trial until it reaches the Gate and completes a heartbeat; if it
//! keeps stopping or never gets there, the kept one goes back and that release isn't installed again (rollback.rs). The
//! Gate only signals "there's one" (`{t: "node.update"}`); the node also looks once a day by itself.
//!
//! A cool-down (docs/MACHINES.md §4b point 6): the node waits `update_wait_days` (config.json, 2 to 90, default 7)
//! after a release's signed `issued_at` before it replaces itself, so a release that turns out bad has that long to be
//! noticed and withdrawn first. A signed `min_version` above this version shortens the wait to one day, never to none:
//! whoever holds the release key can set that too, so a stolen key still meets a day's wait, not an instant install.
//! `pavilion-node update`, the person at the machine, is not held.
use crate::minisign::{self, PublicKey};
use crate::release_keys::{self, ReleaseKey};
use crate::state;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const DEFAULT_URL: &str = "https://github.com/Yumankind/pavilion-node/releases/latest/download/release.json";
const MAX_META: usize = 64 * 1024;
/// freshness.json and a signature are a few hundred bytes.
const MAX_SMALL: usize = 4096;
const MAX_FILE: u64 = 400 * 1024 * 1024;
/// freshness.json (and release.json, if it has an expiry) may say it lasts at most this long.
const MAX_LIFE_S: u64 = 90 * 86_400;
/// How far ahead of this machine's clock an `issued_at` may be.
const CLOCK_SLACK_S: u64 = 3600;
/// The code requirement a new Pavilion Node.app must meet: Apple's Developer ID chain, our team (docs/NODE-RELEASE.md).
pub const MAC_REQUIREMENT: &str = "anchor apple generic and certificate leaf[subject.OU] = \"69255896D3\"";
/// A signal from the Gate starts a look at most this often; the daily look goes on regardless.
const SIGNAL_EVERY_S: u64 = 600;
/// The cool-down after a release's `issued_at`, in days: config.json's `update_wait_days`, kept within these.
pub const WAIT_DAYS_DEFAULT: u64 = 7;
pub const WAIT_DAYS_MIN: u64 = 2;
pub const WAIT_DAYS_MAX: u64 = 90;

/// The cool-down this machine keeps: config.json's `update_wait_days`, or the default; never under the minimum.
pub fn wait_days() -> u64 { wait_days_of(&state::config()["update_wait_days"]) }
fn wait_days_of(v: &Value) -> u64 { v.as_u64().map_or(WAIT_DAYS_DEFAULT, |d| d.clamp(WAIT_DAYS_MIN, WAIT_DAYS_MAX)) }

/// How long a release says this version is too old waits: a day (or less, if the cool-down is shorter, which it never is).
pub const FORCED_WAIT_DAYS: u64 = 1;

/// Until when a release issued at `issued_at` waits before this machine installs it by itself, or None when it may go
/// now. The cool-down is `wait_days`; when this version is below the release's signed minimum, one day.
pub fn held_until(issued_at: u64, now_s: u64, wait_days: u64, current: Version, min_version: Version) -> Option<u64> {
    let days = wait_days.clamp(WAIT_DAYS_MIN, WAIT_DAYS_MAX);
    let days = if current < min_version { days.min(FORCED_WAIT_DAYS) } else { days };
    let until = issued_at.saturating_add(days * 86_400);
    (now_s < until).then_some(until)
}

/* ================================================================ the ceiling's update level */

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level { Notify, NodeOnly, SecurityPackages, All }
impl Level {
    pub fn word(self) -> &'static str { match self { Level::Notify => "notify", Level::NodeOnly => "node-only", Level::SecurityPackages => "security-packages", Level::All => "all" } }
    pub fn parse(s: &str) -> Option<Level> { Some(match s { "notify" => Level::Notify, "node-only" => Level::NodeOnly, "security-packages" => Level::SecurityPackages, "all" => Level::All, _ => return None }) }
}

/// `updates:` at the left edge of the ceiling. It lets more happen, so only a file the node trusts (root's) counts;
/// anything else, or a word it doesn't know, is `notify`, with why.
pub fn level() -> (Level, Option<String>) {
    let p = crate::ceiling::path();
    let Ok(text) = crate::ceiling::read(&p) else { return (Level::Notify, None) };
    let Some(v) = crate::orders::ceiling_line(&text, "updates") else { return (Level::Notify, None) };
    if let Err(why) = crate::ceiling::trusted(&p) { return (Level::Notify, Some(format!("{why}; updates stay at notify"))); }
    match Level::parse(&v) { Some(l) => (l, None), None => (Level::Notify, Some(format!("updates: {v:?} isn't notify, node-only, security-packages or all; updates stay at notify"))) }
}

/* ================================================================ versions, times, the metadata */

pub type Version = (u64, u64, u64);
pub fn parse_version(s: &str) -> Option<Version> {
    let mut it = s.split('.');
    let mut n = || -> Option<u64> { let p = it.next()?; if p.is_empty() || p.len() > 6 || !p.bytes().all(|b| b.is_ascii_digit()) { return None; } p.parse().ok() };
    let v = (n()?, n()?, n()?);
    it.next().is_none().then_some(v)
}
pub fn version_text(v: Version) -> String { format!("{}.{}.{}", v.0, v.1, v.2) }
pub fn current() -> Version { parse_version(env!("CARGO_PKG_VERSION")).unwrap_or((0, 0, 0)) }

/// ISO 8601 in UTC, `2026-11-27T12:00:00Z`, to Unix seconds.
pub fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' { return None; }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { let t = &s[r]; t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok()).flatten() };
    let (y, m, d, hh, mm, ss) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 { return None; }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// Which file of a release this computer runs.
pub fn platform() -> Option<&'static str> {
    if cfg!(target_os = "macos") { Some("macos") }
    else if cfg!(all(target_os = "linux", target_arch = "x86_64")) { Some("linux-x86_64") }
    else if cfg!(all(target_os = "linux", target_arch = "aarch64")) { Some("linux-aarch64") }
    else { None }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    pub version: Version, pub min_version: Version, pub issued_at: u64,
    /// Until when this machine may install it: freshness.json's expiry (or release.json's own, if sooner).
    pub expires_at: u64, pub expires_text: String,
    /// freshness.json's issued_at, kept so an older one is refused next time.
    pub fresh_issued_at: u64,
    /// The release key that signed release.json.
    pub signer: String,
    pub url: String, pub sha256: String, pub size: u64, pub name: String,
}

/// The newest release metadata and freshness this machine has accepted: anything older is a replay.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seen { pub version: Version, pub issued_at: u64, pub fresh_issued_at: u64 }

/// What a node trusts: the release keys and the freshness key.
pub struct Trust { pub release: Vec<ReleaseKey>, pub freshness: PublicKey }

/// What was fetched: release.json, its signatures (either may be missing), freshness.json and its signature.
pub struct Fetched<'a> { pub meta: &'a [u8], pub sig: Option<&'a [u8]>, pub minisig: Option<&'a str>, pub pq: Option<&'a [u8]>, pub fresh: &'a [u8], pub fresh_sig: &'a str }

/// freshness.json, checked: signed by the freshness key, for pavilion-node, for exactly `meta` (version and the SHA-256
/// of its bytes), lasting at most 90 days, current, and not older than the newest this machine has seen.
#[derive(Clone, Debug, PartialEq)]
pub struct Freshness { pub issued_at: u64, pub expires_at: u64, pub expires_text: String }
pub fn check_freshness(fresh: &[u8], sig: &str, fk: &PublicKey, meta: &[u8], version: Version, seen_issued_at: u64, now_s: u64) -> Result<Freshness, String> {
    use sha2::{Digest, Sha256};
    if fresh.len() > MAX_SMALL { return Err("freshness.json is too long".into()); }
    minisign::verify(fk, fresh, sig).map_err(|e| format!("freshness.json refused: {e}"))?;
    let f: Value = serde_json::from_slice(fresh).map_err(|_| "freshness.json isn't JSON")?;
    if f["v"] != 1 || f["product"] != "pavilion-node" { return Err("freshness.json isn't for pavilion-node".into()); }
    if f["release_version"].as_str().and_then(parse_version) != Some(version) { return Err(format!("freshness.json is for another release than {}", version_text(version))); }
    let sha: String = Sha256::digest(meta).iter().map(|b| format!("{b:02x}")).collect();
    if f["release_sha256"].as_str() != Some(sha.as_str()) { return Err("freshness.json is for another release.json (its SHA-256 differs)".into()); }
    let issued_at = f["issued_at"].as_str().and_then(parse_time).ok_or("freshness.json's issued_at is an ISO 8601 time in UTC")?;
    let expires_text = f["expires_at"].as_str().unwrap_or_default();
    let expires_at = parse_time(expires_text).ok_or("freshness.json's expires_at is an ISO 8601 time in UTC")?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_LIFE_S { return Err("freshness.json's lifetime is wrong (at most 90 days)".into()); }
    if now_s >= expires_at { return Err(format!("freshness.json expired on {expires_text} (it is signed again every month; an old one isn't trusted)")); }
    if issued_at > now_s + CLOCK_SLACK_S { return Err("freshness.json was issued in the future (check this computer's clock)".into()); }
    if issued_at < seen_issued_at { return Err("freshness.json is older than one this machine has already seen: refused as a replay".into()); }
    Ok(Freshness { issued_at, expires_at, expires_text: expires_text.into() })
}

/// Checks everything fetched, in order: release.json's signature, its fields, freshness.json, replay, this platform's
/// file. Ok: what it offers for this platform (newer or not is the caller's question).
pub fn check_update(got: &Fetched, trust: &Trust, seen: Option<Seen>, now_s: u64, platform: &str) -> Result<Release, String> {
    let meta = got.meta;
    if meta.len() > MAX_META { return Err("the release metadata is too long".into()); }
    if got.sig.is_some_and(|s| s.len() > MAX_SMALL) || got.minisig.is_some_and(|s| s.len() > MAX_SMALL) || got.pq.is_some_and(|s| s.len() > release_keys::MAX_PQ_ENVELOPE) { return Err("the release signature is too long".into()); }
    let signer = release_keys::verify_release(&trust.release, meta, got.sig, got.minisig, got.pq).map_err(|e| format!("release metadata refused: {e}"))?;
    let m: Value = serde_json::from_slice(meta).map_err(|_| "the release metadata isn't JSON")?;
    if m["v"] != 1 || m["product"] != "pavilion-node" { return Err("the signed metadata isn't for pavilion-node".into()); }
    let version = m["version"].as_str().and_then(parse_version).ok_or("the release has no version")?;
    let min_version = m["min_version"].as_str().and_then(parse_version).ok_or("the release has no minimum version")?;
    if min_version > version { return Err("the release's minimum version is above the release itself".into()); }
    let issued_at = m["issued_at"].as_str().and_then(parse_time).ok_or("issued_at is an ISO 8601 time in UTC")?;
    if issued_at > now_s + CLOCK_SLACK_S { return Err("the release metadata was issued in the future (check this computer's clock)".into()); }
    // No longer needed (freshness bounds time), but honoured when an older release.json has one.
    let own_expiry = match m.get("expires_at") {
        None => None,
        Some(e) => {
            let t = e.as_str().and_then(parse_time).ok_or("expires_at is an ISO 8601 time in UTC")?;
            if t <= issued_at || t - issued_at > MAX_LIFE_S { return Err("the release metadata's lifetime is wrong".into()); }
            if now_s >= t { return Err(format!("the release metadata expired on {}", e.as_str().unwrap_or_default())); }
            Some((t, e.as_str().unwrap_or_default().to_string()))
        }
    };
    let fresh = check_freshness(got.fresh, got.fresh_sig, &trust.freshness, meta, version, seen.map_or(0, |s| s.fresh_issued_at), now_s)?;
    if let Some(s) = seen {
        if issued_at < s.issued_at || version < s.version { return Err(format!("this is older than release metadata this machine has already seen ({}): refused as a replay", version_text(s.version))); }
    }
    let (expires_at, expires_text) = match own_expiry { Some((t, text)) if t < fresh.expires_at => (t, text), _ => (fresh.expires_at, fresh.expires_text.clone()) };
    let base = m["base_url"].as_str().unwrap_or_default();
    let local = cfg!(debug_assertions) && (base.starts_with("http://127.0.0.1:") || base.starts_with("http://localhost:"));
    if !(base.starts_with("https://") || local) || !base.ends_with('/') || base.len() > 300 { return Err("base_url is an https address ending in /".into()); }
    let f = &m["files"][platform];
    let name = f["name"].as_str().unwrap_or_default();
    if name.is_empty() || name.len() > 120 || name.starts_with('.') || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) { return Err(format!("the release has no file for {platform}")); }
    let sha256 = f["sha256"].as_str().unwrap_or_default().to_string();
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err("the file's sha256 is 64 lowercase hex characters".into()); }
    let size = f["size"].as_u64().filter(|s| *s > 0 && *s <= MAX_FILE).ok_or("the file's size is missing or too big")?;
    Ok(Release { version, min_version, issued_at, expires_at, expires_text, fresh_issued_at: fresh.issued_at, signer, url: format!("{base}{name}"), sha256, size, name: name.into() })
}

/* ================================================================ what this machine has seen and said */

fn seen_path() -> PathBuf { state::root().join("release-seen.json") }
fn load_seen() -> Option<Seen> {
    let v: Value = serde_json::from_slice(&std::fs::read(seen_path()).ok()?).ok()?;
    Some(Seen { version: parse_version(v["version"].as_str()?)?, issued_at: v["issued_at"].as_u64()?, fresh_issued_at: v["fresh_issued_at"].as_u64().unwrap_or(0) })
}
fn save_seen(s: Seen) {
    let _ = state::write_private(&seen_path(), json!({ "version": version_text(s.version), "issued_at": s.issued_at, "fresh_issued_at": s.fresh_issued_at }).to_string().as_bytes());
}

static STATUS: std::sync::Mutex<Option<Value>> = std::sync::Mutex::new(None);
fn set_status(v: Value) { *STATUS.lock().unwrap_or_else(|p| p.into_inner()) = Some(v); }
/// What the inventory reports as `self_update` (the console's machine page reads it).
pub fn status() -> Value {
    let (l, problem) = level();
    let mut s = STATUS.lock().unwrap_or_else(|p| p.into_inner()).clone().unwrap_or_else(|| json!({}));
    s["level"] = json!(l.word());
    s["on"] = json!(l >= Level::NodeOnly && platform().is_some());
    if let Some(p) = problem { s["problem"] = json!(p); }
    crate::rollback::status_fields(&mut s);
    if let Some(p) = crate::packages::status(l) { s["packages"] = p; }
    s
}

/// How many jobs the link runs now (link.rs sets it every 2 seconds): an update waits for none.
static JOBS: AtomicUsize = AtomicUsize::new(0);
pub fn set_jobs(n: usize) { JOBS.store(n, Ordering::Relaxed); }
fn idle() -> bool { !crate::packages::busy() && JOBS.load(Ordering::Relaxed) == 0 && crate::roles::memory_mib() == 0 && !crate::media::busy()
    && crate::live_agent::memory_mib() == 0 && crate::relay::global().running() == 0 }
/// Waits until nothing runs here, 24 hours at most, or until `until` (Unix seconds). Says whether that came.
async fn wait_idle(until: u64, every: Duration) -> bool {
    let end = now_s().saturating_add(86_400).min(until);
    while !idle() { if now_s() >= end { return false; } tokio::time::sleep(every).await; }
    true
}

/// The keys built into this binary. Development builds only may check against others (scripts/test-release-signing.sh
/// sets PAVILION_RELEASE_KEYS and PAVILION_FRESHNESS_KEY); a release build trusts only ours.
fn trust() -> Result<Trust, String> {
    let dev = |name: &str| cfg!(debug_assertions).then(|| std::env::var(name).ok()).flatten().map(|p| std::fs::read_to_string(&p).map_err(|e| format!("{name}: {e}")));
    let release = match dev("PAVILION_RELEASE_KEYS") { Some(t) => release_keys::parse_keys(&t?)?, None => release_keys::parse_keys(include_str!("../release/release-keys.json"))? };
    let freshness = match dev("PAVILION_FRESHNESS_KEY") { Some(t) => minisign::parse_public_key(&t?)?, None => minisign::parse_public_key(include_str!("../release/freshness.pub"))? };
    Ok(Trust { release, freshness })
}
fn metadata_url() -> String {
    state::config()["release_url"].as_str().filter(|u| u.starts_with("https://") || (cfg!(debug_assertions) && u.starts_with("http://127.0.0.1:"))).unwrap_or(DEFAULT_URL).to_string()
}
fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn http() -> Result<reqwest::Client, String> {
    crate::tls::builder().redirect(reqwest::redirect::Policy::limited(5)).connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(600)).build().map_err(|e| e.to_string())
}
/// A small file, read up to `max` bytes; Ok(None) when it isn't there (404), so a missing signature of one kind is fine.
async fn get_small(c: &reqwest::Client, url: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
    let mut r = c.get(url).send().await.map_err(|e| format!("couldn't reach {url}: {e}"))?;
    if r.status() == reqwest::StatusCode::NOT_FOUND { return Ok(None); }
    if !r.status().is_success() { return Err(format!("{url} answered {}", r.status())); }
    if r.content_length().unwrap_or(0) > max as u64 { return Err(format!("{url} is too long")); }
    // Read in chunks and stop at the limit, whatever the length header said.
    let mut b = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.to_string())? {
        if b.len() + chunk.len() > max { return Err(format!("{url} is too long")); }
        b.extend_from_slice(&chunk);
    }
    Ok(Some(b))
}
async fn get_required(c: &reqwest::Client, url: &str, max: usize) -> Result<Vec<u8>, String> { get_small(c, url, max).await?.ok_or_else(|| format!("{url} isn't there (404)")) }
fn text(b: Vec<u8>, what: &str) -> Result<String, String> { String::from_utf8(b).map_err(|_| format!("{what} isn't text")) }

/// Fetches and checks the release metadata and its freshness. Ok(Some) when it offers a newer version than this one.
pub async fn check() -> Result<Option<Release>, String> {
    let platform = platform().ok_or("self-update isn't built for this system yet (re-run the install line)")?;
    let r = fetch_checked(platform).await?;
    save_seen(Seen { version: r.version, issued_at: r.issued_at, fresh_issued_at: r.fresh_issued_at });
    let cur = current();
    let (wait, now) = (wait_days(), now_s());
    let waiting = if r.version > cur { held_until(r.issued_at, now, wait, cur, r.min_version) } else { None };
    set_status(json!({ "current": version_text(cur), "latest": version_text(r.version), "min_version": version_text(r.min_version), "below_minimum": cur < r.min_version,
        "signed_by": r.signer, "current_until": r.expires_text, "checked_at": now, "error": null, "wait_days": wait, "waiting_until": waiting }));
    // A release rolled back on this machine isn't installed again; a newer one is (rollback.rs).
    Ok((r.version > cur && !crate::rollback::is_bad(&state::root(), r.version)).then_some(r))
}

/// The newest release's metadata and freshness, fetched and checked for `platform` (not saved as seen).
async fn fetch_checked(platform: &str) -> Result<Release, String> {
    let trust = trust()?;
    let c = http()?;
    let url = metadata_url();
    // freshness.json sits beside release.json (both on the latest release).
    let fresh_url = format!("{}/freshness.json", url.rsplit_once('/').map_or(url.as_str(), |(d, _)| d));
    let meta = get_required(&c, &url, MAX_META).await?;
    let sig = get_small(&c, &format!("{url}.sig"), MAX_SMALL).await?;
    let minisig = get_small(&c, &format!("{url}.minisig"), MAX_SMALL).await?.map(|b| text(b, "release.json.minisig")).transpose()?;
    // Asked for only by a node whose keys include a post-quantum one (release_keys.rs); until then no release has it.
    let pq = if release_keys::wants_pq(&trust.release) { get_small(&c, &format!("{url}.pq.sig"), release_keys::MAX_PQ_ENVELOPE).await? } else { None };
    let fresh = get_required(&c, &fresh_url, MAX_SMALL).await?;
    let fresh_sig = text(get_required(&c, &format!("{fresh_url}.minisig"), MAX_SMALL).await?, "freshness.json.minisig")?;
    let got = Fetched { meta: &meta, sig: sig.as_deref(), minisig: minisig.as_deref(), pq: pq.as_deref(), fresh: &fresh, fresh_sig: &fresh_sig };
    check_update(&got, &trust, load_seen(), now_s(), platform)
}

/// The signed node binary for another computer (`pavilion-node add ssh`): the newest release for `platform`, checked
/// exactly as an update is (signatures, freshness, the file's SHA-256 and size), unpacked in a private temporary folder
/// that is removed again. Only `linux-*`: a Mac joins with the app on the Mac itself.
pub async fn binary_for(platform: &str) -> Result<(Version, Vec<u8>), String> {
    if !platform.starts_with("linux-") { return Err(format!("no single binary for {platform}")); }
    let r = fetch_checked(platform).await?;
    // In the node's own folder: in the shared /tmp another user of this computer could have had the folder ready first,
    // and changed the program between its check and its copy to the server.
    let work = state::make_dir().map_err(|e| e.to_string())?.join(format!("add-ssh-{}-{:08x}", std::process::id(), rand::random::<u32>()));
    state::private_dir(&work.join("x")).map_err(|e| e.to_string())?;
    let res = (async {
        let archive = work.join(&r.name);
        download(&r, &archive).await?;
        let x = work.join("x");
        run("tar", &["-xzf".as_ref(), archive.as_os_str(), "-C".as_ref(), x.as_os_str(), "pavilion-node".as_ref()])?;
        let b = x.join("pavilion-node");
        let md = std::fs::symlink_metadata(&b).map_err(|_| "the release has no pavilion-node".to_string())?;
        if !md.is_file() || md.len() > MAX_FILE { return Err("the release's pavilion-node isn't a plain file".to_string()); }
        std::fs::read(&b).map_err(|e| e.to_string())
    }).await;
    let _ = std::fs::remove_dir_all(&work);
    Ok((r.version, res?))
}

/* ================================================================ download, check, swap, start again */

async fn download(r: &Release, to: &Path) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    let mut resp = http()?.get(&r.url).send().await.map_err(|e| format!("couldn't download {}: {e}", r.name))?;
    if !resp.status().is_success() { return Err(format!("{} answered {}", r.url, resp.status())); }
    let mut f = tokio::fs::File::create(to).await.map_err(|e| e.to_string())?;
    let (mut h, mut n) = (Sha256::new(), 0u64);
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        n += chunk.len() as u64;
        if n > r.size { return Err(format!("{} is bigger than the signed release says", r.name)); }
        h.update(&chunk);
        f.write_all(&chunk).await.map_err(|e| e.to_string())?;
    }
    f.sync_all().await.map_err(|e| e.to_string())?;
    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if n != r.size || got != r.sha256 { return Err(format!("{} doesn't match the signed release (SHA-256 {got}); nothing was changed", r.name)); }
    Ok(())
}

fn run(cmd: &str, args: &[&std::ffi::OsStr]) -> Result<String, String> { run_within(cmd, args, Duration::from_secs(600)) }
/// A program that doesn't end in `most` is ended: an update stuck on one would keep every later update from starting.
fn run_within(cmd: &str, args: &[&std::ffi::OsStr], most: Duration) -> Result<String, String> {
    use std::process::Stdio;
    let mut child = std::process::Command::new(cmd).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("{cmd}: {e}"))?;
    let (pid, over) = (child.id(), std::time::Instant::now() + most);
    let read = |r: Option<Box<dyn std::io::Read + Send>>| std::thread::spawn(move || { let mut b = vec![]; if let Some(mut r) = r { let _ = std::io::Read::read_to_end(&mut r, &mut b); } b });
    let (out, err) = (read(child.stdout.take().map(|s| Box::new(s) as _)), read(child.stderr.take().map(|s| Box::new(s) as _)));
    let status = loop {
        match child.try_wait().map_err(|e| format!("{cmd}: {e}"))? {
            Some(s) => break s,
            None if std::time::Instant::now() >= over => { let _ = child.kill(); let _ = child.wait(); return Err(format!("{cmd} (pid {pid}) gave no answer in {} s", most.as_secs())); }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let o = std::process::Output { status, stdout: out.join().unwrap_or_default(), stderr: err.join().unwrap_or_default() };
    if !o.status.success() { return Err(format!("{cmd} failed: {}", String::from_utf8_lossy(&o.stderr).trim().chars().take(300).collect::<String>())); }
    Ok(String::from_utf8_lossy(&o.stdout).to_string())
}
pub(crate) fn says_version(bin: &Path, v: Version) -> Result<(), String> {
    let out = run_within(bin.to_str().ok_or("a path that isn't text")?, &["version".as_ref()], Duration::from_secs(60))?;
    if out.trim() != format!("pavilion-node {}", version_text(v)) { return Err(format!("the new binary says {:?}, not {}", out.trim(), version_text(v))); }
    Ok(())
}

/// The app bundle a binary runs from (`…/Pavilion Node.app/Contents/MacOS/pavilion-node`), if it does.
pub fn app_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS" && contents.file_name()? == "Contents" && app.extension()? == "app").then(|| app.to_path_buf())
}

/// Held while an update installs; the lock ends with its process.
fn only_one(base: &Path) -> Result<std::fs::File, String> {
    state::private_dir(base).map_err(|e| e.to_string())?;
    match state::try_lock(&base.join("update.lock")) { Ok(Some(f)) => Ok(f), Ok(None) => Err("another update is being installed on this computer: wait for it to finish".into()), Err(e) => Err(e.to_string()) }
}

/// Puts the checked release in place. Returns the binary to start again.
async fn install(r: &Release) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
    // One install at a time on this computer: the service's daily look and `pavilion-node update` typed beside it would
    // download into, and swap from, the same folder.
    let _one = only_one(&state::root())?;
    let work = state::root().join("update");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(work.join("x")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)); }
    let archive = work.join(&r.name);
    download(r, &archive).await?;
    // The download may have taken minutes, and a job may have started meanwhile: nothing is replaced under it.
    if !wait_idle(r.expires_at, Duration::from_secs(10)).await { let _ = std::fs::remove_dir_all(&work); return Err("busy again since the download; trying again later".into()); }
    let x = work.join("x");
    let res = if cfg!(target_os = "macos") { install_app(r, &exe, &archive, &x) } else { install_binary(r, &exe, &archive, &x) };
    let _ = std::fs::remove_dir_all(&work);
    res
}

fn install_app(r: &Release, exe: &Path, archive: &Path, x: &Path) -> Result<PathBuf, String> {
    let app = app_of(exe).ok_or("this node isn't running from Pavilion Node.app, so it can't replace itself; re-run the install line")?;
    run("/usr/bin/ditto", &["-x".as_ref(), "-k".as_ref(), archive.as_os_str(), x.as_os_str()])?;
    let new_app = x.join("Pavilion Node.app");
    if !new_app.join("Contents/MacOS/pavilion-node").is_file() { return Err("the release has no Pavilion Node.app".into()); }
    // Next to the running app (same disk, so the swap is one step); the copy there is what is checked and swapped in, so
    // nothing changes between the check and the swap (review of 30 Nov 2026). The old one is kept.
    let parent = app.parent().ok_or("the app has no folder")?;
    let staged = parent.join(".Pavilion Node.app.new");
    let old = parent.join(".Pavilion Node.app.old");
    let _ = std::fs::remove_dir_all(&staged);
    run("/usr/bin/ditto", &[new_app.as_os_str(), staged.as_os_str()])?;
    let checked = mac_signed(&staged).and_then(|_| says_version(&staged.join("Contents/MacOS/pavilion-node"), r.version));
    if let Err(e) = checked { let _ = std::fs::remove_dir_all(&staged); return Err(e); }
    // The app running now is kept, whole, in the state folder before anything changes (rollback.rs).
    let name = app.file_name().ok_or("the app has no name")?.to_string_lossy().to_string();
    if let Err(e) = crate::rollback::begin(&state::root(), crate::rollback::Kind::App, parent, &[name], current(), r.version, r.min_version) {
        let _ = std::fs::remove_dir_all(&staged); return Err(e);
    }
    if let Err(e) = swap(&staged, &app) { crate::rollback::abandon(&state::root()); let _ = std::fs::remove_dir_all(&staged); return Err(e); }
    // `staged` is the old app now; its copy is in the state folder. Also gone: the `.old` an earlier version kept here.
    let _ = std::fs::remove_dir_all(&staged);
    let _ = std::fs::remove_dir_all(&old);
    Ok(app.join("Contents/MacOS/pavilion-node"))
}

/// Signed by our Developer ID (Yumankind OU, team 69255896D3), not merely signed: any valid or ad-hoc signature passes a
/// plain --verify. The SHA-256 in the signed metadata already pins the archive; this is the second lock. The same check
/// runs on a kept app before a rollback puts it back (rollback.rs).
pub(crate) fn mac_signed(app: &Path) -> Result<(), String> {
    run("/usr/bin/codesign", &["--verify".as_ref(), "--deep".as_ref(), "--strict".as_ref(), format!("-R={}", MAC_REQUIREMENT).as_ref(), app.as_os_str()])
        .map(|_| ()).map_err(|e| format!("Pavilion Node.app isn't signed by Yumankind's Developer ID: {e}"))
}

#[cfg(target_os = "macos")]
pub(crate) fn swap(a: &Path, b: &Path) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let (ca, cb) = (CString::new(a.as_os_str().as_bytes()).map_err(|e| e.to_string())?, CString::new(b.as_os_str().as_bytes()).map_err(|e| e.to_string())?);
    if unsafe { libc::renamex_np(ca.as_ptr(), cb.as_ptr(), libc::RENAME_SWAP) } != 0 { return Err(format!("couldn't swap the app in: {}", std::io::Error::last_os_error())); }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn swap(_a: &Path, _b: &Path) -> Result<(), String> { Err("an app swap is for macOS".into()) }

fn install_binary(r: &Release, exe: &Path, archive: &Path, x: &Path) -> Result<PathBuf, String> {
    run("tar", &["-xzf".as_ref(), archive.as_os_str(), "-C".as_ref(), x.as_os_str()])?;
    let new_bin = x.join("pavilion-node");
    if !new_bin.is_file() { return Err("the release has no pavilion-node".into()); }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&new_bin, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?; }
    says_version(&new_bin, r.version)?;
    let dir = exe.parent().ok_or("the node has no folder")?;
    // Beside the node: the node itself and the screen guest it starts (stream.rs), when the old one had it too.
    let mut pairs = vec![(new_bin, exe.to_path_buf())];
    for e in std::fs::read_dir(x).map_err(|e| e.to_string())?.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("pavilion-screen-linux-") && dir.join(&n).is_file() { pairs.push((e.path(), dir.join(n))); }
    }
    // Staged first, all of them, so a write that fails changes nothing.
    let mut staged = Vec::new();
    for (from, to) in &pairs {
        let name = to.file_name().ok_or("no name")?.to_string_lossy().to_string();
        let st = dir.join(format!(".{name}.new"));
        // Whatever is at the staged name goes first (a link left there would have the copy written through it).
        let _ = std::fs::remove_file(&st);
        let ready = std::fs::copy(from, &st).map(|_| ()).map_err(|e| format!("can't write {} ({e}); re-run the install line", dir.display()));
        #[cfg(unix)]
        let ready = ready.and_then(|_| { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&st, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string()) });
        staged.push((st, to.clone(), name));
        if let Err(e) = ready { for (st, _, _) in &staged { let _ = std::fs::remove_file(st); } return Err(e); }
    }
    // The binaries running now are kept in the state folder before anything changes (rollback.rs).
    let names: Vec<String> = staged.iter().map(|(_, _, n)| n.clone()).collect();
    if let Err(e) = crate::rollback::begin(&state::root(), crate::rollback::Kind::Binary, dir, &names, current(), r.version, r.min_version) {
        for (st, _, _) in &staged { let _ = std::fs::remove_file(st); }
        return Err(e);
    }
    for (i, (st, to, name)) in staged.iter().enumerate() {
        if let Err(e) = std::fs::rename(st, to) { // one atomic step each
            for (st, _, _) in &staged { let _ = std::fs::remove_file(st); }
            // Nothing swapped yet: nothing on trial. Part swapped: the trial stays, so a broken start rolls back.
            if i == 0 { crate::rollback::abandon(&state::root()); }
            return Err(format!("couldn't put the new {name} in place: {e}"));
        }
        let _ = std::fs::remove_file(dir.join(format!(".{name}.old"))); // what an earlier version kept here
    }
    Ok(exe.to_path_buf())
}

/// Starts the new binary in this process's place, with the same arguments (and so the same run lock, released by the
/// exec). If that fails, the process ends and its service manager starts it again. A rollback starts the previous one
/// the same way (rollback.rs).
pub(crate) fn restart(bin: &Path) -> ! {
    eprintln!("update: starting {} again", bin.display());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(bin).args(std::env::args_os().skip(1)).exec();
        eprintln!("update: couldn't start the new version ({e}); stopping so the service starts it");
    }
    std::process::exit(75)
}

static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One look, and when allowed, the update. `apply`: whether this machine's level lets it replace itself now.
async fn look(apply: bool) {
    let Ok(_one) = BUSY.try_lock() else { return };
    let r = match check().await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => { eprintln!("update: {e}"); set_status(json!({ "current": version_text(current()), "checked_at": now_s(), "error": e })); return; }
    };
    let (lvl, _) = level();
    if !apply || lvl < Level::NodeOnly {
        eprintln!("update: pavilion-node {} is out (this is {}); this machine's ceiling says updates: {}, so run the install line to update{}", version_text(r.version), version_text(current()), lvl.word(),
            if current() < r.min_version { ". THIS VERSION IS BELOW THE MINIMUM: update soon" } else { "" });
        return;
    }
    // The cool-down: a release this new waits; a day only when this version is below its signed minimum.
    if let Some(until) = held_until(r.issued_at, now_s(), wait_days(), current(), r.min_version) {
        eprintln!("update: pavilion-node {} is out; it installs itself in {} hours (a cool-down after its release)",
            version_text(r.version), until.saturating_sub(now_s()).div_ceil(3600));
        return;
    }
    // Only when nothing runs here: wait (up to a day, while the metadata is still good) for jobs to finish.
    if !wait_idle(r.expires_at, Duration::from_secs(60)).await && now_s() < r.expires_at { eprintln!("update: still busy after a day; trying again later"); return; }
    if now_s() >= r.expires_at { eprintln!("update: the release metadata expired while this machine was busy; looking again later"); return; }
    eprintln!("update: installing pavilion-node {} (signed, SHA-256 checked)", version_text(r.version));
    match install(&r).await {
        Ok(bin) => {
            start_new(&bin).await }
        Err(e) => { eprintln!("update: {e}"); set_status(json!({ "current": version_text(current()), "latest": version_text(r.version), "checked_at": now_s(), "error": e })); }
    }
}

async fn start_new(bin: &Path) -> ! {
    // A job that started while the files were swapped (a few seconds) finishes first.
    if !wait_idle(u64::MAX, Duration::from_secs(2)).await { eprintln!("update: still busy a day after the new version was put in place; starting it now"); }
    crate::media::kill_running(); crate::cut::save_before_stop().await; let _ = crate::sandbox::sweep().await; restart(bin)
}
/// The update an Owner signed and the person here (or this computer's own limits) let through (machine_update.rs): as
/// `pavilion-node update` typed here, so the days of waiting don't hold it, and only to the version they saw. `before` runs
/// once the new version is in place. Comes back only when it didn't work, with why.
pub async fn install_asked(to: &str, before: impl FnOnce()) -> String {
    let _one = BUSY.lock().await;
    let r = match check().await { Ok(Some(r)) => r, Ok(None) => return "there is no newer version to install".into(), Err(e) => return e };
    if version_text(r.version) != to { return format!("the newest is {} now, not {to}: look again in the pavilion", version_text(r.version)); }
    if !wait_idle(r.expires_at, Duration::from_secs(10)).await { return "this computer was busy for a day: send it again".into(); }
    match install(&r).await { Ok(bin) => { before(); tokio::time::sleep(Duration::from_secs(1)).await; start_new(&bin).await } Err(e) => e }
}

/// `{t: "node.update", version?, order?}` from the Gate: look now. Under a key list that requires signed updates, only an
/// owner's signed signal counts (orders.rs); the daily look goes on regardless, since the release signature is what
/// protects the update itself.
pub fn signal(v: &Value) -> bool {
    if v["t"] != "node.update" { return false; }
    if !state::first() { return true; } // the node is the computer's: its first pavilion's process updates it for all
    // At most one look per ten minutes from signals: each fetches the metadata, and a Gate could send them in a loop.
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = now_s();
    if !signal_due(LAST.load(Ordering::Relaxed), now) { eprintln!("update: ignored a signal (one look per {} minutes)", SIGNAL_EVERY_S / 60); return true; }
    let Ok(st) = state::load() else { return true };
    let fields = crate::orders::fields_of("update", &json!({ "version": v["version"].as_str().unwrap_or_default() }));
    match crate::orders::check(&crate::orders::Policy::now(&st), &st, "update", &fields, &v["order"], crate::orders::now_ms(), &mut crate::orders::seen_store()) {
        // Counted only once it is one to follow: a bad signal must not hold back a good one.
        Ok(_) => { LAST.store(now, Ordering::Relaxed); tokio::spawn(look(true)); }
        Err(why) => eprintln!("update: ignored a signal: {why}"),
    }
    true
}

/// Whether a signal may start a look now, `last` being when the previous one did (0: never).
fn signal_due(last: u64, now: u64) -> bool { last == 0 || now >= last + SIGNAL_EVERY_S }

/// The daily look (started with `run`): ten minutes after start, then every 24 hours.
pub async fn run_loop() {
    tokio::time::sleep(Duration::from_secs(600)).await;
    loop { look(true).await; tokio::time::sleep(Duration::from_secs(86_400)).await; }
}

/// `pavilion-node update [--check]` (and `update helper`, packages.rs): the person at the machine. Checks, and without --check installs (whatever the
/// ceiling's level: they are here). The running service keeps the old version until it starts again.
pub async fn cli(args: &[String]) -> anyhow::Result<()> {
    if args.first().map(String::as_str) == Some("helper") { return crate::packages::helper_cli(); }
    // Only `update` installs: anything else it doesn't know (`--help`, a typo) says so and changes nothing (11 Dec 2026:
    // `update --help` installed 0.5.0).
    if let Some(w) = args.iter().find(|a| a.as_str() != "--check") {
        anyhow::bail!("pavilion-node update doesn't take {w:?}. `pavilion-node update --check` says whether a release is out; `pavilion-node update` installs it.");
    }
    let (lvl, problem) = level();
    println!("pavilion-node {} · updates: {}{}", env!("CARGO_PKG_VERSION"), lvl.word(), problem.map(|p| format!(" ({p})")).unwrap_or_default());
    if let Some(p) = crate::packages::status(lvl) { println!("{}", crate::packages::line(&p)); }
    let r = match check().await.map_err(|e| anyhow::anyhow!(e))? {
        None => {
            let s = status();
            if let Some(h) = s["held_back"].as_object() {
                println!("{} was rolled back on this machine ({}); it isn't installed again, only a newer release is.", h["version"].as_str().unwrap_or("?"), h["why"].as_str().unwrap_or("?"));
            }
            println!("Up to date: the latest is {} (release.json signed by release key {}, freshness current until {}).", s["latest"].as_str().unwrap_or("?"), s["signed_by"].as_str().unwrap_or("?"), s["current_until"].as_str().unwrap_or("?"));
            return Ok(());
        }
        Some(r) => r,
    };
    println!("pavilion-node {} is out (signed by release key {}, current until {}).", version_text(r.version), r.signer, r.expires_text);
    if args.first().map(String::as_str) == Some("--check") { return Ok(()); }
    let bin = install(&r).await.map_err(|e| anyhow::anyhow!(e))?;
    println!("Installed {}. If the node runs as a service, it starts the new version the next time it starts (pavilion-node service install restarts it now).", bin.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_updates_never_install_at_once() {
        let d = std::env::temp_dir().join(format!("pav-upd-one-{}", rand::random::<u32>()));
        let one = only_one(&d).unwrap();
        assert!(only_one(&d).unwrap_err().contains("another update"));
        drop(one);
        assert!(only_one(&d).is_ok(), "nothing is left in the way");
        let _ = std::fs::remove_dir_all(&d);
    }
    use crate::minisign::tests::{keypair, sign};
    use crate::release_keys::tests::{ed25519, ed25519_envelope, es256, es256_envelope, minisign_entry};
    use ed25519_dalek::SigningKey;

    const NOW: u64 = 1_795_000_000; // 2026-11-18
    const ISSUED: &str = "2026-11-17T00:00:00Z";
    const FRESH_UNTIL: &str = "2027-02-10T00:00:00Z"; // 85 days on
    const PLATFORM: &str = "linux-x86_64";

    fn meta_with(version: &str, min: &str, issued: &str, expires: Option<&str>) -> Vec<u8> {
        let mut m = json!({ "v": 1, "product": "pavilion-node", "version": version, "min_version": min, "issued_at": issued,
            "base_url": "https://github.com/Yumankind/pavilion-node/releases/download/v0.3.0/",
            "files": { "macos": { "name": "pavilion-node-0.3.0-macos.zip", "sha256": "a".repeat(64), "size": 1000 },
                       "linux-x86_64": { "name": "pavilion-node-0.3.0-linux-x86_64.tar.gz", "sha256": "b".repeat(64), "size": 2000 } } });
        if let Some(e) = expires { m["expires_at"] = e.into(); }
        m.to_string().into_bytes()
    }
    fn meta() -> Vec<u8> { meta_with("0.3.0", "0.2.0", ISSUED, None) }

    /// A node's trust in the test: a software YubiKey of each kind, the transition minisign key, and a freshness key.
    struct World { es: ring::signature::EcdsaKeyPair, es_id: String, ed: SigningKey, ed_id: String, msk: SigningKey, mpk: PublicKey, fsk: SigningKey, fpk: PublicKey, trust: Trust }
    fn world() -> World {
        let (es, e1) = es256();
        let (ed, e2) = ed25519(3);
        let (msk, mpk, _) = keypair();
        let fsk = SigningKey::from_bytes(&[11u8; 32]);
        let fpk = PublicKey { key_id: [0x11; 8], key: fsk.verifying_key().to_bytes() };
        let release = release_keys::parse_keys(&Value::Array(vec![e1.clone(), e2.clone(), minisign_entry()]).to_string()).unwrap();
        World { es, es_id: e1["id"].as_str().unwrap().into(), ed, ed_id: e2["id"].as_str().unwrap().into(), msk, mpk, fsk, fpk: fpk.clone(), trust: Trust { release, freshness: fpk } }
    }
    fn fresh_json(meta: &[u8], version: &str, issued: &str, expires: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let sha: String = Sha256::digest(meta).iter().map(|b| format!("{b:02x}")).collect();
        json!({ "v": 1, "product": "pavilion-node", "release_version": version, "release_sha256": sha, "issued_at": issued, "expires_at": expires }).to_string().into_bytes()
    }
    /// freshness.json for `meta` and its signature by the freshness key.
    fn fresh_for(w: &World, meta: &[u8]) -> (Vec<u8>, String) {
        let f = fresh_json(meta, "0.3.0", ISSUED, FRESH_UNTIL);
        let s = sign(&w.fsk, w.fpk.key_id, &f, true, "pavilion-node 0.3.0 freshness");
        (f, s)
    }
    fn check(w: &World, meta: &[u8], sig: Option<&[u8]>, minisig: Option<&str>, fresh: &(Vec<u8>, String), seen: Option<Seen>) -> Result<Release, String> {
        check_update(&Fetched { meta, sig, minisig, pq: None, fresh: &fresh.0, fresh_sig: &fresh.1 }, &w.trust, seen, NOW, PLATFORM)
    }
    fn minisig(w: &World, meta: &[u8]) -> String { sign(&w.msk, w.mpk.key_id, meta, true, "pavilion-node 0.3.0 release metadata") }

    #[test]
    fn times_and_versions() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("2026-11-27T12:00:00Z"), Some(1_795_780_800));
        assert_eq!(parse_time("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_time("2026-11-27 12:00:00Z"), None);
        assert_eq!(parse_time("2026-11-27T12:00:00+01:00"), None);
        assert_eq!(parse_version("0.2.10"), Some((0, 2, 10)));
        assert!(parse_version("0.2.10") > parse_version("0.2.9"));
        for bad in ["0.2", "0.2.1.4", "v0.2.1", "0.2.1-rc1", "", "0..1"] { assert_eq!(parse_version(bad), None, "{bad}"); }
        assert_eq!(app_of(Path::new("/Users/a/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node")), Some(PathBuf::from("/Users/a/Applications/Pavilion Node.app")));
        assert_eq!(app_of(Path::new("/Users/a/.local/bin/pavilion-node")), None);
    }

    #[test]
    fn a_new_release_waits_its_cool_down_unless_the_minimum_says_now() {
        let issued = parse_time(ISSUED).unwrap();
        let day = 86_400;
        // three days after release, with the default week: held until day 7
        assert_eq!(held_until(issued, issued + 3 * day, 7, (0, 2, 0), (0, 2, 0)), Some(issued + 7 * day));
        // at and after day 7: goes
        assert_eq!(held_until(issued, issued + 7 * day, 7, (0, 2, 0), (0, 2, 0)), None);
        assert_eq!(held_until(issued, issued + 30 * day, 7, (0, 2, 0), (0, 2, 0)), None);
        // below the signed minimum: a day, never at once (a forged release with min_version = its own version waits too)
        assert_eq!(held_until(issued, issued + 60, 7, (0, 1, 9), (0, 2, 0)), Some(issued + day));
        assert_eq!(held_until(issued, issued + 60, 7, (0, 2, 0), (0, 3, 0)), Some(issued + day));
        assert_eq!(held_until(issued, issued + day, 7, (0, 1, 9), (0, 2, 0)), None);
        // the wait is never under two days or over ninety, whatever config.json says
        assert_eq!(held_until(issued, issued + day, 0, (0, 2, 0), (0, 2, 0)), Some(issued + 2 * day));
        assert_eq!(held_until(issued, issued + 100 * day, 1000, (0, 2, 0), (0, 2, 0)), None);
        assert_eq!(wait_days_of(&json!(null)), 7);
        assert_eq!(wait_days_of(&json!(1)), 2);
        assert_eq!(wait_days_of(&json!(14)), 14);
        assert_eq!(wait_days_of(&json!(500)), 90);
        assert_eq!(wait_days_of(&json!("3")), 7);
        assert_eq!(wait_days_of(&json!(-4)), 7);
    }

    #[test]
    fn the_keys_built_in_are_ours() {
        let t = trust().unwrap();
        assert!(t.release.iter().any(|k| k.id == "AD38F9D8AFA16DC5" && k.alg == release_keys::Alg::Minisign), "the minisign release key is still trusted (transition)");
        assert_eq!(t.freshness.id_hex(), "FAB367A9C29D4DF9");
    }

    #[test]
    fn a_node_with_a_post_quantum_key_installs_nothing_without_its_signature() {
        let mut w = world();
        let (pq, e) = crate::release_keys::tests::ml_dsa(7);
        w.trust.release.extend(release_keys::parse_keys(&Value::Array(vec![e.clone()]).to_string()).unwrap());
        let m = meta(); let f = fresh_for(&w, &m); let sig = es256_envelope(&w.es, &m);
        let go = |p: Option<&[u8]>| check_update(&Fetched { meta: &m, sig: Some(&sig), minisig: None, pq: p, fresh: &f.0, fresh_sig: &f.1 }, &w.trust, None, NOW, PLATFORM);
        assert!(go(None).unwrap_err().contains("post-quantum"));
        assert!(go(Some(b"{}")).is_err());
        assert_eq!(go(Some(&crate::release_keys::tests::ml_dsa_envelope(&pq, &m))).unwrap().signer, format!("{} and {}", w.es_id, e["id"].as_str().unwrap()));
    }

    #[test]
    fn each_release_signer_works_with_current_freshness() {
        let w = world();
        let m = meta();
        let f = fresh_for(&w, &m);
        // The YubiKey, P-256.
        let r = check(&w, &m, Some(&es256_envelope(&w.es, &m)[..]), None, &f, None).unwrap();
        assert_eq!((r.version, r.min_version, r.size, r.signer.as_str()), ((0, 3, 0), (0, 2, 0), 2000, w.es_id.as_str()));
        assert_eq!(r.url, "https://github.com/Yumankind/pavilion-node/releases/download/v0.3.0/pavilion-node-0.3.0-linux-x86_64.tar.gz");
        assert_eq!((r.expires_at, r.expires_text.as_str(), r.fresh_issued_at), (parse_time(FRESH_UNTIL).unwrap(), FRESH_UNTIL, parse_time(ISSUED).unwrap()));
        // The YubiKey, Ed25519.
        assert_eq!(check(&w, &m, Some(&ed25519_envelope(&w.ed, &m)[..]), None, &f, None).unwrap().signer, w.ed_id);
        // The minisign release key, during the transition.
        assert_eq!(check(&w, &m, None, Some(&minisig(&w, &m)), &f, None).unwrap().signer, w.mpk.id_hex());
        // Changed after signing (a bigger version): refused, whoever signed.
        let mut forged = m.clone(); let i = forged.windows(5).position(|x| x == b"0.3.0").unwrap(); forged[i + 2] = b'9';
        let ff = fresh_for(&w, &forged);
        assert!(check(&w, &forged, Some(&es256_envelope(&w.es, &m)[..]), None, &ff, None).unwrap_err().contains("release metadata refused"));
        assert!(check(&w, &forged, None, Some(&minisig(&w, &m)), &ff, None).unwrap_err().contains("release metadata refused"));
        // No signature at all.
        assert!(check(&w, &m, None, None, &f, None).unwrap_err().contains("no signature"));
        // No file for this platform.
        assert!(check_update(&Fetched { meta: &m, sig: None, minisig: Some(&minisig(&w, &m)), pq: None, fresh: &f.0, fresh_sig: &f.1 }, &w.trust, None, NOW, "linux-aarch64").unwrap_err().contains("no file"));
    }

    #[test]
    fn release_json_needs_no_expiry_but_one_it_has_counts() {
        let w = world();
        // A sooner expiry in release.json wins over freshness.json's.
        let m = meta_with("0.3.0", "0.2.0", ISSUED, Some("2026-12-17T00:00:00Z"));
        let r = check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap();
        assert_eq!(r.expires_text, "2026-12-17T00:00:00Z");
        // Expired, or a lifetime over 90 days: refused even with current freshness.
        let m = meta_with("0.3.0", "0.2.0", "2026-10-01T00:00:00Z", Some("2026-10-31T00:00:00Z"));
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap_err().contains("expired"));
        let m = meta_with("0.3.0", "0.2.0", ISSUED, Some("2027-06-17T00:00:00Z"));
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap_err().contains("lifetime"));
        // A minimum above the version, a plain-http base, a release issued in the future.
        let m = meta_with("0.3.0", "0.4.0", ISSUED, None);
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap_err().contains("minimum"));
        let m = String::from_utf8(meta()).unwrap().replace("https://github.com", "http://github.com").into_bytes();
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap_err().contains("https"));
        let m = meta_with("0.3.0", "0.2.0", "2026-12-01T00:00:00Z", None);
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &fresh_for(&w, &m), None).unwrap_err().contains("future"));
    }

    #[test]
    fn freshness_is_required_and_every_rule_holds() {
        let w = world();
        let m = meta();
        let sig = es256_envelope(&w.es, &m);
        let signed = |f: Vec<u8>| { let s = sign(&w.fsk, w.fpk.key_id, &f, true, "t"); (f, s) };
        let err = |f: (Vec<u8>, String), seen: Option<Seen>| check(&w, &m, Some(&sig[..]), None, &f, seen).unwrap_err();
        // Expired.
        assert!(err(signed(fresh_json(&m, "0.3.0", "2026-08-20T00:00:00Z", "2026-11-18T00:00:00Z")), None).contains("expired"));
        // Issued in the future (more than an hour ahead of this clock).
        assert!(err(signed(fresh_json(&m, "0.3.0", "2026-11-18T13:00:00Z", "2027-01-18T00:00:00Z")), None).contains("future"));
        // Over 90 days, or ending before it starts.
        assert!(err(signed(fresh_json(&m, "0.3.0", ISSUED, "2027-03-01T00:00:00Z")), None).contains("lifetime"));
        assert!(err(signed(fresh_json(&m, "0.3.0", ISSUED, "2026-11-16T00:00:00Z")), None).contains("lifetime"));
        // Replay: older than freshness this machine has seen (the same one again is fine).
        let seen = |t: &str| Some(Seen { version: (0, 3, 0), issued_at: 0, fresh_issued_at: parse_time(t).unwrap() });
        assert!(err(fresh_for(&w, &m), seen("2026-11-17T00:00:01Z")).contains("replay"));
        assert!(check(&w, &m, Some(&sig[..]), None, &fresh_for(&w, &m), seen(ISSUED)).is_ok());
        // For another release.json: other bytes (one space more), or another version.
        let mut other = m.clone(); other.push(b' ');
        assert!(err(signed(fresh_json(&other, "0.3.0", ISSUED, FRESH_UNTIL)), None).contains("SHA-256"));
        assert!(err(signed(fresh_json(&m, "0.3.1", ISSUED, FRESH_UNTIL)), None).contains("another release"));
        // Signed by another key: a release key (the transition minisign key), or the right key id with another key.
        let f = fresh_json(&m, "0.3.0", ISSUED, FRESH_UNTIL);
        assert!(err((f.clone(), sign(&w.msk, w.mpk.key_id, &f, true, "t")), None).contains("freshness.json refused"));
        assert!(err((f.clone(), sign(&SigningKey::from_bytes(&[12; 32]), w.fpk.key_id, &f, true, "t")), None).contains("freshness.json refused"));
        // Changed after signing.
        let (good, s) = fresh_for(&w, &m);
        let changed = String::from_utf8(good).unwrap().replace(FRESH_UNTIL, "2027-02-14T00:00:00Z").into_bytes();
        assert!(err((changed, s), None).contains("freshness.json refused"));
        // Another product, a missing field, not JSON, too long.
        assert!(err(signed(String::from_utf8(f.clone()).unwrap().replace("\"pavilion-node\"", "\"other\"").into_bytes()), None).contains("isn't for pavilion-node"));
        let mut v: Value = serde_json::from_slice(&f).unwrap(); v.as_object_mut().unwrap().remove("release_sha256");
        assert!(err(signed(v.to_string().into_bytes()), None).contains("SHA-256"));
        assert!(err(signed(b"not json".to_vec()), None).contains("isn't JSON"));
        assert!(err(signed(vec![b' '; MAX_SMALL + 1]), None).contains("too long"));
    }

    #[test]
    fn a_freshness_key_cannot_authorize_a_release() {
        // Whoever holds the freshness key can sign anything with it; none of it makes a node install.
        let w = world();
        let m = meta_with("9.9.9", "0.1.0", ISSUED, None);
        let f = { let f = fresh_json(&m, "9.9.9", ISSUED, FRESH_UNTIL); let s = sign(&w.fsk, w.fpk.key_id, &f, true, "t"); (f, s) };
        // release.json signed by the freshness key as a .minisig: under its own key id, and under the release key's id.
        for key_id in [w.fpk.key_id, w.mpk.key_id] {
            let forged = sign(&w.fsk, key_id, &m, true, "pavilion-node 9.9.9 release metadata");
            assert!(check(&w, &m, None, Some(&forged), &f, None).unwrap_err().contains("release metadata refused"));
        }
        // As a .sig envelope: there is no envelope kind for a minisign key, and its raw Ed25519 key isn't a release key.
        use ed25519_dalek::Signer;
        let raw = w.fsk.verifying_key().to_bytes();
        let env = json!({ "v": 1, "alg": "Ed25519", "key": release_keys::key_id(&raw), "sig": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, w.fsk.sign(&m).to_bytes()) }).to_string();
        assert!(check(&w, &m, Some(env.as_bytes()), None, &f, None).unwrap_err().contains("isn't one of this node's release keys"));
        // freshness.json handed over as release.json: it is signed (by the freshness key), but not by a release key.
        assert!(check(&w, &f.0, None, Some(&f.1), &f, None).unwrap_err().contains("release metadata refused"));
        // A real release, held back: an old release.json still validly signed gets fresh freshness, but a machine that has
        // seen a newer release refuses it as a replay; one that hasn't stays where it is (≤ 90 days per signature).
        let old = meta_with("0.3.0", "0.2.0", "2026-11-01T00:00:00Z", None);
        let fo = { let f = fresh_json(&old, "0.3.0", ISSUED, FRESH_UNTIL); let s = sign(&w.fsk, w.fpk.key_id, &f, true, "t"); (f, s) };
        let seen = Some(Seen { version: (0, 4, 0), issued_at: parse_time("2026-11-10T00:00:00Z").unwrap(), fresh_issued_at: 0 });
        assert!(check(&w, &old, None, Some(&minisig(&w, &old)), &fo, seen).unwrap_err().contains("replay"));
    }

    #[test]
    fn checks_run_in_order() {
        let w = world();
        let m = meta();
        let expired = { let f = fresh_json(&m, "0.3.0", "2026-08-20T00:00:00Z", "2026-11-18T00:00:00Z"); let s = sign(&w.fsk, w.fpk.key_id, &f, true, "t"); (f, s) };
        let replayed = Some(Seen { version: (0, 4, 0), issued_at: 0, fresh_issued_at: 0 });
        // 1. release.json's signature, before anything in it is read or freshness is looked at.
        assert!(check(&w, &m, Some(&b"{}"[..]), None, &expired, replayed).unwrap_err().starts_with("release metadata refused"));
        // 2. release.json's fields, before freshness.
        let bad = meta_with("0.3.0", "0.4.0", ISSUED, None);
        assert!(check(&w, &bad, None, Some(&minisig(&w, &bad)), &expired, replayed).unwrap_err().contains("minimum"));
        // 3. freshness, before the release replay check.
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &expired, replayed).unwrap_err().contains("freshness.json expired"));
        // 4. the release replay check, before the platform's file.
        let f = fresh_for(&w, &m);
        assert!(check_update(&Fetched { meta: &m, sig: None, minisig: Some(&minisig(&w, &m)), pq: None, fresh: &f.0, fresh_sig: &f.1 }, &w.trust, replayed, NOW, "linux-aarch64").unwrap_err().contains("replay"));
        // 5. the platform's file, last.
        assert!(check_update(&Fetched { meta: &m, sig: None, minisig: Some(&minisig(&w, &m)), pq: None, fresh: &f.0, fresh_sig: &f.1 }, &w.trust, None, NOW, "linux-aarch64").unwrap_err().contains("no file"));
        // Release replay on its own: an older version, or older metadata of the same version.
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &f, Some(Seen { version: (0, 3, 0), issued_at: NOW, fresh_issued_at: 0 })).unwrap_err().contains("replay"));
        assert!(check(&w, &m, None, Some(&minisig(&w, &m)), &f, Some(Seen { version: (0, 3, 0), issued_at: parse_time(ISSUED).unwrap(), fresh_issued_at: 0 })).is_ok());
    }

    #[test]
    fn never_a_downgrade() {
        // check() offers a release only when it is newer than this binary; the same rule, on its own.
        let cur = current();
        assert!(!((0, 0, 1) > cur));
        assert!(!(cur > cur));
        assert!((cur.0, cur.1, cur.2 + 1) > cur);
    }

    #[test]
    fn a_real_minisign_signature_verifies() {
        // Made with the minisign CLI 0.12 (its default, prehashed form) and a throwaway key with no password
        // (`minisign -G -W`, then `minisign -S -m release.json -t …`); its secret half was deleted.
        let test_pk = minisign::parse_public_key(include_str!("../testdata/release/test.pub")).unwrap();
        let entry = json!({ "id": test_pk.id_hex(), "alg": "minisign", "public_key": include_str!("../testdata/release/test.pub").lines().nth(1).unwrap(), "note": "test" });
        let w = world();
        let t = Trust { release: release_keys::parse_keys(&Value::Array(vec![entry]).to_string()).unwrap(), freshness: w.fpk.clone() };
        let meta = include_bytes!("../testdata/release/release.json");
        let sig = include_str!("../testdata/release/release.json.minisig");
        let f = fresh_json(meta, "0.9.0", "2026-11-27T00:00:00Z", "2027-01-27T00:00:00Z");
        let fs = sign(&w.fsk, w.fpk.key_id, &f, true, "t");
        let got = Fetched { meta, sig: None, minisig: Some(sig), pq: None, fresh: &f, fresh_sig: &fs };
        let r = check_update(&got, &t, None, 1_795_780_800, "linux-x86_64").unwrap();
        assert_eq!(r.version, (0, 9, 0));
        // Its own expiry (2026-12-27) is sooner than the freshness, so it counts.
        assert_eq!(r.expires_text, "2026-12-27T00:00:00Z");
        // The keys built into this node didn't sign it.
        let real = Trust { release: trust().unwrap().release, freshness: w.fpk.clone() };
        assert!(check_update(&got, &real, None, 1_795_780_800, "linux-x86_64").is_err(), "the real release key didn't sign the test file");
    }

    #[test]
    fn signals_are_rate_limited_and_the_mac_requirement_names_our_team() {
        assert!(signal_due(0, 1_000));
        assert!(!signal_due(1_000, 1_000 + SIGNAL_EVERY_S - 1));
        assert!(signal_due(1_000, 1_000 + SIGNAL_EVERY_S));
        assert!(MAC_REQUIREMENT.contains("anchor apple generic") && MAC_REQUIREMENT.contains("\"69255896D3\""));
    }

    #[test]
    fn the_level_word() {
        assert_eq!(Level::parse("node-only"), Some(Level::NodeOnly));
        assert!(Level::NodeOnly > Level::Notify && Level::All > Level::SecurityPackages);
        assert_eq!(Level::parse("yes"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_does_not_hold_the_update() {
        let t = std::time::Instant::now();
        assert!(run_within("/bin/sleep", &["30".as_ref()], Duration::from_millis(200)).unwrap_err().contains("gave no answer"));
        assert!(t.elapsed() < Duration::from_secs(5));
        assert_eq!(run_within("/bin/sh", &["-c".as_ref(), "echo hi".as_ref()], Duration::from_secs(10)).unwrap(), "hi\n");
        assert!(run_within("/bin/sh", &["-c".as_ref(), "echo no >&2; exit 2".as_ref()], Duration::from_secs(10)).unwrap_err().contains("no"));
    }
}
