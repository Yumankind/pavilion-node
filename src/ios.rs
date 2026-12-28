//! A client's iOS app, built, watched, signed and sent to TestFlight from a project (docs/MACHINES.md §13c,
//! docs/CLIENT-PORTAL.md §5). Two job kinds, both signed by the pavilion like every job:
//!
//! **`ios-build`**: in a fresh macOS VM (sandbox/macos_vm.rs), a fixed script (BUILD_SCRIPT, the same text for every
//! job; the job's values arrive in environment variables and never reach a shell as code) clones the repository through
//! the broker's SSH door, resolves Swift packages, runs the tests on a simulator, launches the app on each requested
//! simulator for a screenshot, and archives it **unsigned** (`CODE_SIGNING_ALLOWED=NO`). The node takes out the archive
//! (kept packed in its own builds folder with its SHA-256), the entitlements the app asks for, and the screenshots,
//! reading all of it as untrusted; it uploads the screenshots to the pavilion as the project's files and reports the
//! build: version, build number, bundle id, minimum iOS, size, archive hash, tests.
//!
//! **`ios-release`**: after a person released the build in the pavilion (its publish checks passed). Outside any VM, on
//! this Mac: the archive is checked against the hash the release names, unpacked again by the strict rules, and signed
//! with the client's distribution identity, which the Gate seals to a key made for this one job (HPKE) and which lives
//! only in a throwaway keychain deleted afterwards. Certificates and keys never enter a VM. The signed `.ipa` goes to
//! App Store Connect through the Gate's egress with the `asc-jwt` adapter (asc.rs): the App Store Connect key never
//! reaches this Mac either.
use crate::broker::Grant;
use crate::sandbox::macos_vm::{self as mvm, Vm};
use anyhow::{anyhow, Context, Result};
use pavilion_vmguest::pack;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const MAX_SCREENS: usize = 8;
pub const MAX_ARCHIVE: u64 = 4 << 30;
const MAX_SHOT: u64 = 15 << 20;
const DEFAULT_TIMEOUT_S: u64 = 3600;
const MAX_TIMEOUT_S: u64 = 3 * 3600;

macro_rules! os { ($($a:expr),* $(,)?) => { &[$(std::ffi::OsStr::new($a)),*] } }

/* ---------------------------------------------------------------- the build job */

#[derive(Clone, Debug, PartialEq)]
pub struct Screen { pub device: String, pub appearance: &'static str }

#[derive(Clone, Debug)]
pub struct Build {
    pub job: String,
    pub project: String,
    pub build: String,
    pub image: String,
    pub repo: String,
    pub git_ref: String,
    pub container: Option<String>,
    pub scheme: String,
    pub bundle_id: String,
    pub test_device: Option<String>,
    pub screens: Vec<Screen>,
    pub archive: bool,
    /// Also hand back the app built for the simulator, for a Mac's own simulator (opt-in per project, §13d).
    pub sim_app: bool,
    pub timeout_s: u64,
    pub grants: HashMap<String, Grant>,
}

pub fn build_id_ok(b: &str) -> bool { b.len() >= 10 && b.len() <= 44 && b.starts_with("bld_") && b[4..].bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) }
/// A scheme as Xcode names them: letters, digits, space, `_ . -`; never starting like an option.
pub fn scheme_ok(s: &str) -> bool { !s.is_empty() && s.len() <= 100 && !s.starts_with(['-', ' ', '.']) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b)) }
/// A bundle id: reverse-DNS letters, digits, `.` and `-`, with at least one dot.
pub fn bundle_id_ok(s: &str) -> bool {
    s.len() >= 3 && s.len() <= 155 && s.contains('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && s.split('.').all(|p| !p.is_empty() && !p.starts_with('-'))
}
/// A simulator device type by name: "iPhone 17 Pro Max", "iPad Air 13-inch (M3)".
pub fn device_ok(s: &str) -> bool { !s.is_empty() && s.len() <= 60 && !s.starts_with(['-', ' ']) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ().-".contains(&b)) }
/// The project or workspace, relative to the repository: `App.xcodeproj`, `ios/App.xcworkspace`.
pub fn container_ok(s: &str) -> bool {
    (s.ends_with(".xcodeproj") || s.ends_with(".xcworkspace")) && s.len() <= 200 && pack::safe_parts(s).is_ok()
        && s.split('/').all(|p| !p.starts_with(['-', '.']) && p.bytes().all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b)))
}
/// A commit (40 or 64 hex) or a plain branch name.
pub fn git_ref_ok(s: &str) -> bool { crate::agent::ref_ok(s) }

pub fn validate_build(env: &Value, now_ms: u64) -> Result<Build, String> {
    if env["kind"] != "ios-build" { return Err("not an iOS build job".into()); }
    if now_ms > env["expiresAt"].as_u64().unwrap_or(0) { return Err("the job expired before it arrived".into()); }
    let s = |k: &str| env[k].as_str().map(str::trim).filter(|v| !v.is_empty());
    let job = s("job").filter(|j| crate::agent::job_id_ok(j)).ok_or("an iOS build needs a job id")?.to_string();
    let build = s("build").filter(|b| build_id_ok(b)).ok_or("an iOS build needs the pavilion's build id (bld_…)")?.to_string();
    let image = s("image").filter(|i| mvm::image_name_ok(i)).ok_or("an iOS build names this Mac's Xcode image")?.to_string();
    let repo = s("repo").filter(|r| crate::agent::repo_ok(r)).ok_or("the repo must be an SSH address like git@github.com:owner/name.git")?.to_string();
    let git_ref = s("ref").filter(|r| git_ref_ok(r)).ok_or("ref is a commit or a plain branch name")?.to_string();
    let container = match s("container") { None => None, Some(c) if container_ok(c) => Some(c.to_string()), Some(c) => return Err(format!("container is a relative .xcodeproj or .xcworkspace path, not {c:?}")) };
    let scheme = s("scheme").filter(|x| scheme_ok(x)).ok_or("an iOS build needs a scheme (letters, digits, space, _ . -)")?.to_string();
    let bundle_id = s("bundleId").filter(|x| bundle_id_ok(x)).ok_or("an iOS build needs the app's bundle id")?.to_string();
    let test_device = match s("testDevice") { None => None, Some(d) if device_ok(d) => Some(d.to_string()), Some(d) => return Err(format!("bad simulator device {d:?}")) };
    let mut screens = vec![];
    for x in env["screens"].as_array().cloned().unwrap_or_default() {
        let device = x["device"].as_str().filter(|d| device_ok(d)).ok_or("each screen names a simulator device (\"iPhone 17\")")?.to_string();
        let appearance = match x["appearance"].as_str().unwrap_or("light") { "light" => "light", "dark" => "dark", a => return Err(format!("appearance is light or dark, not {a:?}")) };
        screens.push(Screen { device, appearance });
    }
    if screens.len() > MAX_SCREENS { return Err(format!("at most {MAX_SCREENS} screens")); }
    let timeout_s = env["timeoutS"].as_u64().unwrap_or(DEFAULT_TIMEOUT_S).clamp(300, MAX_TIMEOUT_S);
    Ok(Build { job, project: s("project").unwrap_or("default").chars().take(80).collect(), build, image, repo, git_ref, container, scheme, bundle_id, test_device, screens,
        archive: env["archive"].as_bool().unwrap_or(true), sim_app: env["simApp"] == true, timeout_s, grants: crate::agent::grants_of(env) })
}

/// The script every iOS build runs in its VM, as the VM's user. The same text for every job: what the job says arrives
/// in PAV_* variables, always read inside double quotes. Exit codes: 70 setup, 75 the repository or ref, 78 packages,
/// 79 the archive, 1 tests failed; 0 otherwise. Lines starting `pavilion: ` are read by the node (`parse_lines`).
pub const BUILD_SCRIPT: &str = r#"set -u
say() { printf 'pavilion: %s\n' "$*"; }
W="$HOME/work"; O="$HOME/out"
rm -rf "$W" "$O"; mkdir -p "$W" "$O/screens" || { say "couldn't make the work folder"; exit 70; }
cd "$W" || exit 70
say "cloning the repository"
git clone --quiet --no-checkout -- "$PAV_REPO" src || { say "couldn't clone the repository"; exit 75; }
cd src || exit 75
C=$(git rev-parse --verify --quiet "${PAV_REF}^{commit}" || git rev-parse --verify --quiet "origin/${PAV_REF}^{commit}") || { say "no such commit or branch: $PAV_REF"; exit 75; }
git -c advice.detachedHead=false checkout --quiet --detach "$C" || exit 75
git submodule update --init --recursive --quiet >/dev/null 2>&1 || true
say "commit: $C"
set -- -scheme "$PAV_SCHEME"
case "${PAV_CONTAINER:-}" in
  *.xcworkspace) set -- "$@" -workspace "$PAV_CONTAINER" ;;
  *.xcodeproj) set -- "$@" -project "$PAV_CONTAINER" ;;
esac
xb() { xcodebuild "$@" -derivedDataPath "$W/dd" -clonedSourcePackagesDirPath "$W/spm" -skipPackagePluginValidation -skipMacroValidation; }
say "resolving packages"
xb "$@" -resolvePackageDependencies > "$O/resolve.log" 2>&1 || { tail -n 40 "$O/resolve.log"; say "couldn't resolve the Swift packages"; exit 78; }
T=skipped
if [ -n "${PAV_TEST_DEVICE:-}" ]; then
  say "testing on $PAV_TEST_DEVICE"
  U=$(xcrun simctl create pav-test "$PAV_TEST_DEVICE" 2>/dev/null) || { say "no simulator device type $PAV_TEST_DEVICE"; U=""; }
  if [ -n "$U" ] && xb "$@" test -destination "id=$U" -disableAutomaticPackageResolution -resultBundlePath "$O/tests.xcresult" CODE_SIGNING_ALLOWED=NO > "$O/test.log" 2>&1; then T=passed; else T=failed; tail -n 60 "$O/test.log"; fi
  [ -n "$U" ] && { xcrun simctl shutdown "$U" >/dev/null 2>&1; xcrun simctl delete "$U" >/dev/null 2>&1; }
fi
say "tests: $T"
APP=""
if [ -n "${PAV_SCREENS:-}" ] || [ "${PAV_SIM_APP:-0}" = 1 ]; then
  say "building for the simulator"
  if xb "$@" build -configuration Debug -destination "generic/platform=iOS Simulator" -disableAutomaticPackageResolution CODE_SIGNING_ALLOWED=NO > "$O/sim-build.log" 2>&1; then
    for a in "$W/dd/Build/Products/"*-iphonesimulator/*.app; do
      [ -d "$a" ] || continue
      [ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$a/Info.plist" 2>/dev/null)" = "$PAV_BUNDLE_ID" ] && { APP=$a; break; }
    done
    [ -n "$APP" ] || say "the simulator build has no app with bundle id $PAV_BUNDLE_ID"
  else tail -n 40 "$O/sim-build.log"; say "the simulator build failed"; fi
  if [ -n "$APP" ] && [ "${PAV_SIM_APP:-0}" = 1 ]; then mkdir -p "$O/sim" && ditto "$APP" "$O/sim/App.app" && say "sim app: yes"; fi
fi
if [ -n "${PAV_SCREENS:-}" ]; then
  n=0
  printf '%s\n' "$PAV_SCREENS" | while IFS='|' read -r dev look; do
    [ -n "$APP" ] || break
    n=$((n+1))
    U=$(xcrun simctl create "pav-shot-$n" "$dev" 2>/dev/null) || { say "no simulator device type $dev"; continue; }
    xcrun simctl boot "$U" >/dev/null 2>&1; xcrun simctl bootstatus "$U" -b >/dev/null 2>&1
    xcrun simctl ui "$U" appearance "$look" >/dev/null 2>&1
    xcrun simctl status_bar "$U" override --time 9:41 --batteryState charged --batteryLevel 100 --cellularBars 4 --wifiBars 3 >/dev/null 2>&1
    if xcrun simctl install "$U" "$APP" && xcrun simctl launch "$U" "$PAV_BUNDLE_ID" >/dev/null 2>&1; then
      sleep "${PAV_SETTLE_S:-6}"
      xcrun simctl io "$U" screenshot --type=png "$O/screens/$n.png" >/dev/null 2>&1 && say "screen: $n|$dev|$look"
    else say "couldn't launch the app on $dev"; fi
    xcrun simctl shutdown "$U" >/dev/null 2>&1; xcrun simctl delete "$U" >/dev/null 2>&1
  done
fi
A=no
if [ "${PAV_ARCHIVE:-0}" = 1 ]; then
  say "archiving (unsigned)"
  if xb "$@" archive -configuration Release -destination "generic/platform=iOS" -disableAutomaticPackageResolution -archivePath "$O/App.xcarchive" \
      CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY= > "$O/archive.log" 2>&1; then A=yes; else tail -n 60 "$O/archive.log"; fi
  xb "$@" -showBuildSettings -configuration Release -destination "generic/platform=iOS" > "$O/settings.txt" 2>/dev/null
  E=$(sed -n 's/^ *CODE_SIGN_ENTITLEMENTS = //p' "$O/settings.txt" | head -n 1)
  if [ -n "$E" ] && [ -f "$E" ]; then mkdir -p "$O/ent" && cp "$E" "$O/ent/app.entitlements"; fi
  # Each target's own (an extension, the Apple Watch app): ent/<bundle id>.entitlements, for signing each at release.
  awk '/^Build settings for /{b="";e=""} /^ *PRODUCT_BUNDLE_IDENTIFIER = /{sub(/^ *PRODUCT_BUNDLE_IDENTIFIER = /,"");b=$0} /^ *CODE_SIGN_ENTITLEMENTS = /{sub(/^ *CODE_SIGN_ENTITLEMENTS = /,"");e=$0} b!="" && e!="" {print b "|" e; b="";e=""}' "$O/settings.txt" |
  head -n 20 | while IFS='|' read -r bid ef; do
    case "$bid" in ''|.*|*[!A-Za-z0-9.-]*) continue ;; esac
    [ -f "$ef" ] && mkdir -p "$O/ent" && cp "$ef" "$O/ent/$bid.entitlements"
  done
  rm -f "$O/settings.txt"
fi
say "archive: $A"
xcrun simctl shutdown all >/dev/null 2>&1
if [ "${PAV_ARCHIVE:-0}" = 1 ] && [ "$A" != yes ]; then exit 79; fi
[ "$T" != failed ] || exit 1
exit 0
"#;

/// The job's values for the script. Never shell code: each is read as "$PAV_…".
pub fn build_env(b: &Build) -> Vec<(String, String)> {
    let mut e = vec![
        ("PAV_REPO".into(), b.repo.clone()), ("PAV_REF".into(), b.git_ref.clone()), ("PAV_SCHEME".into(), b.scheme.clone()),
        ("PAV_BUNDLE_ID".into(), b.bundle_id.clone()), ("PAV_ARCHIVE".into(), if b.archive { "1" } else { "0" }.into()),
        ("PAV_SIM_APP".into(), if b.sim_app { "1" } else { "0" }.into()),
        ("PAV_SCREENS".into(), b.screens.iter().map(|s| format!("{}|{}", s.device, s.appearance)).collect::<Vec<_>>().join("\n")),
    ];
    if let Some(c) = &b.container { e.push(("PAV_CONTAINER".into(), c.clone())); }
    if let Some(d) = &b.test_device { e.push(("PAV_TEST_DEVICE".into(), d.clone())); }
    e
}

#[derive(Debug, Default, PartialEq)]
pub struct Lines { pub commit: Option<String>, pub tests: Option<String>, pub archive: bool, pub sim_app: bool, pub screens: Vec<(u32, String, String)> }

/// The script's `pavilion: ` lines. Untrusted (the job's code ran in the same VM): shown and matched, never acted on.
pub fn parse_lines(out: &str) -> Lines {
    let mut l = Lines::default();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("pavilion: ") else { continue };
        if let Some(c) = rest.strip_prefix("commit: ") { if c.len() >= 40 && c.len() <= 64 && c.bytes().all(|b| b.is_ascii_hexdigit()) { l.commit = Some(c.to_lowercase()); } }
        else if let Some(t) = rest.strip_prefix("tests: ") { if ["passed", "failed", "skipped"].contains(&t) { l.tests = Some(t.into()); } }
        else if rest == "archive: yes" { l.archive = true; }
        else if rest == "sim app: yes" { l.sim_app = true; }
        else if let Some(s) = rest.strip_prefix("screen: ") {
            let p: Vec<&str> = s.splitn(3, '|').collect();
            if let (Some(n), Some(d), Some(a)) = (p.first().and_then(|n| n.parse::<u32>().ok()), p.get(1), p.get(2)) {
                if n >= 1 && n as usize <= MAX_SCREENS && device_ok(d) && ["light", "dark"].contains(a) { l.screens.push((n, d.to_string(), a.to_string())); }
            }
        }
    }
    l
}

/// A PNG's width and height, from its IHDR, or None when it isn't one.
pub fn png_size(b: &[u8]) -> Option<(u32, u32)> {
    if b.len() < 24 || &b[..8] != b"\x89PNG\r\n\x1a\n" || &b[12..16] != b"IHDR" { return None; }
    let w = u32::from_be_bytes(b[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(b[20..24].try_into().ok()?);
    (w > 0 && h > 0 && w <= 8192 && h <= 8192).then_some((w, h))
}

/// A plist as JSON, through Apple's own reader (`plutil`), from a file the node wrote.
pub fn plist_json(p: &Path) -> Result<Value> {
    let out = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-", "--"]).arg(p).output().context("running plutil")?;
    if !out.status.success() { return Err(anyhow!("{} isn't a property list we can read", p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default())); }
    Ok(serde_json::from_slice(&out.stdout)?)
}

/// What an unsigned archive holds, read from its own Info.plist and the app's, checked against the bundle id the build
/// was asked for.
#[derive(Debug, PartialEq, Clone)]
pub struct ArchiveInfo { pub app: PathBuf, pub bundle_id: String, pub version: String, pub build: String, pub min_os: Option<String>, pub size_bytes: u64, pub extensions: usize, pub nested: Vec<Nested> }

/// A bundle inside the app that is signed on its own at release: an app extension (`PlugIns/*.appex`,
/// `Extensions/*.appex`), the Apple Watch app (`Watch/*.app`) and the extensions inside it. `rel` is its path inside the
/// app; `watch` says it is the Watch app or inside it.
#[derive(Debug, PartialEq, Clone)]
pub struct Nested { pub rel: String, pub bundle_id: String, pub kind: &'static str }

/// At most this many bundles inside one app (each needs its own profile).
pub const MAX_NESTED: usize = 20;

/// The bundles inside `app` (whose id is `parent`), deepest last, each checked: a real folder (never a link), its own
/// Info.plist, a bundle id that starts with its parent's (Apple's rule, so a bundle can't pass for another app's).
/// App Clips are refused in words: they are another app, released on their own.
pub fn nested_bundles(app: &Path, parent: &str) -> Result<Vec<Nested>> {
    let mut out = vec![];
    walk_nested(app, "", parent, false, 0, &mut out)?;
    Ok(out)
}
fn walk_nested(app: &Path, prefix: &str, parent: &str, in_watch: bool, depth: u8, out: &mut Vec<Nested>) -> Result<()> {
    if app.join("AppClips").exists() { return Err(anyhow!("the app has an App Clip: releasing App Clips isn't built")); }
    for (dir, ext, watch) in [("PlugIns", "appex", false), ("Extensions", "appex", false), ("Watch", "app", true)] {
        let Ok(rd) = std::fs::read_dir(app.join(dir)) else { continue };
        let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(&format!(".{ext}"))).collect();
        names.sort();
        for n in names {
            if watch && (in_watch || depth > 0) { return Err(anyhow!("an Apple Watch app inside {prefix}: not something an iPhone app holds")); }
            let rel = format!("{prefix}{dir}/{n}");
            let p = app.join(dir).join(&n);
            let md = std::fs::symlink_metadata(&p).map_err(|_| anyhow!("{rel} can't be read"))?;
            if !md.is_dir() { return Err(anyhow!("{rel} isn't a folder")); }
            let id = plist_json(&p.join("Info.plist")).ok().and_then(|i| i["CFBundleIdentifier"].as_str().map(String::from)).ok_or_else(|| anyhow!("{rel} has no bundle id"))?;
            if !bundle_id_ok(&id) || !id.starts_with(&format!("{parent}.")) { return Err(anyhow!("{rel} is {id}, which isn't inside {parent} (a bundle inside an app has the app's id as its start)")); }
            let kind = if watch { "watch" } else if in_watch { "watch-extension" } else { "extension" };
            out.push(Nested { rel: rel.clone(), bundle_id: id.clone(), kind });
            if out.len() > MAX_NESTED { return Err(anyhow!("more than {MAX_NESTED} bundles inside the app")); }
            if depth == 0 { walk_nested(&p, &format!("{rel}/"), &id, watch, depth + 1, out)?; }
        }
    }
    Ok(())
}

pub fn inspect_archive(root: &Path, want_bundle: &str) -> Result<ArchiveInfo> {
    let info = plist_json(&root.join("Info.plist"))?;
    let rel = info["ApplicationProperties"]["ApplicationPath"].as_str().ok_or_else(|| anyhow!("the archive names no application"))?;
    let parts = pack::safe_parts(rel).map_err(|e| anyhow!(e))?;
    if parts.len() != 2 || parts[0] != "Applications" || !parts[1].ends_with(".app") { return Err(anyhow!("the archive's application path is unusual: {rel}")); }
    let app = root.join("Products").join(&parts[0]).join(&parts[1]);
    let md = std::fs::symlink_metadata(&app).map_err(|_| anyhow!("the archive has no {rel}"))?;
    if !md.is_dir() { return Err(anyhow!("{rel} isn't a folder")); }
    let ai = plist_json(&app.join("Info.plist"))?;
    let s = |k: &str| ai[k].as_str().map(|v| v.chars().take(64).collect::<String>());
    let bundle_id = s("CFBundleIdentifier").ok_or_else(|| anyhow!("the app has no bundle id"))?;
    if bundle_id != want_bundle { return Err(anyhow!("the app's bundle id is {bundle_id}, not {want_bundle}")); }
    let version = s("CFBundleShortVersionString").filter(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.')).ok_or_else(|| anyhow!("the app has no version (CFBundleShortVersionString)"))?;
    let build = s("CFBundleVersion").filter(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.')).ok_or_else(|| anyhow!("the app has no build number (CFBundleVersion)"))?;
    let nested = nested_bundles(&app, &bundle_id)?;
    Ok(ArchiveInfo { size_bytes: dir_size(&app), app, bundle_id, version, build, min_os: s("MinimumOSVersion"), extensions: nested.len(), nested })
}

fn dir_size(p: &Path) -> u64 {
    let Ok(md) = std::fs::symlink_metadata(p) else { return 0 };
    if md.is_dir() { std::fs::read_dir(p).map(|d| d.flatten().map(|e| dir_size(&e.path())).sum()).unwrap_or(0) } else if md.is_file() { md.len() } else { 0 }
}

/// Where a project's kept builds live: `<macOS VM store>/builds/<project>/<build>/` (0700).
pub fn build_dir(project: &str, build: &str) -> Result<PathBuf> {
    let p: String = project.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(80).collect();
    if p.is_empty() || !build_id_ok(build) { return Err(anyhow!("bad project or build id")); }
    Ok(mvm::builds_dir(&mvm::settings().store).join(p).join(build))
}

fn mkdir_private(p: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p)?;
    Ok(())
}

/// Kept builds older than 30 days go, and never more than 20 per project (the newest stay).
pub fn prune_builds(root: &Path, now: std::time::SystemTime) -> usize {
    let mut gone = 0;
    let Ok(projects) = std::fs::read_dir(root) else { return 0 };
    for p in projects.flatten() {
        let mut builds: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(p.path()).map(|d| d.flatten().filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path()))).collect()).unwrap_or_default();
        builds.sort_by(|a, b| b.0.cmp(&a.0));
        for (i, (t, path)) in builds.into_iter().enumerate() {
            let old = now.duration_since(t).map(|d| d.as_secs() > 30 * 86400).unwrap_or(false);
            if i >= 20 || old { if std::fs::remove_dir_all(&path).is_ok() { gone += 1; } }
        }
    }
    gone
}

/// Runs an iOS build. Returns the job's outcome and its result for the pavilion.
pub async fn run_build(b: Build, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<(crate::sandbox::Outcome, Value)> {
    let dir = build_dir(&b.project, &b.build)?;
    if dir.exists() { return Err(anyhow!("this build is already on this Mac")); }
    if let Some(parent) = dir.parent().and_then(|p| p.parent()) { prune_builds(parent, std::time::SystemTime::now()); }
    let vm = Vm::start(mvm::Start { job: &b.job, project: &b.project, image: &b.image, grants: b.grants.clone(), slot: None, gate, pavilion, key: key.clone() }).await?;
    crate::monitor::begin("ios-build", &b.job, &format!("{} {}", b.scheme, b.image));
    let broker = format!("http://127.0.0.1:{}", vm.proxy);
    let mut env = build_env(&b);
    env.push(("PAVILION_BROKER".into(), broker));
    env.push(("PAVILION_JOB".into(), b.job.clone()));
    env.push(("PAVILION_SSH_DIR".into(), format!("{}/.pavilion-ssh", vm.home)));
    if let Some(d) = &vm.developer_dir { env.push(("DEVELOPER_DIR".into(), d.clone())); }
    let script = crate::broker::with_ssh_setup(BUILD_SCRIPT);
    let ran = vm.exec(vec!["/bin/sh".into(), "-c".into(), script], env, Some(vm.home.clone()), b.timeout_s).await;
    let (code, output) = match ran { Ok(x) => x, Err(e) => { vm.stop().await; return Err(e); } };
    let lines = parse_lines(&output);
    let mut result = json!({ "build": b.build, "commit": lines.commit, "tests": lines.tests.clone().unwrap_or_else(|| "skipped".into()), "screens": [], "archive": null });
    let mut notes = vec![];
    // What comes out of the VM: read here as untrusted, before the VM (and everything else in it) is deleted.
    let taken = take_out(&vm, &b, &dir, &lines, gate, pavilion, &key, &mut result, &mut notes).await;
    vm.stop().await;
    if let Err(e) = taken { notes.push(e.to_string()); }
    let note = format!("sandbox: macOS VM from {} (deleted after the job){}", b.image, if notes.is_empty() { String::new() } else { format!(" · {}", notes.join(" · ")) });
    Ok((crate::sandbox::Outcome { exit_code: code, output: crate::sandbox::tail(output), note }, result))
}

#[allow(clippy::too_many_arguments)]
async fn take_out(vm: &Vm, b: &Build, dir: &Path, lines: &Lines, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey, result: &mut Value, notes: &mut Vec<String>) -> Result<()> {
    mkdir_private(dir)?;
    // Screens: PNG files only, by the numbers the script said, each checked and sent to the pavilion.
    if !lines.screens.is_empty() {
        let sd = dir.join("screens");
        match vm.get_dir(&format!("{}/out/screens", vm.home), &sd, pack::Limits { max_bytes: MAX_SHOT * MAX_SCREENS as u64, max_entries: MAX_SCREENS + 1, links: false }).await {
            Ok(_) => {
                let mut shots = vec![];
                for (n, device, appearance) in &lines.screens {
                    let p = sd.join(format!("{n}.png"));
                    let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
                    if !md.is_file() || md.len() > MAX_SHOT { continue; }
                    let bytes = std::fs::read(&p)?;
                    let Some((w, h)) = png_size(&bytes) else { notes.push(format!("screen {n} isn't a PNG")); continue };
                    match upload_screen(gate, pavilion, key, &b.job, *n, device, appearance, bytes).await {
                        Ok(file) => shots.push(json!({ "n": n, "device": device, "appearance": appearance, "width": w, "height": h, "file": file })),
                        Err(e) => notes.push(format!("screen {n}: {e}")),
                    }
                }
                result["screens"] = Value::Array(shots);
            }
            Err(e) => notes.push(format!("the screens: {e}")),
        }
    }
    // The app built for the simulator, for a Mac's own simulator (outside any VM): zipped here, one .app, 50 MB at most.
    if b.sim_app && lines.sim_app {
        match sim_app(vm, b, dir, gate, pavilion, key).await {
            Ok(file) => result["sim_app"] = json!(file),
            Err(e) => notes.push(format!("the simulator app: {e}")),
        }
    }
    if !(b.archive && lines.archive) { return Ok(()); }
    // The archive, kept packed with its hash: what a release later signs, and only if the hash still matches.
    let packf = dir.join("archive.pvpk");
    // Room for the archive and its check unpack, on the store's drive, before a byte comes (review #3).
    let (free, total) = crate::platform::disk(dir);
    mvm::disk_room(free.saturating_sub(2 * (MAX_ARCHIVE >> 20)), total).map_err(|e| anyhow!(e))?;
    let (bytes, sha) = vm.get_pack(&format!("{}/out/App.xcarchive", vm.home), &packf, MAX_ARCHIVE).await.context("taking the archive out")?;
    let ent = dir.join("ent");
    let _ = vm.get_dir(&format!("{}/out/ent", vm.home), &ent, pack::Limits { max_bytes: 512 << 10, max_entries: MAX_NESTED + 3, links: false }).await;
    let info = check_pack(&packf, dir, &b.bundle_id)?;
    let record = json!({ "build": b.build, "project": b.project, "job": b.job, "commit": lines.commit, "bundle_id": info.bundle_id, "version": info.version,
        "build_number": info.build, "min_os": info.min_os, "size_bytes": info.size_bytes, "archive_sha256": sha, "archive_bytes": bytes, "extensions": info.extensions,
        "nested": info.nested.iter().map(|n| json!({ "id": n.bundle_id, "kind": n.kind })).collect::<Vec<_>>(),
        "made": crate::monitor::iso(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)) });
    std::fs::write(dir.join("record.json"), serde_json::to_vec_pretty(&record)?)?;
    result["archive"] = json!({ "sha256": sha, "bytes": bytes });
    for k in ["bundle_id", "version", "build_number", "min_os", "size_bytes", "extensions", "nested"] { result[k] = record[k].clone(); }
    Ok(())
}

async fn sim_app(vm: &Vm, b: &Build, dir: &Path, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey) -> Result<String> {
    let sd = dir.join("sim");
    vm.get_dir(&format!("{}/out/sim", vm.home), &sd, pack::Limits { max_bytes: 1 << 30, max_entries: 50_000, links: false }).await?;
    let app = sd.join("App.app");
    if !std::fs::symlink_metadata(&app).map(|m| m.is_dir()).unwrap_or(false) { return Err(anyhow!("no app came back")); }
    let ai = plist_json(&app.join("Info.plist"))?;
    if ai["CFBundleIdentifier"].as_str() != Some(b.bundle_id.as_str()) { return Err(anyhow!("it isn't {}", b.bundle_id)); }
    let zip = dir.join("sim.zip");
    run_tool("/usr/bin/ditto", os!["-c", "-k", "--keepParent", app.as_os_str(), zip.as_os_str()])?;
    let _ = std::fs::remove_dir_all(&sd);
    let bytes = std::fs::read(&zip)?;
    let _ = std::fs::remove_file(&zip);
    if bytes.len() as u64 > crate::sims::MAX_BUILD { return Err(anyhow!("it is over {} MB zipped", crate::sims::MAX_BUILD >> 20)); }
    let url = reqwest::Url::parse(gate)?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = format!("/p/{pavilion}/node/jobs/{}/sim-app", b.job);
    let http = crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(300)).build()?;
    let mut rb = http.put(format!("{}{path}", gate.trim_end_matches('/'))).header("content-type", "application/zip");
    for (k, v) in crate::signing::signed_headers(key, &host, "PUT", &path, &bytes) { rb = rb.header(k, v); }
    let r = rb.body(bytes).send().await?;
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !st.is_success() { return Err(anyhow!("the pavilion didn't take it: {}", v["error"].as_str().unwrap_or(st.as_str()).chars().take(200).collect::<String>())); }
    v["file"].as_str().map(String::from).ok_or_else(|| anyhow!("the pavilion kept no file"))
}

/// Unpacks a kept archive into a fresh folder beside it (strict rules), reads what it is, and removes the folder again
/// unless `keep` is given. The archive's own folder is the node's; nothing here follows a path from the archive.
pub fn check_pack(packf: &Path, dir: &Path, bundle_id: &str) -> Result<ArchiveInfo> {
    let check = dir.join(".check");
    let _ = std::fs::remove_dir_all(&check);
    mkdir_private(&check)?;
    let r = (|| {
        let mut f = std::io::BufReader::new(std::fs::File::open(packf)?);
        pack::unpack(&mut f, &check, pack::Limits { max_bytes: 8 << 30, max_entries: 200_000, links: false }).map_err(|e| anyhow!("the archive: {e}"))?;
        let mut i = inspect_archive(&check, bundle_id)?;
        i.app = PathBuf::new();
        Ok(i)
    })();
    let _ = std::fs::remove_dir_all(&check);
    r
}

/// `PUT /p/:pavilion/node/jobs/:job/screens/:n?device=…&appearance=…` (PNG), signed with this machine's key: the Gate
/// takes it only from the machine running that open build job, and keeps it as one of the project's files.
#[allow(clippy::too_many_arguments)]
async fn upload_screen(gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey, job: &str, n: u32, device: &str, appearance: &str, png: Vec<u8>) -> Result<String> {
    let url = reqwest::Url::parse(gate)?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let q: String = url::form_urlencoded_pairs(&[("device", device), ("appearance", appearance)]);
    let path = format!("/p/{pavilion}/node/jobs/{job}/screens/{n}?{q}");
    let http = crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(120)).build()?;
    let mut rb = http.put(format!("{}{path}", gate.trim_end_matches('/'))).header("content-type", "image/png");
    for (k, v) in crate::signing::signed_headers(key, &host, "PUT", &path, &png) { rb = rb.header(k, v); }
    let r = rb.body(png).send().await?;
    let st = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !st.is_success() { return Err(anyhow!("the pavilion didn't take it: {}", v["error"].as_str().unwrap_or(st.as_str()).chars().take(200).collect::<String>())); }
    v["file"].as_str().map(String::from).ok_or_else(|| anyhow!("the pavilion kept no file"))
}

/// Query strings without a crate: names and values percent-encoded (RFC 3986 unreserved characters kept).
mod url {
    pub fn form_urlencoded_pairs(p: &[(&str, &str)]) -> String {
        let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
        p.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
    }
}

/* ---------------------------------------------------------------- the release job */

#[derive(Clone, Debug)]
pub struct Release {
    pub job: String,
    pub project: String,
    pub build: String,
    pub archive_sha256: String,
    pub bundle_id: String,
    pub team_id: String,
    /// The vault secret holding the distribution identity: `{"p12": base64, "password": …, "profile": base64}`.
    pub signing: String,
    /// The grant whose secret the Gate turns into App Store Connect tokens (`asc-jwt`).
    pub asc_grant: String,
    pub app_id: Option<String>,
    pub group: Option<String>,
    pub whats_new: Option<String>,
    pub locale: String,
    /// The project's Apple Watch switch (console Builds › Apps): a build with a Watch app is signed only when it is on.
    pub watch: bool,
}

pub fn team_ok(t: &str) -> bool { t.len() == 10 && t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) }
fn secret_name_ok(n: &str) -> bool { !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') && !n.starts_with(|c: char| c.is_ascii_digit()) }

pub fn validate_release(env: &Value, now_ms: u64) -> Result<Release, String> {
    if env["kind"] != "ios-release" { return Err("not an iOS release job".into()); }
    if now_ms > env["expiresAt"].as_u64().unwrap_or(0) { return Err("the job expired before it arrived".into()); }
    let s = |k: &str| env[k].as_str().map(str::trim).filter(|v| !v.is_empty());
    let job = s("job").filter(|j| crate::agent::job_id_ok(j)).ok_or("an iOS release needs a job id")?.to_string();
    let build = s("build").filter(|b| build_id_ok(b)).ok_or("an iOS release names the build (bld_…)")?.to_string();
    let archive_sha256 = s("archiveSha256").filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).ok_or("an iOS release names the archive's SHA-256")?.to_lowercase();
    let bundle_id = s("bundleId").filter(|x| bundle_id_ok(x)).ok_or("an iOS release needs the app's bundle id")?.to_string();
    let team_id = s("teamId").filter(|t| team_ok(t)).ok_or("an iOS release needs the Apple team id (10 letters and digits)")?.to_string();
    let signing = s("signing").filter(|n| secret_name_ok(n)).ok_or("an iOS release names the vault secret with the signing identity")?.to_string();
    let grants = crate::agent::grants_of(env);
    let asc_grant = grants.values().find(|g| g.hosts.iter().any(|h| h == crate::asc::HOST)).map(|g| g.id.clone()).ok_or("an iOS release needs a grant for api.appstoreconnect.apple.com")?;
    let digits = |k: &str| -> Result<Option<String>, String> { match s(k) { None => Ok(None), Some(v) if v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit()) => Ok(Some(v.into())), Some(_) => Err(format!("{k} is App Store Connect's numeric id")) } };
    let group = match s("group") { None => None, Some(g) if g.len() <= 64 && g.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') => Some(g.to_string()), Some(_) => return Err("group is a beta group's id".into()) };
    let locale = s("locale").unwrap_or("en-US");
    if locale.len() > 10 || !locale.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') { return Err("locale is like en-US".into()); }
    Ok(Release { job, project: s("project").unwrap_or("default").chars().take(80).collect(), build, archive_sha256, bundle_id, team_id, signing, asc_grant,
        app_id: digits("appId")?, group, whats_new: env["whatsNew"].as_str().map(|w| w.chars().take(4000).collect()), locale: locale.into(), watch: env["watch"] == true })
}

/// Whether this Mac holds the build a release names, and the tools to sign it. Refused in words otherwise.
pub fn release_ready(r: &Release) -> Result<(), String> {
    let dir = build_dir(&r.project, &r.build).map_err(|e| e.to_string())?;
    let rec: Value = std::fs::read(dir.join("record.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or("this Mac doesn't have that build (it may have been removed after 30 days)")?;
    if rec["bundle_id"] != r.bundle_id.as_str() { return Err("that build is of another app".into()); }
    if rec["archive_sha256"] != r.archive_sha256.as_str() { return Err("that build's archive isn't the one the release names".into()); }
    for t in ["/usr/bin/codesign", "/usr/bin/security", "/usr/bin/ditto", "/usr/bin/plutil"] { if !Path::new(t).exists() { return Err(format!("{t} is missing")); } }
    Ok(())
}

fn sha256_file(p: &Path) -> Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop { let n = f.read(&mut buf)?; if n == 0 { break; } h.update(&buf[..n]); }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn run_tool(prog: &str, args: &[&std::ffi::OsStr]) -> Result<String> {
    let out = std::process::Command::new(prog).args(args).output().with_context(|| format!("running {prog}"))?;
    if !out.status.success() { return Err(anyhow!("{} failed: {}", Path::new(prog).file_name().unwrap().to_string_lossy(), String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>())); }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// How long the throwaway keychain stays unlocked without use: importing and signing take well under a minute.
const KEYCHAIN_LOCK_S: &str = "300";
/// Who may use the imported key without asking: Apple's own tools (codesign) only.
const KEYCHAIN_PARTITIONS: &str = "apple-tool:,apple:,codesign:";
const SECURITY: &str = "/usr/bin/security";

/// A keychain made for one signing and deleted when dropped, whatever happens. Its password is random and never kept.
/// It is never left in the user's keychain search list (so nothing that searches the list finds the client's
/// identity), locks itself after five idle minutes, and its key is usable by codesign only; signing names it
/// explicitly (`codesign --keychain`; no xcodebuild signs on this path).
pub struct TempKeychain { pub path: PathBuf, password: zeroize::Zeroizing<String>, search_list: Vec<String> }
impl TempKeychain {
    pub fn new(dir: &Path) -> Result<TempKeychain> {
        let path = std::fs::canonicalize(dir)?.join("signing.keychain-db");
        let password = zeroize::Zeroizing::new(crate::signing::random_b64(24));
        // `create-keychain` may add the keychain to the user's search list: the list as it was is put back at once.
        let search_list = parse_search_list(&run_tool(SECURITY, os!["list-keychains", "-d", "user"])?);
        run_tool(SECURITY, &[std::ffi::OsStr::new("create-keychain"), "-p".as_ref(), password.as_str().as_ref(), path.as_os_str()])?;
        let k = TempKeychain { path, password, search_list };
        k.out_of_search_list(true)?;
        run_tool(SECURITY, &keychain_settings_args(&k.path).iter().map(|a| a.as_os_str()).collect::<Vec<_>>())?;
        run_tool(SECURITY, &["unlock-keychain".as_ref(), "-p".as_ref(), k.password.as_str().as_ref(), k.path.as_os_str()])?;
        Ok(k)
    }
    /// Takes this keychain out of the user's search list if it is there: back to the list from before it was made
    /// (`snapshot`), or the list as it is now without it (on drop, so later changes by others are kept).
    fn out_of_search_list(&self, snapshot: bool) -> Result<()> {
        let now = parse_search_list(&run_tool(SECURITY, os!["list-keychains", "-d", "user"])?);
        if !now.iter().any(|k| same_keychain(k, &self.path)) { return Ok(()); }
        let to = if snapshot { &self.search_list } else { &now };
        run_tool(SECURITY, &search_list_args(to, &self.path).iter().map(|a| a.as_os_str()).collect::<Vec<_>>())?;
        Ok(())
    }
    /// Imports the identity for codesign only, then lets codesign use the key without asking. The .p12 goes to
    /// `security` through a pipe: it is never written to a file.
    pub fn import(&self, p12: &[u8], p12_password: &str) -> Result<()> {
        use std::io::Write;
        // -x: the private key can't be exported from the keychain. (`security` takes the .p12's password only as an
        // argument; it is visible to this user's own processes for the moment the import runs.)
        let mut child = std::process::Command::new(SECURITY).args(import_args(&self.path, p12_password))
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().context("running security")?;
        let wrote = child.stdin.take().map(|mut i| i.write_all(p12)).unwrap_or(Ok(()));
        let out = child.wait_with_output().context("running security")?;
        if !out.status.success() || wrote.is_err() { return Err(anyhow!("security import failed: {}", String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>())); }
        run_tool(SECURITY, &["set-key-partition-list".as_ref(), "-S".as_ref(), KEYCHAIN_PARTITIONS.as_ref(), "-s".as_ref(), "-k".as_ref(), self.password.as_str().as_ref(), self.path.as_os_str()])?;
        Ok(())
    }
    /// The SHA-1 of the Apple Distribution identity for this team.
    pub fn identity(&self, team: &str) -> Result<String> {
        let out = run_tool(SECURITY, &["find-identity".as_ref(), "-v".as_ref(), "-p".as_ref(), "codesigning".as_ref(), self.path.as_os_str()])?;
        pick_identity(&out, team).ok_or_else(|| anyhow!("the signing secret holds no Apple Distribution identity for team {team}"))
    }
}
impl Drop for TempKeychain {
    fn drop(&mut self) {
        let _ = self.out_of_search_list(false);
        let _ = std::process::Command::new(SECURITY).arg("lock-keychain").arg(&self.path).output();
        let _ = std::process::Command::new(SECURITY).arg("delete-keychain").arg(&self.path).output();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `security list-keychains -d user` output: one quoted path per line.
pub fn parse_search_list(out: &str) -> Vec<String> {
    out.lines().map(|l| l.trim().trim_matches('"').to_string()).filter(|l| !l.is_empty()).collect()
}
/// Whether a listed keychain is ours (`/private/var/...` and `/var/...` are the same place).
fn same_keychain(listed: &str, ours: &Path) -> bool {
    let strip = |s: &str| s.strip_prefix("/private").filter(|r| r.starts_with('/')).unwrap_or(s).to_string();
    strip(listed) == strip(&ours.to_string_lossy())
}
/// `security` arguments setting the user's search list to `list`, without our keychain.
pub fn search_list_args(list: &[String], ours: &Path) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = ["list-keychains", "-d", "user", "-s"].iter().map(Into::into).collect();
    a.extend(list.iter().filter(|k| !same_keychain(k, ours)).map(Into::into));
    a
}
/// Lock on sleep and after KEYCHAIN_LOCK_S idle seconds.
fn keychain_settings_args(path: &Path) -> Vec<std::ffi::OsString> {
    vec!["set-keychain-settings".into(), "-lut".into(), KEYCHAIN_LOCK_S.into(), path.into()]
}
/// The .p12 from standard input, into this keychain only, its key not exportable, usable by codesign.
fn import_args(path: &Path, p12_password: &str) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = ["import", "/dev/stdin", "-k"].iter().map(Into::into).collect();
    a.push(path.into());
    a.extend(["-f", "pkcs12", "-x", "-P", p12_password, "-T", "/usr/bin/codesign"].iter().map(Into::into));
    a
}

/// From `security find-identity -v` output: `  1) <40 hex> "Apple Distribution: Name (TEAMID)"`.
pub fn pick_identity(out: &str, team: &str) -> Option<String> {
    out.lines().filter_map(|l| {
        let l = l.trim();
        let (_, rest) = l.split_once(") ")?;
        let (hash, name) = rest.split_once(' ')?;
        (hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()) && (name.contains("Apple Distribution") || name.contains("iPhone Distribution")) && name.contains(&format!("({team})"))).then(|| hash.to_string())
    }).next()
}

/// What a provisioning profile allows, read with Apple's own tools from a file the node wrote.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile { pub team: String, pub app_id: String, pub expires: String, pub devices: bool, pub entitlements: Value }

pub fn read_profile(path: &Path, dir: &Path) -> Result<Profile> {
    let decoded = dir.join("profile.plist");
    run_tool("/usr/bin/security", &["cms".as_ref(), "-D".as_ref(), "-i".as_ref(), path.as_os_str(), "-o".as_ref(), decoded.as_os_str()])?;
    let raw = |k: &str| run_tool("/usr/bin/plutil", &["-extract".as_ref(), k.as_ref(), "raw".as_ref(), "-o".as_ref(), "-".as_ref(), decoded.as_os_str()]).map(|s| s.trim().to_string());
    let ents = run_tool("/usr/bin/plutil", &["-extract".as_ref(), "Entitlements".as_ref(), "json".as_ref(), "-o".as_ref(), "-".as_ref(), decoded.as_os_str()])?;
    Ok(Profile { team: raw("TeamIdentifier.0")?, app_id: raw("Entitlements.application-identifier")?, expires: raw("ExpirationDate")?,
        devices: raw("ProvisionedDevices").is_ok() || raw("ProvisionsAllDevices").is_ok(), entitlements: serde_json::from_str(&ents)? })
}

/// Whether the profile is an App Store one for this app and team, still valid at `now_iso`.
pub fn profile_fits(p: &Profile, team: &str, bundle: &str, now_iso: &str) -> Result<(), String> {
    if p.team != team { return Err(format!("the profile is for team {}, not {team}", p.team)); }
    let want = format!("{team}.{bundle}");
    let ok = p.app_id == want || p.app_id.strip_suffix('*').is_some_and(|pre| want.starts_with(pre));
    if !ok { return Err(format!("the profile is for {}, not {want}", p.app_id)); }
    if p.devices { return Err("the profile lists devices: an App Store profile is needed for TestFlight".into()); }
    if p.expires.as_str() <= now_iso { return Err(format!("the profile expired on {}", p.expires)); }
    if p.entitlements["get-task-allow"] == true { return Err("the profile is a development one (get-task-allow)".into()); }
    Ok(())
}

/// The entitlements to sign with: who the app is, never debuggable, and each entitlement the app asks for that the
/// profile allows (the profile's value when it is a fixed one, else the app's with Xcode's variables filled in).
/// Anything the profile doesn't allow is left out and said.
pub fn entitlements(requested: &Value, p: &Profile, team: &str, bundle: &str) -> (Value, Vec<String>) {
    let mut out = serde_json::Map::new();
    let mut notes = vec![];
    out.insert("application-identifier".into(), json!(format!("{team}.{bundle}")));
    out.insert("com.apple.developer.team-identifier".into(), json!(team));
    out.insert("get-task-allow".into(), json!(false));
    let fill = |v: &Value| -> Option<Value> {
        let f = |s: &str| s.replace("$(AppIdentifierPrefix)", &format!("{team}.")).replace("$(TeamIdentifierPrefix)", &format!("{team}.")).replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle).replace("$(CFBundleIdentifier)", bundle);
        match v {
            // Never a wildcard from the app: a profile's `TEAM.*` allows a name, it doesn't make one (review, plausible #2).
            Value::String(s) => { let x = f(s); (!x.contains("$(") && !x.contains('*')).then(|| json!(x)) }
            Value::Array(a) => a.iter().map(|x| x.as_str().map(f).filter(|y| !y.contains("$(") && !y.contains('*')).map(Value::from)).collect::<Option<Vec<_>>>().map(Value::Array),
            other => Some(other.clone()),
        }
    };
    if let Some(req) = requested.as_object() {
        for (k, v) in req {
            if out.contains_key(k) { continue; }
            let Some(allowed) = p.entitlements.get(k) else { notes.push(format!("{k} left out: the profile doesn't allow it")); continue };
            let fixed = matches!(allowed, Value::String(s) if !s.contains('*')) || allowed.is_boolean();
            match if fixed { Some(allowed.clone()) } else { fill(v) } {
                Some(val) => { out.insert(k.clone(), val); }
                None => notes.push(format!("{k} left out: a value we can't fill in")),
            }
        }
    }
    (Value::Object(out), notes)
}

/// Signs the app inside out (frameworks and libraries first), with the identity in the throwaway keychain, and checks it.
/// Entitlements as the plist codesign takes, written with plutil beside the job's other signing files.
fn write_ents(dir: &Path, name: &str, ents: &Value) -> Result<PathBuf> {
    let j = dir.join(format!("{name}.json"));
    std::fs::write(&j, serde_json::to_vec(ents)?)?;
    let p = dir.join(format!("{name}.plist"));
    run_tool("/usr/bin/plutil", os!["-convert", "xml1", "-o", p.as_os_str(), "--", j.as_os_str()])?;
    Ok(p)
}

fn codesign_app(app: &Path, kc: &TempKeychain, identity: &str, ents: &Path) -> Result<()> {
    let fw = app.join("Frameworks");
    if let Ok(rd) = std::fs::read_dir(&fw) {
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "framework" || x == "dylib")).collect();
        items.sort();
        for it in items {
            if std::fs::symlink_metadata(&it)?.file_type().is_symlink() { return Err(anyhow!("a link among the app's frameworks")); }
            run_tool("/usr/bin/codesign", &["--force".as_ref(), "--sign".as_ref(), identity.as_ref(), "--keychain".as_ref(), kc.path.as_os_str(), "--".as_ref(), it.as_os_str()])?;
        }
    }
    run_tool("/usr/bin/codesign", &["--force".as_ref(), "--sign".as_ref(), identity.as_ref(), "--keychain".as_ref(), kc.path.as_os_str(), "--entitlements".as_ref(), ents.as_os_str(), "--generate-entitlement-der".as_ref(), "--".as_ref(), app.as_os_str()])?;
    run_tool("/usr/bin/codesign", &["--verify".as_ref(), "--strict".as_ref(), "--deep".as_ref(), "--".as_ref(), app.as_os_str()])?;
    Ok(())
}

/// The signing identity, sealed by the Gate to a key made for this job (HPKE; info "pavilion-signing-v1\n<job>").
/// The Gate gives it only for an open `ios-release` job on this machine, only a secret lent to this machine, twice at most.
async fn fetch_identity(gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey, job: &str) -> Result<(zeroize::Zeroizing<Vec<u8>>, zeroize::Zeroizing<String>, Vec<u8>, HashMap<String, Vec<u8>>)> {
    use crate::devices::standards::lent::Receiver;
    use zeroize::Zeroize;
    let rx = Receiver::new();
    let url = reqwest::Url::parse(gate)?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = format!("/p/{pavilion}/node/jobs/{job}/signing");
    let body = rx.request();
    let http = crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(60)).build()?;
    let mut rb = http.post(format!("{}{path}", gate.trim_end_matches('/'))).header("content-type", "application/json");
    for (k, v) in crate::signing::signed_headers(key, &host, "POST", &path, &body) { rb = rb.header(k, v); }
    let r = rb.body(body).send().await?;
    let st = r.status();
    let b = crate::devices::standards::net::body_capped(r, 4 << 20, "the pavilion's answer").await.map_err(|e| anyhow!(e))?;
    if !st.is_success() { return Err(anyhow!("the pavilion didn't give the signing identity: {}", serde_json::from_slice::<Value>(&b).ok().and_then(|v| v["error"].as_str().map(String::from)).unwrap_or_else(|| st.to_string()))); }
    let v: Value = serde_json::from_slice(&b)?;
    let sealed = crate::signing::unb64(v["sealed"].as_str().ok_or_else(|| anyhow!("nothing sealed"))?).map_err(|_| anyhow!("the sealed identity isn't base64url"))?;
    let mut plain = rx.open(format!("pavilion-signing-v1\n{job}").as_bytes(), &sealed).map_err(|e| anyhow!(e))?;
    let parsed: Result<Value, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    let mut j = parsed.map_err(|_| anyhow!("the signing secret is JSON: {{\"p12\", \"password\", \"profile\"}}"))?;
    let take = |j: &Value, k: &str| j[k].as_str().map(String::from);
    let p12 = take(&j, "p12").and_then(|s| b64_any(&s)).ok_or_else(|| anyhow!("the signing secret has no p12 (base64)"))?;
    let profile = take(&j, "profile").and_then(|s| b64_any(&s)).ok_or_else(|| anyhow!("the signing secret has no profile (base64 of the .mobileprovision)"))?;
    let pw = zeroize::Zeroizing::new(take(&j, "password").unwrap_or_default());
    let profiles = profiles_of(&j["profiles"]).map_err(|e| anyhow!(e))?;
    if let Some(o) = j.as_object_mut() { for (_, v) in o.iter_mut() { if let Value::String(s) = v { s.zeroize(); } } }
    Ok((zeroize::Zeroizing::new(p12), pw, profile, profiles))
}

/// The signing secret's `profiles`: `{"<bundle id>": base64 of its .mobileprovision}`, one per extension and for the Apple
/// Watch app. Absent or null: none. (Profiles aren't secret, but they ride with the identity so one secret signs it all.)
pub fn profiles_of(v: &Value) -> Result<HashMap<String, Vec<u8>>, String> {
    let mut out = HashMap::new();
    if v.is_null() { return Ok(out); }
    let o = v.as_object().ok_or("the signing secret's profiles is {\"<bundle id>\": base64}")?;
    if o.len() > MAX_NESTED { return Err(format!("at most {MAX_NESTED} profiles")); }
    for (k, x) in o {
        if !bundle_id_ok(k) { return Err(format!("{k} isn't a bundle id")); }
        let b = x.as_str().and_then(b64_any).ok_or_else(|| format!("the profile for {k} isn't base64"))?;
        out.insert(k.clone(), b);
    }
    Ok(out)
}

/// Why a release can't sign these bundles, in words, before anything is fetched or signed; None when it can.
pub fn nested_refusal(nested: &[Nested], watch_on: bool) -> Option<String> {
    if !watch_on && nested.iter().any(|n| n.kind == "watch") {
        return Some("this app holds an Apple Watch app and the project's Apple Watch switch is off: switch it on in Builds › Apps to release it".into());
    }
    None
}

/// Standard or URL-safe base64, padded or not (a .p12 pasted into the vault is usually standard).
fn b64_any(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(&t).ok().or_else(|| crate::signing::unb64(t.trim_end_matches('=')).ok())
}

/// Signs a kept build and sends it to TestFlight. Returns what App Store Connect said, for the build's card.
pub async fn run_release(r: Release, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Value> {
    let dir = build_dir(&r.project, &r.build)?;
    let packf = dir.join("archive.pvpk");
    // 1. The archive is the one the person released: its hash, again, now.
    if sha256_file(&packf)? != r.archive_sha256 { return Err(anyhow!("the kept archive changed since it was built: not signed")); }
    let rec: Value = serde_json::from_slice(&std::fs::read(dir.join("record.json"))?)?;
    let sign = dir.join("sign");
    let _ = std::fs::remove_dir_all(&sign);
    mkdir_private(&sign)?;
    let res = sign_and_send(&r, &rec, &dir, &sign, gate, pavilion, key).await;
    // Nothing signed stays on this Mac: the signed app and the .ipa go once App Store Connect has them (or on failure).
    let _ = std::fs::remove_dir_all(&sign);
    res
}

async fn sign_and_send(r: &Release, rec: &Value, dir: &Path, sign: &Path, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> Result<Value> {
    // 2. Unpacked again by the strict rules, read again.
    let tree = sign.join("archive");
    mkdir_private(&tree)?;
    pack::unpack(&mut std::io::BufReader::new(std::fs::File::open(dir.join("archive.pvpk"))?), &tree, pack::Limits { max_bytes: 8 << 30, max_entries: 200_000, links: false }).map_err(|e| anyhow!("the archive: {e}"))?;
    let info = inspect_archive(&tree, &r.bundle_id)?;
    if let Some(why) = nested_refusal(&info.nested, r.watch) { return Err(anyhow!(why)); }
    // 3. The identity: in memory, then a throwaway keychain (through a pipe: never a file).
    let (p12, pw, profile_bytes, profiles) = fetch_identity(gate, pavilion, &key, &r.job).await.with_context(|| format!("the signing identity ({})", r.signing))?;
    let profile_path = sign.join("embedded.mobileprovision");
    std::fs::write(&profile_path, &profile_bytes)?;
    let prof = read_profile(&profile_path, sign)?;
    let now = crate::monitor::iso(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0));
    profile_fits(&prof, &r.team_id, &r.bundle_id, &now).map_err(|e| anyhow!(e))?;
    let requested = plist_json(&dir.join("ent/app.entitlements")).unwrap_or(json!({}));
    let (ents, notes) = entitlements(&requested, &prof, &r.team_id, &r.bundle_id);
    let ents_plist = write_ents(sign, "app", &ents)?;
    let mut notes = notes;
    // Each bundle inside the app: its own profile (the secret's `profiles`), checked like the app's, and its own
    // entitlements as its target asked (ent/<bundle id>.entitlements), cut down to what its profile allows.
    let mut inner = vec![];
    for (i, n) in info.nested.iter().enumerate() {
        let bytes = profiles.get(&n.bundle_id).ok_or_else(|| anyhow!("the signing secret has no profile for {} ({}): add it under \"profiles\" as {{\"{}\": base64 of its App Store .mobileprovision}}", n.bundle_id, n.rel, n.bundle_id))?;
        let pd = sign.join(format!("p{i}"));
        mkdir_private(&pd)?;
        let pp = pd.join("embedded.mobileprovision");
        std::fs::write(&pp, bytes)?;
        let pr = read_profile(&pp, &pd)?;
        profile_fits(&pr, &r.team_id, &n.bundle_id, &now).map_err(|e| anyhow!("{}: {e}", n.bundle_id))?;
        let req = plist_json(&dir.join("ent").join(format!("{}.entitlements", n.bundle_id))).unwrap_or(json!({}));
        let (e, ns) = entitlements(&req, &pr, &r.team_id, &n.bundle_id);
        notes.extend(ns.into_iter().map(|x| format!("{}: {x}", n.bundle_id)));
        inner.push((n.rel.clone(), pp, write_ents(&pd, "ents", &e)?));
    }
    let kc = TempKeychain::new(sign)?;
    let imported = kc.import(&p12, &pw);
    drop(p12);
    imported?;
    let identity = kc.identity(&r.team_id)?;
    // 4. Sign, inside out: each bundle inside the app (the deepest first), then the app's frameworks and the app.
    inner.sort_by_key(|(rel, _, _)| std::cmp::Reverse(rel.matches('/').count()));
    for (rel, pp, ep) in &inner {
        let b = info.app.join(rel);
        std::fs::copy(pp, b.join("embedded.mobileprovision"))?;
        codesign_app(&b, &kc, &identity, ep)?;
    }
    std::fs::copy(&profile_path, info.app.join("embedded.mobileprovision"))?;
    codesign_app(&info.app, &kc, &identity, &ents_plist)?;
    drop(kc);
    // 5. The .ipa: Payload/<App>.app.
    let payload = sign.join("ipa/Payload");
    std::fs::create_dir_all(&payload)?;
    let app_name = info.app.file_name().ok_or_else(|| anyhow!("no app name"))?.to_owned();
    std::fs::rename(&info.app, payload.join(&app_name))?;
    let ipa = sign.join("App.ipa");
    run_tool("/usr/bin/ditto", os!["-c", "-k", "--keepParent", payload.as_os_str(), ipa.as_os_str()])?;
    // 6. To App Store Connect through the pavilion's egress (asc-jwt).
    let a = crate::asc::Asc::new(gate, pavilion, key, &r.asc_grant)?;
    let sent = crate::asc::send(&a, crate::asc::Release { ipa: &ipa, bundle_id: &r.bundle_id, version: &info.version, build_number: &info.build, app_id: r.app_id.as_deref(),
        whats_new: r.whats_new.as_deref(), locale: &r.locale, group: r.group.as_deref() }, std::time::Duration::from_secs(30 * 60)).await?;
    let ipa_bytes = std::fs::metadata(&ipa).map(|m| m.len()).unwrap_or(0);
    Ok(json!({ "build": r.build, "version": info.version, "build_number": info.build, "ipa_bytes": ipa_bytes, "commit": rec["commit"],
        "testflight": { "app": sent.app, "upload": sent.upload, "state": sent.state, "build": sent.build, "public_link": sent.public_link, "problems": sent.problems },
        "notes": notes }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn env() -> Value {
        json!({ "kind": "ios-build", "job": "job_ios1", "project": "client-app", "build": "bld_abc123def", "image": "xcode-27.1", "repo": "git@github.com:client/app.git",
            "ref": "main", "container": "ios/App.xcworkspace", "scheme": "App", "bundleId": "com.client.app", "testDevice": "iPhone 17",
            "screens": [{ "device": "iPhone 17 Pro Max", "appearance": "dark" }, { "device": "iPad Air 13-inch (M3)" }], "expiresAt": u64::MAX, "timeoutS": 1800 })
    }
    fn with(k: &str, v: Value) -> Value { let mut e = env(); e[k] = v; e }

    #[test]
    fn a_good_envelope() {
        let b = validate_build(&env(), 0).unwrap();
        assert_eq!((b.scheme.as_str(), b.bundle_id.as_str(), b.archive), ("App", "com.client.app", true));
        assert_eq!(b.screens, vec![Screen { device: "iPhone 17 Pro Max".into(), appearance: "dark" }, Screen { device: "iPad Air 13-inch (M3)".into(), appearance: "light" }]);
        let e = build_env(&b);
        assert!(e.contains(&("PAV_SCREENS".into(), "iPhone 17 Pro Max|dark\niPad Air 13-inch (M3)|light".into())));
        assert!(e.contains(&("PAV_CONTAINER".into(), "ios/App.xcworkspace".into())));
    }

    #[test]
    fn values_that_could_mislead_a_shell_or_a_tool_are_refused() {
        for (k, v) in [("scheme", "-exec"), ("scheme", "A;rm"), ("scheme", "$(id)"), ("bundleId", "com..x"), ("bundleId", "nodot"), ("bundleId", "com.x;y"),
            ("container", "../App.xcodeproj"), ("container", "/abs/App.xcodeproj"), ("container", "App"), ("container", "-x.xcodeproj"), ("container", "a/.git/x.xcodeproj"),
            ("ref", "--upload-pack=x"), ("ref", "a..b"), ("repo", "https://github.com/a/b.git"), ("repo", "/tmp/x"), ("image", "../x"), ("build", "bld_X"),
            ("testDevice", "iPhone|17"), ("testDevice", "-x"), ("job", "a b")] {
            assert!(validate_build(&with(k, json!(v)), 0).is_err(), "{k}={v} accepted");
        }
        assert!(validate_build(&with("screens", json!([{ "device": "iPhone 17\nrm" }])), 0).is_err());
        assert!(validate_build(&with("screens", json!([{ "device": "iPhone 17", "appearance": "sepia" }])), 0).is_err());
        assert!(validate_build(&with("screens", json!(vec![json!({ "device": "iPhone 17" }); 9])), 0).is_err());
        assert!(validate_build(&with("kind", json!("command")), 0).is_err());
        assert_eq!(validate_build(&with("expiresAt", json!(1)), 2).unwrap_err(), "the job expired before it arrived");
    }

    #[test]
    fn the_script_is_fixed_text_and_reads_values_quoted() {
        // Every PAV_ variable the node sets is only ever read inside double quotes (or as ${PAV_…:-} in a test).
        // Every PAV_ value is read inside a double-quoted string (an odd number of quotes before it on its line).
        for line in BUILD_SCRIPT.lines() {
            for (i, _) in line.match_indices("$PAV_").chain(line.match_indices("${PAV_")) {
                assert_eq!(line[..i].matches('"').count() % 2, 1, "unquoted in: {line}");
            }
        }
        assert!(!BUILD_SCRIPT.contains("eval") && !BUILD_SCRIPT.contains("sh -c"));
        assert!(BUILD_SCRIPT.contains("CODE_SIGNING_ALLOWED=NO"), "nothing is signed in the VM");
    }

    #[test]
    fn script_lines_are_parsed_strictly() {
        let out = "x\npavilion: commit: 0123456789abcdef0123456789ABCDEF01234567\npavilion: tests: passed\npavilion: screen: 1|iPhone 17|dark\npavilion: screen: 9|iPhone 17|dark\npavilion: screen: 2|bad|device|x|light\npavilion: screen: 3|iPhone 17|sepia\npavilion: archive: yes\npavilion: sim app: yes\n  pavilion: tests: failed\n";
        let l = parse_lines(out);
        assert_eq!(l.commit.as_deref(), Some("0123456789abcdef0123456789abcdef01234567"));
        assert_eq!(l.tests.as_deref(), Some("passed"));
        assert!(l.archive && l.sim_app);
        assert_eq!(l.screens, vec![(1, "iPhone 17".into(), "dark".into())]);
        assert_eq!(parse_lines("pavilion: commit: $(id)").commit, None);
    }

    #[test]
    fn pngs_and_prune() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend_from_slice(&1320u32.to_be_bytes()); png.extend_from_slice(&2868u32.to_be_bytes());
        assert_eq!(png_size(&png), Some((1320, 2868)));
        assert_eq!(png_size(b"GIF89a................"), None);
        let root = std::env::temp_dir().join(format!("ios-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for i in 0..23 { std::fs::create_dir_all(root.join("p").join(format!("bld_{i:08}"))).unwrap(); std::thread::sleep(std::time::Duration::from_millis(3)); }
        assert_eq!(prune_builds(&root, std::time::SystemTime::now()), 3, "20 newest kept");
        assert!(root.join("p/bld_00000022").exists() && !root.join("p/bld_00000000").exists());
        assert_eq!(prune_builds(&root, std::time::SystemTime::now() + std::time::Duration::from_secs(31 * 86400)), 20, "older than 30 days");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[cfg(target_os = "macos")] // runs plutil / security, which only a Mac has (public CI on Linux, 3 Dec 2026)
    fn an_archive_is_read_and_its_bundle_checked() {
        let root = std::env::temp_dir().join(format!("ios-arch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let app = root.join("Products/Applications/App.app");
        std::fs::create_dir_all(app.join("PlugIns/Share.appex")).unwrap();
        std::fs::write(root.join("Info.plist"), r#"<?xml version="1.0"?><plist version="1.0"><dict><key>ApplicationProperties</key><dict><key>ApplicationPath</key><string>Applications/App.app</string></dict></dict></plist>"#).unwrap();
        std::fs::write(app.join("Info.plist"), r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.client.app</string><key>CFBundleShortVersionString</key><string>1.2.0</string><key>CFBundleVersion</key><string>42</string><key>MinimumOSVersion</key><string>18.0</string></dict></plist>"#).unwrap();
        std::fs::write(app.join("App"), vec![0u8; 1000]).unwrap();
        let id_plist = |id: &str| format!(r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"#);
        std::fs::write(app.join("PlugIns/Share.appex/Info.plist"), id_plist("com.client.app.share")).unwrap();
        let i = inspect_archive(&root, "com.client.app").unwrap();
        assert_eq!((i.version.as_str(), i.build.as_str(), i.min_os.as_deref(), i.extensions), ("1.2.0", "42", Some("18.0"), 1));
        assert!(i.size_bytes >= 1000);
        assert_eq!(i.nested, vec![Nested { rel: "PlugIns/Share.appex".into(), bundle_id: "com.client.app.share".into(), kind: "extension" }]);
        assert!(inspect_archive(&root, "com.other.app").unwrap_err().to_string().contains("not com.other.app"));
        // The Apple Watch app and the extension inside it, each under its parent's id.
        let w = app.join("Watch/Client Watch.app");
        std::fs::create_dir_all(w.join("PlugIns/Complications.appex")).unwrap();
        std::fs::write(w.join("Info.plist"), id_plist("com.client.app.watchkitapp")).unwrap();
        std::fs::write(w.join("PlugIns/Complications.appex/Info.plist"), id_plist("com.client.app.watchkitapp.complications")).unwrap();
        let n = inspect_archive(&root, "com.client.app").unwrap().nested;
        assert_eq!(n.iter().map(|x| (x.rel.as_str(), x.kind)).collect::<Vec<_>>(), vec![("PlugIns/Share.appex", "extension"), ("Watch/Client Watch.app", "watch"),
            ("Watch/Client Watch.app/PlugIns/Complications.appex", "watch-extension")]);
        assert!(nested_refusal(&n, false).unwrap().contains("Apple Watch switch is off"));
        assert_eq!(nested_refusal(&n, true), None);
        assert_eq!(nested_refusal(&n[..1], false), None, "an extension alone needs no switch");
        // A bundle that isn't under its parent's id, a link, and an App Clip are refused.
        std::fs::write(w.join("PlugIns/Complications.appex/Info.plist"), id_plist("com.client.app.other")).unwrap();
        assert!(inspect_archive(&root, "com.client.app").unwrap_err().to_string().contains("isn't inside com.client.app.watchkitapp"));
        std::fs::remove_dir_all(app.join("Watch")).unwrap();
        #[cfg(unix)] {
            std::os::unix::fs::symlink(&root, app.join("PlugIns/Evil.appex")).unwrap();
            assert!(inspect_archive(&root, "com.client.app").unwrap_err().to_string().contains("isn't a folder"));
            std::fs::remove_file(app.join("PlugIns/Evil.appex")).unwrap();
        }
        std::fs::create_dir_all(app.join("AppClips/Clip.app")).unwrap();
        assert!(inspect_archive(&root, "com.client.app").unwrap_err().to_string().contains("App Clip"));
        std::fs::remove_dir_all(app.join("AppClips")).unwrap();
        // Packed and checked through the strict reader.
        let mut b = vec![];
        pack::pack(&root, &mut b).unwrap();
        let d = std::env::temp_dir().join(format!("ios-arch-k-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("archive.pvpk"), &b).unwrap();
        assert_eq!(check_pack(&d.join("archive.pvpk"), &d, "com.client.app").unwrap().build, "42");
        assert!(!d.join(".check").exists());
        let _ = std::fs::remove_dir_all(&root); let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn release_envelope() {
        let e = json!({ "kind": "ios-release", "job": "job_rel1", "project": "client-app", "build": "bld_abc123def", "archiveSha256": "A".repeat(64), "bundleId": "com.client.app",
            "teamId": "ABCDE12345", "signing": "IOS_DISTRIBUTION", "grants": [{ "id": "grt_1", "secret": "ASC_KEY", "hosts": ["api.appstoreconnect.apple.com"] }],
            "group": "a1b2-c3", "whatsNew": "New login", "expiresAt": u64::MAX });
        let r = validate_release(&e, 0).unwrap();
        assert_eq!((r.asc_grant.as_str(), r.archive_sha256.len(), r.locale.as_str()), ("grt_1", 64, "en-US"));
        assert_eq!(r.archive_sha256, "a".repeat(64));
        assert!(!r.watch, "the Apple Watch switch is off unless the release says on");
        assert!(validate_release(&{ let mut x = e.clone(); x["watch"] = json!(true); x }, 0).unwrap().watch);
        let with = |k: &str, v: Value| { let mut x = e.clone(); x[k] = v; x };
        for (k, v) in [("teamId", json!("abc")), ("signing", json!("lower")), ("signing", json!("A;B")), ("archiveSha256", json!("zz")), ("appId", json!("12a")),
            ("group", json!("../x")), ("locale", json!("en_US;x")), ("grants", json!([{ "id": "g", "secret": "S", "hosts": ["evil.example"] }]))] {
            assert!(validate_release(&with(k, v.clone()), 0).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn identities_and_profiles() {
        let out = "  1) 0123456789ABCDEF0123456789ABCDEF01234567 \"Apple Development: Ana (ABCDE12345)\"\n  2) 89ABCDEF0123456789ABCDEF0123456789ABCDEF \"Apple Distribution: Client Ltd (ABCDE12345)\"\n     2 valid identities found\n";
        assert_eq!(pick_identity(out, "ABCDE12345").as_deref(), Some("89ABCDEF0123456789ABCDEF0123456789ABCDEF"));
        assert_eq!(pick_identity(out, "ZZZZZ99999"), None);
        let p = Profile { team: "ABCDE12345".into(), app_id: "ABCDE12345.com.client.app".into(), expires: "2027-06-01T00:00:00Z".into(), devices: false,
            entitlements: json!({ "application-identifier": "ABCDE12345.com.client.app", "aps-environment": "production", "keychain-access-groups": ["ABCDE12345.*"], "get-task-allow": false }) };
        assert!(profile_fits(&p, "ABCDE12345", "com.client.app", "2026-12-01T00:00:00Z").is_ok());
        assert!(profile_fits(&p, "ABCDE12345", "com.other.app", "2026-12-01T00:00:00Z").unwrap_err().contains("not ABCDE12345.com.other.app"));
        assert!(profile_fits(&p, "ABCDE12345", "com.client.app", "2027-07-01T00:00:00Z").unwrap_err().contains("expired"));
        assert!(profile_fits(&Profile { devices: true, ..p.clone() }, "ABCDE12345", "com.client.app", "2026-12-01T00:00:00Z").is_err(), "ad hoc");
        assert!(profile_fits(&Profile { app_id: "ABCDE12345.com.client.*".into(), ..p.clone() }, "ABCDE12345", "com.client.app", "2026-12-01T00:00:00Z").is_ok(), "wildcard");
        let req = json!({ "aps-environment": "development", "keychain-access-groups": ["$(AppIdentifierPrefix)com.client.app"], "com.apple.developer.icloud-services": ["CloudKit"],
            "get-task-allow": true, "application-identifier": "EVIL.x" });
        let (e, notes) = entitlements(&req, &p, "ABCDE12345", "com.client.app");
        assert_eq!(e["aps-environment"], "production", "the profile's fixed value, not the app's");
        assert_eq!(e["keychain-access-groups"], json!(["ABCDE12345.com.client.app"]));
        assert_eq!(e["get-task-allow"], false);
        assert_eq!(e["application-identifier"], "ABCDE12345.com.client.app", "never the app's own claim");
        assert!(e.get("com.apple.developer.icloud-services").is_none() && notes.iter().any(|n| n.contains("icloud-services")));
        // The secret's profiles for the bundles inside the app.
        assert!(profiles_of(&Value::Null).unwrap().is_empty());
        assert_eq!(profiles_of(&json!({ "com.client.app.watchkitapp": "aGVsbG8=" })).unwrap()["com.client.app.watchkitapp"], b"hello");
        assert!(profiles_of(&json!({ "../x": "aGVsbG8=" })).is_err());
        assert!(profiles_of(&json!({ "com.client.app.x": 5 })).is_err());
        assert!(profiles_of(&json!(["x"])).is_err());
    }

    #[test]
    #[cfg(target_os = "macos")] // runs plutil / security, which only a Mac has (public CI on Linux, 3 Dec 2026)
    fn a_throwaway_keychain_is_deleted() {
        let d = std::env::temp_dir().join(format!("ios-kc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap();
        let path = { let k = TempKeychain::new(&d).unwrap(); assert!(k.path.exists()); assert!(k.identity("ABCDE12345").is_err(), "empty"); k.path.clone() };
        assert!(!path.exists(), "deleted when dropped");
        let list = std::process::Command::new("/usr/bin/security").arg("list-keychains").output().unwrap();
        assert!(!String::from_utf8_lossy(&list.stdout).contains(d.to_str().unwrap()), "not left in the search list");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn keychain_arguments() {
        use std::ffi::OsString;
        let list = parse_search_list("    \"/Users/a/Library/Keychains/login.keychain-db\"\n    \"/private/var/folders/x/sign/signing.keychain-db\"\n\n");
        assert_eq!(list, ["/Users/a/Library/Keychains/login.keychain-db", "/private/var/folders/x/sign/signing.keychain-db"]);
        let ours = Path::new("/var/folders/x/sign/signing.keychain-db");
        assert_eq!(search_list_args(&list, ours), ["list-keychains", "-d", "user", "-s", "/Users/a/Library/Keychains/login.keychain-db"].map(OsString::from),
            "the list back, without ours, whichever way /var is spelled");
        assert_eq!(search_list_args(&[], ours).len(), 4, "an empty list stays empty");
        assert!(!same_keychain("/privatevar/folders/x/sign/signing.keychain-db", ours));
        assert_eq!(keychain_settings_args(ours), ["set-keychain-settings", "-lut", "300", "/var/folders/x/sign/signing.keychain-db"].map(OsString::from));
        assert_eq!(import_args(ours, "pw"), ["import", "/dev/stdin", "-k", "/var/folders/x/sign/signing.keychain-db", "-f", "pkcs12", "-x", "-P", "pw", "-T", "/usr/bin/codesign"].map(OsString::from),
            "from a pipe, never a file; not exportable; codesign only");
        assert_eq!(KEYCHAIN_PARTITIONS, "apple-tool:,apple:,codesign:");
    }

    /// A throwaway self-signed identity: in through a pipe, signs with the keychain named, never in the search list,
    /// and no .p12 file anywhere.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_identity_goes_in_through_a_pipe_and_signs_from_the_named_keychain() {
        if !Path::new("/usr/bin/openssl").exists() { return; }
        // GitHub's macOS runners won't let codesign use a self-signed identity from a fresh keychain ("no identity
        // found"); it runs on a real Mac (public CI, 3 Dec 2026).
        if std::env::var_os("CI").is_some() { return; }
        let d = std::env::temp_dir().join(format!("ios-kc-p12-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap();
        let (key, cert, p12) = (d.join("k.pem"), d.join("c.pem"), d.join("gen.p12"));
        run_tool("/usr/bin/openssl", os!["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key.as_os_str(), "-out", cert.as_os_str(), "-days", "1",
            "-subj", "/CN=Pavilion Test Signing", "-addext", "extendedKeyUsage=codeSigning", "-addext", "keyUsage=digitalSignature"]).unwrap();
        run_tool("/usr/bin/openssl", os!["pkcs12", "-export", "-inkey", key.as_os_str(), "-in", cert.as_os_str(), "-out", p12.as_os_str(), "-passout", "pass:testpw"]).unwrap();
        let bytes = std::fs::read(&p12).unwrap();
        for f in [&key, &cert, &p12] { std::fs::remove_file(f).unwrap(); }
        let sign = d.join("sign");
        std::fs::create_dir_all(&sign).unwrap();
        let kc_path = {
            let kc = TempKeychain::new(&sign).unwrap();
            kc.import(&bytes, "testpw").unwrap();
            assert!(kc.import(&bytes, "wrong").is_err(), "a wrong password is an error");
            let listed = parse_search_list(&run_tool(SECURITY, os!["list-keychains", "-d", "user"]).unwrap());
            assert!(!listed.iter().any(|k| same_keychain(k, &kc.path)), "not in the search list while it lives");
            let found = run_tool(SECURITY, &["find-identity".as_ref(), "-p".as_ref(), "codesigning".as_ref(), kc.path.as_os_str()]).unwrap();
            let hash = found.lines().find_map(|l| l.trim().split_once(") ").map(|(_, r)| r.split(' ').next().unwrap().to_string())).expect("the identity is in the keychain");
            let bin = d.join("tool");
            std::fs::copy("/usr/bin/true", &bin).unwrap();
            run_tool("/usr/bin/codesign", &["--force".as_ref(), "--sign".as_ref(), hash.as_ref(), "--keychain".as_ref(), kc.path.as_os_str(), "--".as_ref(), bin.as_os_str()]).unwrap();
            let names: Vec<_> = std::fs::read_dir(&sign).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            assert!(!names.iter().any(|n| n.ends_with(".p12")), "{names:?}");
            kc.path.clone()
        };
        assert!(!kc_path.exists(), "deleted when dropped");
        let _ = std::fs::remove_dir_all(&d);
    }
}
