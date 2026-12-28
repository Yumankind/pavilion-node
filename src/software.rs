//! The software list (docs/MACHINES.md §4b point 1): what is installed, as package URLs (purl) or CPE names, the way
//! CVE databases name it, so the pavilion can warn about known flaws. Sent as its own message (`{t: "software"}`),
//! daily and whenever a package database changes; `pavilion-node inventory software` prints exactly that.
//!
//! An attack map: it goes only to this machine's own pavilion, members only, never to World Signals. No serials, MAC
//! addresses or user names: a path under the home folder is read, never sent. Package databases are read as files
//! where they are files (dpkg, apk, the Homebrew Cellar, app bundles); `rpm`, `flatpak` and `snap` are run with fixed
//! arguments, never through a shell, with a time limit.
use crate::probe::{clean, home, on_path, plist_strings, read_small, run};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The Gate takes up to 240 000 bytes; this leaves room for the envelope.
pub const MAX_BYTES: usize = 230_000;
pub const MAX_PACKAGES: usize = 6000;
pub const MAX_APPS: usize = 1000;

/// How programs are named in the databases; the Gate's `KNOWN` (gate/src/inventory-match.ts) is the same table.
const KNOWN: &[(&str, &str, &str, Option<&str>, Option<(&str, &str)>)] = &[
    // (id, name, role, purl without version, cpe vendor/product)
    ("claude", "Claude Code", "agent", Some("pkg:npm/%40anthropic-ai/claude-code"), None),
    ("codex", "Codex CLI", "agent", Some("pkg:npm/%40openai/codex"), None),
    ("gemini", "Gemini CLI", "agent", Some("pkg:npm/%40google/gemini-cli"), None),
    ("ollama", "Ollama", "model-server", Some("pkg:golang/github.com/ollama/ollama"), Some(("ollama", "ollama"))),
    ("ffmpeg", "FFmpeg", "tool", None, Some(("ffmpeg", "ffmpeg"))),
    ("git", "Git", "tool", None, Some(("git-scm", "git"))),
    ("node", "Node.js", "runtime", None, Some(("nodejs", "node.js"))),
    ("python3", "Python", "runtime", None, Some(("python", "python"))),
    ("docker", "Docker", "runtime", None, Some(("docker", "docker"))),
    ("brew", "Homebrew", "tool", Some("pkg:github/homebrew/brew"), None),
    ("container", "Apple container", "sandbox", Some("pkg:github/apple/container"), None),
    ("podman", "Podman", "sandbox", Some("pkg:github/containers/podman"), Some(("podman_project", "podman"))),
    ("krun", "krun (crun with libkrun)", "sandbox", Some("pkg:github/containers/crun"), Some(("crun_project", "crun"))),
    ("runsc", "gVisor", "sandbox", Some("pkg:golang/gvisor.dev/gvisor"), None),
];
/// Apps the databases name by CPE, by bundle id (macOS) or flatpak id (Linux).
const APP_CPE: &[(&str, &str, &str, &str)] = &[
    // (bundle id, role, vendor, product)
    ("com.google.Chrome", "browser", "google", "chrome"), ("org.mozilla.firefox", "browser", "mozilla", "firefox"), ("com.apple.Safari", "browser", "apple", "safari"),
    ("com.microsoft.edgemac", "browser", "microsoft", "edge_chromium"), ("com.brave.Browser", "browser", "brave", "brave"), ("org.chromium.Chromium", "browser", "google", "chrome"),
    ("us.zoom.xos", "app", "zoom", "zoom"), ("com.tinyspeck.slackmacgap", "app", "slack", "slack"), ("com.microsoft.teams2", "app", "microsoft", "teams"),
    ("com.microsoft.VSCode", "app", "microsoft", "visual_studio_code"), ("com.docker.docker", "runtime", "docker", "desktop"), ("org.videolan.vlc", "app", "videolan", "vlc_media_player"),
    ("com.apple.dt.Xcode", "tool", "apple", "xcode"), ("com.google.android.studio", "tool", "google", "android_studio"), ("ai.elementlabs.lmstudio", "model-server", "lmstudio", "lm_studio"),
    ("org.whispersystems.signal-desktop", "app", "signal", "signal-desktop"), ("com.hnc.Discord", "app", "discord", "discord"), ("com.spotify.client", "app", "spotify", "spotify"),
    ("com.1password.1password", "app", "1password", "1password"), ("org.mozilla.thunderbird", "app", "mozilla", "thunderbird"), ("com.microsoft.Word", "app", "microsoft", "word"),
    ("com.microsoft.Excel", "app", "microsoft", "excel"), ("com.microsoft.Outlook", "app", "microsoft", "outlook"), ("com.github.GitHubClient", "app", "github", "desktop"),
    ("org.gimp.GIMP", "app", "gimp", "gimp"), ("org.libreoffice.script", "app", "libreoffice", "libreoffice"), ("com.utmapp.UTM", "sandbox", "utmapp", "utm"),
];

fn version_in(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'v') {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'.' || b[j] == b'-' || b[j] == b'+' || b[j] == b'_') { j += 1; }
            let v = s[i..j].trim_end_matches(['.', '-']);
            if v.contains('.') || v.len() >= 8 { return Some(v.chars().take(60).collect()); }
            i = j;
        }
        i += 1;
    }
    None
}
fn pct(s: &str) -> String { let mut o = String::new(); for c in s.chars() { if c.is_ascii_alphanumeric() || "-._~".contains(c) { o.push(c) } else { for b in c.to_string().bytes() { o.push_str(&format!("%{b:02X}")) } } } o }
fn item(name: &str, version: &str, role: &str, purl: Option<&str>, cpe: Option<(&str, &str)>, part: char) -> Value {
    let esc = |s: &str| s.replace(':', "\\:");
    json!({ "name": clean(name, 60), "version": clean(version, 60), "role": role,
        "purl": purl.map(|p| format!("{p}@{}", pct(version))), "cpe": cpe.map(|(v, p)| format!("cpe:2.3:{part}:{}:{}:{}:*:*:*:*:*:*:*", esc(v), esc(p), esc(version))) })
}

/* ---------------------------------------------------------------- the OS */

/// `/etc/os-release` as key → value.
pub fn os_release(text: &str) -> std::collections::HashMap<String, String> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').trim_matches('\'').to_string())).collect()
}
/// The distribution's release packages come from: `ubuntu-24.04`, `debian-12`, `alpine-3.20`, `fedora-41`.
pub fn distro_of(rel: &std::collections::HashMap<String, String>) -> Option<String> {
    let id = rel.get("ID")?.to_lowercase();
    let v = rel.get("VERSION_ID")?;
    let short = match id.as_str() { "alpine" => v.split('.').take(2).collect::<Vec<_>>().join("."), "debian" | "rhel" | "almalinux" | "rocky" => v.split('.').next()?.to_string(), _ => v.clone() };
    let s = format!("{id}-{short}");
    (s.len() <= 40 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".+-".contains(c))).then_some(s)
}
fn os_items(out: &mut Vec<Value>) -> (Value, Option<String>, Option<String>) {
    #[cfg(target_os = "macos")]
    {
        let v = run("sw_vers", &["-productVersion"], 5, 100).unwrap_or_default();
        let b = run("sw_vers", &["-buildVersion"], 5, 100);
        if !v.is_empty() { out.push(json!({ "name": "macOS", "version": v, "role": "os", "purl": Value::Null, "cpe": format!("cpe:2.3:o:apple:macos:{v}:*:*:*:*:*:*:*") })); }
        let os = json!({ "family": "macos", "name": "macOS", "version": v, "build": b, "kernel": run("uname", &["-r"], 5, 100), "arch": std::env::consts::ARCH });
        return (os, None, None);
    }
    #[allow(unreachable_code)]
    {
        let rel = os_release(&read_small(Path::new("/etc/os-release"), 64_000).unwrap_or_default());
        let id = rel.get("ID").cloned();
        let kernel = run("uname", &["-r"], 5, 200);
        if let Some(k) = &kernel { out.push(json!({ "name": "Linux kernel", "version": k, "role": "kernel", "purl": format!("pkg:generic/linux@{}", pct(k)), "cpe": Value::Null })); }
        if let Some(cpe) = rel.get("CPE_NAME").filter(|c| c.starts_with("cpe:")) { out.push(json!({ "name": rel.get("NAME").cloned().unwrap_or_default(), "version": rel.get("VERSION_ID"), "role": "os", "purl": Value::Null, "cpe": cpe })); }
        let os = json!({ "family": std::env::consts::OS, "name": rel.get("NAME"), "version": rel.get("VERSION_ID"), "kernel": kernel, "arch": std::env::consts::ARCH });
        (os, distro_of(&rel), id)
    }
}

/* ---------------------------------------------------------------- OS packages, parsed from their own databases */

/// `/var/lib/dpkg/status`: installed packages as `pkg:deb/<distro>/<name>@<version>`, with `upstream` when the source
/// package has another name (OSV's Debian and Ubuntu records name sources).
pub fn parse_dpkg(text: &str, ns: &str) -> Vec<String> {
    let mut out = vec![];
    for stanza in text.split("\n\n") {
        let (mut name, mut ver, mut status, mut src) = (None, None, "", None);
        for l in stanza.lines() {
            if let Some(v) = l.strip_prefix("Package: ") { name = Some(v.trim()); }
            else if let Some(v) = l.strip_prefix("Version: ") { ver = Some(v.trim()); }
            else if let Some(v) = l.strip_prefix("Status: ") { status = v.trim(); }
            else if let Some(v) = l.strip_prefix("Source: ") { src = v.split_whitespace().next(); }
        }
        if let (Some(n), Some(v)) = (name, ver) {
            if !status.ends_with(" installed") { continue; }
            let up = src.filter(|s| *s != n).map(|s| format!("?upstream={}", pct(s))).unwrap_or_default();
            out.push(format!("pkg:deb/{ns}/{}@{}{up}", pct(n), pct(v)));
        }
    }
    out
}
/// `/lib/apk/db/installed` (Alpine): P name, V version, o origin.
pub fn parse_apk(text: &str) -> Vec<String> {
    let mut out = vec![];
    for stanza in text.split("\n\n") {
        let get = |k: &str| stanza.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
        if let (Some(n), Some(v)) = (get("P:"), get("V:")) {
            let up = get("o:").filter(|o| *o != n).map(|o| format!("?upstream={}", pct(o))).unwrap_or_default();
            out.push(format!("pkg:apk/alpine/{}@{}{up}", pct(n), pct(v)));
        }
    }
    out
}
/// `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'`.
pub fn parse_rpm(text: &str, ns: &str) -> Vec<String> {
    text.lines().filter_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        let (n, evr) = (f.first()?.trim(), f.get(1)?.trim());
        if n.is_empty() || n == "gpg-pubkey" { return None; }
        let evr = evr.strip_prefix("0:").unwrap_or(evr);
        // openssl-3.0.7-27.el9.src.rpm → openssl
        let src = f.get(2).map(|s| s.trim().trim_end_matches(".src.rpm")).and_then(|s| { let mut p: Vec<&str> = s.rsplitn(3, '-').collect(); p.reverse(); (p.len() == 3).then(|| p[0]) });
        let up = src.filter(|s| *s != n && !s.is_empty()).map(|s| format!("?upstream={}", pct(s))).unwrap_or_default();
        Some(format!("pkg:rpm/{ns}/{}@{}{up}", pct(n), pct(evr)))
    }).collect()
}
/// The Homebrew Cellar (formulae) and Caskroom (casks): `<root>/<name>/<version>/`. Read as folders, `brew` is not run.
pub fn brew_packages(prefixes: &[PathBuf]) -> Vec<String> {
    let mut out = vec![];
    for p in prefixes {
        for (dir, ns) in [(p.join("Cellar"), ""), (p.join("Caskroom"), "cask/")] {
            let Ok(names) = std::fs::read_dir(&dir) else { continue };
            for n in names.flatten() {
                let name = n.file_name().to_string_lossy().to_string();
                if name.starts_with('.') { continue; }
                let Ok(vs) = std::fs::read_dir(n.path()) else { continue };
                for v in vs.flatten() {
                    let ver = v.file_name().to_string_lossy().to_string();
                    if ver.starts_with('.') || ver == "latest" && ns.is_empty() { continue; }
                    out.push(format!("pkg:brew/{ns}{}@{}", pct(&name), pct(&ver)));
                }
            }
        }
    }
    out
}

/// A program's own word for its version (machine_update.rs).
pub fn tool_version(id: &str) -> Option<String> { on_path(id)?; run(id, &["--version"], 8, 4000).and_then(|s| s.lines().next().and_then(version_in)) }

/* ---------------------------------------------------------------- programs and apps */

fn tool_items(out: &mut Vec<Value>) {
    for (id, name, role, purl, cpe) in KNOWN {
        let arg = if *id == "ffmpeg" { "-version" } else { "--version" };
        if on_path(id).is_none() { continue; }
        if let Some(v) = run(id, &[arg], 8, 4000).and_then(|s| s.lines().next().and_then(version_in)) { out.push(item(name, &v, role, *purl, *cpe, 'a')); }
    }
    out.push(item("pavilion-node", env!("CARGO_PKG_VERSION"), "node", Some("pkg:github/yumankind/pavilion-node"), None, 'a'));
}

/// One app bundle: its id and version from Info.plist, never launched. A Mac App Store copy says so (`source=mas`).
pub fn app_item(bundle: &Path) -> Option<Value> {
    let p = plist_strings(&bundle.join("Contents/Info.plist"));
    let id = p.get("CFBundleIdentifier")?.trim();
    if id.is_empty() || id.len() > 120 || !id.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)) { return None; }
    let v = p.get("CFBundleShortVersionString").or(p.get("CFBundleVersion"))?.trim();
    let v = clean(v, 40);
    if v.is_empty() { return None; }
    let name = p.get("CFBundleDisplayName").or(p.get("CFBundleName")).map(|n| clean(n, 60)).filter(|n| !n.is_empty())
        .unwrap_or_else(|| clean(&bundle.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(), 60));
    let mas = bundle.join("Contents/_MASReceipt").exists();
    let known = APP_CPE.iter().find(|(b, ..)| *b == id);
    let mut it = item(&name, &v, known.map(|k| k.1).unwrap_or("app"), Some(&format!("pkg:generic/macos-app/{id}")), known.map(|k| (k.2, k.3)), 'a');
    if mas { it["purl"] = json!(format!("{}?source=mas", it["purl"].as_str().unwrap_or_default())); }
    Some(it)
}
fn app_items(out: &mut Vec<Value>) {
    let mut dirs = vec![PathBuf::from("/Applications"), PathBuf::from("/Applications/Utilities"), PathBuf::from("/System/Applications"), PathBuf::from("/System/Applications/Utilities")];
    if let Some(h) = home() { dirs.push(h.join("Applications")); }
    let mut n = 0;
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        let mut es: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "app")).collect();
        es.sort();
        for p in es { if n >= MAX_APPS { return; } if let Some(it) = app_item(&p) { out.push(it); n += 1; } }
    }
    // Linux: flatpak and snap apps, from their own lists.
    if on_path("flatpak").is_some() {
        for l in run("flatpak", &["list", "--app", "--columns=application,version"], 15, 200_000).unwrap_or_default().lines().take(MAX_APPS) {
            let mut f = l.split('\t');
            if let (Some(id), Some(v)) = (f.next(), f.next()) { if !v.trim().is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)) {
                let known = APP_CPE.iter().find(|(b, ..)| *b == id);
                out.push(item(id, v.trim(), known.map(|k| k.1).unwrap_or("app"), Some(&format!("pkg:generic/flatpak/{id}")), known.map(|k| (k.2, k.3)), 'a'));
            } }
        }
    }
    if on_path("snap").is_some() {
        for l in run("snap", &["list"], 15, 200_000).unwrap_or_default().lines().skip(1).take(MAX_APPS) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if let (Some(n), Some(v)) = (f.first(), f.get(1)) { if n.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
                let cpe = match *n { "firefox" => Some(("mozilla", "firefox")), "chromium" => Some(("google", "chrome")), "code" => Some(("microsoft", "visual_studio_code")), "slack" => Some(("slack", "slack")), "zoom-client" => Some(("zoom", "zoom")), _ => None };
                out.push(item(n, v, if cpe.is_some_and(|c| c.1 == "firefox" || c.1 == "chrome") { "browser" } else { "app" }, Some(&format!("pkg:generic/snap/{n}")), cpe, 'a'));
            } }
        }
    }
}

/* ---------------------------------------------------------------- developer tools (Xcode, Android Studio, the Android SDK) */

/// Android Studio's `product-info.json`: its marketing name and build, as `{version, release, build}`.
pub fn android_studio_info(product_info: &str, short_version: Option<&str>) -> Option<Value> {
    let j: Value = serde_json::from_str(product_info).ok()?;
    let version = short_version.map(str::to_string).or_else(|| j["version"].as_str().map(str::to_string))?;
    Some(json!({ "version": clean(&version, 30), "release": j["name"].as_str().map(|n| clean(n, 60)).filter(|n| n.contains('|') || n.contains("Studio")).map(|n| n.trim_start_matches("Android Studio ").to_string()),
        "build": j["buildNumber"].as_str().map(|b| clean(b, 40)) }))
}
/// `source.properties`' `Pkg.Revision`.
pub fn sdk_revision(text: &str) -> Option<String> { text.lines().find_map(|l| l.strip_prefix("Pkg.Revision=")).map(|v| clean(v, 20)) }

pub fn android_sdk_root() -> Option<PathBuf> {
    for k in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] { if let Some(p) = std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute() && p.is_dir()) { return Some(p); } }
    let h = home()?;
    [h.join("Library/Android/sdk"), h.join("Android/Sdk")].into_iter().find(|p| p.is_dir())
}

/// `dev_tools` in the inventory: Android Studio and the Android SDK (Xcode is `xcode`, §4), read from files.
pub fn dev_tools() -> Value {
    let mut studio = Value::Null;
    let mac = Path::new("/Applications/Android Studio.app/Contents");
    if mac.is_dir() {
        let short = plist_strings(&mac.join("Info.plist")).get("CFBundleShortVersionString").cloned();
        studio = read_small(&mac.join("Resources/product-info.json"), 200_000).and_then(|t| android_studio_info(&t, short.as_deref()))
            .or_else(|| short.map(|v| json!({ "version": clean(&v, 30), "release": Value::Null, "build": Value::Null }))).unwrap_or(Value::Null);
    } else {
        let mut cands = vec![PathBuf::from("/opt/android-studio"), PathBuf::from("/usr/local/android-studio")];
        if let Some(h) = home() {
            cands.push(h.join("android-studio"));
            if let Ok(rd) = std::fs::read_dir(h.join(".local/share/JetBrains/Toolbox/apps")) { for e in rd.flatten() { if e.file_name().to_string_lossy().starts_with("android-studio") { cands.push(e.path()); } } }
        }
        for c in cands { if let Some(v) = read_small(&c.join("product-info.json"), 200_000).and_then(|t| android_studio_info(&t, None)) { studio = v; break; } }
    }
    let sdk = android_sdk_root().map(|r| {
        let list = |d: &str| -> Vec<String> { let mut v: Vec<String> = std::fs::read_dir(r.join(d)).map(|rd| rd.flatten().map(|e| clean(&e.file_name().to_string_lossy(), 20)).filter(|n| !n.starts_with('.')).collect()).unwrap_or_default(); v.sort(); v.reverse(); v.truncate(20); v };
        json!({ "platform_tools": read_small(&r.join("platform-tools/source.properties"), 64_000).and_then(|t| sdk_revision(&t)), "platforms": list("platforms"), "build_tools": list("build-tools") })
    }).unwrap_or(Value::Null);
    json!({ "android_studio": studio, "android_sdk": sdk })
}

/* ---------------------------------------------------------------- the whole list */

fn brew_prefixes() -> Vec<PathBuf> { ["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"].iter().map(PathBuf::from).filter(|p| p.join("Cellar").is_dir() || p.join("Caskroom").is_dir()).collect() }

/// Changes when any package database changes: the link sends the list again then, and at least daily.
pub fn fingerprint() -> String {
    let mut parts = vec![env!("CARGO_PKG_VERSION").to_string()];
    let mut paths: Vec<PathBuf> = ["/var/lib/dpkg/status", "/lib/apk/db/installed", "/var/lib/rpm", "/usr/lib/sysimage/rpm", "/Applications", "/var/lib/flatpak/app", "/var/lib/snapd/snaps"].iter().map(PathBuf::from).collect();
    for p in brew_prefixes() { paths.push(p.join("Cellar")); paths.push(p.join("Caskroom")); }
    if let Some(h) = home() { paths.push(h.join("Applications")); }
    for p in paths { if let Ok(m) = std::fs::metadata(&p) { parts.push(format!("{}:{:?}", p.display(), m.modified().ok())); } }
    parts.join("|")
}

/// Fits the list into `MAX_BYTES`, leaving packages out from the end, and says how many.
pub fn bounded(mut v: Value) -> Value {
    let mut dropped = v["truncated"].as_u64().unwrap_or(0);
    while v.to_string().len() > MAX_BYTES {
        let Some(a) = v["packages"].as_array_mut().filter(|a| !a.is_empty()) else { if let Some(i) = v["items"].as_array_mut() { i.truncate(i.len() / 2); } break };
        let cut = (a.len() / 10).max(1);
        a.truncate(a.len() - cut);
        dropped += cut as u64;
    }
    v["truncated"] = json!(dropped);
    v
}

/// What `{t: "software"}` carries. Takes a few seconds (it reads every app bundle): run it off the async threads.
pub fn collect() -> Value {
    let mut items = vec![];
    let (os, distro, id) = os_items(&mut items);
    tool_items(&mut items);
    app_items(&mut items);
    let mut packages = brew_packages(&brew_prefixes());
    let ns = id.as_deref().filter(|i| i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).unwrap_or("linux").to_string();
    if let Some(t) = read_small(Path::new("/var/lib/dpkg/status"), 64_000_000) { packages.extend(parse_dpkg(&t, &ns)); }
    if let Some(t) = read_small(Path::new("/lib/apk/db/installed"), 64_000_000) { packages.extend(parse_apk(&t)); }
    if on_path("rpm").is_some() && !Path::new("/var/lib/dpkg/status").exists() {
        if let Some(t) = run("rpm", &["-qa", "--qf", "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n"], 60, 16_000_000) { packages.extend(parse_rpm(&t, &ns)); }
    }
    packages.sort(); packages.dedup();
    let over = packages.len().saturating_sub(MAX_PACKAGES);
    packages.truncate(MAX_PACKAGES);
    items.truncate(110 + MAX_APPS);
    bounded(json!({ "collected_at": iso_now(), "os": os, "distro": distro, "items": items, "packages": packages, "truncated": over }))
}
fn iso_now() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (days, rem) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468; let era = z.div_euclid(146_097); let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", if m <= 2 { y + 1 } else { y }, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dpkg_status_installed_only_with_sources() {
        let t = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.4\nArchitecture: amd64\n\nPackage: libssl3t64\nStatus: install ok installed\nSource: openssl (3.0.13-0ubuntu3.4)\nVersion: 3.0.13-0ubuntu3.4\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n\nPackage: libc6\nStatus: install ok installed\nVersion: 2.39-0ubuntu8.3\nSource: glibc\n";
        assert_eq!(parse_dpkg(t, "ubuntu"), vec!["pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4", "pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3.4?upstream=openssl", "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.3?upstream=glibc"]);
        assert_eq!(parse_dpkg("Package: a\nStatus: install ok installed\nVersion: 1:2.0+dfsg~1\n", "debian"), vec!["pkg:deb/debian/a@1%3A2.0%2Bdfsg~1"]);
    }
    #[test]
    fn apk_and_rpm() {
        assert_eq!(parse_apk("C:Q1x\nP:libcrypto3\nV:3.3.2-r0\nA:aarch64\no:openssl\n\nP:busybox\nV:1.36.1-r29\no:busybox\n"), vec!["pkg:apk/alpine/libcrypto3@3.3.2-r0?upstream=openssl", "pkg:apk/alpine/busybox@1.36.1-r29"]);
        assert_eq!(parse_rpm("openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\ngpg-pubkey\t0:abc-def\t(none)\nbash\t0:5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\n", "rhel"),
            vec!["pkg:rpm/rhel/openssl-libs@1%3A3.0.7-27.el9?upstream=openssl", "pkg:rpm/rhel/bash@5.1.8-9.el9"]);
    }
    #[test]
    fn homebrew_cellar_and_caskroom_as_folders() {
        let d = std::env::temp_dir().join(format!("pavilion-brew-{}", rand::random::<u32>()));
        for p in ["Cellar/openssl@3/3.4.0", "Cellar/openssl@3/3.4.0_1", "Cellar/.keep", "Caskroom/firefox/133.0"] { std::fs::create_dir_all(d.join(p)).unwrap(); }
        let mut v = brew_packages(&[d.clone()]); v.sort();
        assert_eq!(v, vec!["pkg:brew/cask/firefox@133.0", "pkg:brew/openssl%403@3.4.0", "pkg:brew/openssl%403@3.4.0_1"]);
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn os_release_and_distro() {
        let r = os_release("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n");
        assert_eq!(distro_of(&r).as_deref(), Some("ubuntu-24.04"));
        assert_eq!(distro_of(&os_release("ID=alpine\nVERSION_ID=3.20.3\n")).as_deref(), Some("alpine-3.20"));
        assert_eq!(distro_of(&os_release("ID=debian\nVERSION_ID=\"12\"\n")).as_deref(), Some("debian-12"));
        assert_eq!(distro_of(&os_release("ID=x;rm\nVERSION_ID=1\n")), None);
    }
    #[test]
    fn versions_from_tool_lines() {
        assert_eq!(version_in("git version 2.50.1 (Apple Git-155)").as_deref(), Some("2.50.1"));
        assert_eq!(version_in("2.1.310 (Claude Code)").as_deref(), Some("2.1.310"));
        assert_eq!(version_in("ollama version is 0.1.33").as_deref(), Some("0.1.33"));
        assert_eq!(version_in("runsc version release-20240807.0").as_deref(), Some("20240807.0"));
        assert_eq!(version_in("v22.11.0").as_deref(), Some("22.11.0"));
        assert_eq!(version_in("ffmpeg version 7.1 Copyright"), Some("7.1".into()));
        assert_eq!(version_in("no version here"), None);
    }
    #[test]
    fn an_app_bundle_with_a_cpe_and_the_app_store_mark() {
        let d = std::env::temp_dir().join(format!("pavilion-app-{}", rand::random::<u32>())).join("Google Chrome.app");
        std::fs::create_dir_all(d.join("Contents/_MASReceipt")).unwrap();
        std::fs::write(d.join("Contents/Info.plist"), r#"<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.google.Chrome</string><key>CFBundleShortVersionString</key><string>131.0.6778.86</string><key>CFBundleName</key><string>Chrome</string></dict></plist>"#).unwrap();
        let it = app_item(&d).unwrap();
        assert_eq!(it["role"], "browser");
        assert_eq!(it["cpe"], "cpe:2.3:a:google:chrome:131.0.6778.86:*:*:*:*:*:*:*");
        assert_eq!(it["purl"], "pkg:generic/macos-app/com.google.Chrome@131.0.6778.86?source=mas");
        std::fs::write(d.join("Contents/Info.plist"), r#"<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.x;rm -rf</string><key>CFBundleShortVersionString</key><string>1</string></dict></plist>"#).unwrap();
        assert!(app_item(&d).is_none(), "an id that isn't one is skipped");
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }
    #[test]
    fn android_studio_and_the_sdk_from_files() {
        let pi = r#"{"name":"Android Studio Ladybug | 2024.2.1 Patch 2","version":"2024.2.1","buildNumber":"AI-242.23339.11.2421.12550806","productCode":"AI"}"#;
        assert_eq!(android_studio_info(pi, Some("2024.2")).unwrap(), json!({ "version": "2024.2", "release": "Ladybug | 2024.2.1 Patch 2", "build": "AI-242.23339.11.2421.12550806" }));
        assert_eq!(sdk_revision("Pkg.UserSrc=false\nPkg.Revision=35.0.2\n").as_deref(), Some("35.0.2"));
    }
    #[test]
    fn the_list_fits_the_message() {
        let pk: Vec<String> = (0..9000).map(|i| format!("pkg:deb/ubuntu/package-number-{i}@1.2.3-4ubuntu5?upstream=source-{i}")).collect();
        let v = bounded(json!({ "items": [], "packages": pk, "truncated": 0 }));
        assert!(v.to_string().len() <= MAX_BYTES);
        assert_eq!(v["truncated"].as_u64().unwrap() as usize + v["packages"].as_array().unwrap().len(), 9000);
        assert_eq!(iso_now().len(), 20);
    }
}
