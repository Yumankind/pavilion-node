//! Running a system tool to read what it says (docs/MACHINES.md §4): a fixed program and fixed arguments, never a shell,
//! with a time limit and a cap on what is read. Every inventory reader goes through here.
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs `cmd args…` and returns its standard output, trimmed; None when it is missing, fails, runs past `secs` (it is
/// killed) or prints nothing. At most `max` bytes are kept.
pub fn run(cmd: &str, args: &[&str], secs: u64, max: usize) -> Option<String> {
    let mut c = Command::new(cmd);
    c.args(args);
    run_cmd(c, secs, max)
}
/// The same, for a program already described (Windows' own ones are named by their full path and open no window).
pub fn run_cmd(mut c: Command, secs: u64, max: usize) -> Option<String> {
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).env("LC_ALL", "C");
    // Its own process group: a tool that starts another (gemini starts node again) is stopped whole at the limit.
    #[cfg(unix)] { use std::os::unix::process::CommandExt; c.process_group(0); }
    let mut child = c.spawn().ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16384];
        loop {
            match out.read(&mut chunk) { Ok(0) | Err(_) => break, Ok(n) => { if buf.len() < max { buf.extend_from_slice(&chunk[..n.min(max - buf.len())]); } } }
        }
        buf
    });
    let until = Instant::now() + Duration::from_secs(secs);
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                #[cfg(unix)] unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL); }
                let _ = child.kill(); let _ = child.wait(); break false;
            }
        }
    };
    if !ok { return None; } // the reader isn't waited for: something the tool left behind may still hold its output open
    let buf = reader.join().unwrap_or_default();
    let s = String::from_utf8_lossy(&buf).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// A program found on PATH (or None), without running `which`.
pub fn on_path(name: &str) -> Option<std::path::PathBuf> {
    if name.contains('/') { let p = std::path::PathBuf::from(name); return p.is_file().then_some(p); }
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).map(|d| d.join(name)).find(|f| f.is_file()))
}

/// The person's home folder, for per-user paths (~/Applications, ~/Library/Android/sdk). Never sent anywhere.
pub fn home() -> Option<std::path::PathBuf> { std::env::var_os("HOME").map(std::path::PathBuf::from).filter(|p| p.is_absolute()) }

/// A small text file read whole, or None when it is missing or bigger than `max`.
pub fn read_small(p: &std::path::Path, max: u64) -> Option<String> {
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > max { return None; }
    std::fs::read_to_string(p).ok()
}

/// One line of outside text, control characters out, cut to `n` characters.
pub fn clean(s: &str, n: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(n).collect()
}

/// A short id for something whose real name must not leave the machine (a printer queue, a volume, a MAC address):
/// SHA-256 of a secret only this node has, then the name. The same across reports; nobody can guess it back.
pub fn hashed_id(kind: &str, name: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(salt());
    h.update(kind.as_bytes()); h.update([0]); h.update(name.as_bytes());
    h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect()
}
fn salt() -> Vec<u8> {
    static SALT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    SALT.get_or_init(|| {
        let p = crate::state::dir().join("inventory-salt");
        if let Ok(b) = std::fs::read(&p) { if b.len() == 32 { return b; } }
        let b: [u8; 32] = rand::random();
        let _ = std::fs::create_dir_all(crate::state::dir());
        let _ = crate::state::write_private(&p, &b);
        b.to_vec()
    }).clone()
}

/// The `<key>…</key><string>…</string>` pairs of an XML property list (Info.plist), top level only; a binary one is
/// converted by `plutil` first (fixed arguments, the file's path as the last one).
pub fn plist_strings(path: &std::path::Path) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let text = match std::fs::read(path) {
        Ok(b) if b.starts_with(b"<?xml") || b.starts_with(b"<!DOCTYPE") || b.starts_with(b"<plist") => String::from_utf8_lossy(&b).to_string(),
        Ok(b) if b.starts_with(b"bplist") && b.len() < 2_000_000 => match path.to_str().and_then(|p| run("plutil", &["-convert", "xml1", "-o", "-", "--", p], 5, 2_000_000)) { Some(t) => t, None => return out },
        _ => return out,
    };
    out = plist_text(&text, 1);
    out
}
/// The key → value pairs of an XML property list's dictionaries at `level` (1: the top one): strings, integers, reals,
/// and `true`/`false`. `diskutil info -plist` and Info.plist both read this way.
pub fn plist_text(b: &str, level: i32) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut depth = 0i32;
    let mut i = 0usize;
    let mut last_key: Option<String> = None;
    while let Some(lt) = b[i..].find('<') {
        let at = i + lt;
        let Some(gt) = b[at..].find('>') else { break };
        let tag = &b[at + 1..at + gt];
        let after = at + gt + 1;
        if tag == "dict" || tag == "array" { depth += 1; last_key = None; }
        else if tag == "/dict" || tag == "/array" { depth -= 1; }
        else if (tag == "true/" || tag == "false/") && depth == level { if let Some(k) = last_key.take() { out.insert(k, tag.trim_end_matches('/').to_string()); } }
        else if matches!(tag, "key" | "string" | "integer" | "real") && depth == level {
            let close = format!("</{tag}>");
            if let Some(end) = b[after..].find(&close) {
                let v = xml_text(&b[after..after + end]);
                if tag == "key" { last_key = Some(v); } else if let Some(k) = last_key.take() { out.insert(k, v); }
                i = after + end + close.len();
                continue;
            }
        } else if depth == level && !tag.starts_with('/') { last_key = None; }
        i = after;
    }
    out
}
fn xml_text(s: &str) -> String { s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&") }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_command_is_bounded_and_never_a_shell() {
        assert_eq!(run("echo", &["a; rm -rf /"], 5, 1000).as_deref(), Some("a; rm -rf /"), "an argument is one argument");
        assert!(run("sleep", &["5"], 1, 100).is_none(), "killed at its time limit");
        assert_eq!(run("printf", &["0123456789"], 5, 4).as_deref(), Some("0123"));
        assert!(run("/nonexistent/x", &[], 1, 10).is_none());
        #[cfg(unix)] { // a tool that started another, which keeps its output open, is still stopped at the limit
            let at = Instant::now();
            assert!(run("sh", &["-c", "sleep 8 & wait"], 1, 100).is_none());
            assert!(at.elapsed() < Duration::from_secs(5), "took {:?}", at.elapsed());
        }
        assert_eq!(clean("a\u{7}b\n  c", 10), "a b c");
    }
    #[test]
    fn info_plist_top_level_strings() {
        let d = std::env::temp_dir().join(format!("pavilion-plist-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("Info.plist");
        std::fs::write(&p, r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist><plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.google.Chrome</string><key>CFBundleShortVersionString</key><string>131.0.6778.86</string>
<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLName</key><string>inner</string></dict></array><key>CFBundleName</key><string>Chrome &amp; co</string>
<key>LSMinimumSystemVersion</key><string>12.0</string></dict></plist>"#).unwrap();
        let m = plist_strings(&p);
        assert_eq!(m.get("CFBundleIdentifier").map(String::as_str), Some("com.google.Chrome"));
        assert_eq!(m.get("CFBundleShortVersionString").map(String::as_str), Some("131.0.6778.86"));
        assert_eq!(m.get("CFBundleName").map(String::as_str), Some("Chrome & co"));
        assert!(m.get("CFBundleURLName").is_none(), "nested dictionaries are not read");
        let _ = std::fs::remove_dir_all(&d);
    }
}
