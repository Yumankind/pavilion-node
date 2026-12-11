//! Pictures an agent job shows with its result (11 Dec 2026): screenshots of what it built, a chart it drew. The job's
//! prompt names the folder (gate/src/job-context.ts SHOW_DIR) on nodes that say `jobs:pictures`; when the job ends this
//! node reads the pictures out of its sandbox and sends them, one signed request each, to
//! `PUT /p/:pav/node/jobs/:job/shown?name=` (gate/src/index.ts), which keeps them as files of the task's project.
//!
//! The scripts are fixed, as keep.rs's: nothing the pavilion says runs here. The Gate reads every picture as untrusted
//! (its bytes say PNG, JPEG or WebP, up to 5 MB, 12 a job, the job of this machine, still running). A picture is extra:
//! one that can't be read or sent never fails the job.
use std::{collections::HashSet, sync::{Mutex, OnceLock}, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};

/// The folder in the sandbox (gate/src/job-context.ts SHOW_DIR).
pub const DIR: &str = "/tmp/pavilion-show";
/// Up to this many pictures, each up to this size (gate/src/worker-loop.ts PROOF_MAX_BYTES, job-context.ts SHOWN_MAX).
const MOST: usize = 12;
const EACH: u64 = 5 * 1024 * 1024;
/// What is read of the script's answer: the pictures together, in base64, and a little.
const WIRE: usize = 34_000_000;

/// Before the job, in its sandbox (new or reused): the folder, empty, for whoever the agent runs as.
const START: &str = r#"D=/tmp/pavilion-show
rm -rf "$D" && mkdir -p "$D" && chmod 1777 "$D"
"#;
/// After the job: `F <name> <content>` in base64 for each picture, by name, `E` last. Regular files at the top of the
/// folder only, never a link; named like a picture; up to 12, 5 MB each, 24 MB together.
const COLLECT: &str = r#"export LC_ALL=C
D=/tmp/pavilion-show
cd "$D" 2>/dev/null || { echo "E"; exit 0; }
b() { base64 | tr -d '\n'; }
n=0 sum=0
for f in *; do
  [ "$n" -lt 12 ] || break
  [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || continue
  case "$f" in *.[Pp][Nn][Gg]|*.[Jj][Pp][Gg]|*.[Jj][Pp][Ee][Gg]|*.[Ww][Ee][Bb][Pp]) ;; *) continue ;; esac
  s=$(wc -c < "$f" | tr -d ' ')
  [ "$s" -gt 0 ] && [ "$s" -le 5242880 ] && [ $((sum+s)) -le 25165824 ] || continue
  printf 'F %s ' "$(printf %s "$f" | b)"; head -c "$s" < "$f" | b; echo
  n=$((n+1)) sum=$((sum+s))
done
echo "E"
"#;

/* ---------- which jobs, and what was read of them ---------- */

struct Wants { jobs: HashSet<String>, got: Vec<(String, Vec<Picture>)> }
fn wants() -> std::sync::MutexGuard<'static, Wants> {
    static W: OnceLock<Mutex<Wants>> = OnceLock::new();
    W.get_or_init(|| Mutex::new(Wants { jobs: HashSet::new(), got: vec![] })).lock().unwrap_or_else(|p| p.into_inner())
}
/// This agent job's pictures are shown with its result.
pub fn want(job: &str) { wants().jobs.insert(job.into()); }
fn wanted(job: &str) -> bool { wants().jobs.contains(job) }
pub fn clear(job: &str) { let mut w = wants(); w.jobs.remove(job); w.got.retain(|(j, _)| j != job); }

#[derive(Debug, PartialEq)]
pub struct Picture { pub name: String, pub bytes: Vec<u8> }

/// Before the job: the folder, empty. A sandbox that can't make it runs the job anyway, without pictures.
pub async fn before(job: &str, sandbox: &str) {
    if !wanted(job) { return; }
    if let Err(e) = crate::sandbox::exec_bytes(sandbox, START, "", None, 4096, Duration::from_secs(15)).await { eprintln!("show: {job}: no picture folder at {DIR} ({e})"); }
}
/// After the job, while nothing else uses its sandbox: the pictures, read once.
pub async fn collect(job: &str, sandbox: &str) {
    if !wanted(job) || wants().got.iter().any(|(j, _)| j == job) { return; }
    let pics = match crate::sandbox::exec_bytes(sandbox, COLLECT, "", None, WIRE, Duration::from_secs(30)).await {
        Ok(raw) => parse(&raw), Err(e) => { eprintln!("show: {job}: pictures not read ({e})"); vec![] }
    };
    wants().got.push((job.into(), pics));
}

/// The script's answer: whole lines only, a name made safe for a URL, each picture within its size; at most 12.
pub fn parse(raw: &[u8]) -> Vec<Picture> {
    let mut out = vec![];
    for line in raw.split(|c| *c == b'\n') {
        let Some(rest) = line.strip_prefix(b"F ") else { continue };
        let mut it = rest.splitn(2, |c| *c == b' ');
        let (Some(n), Some(c)) = (it.next(), it.next()) else { continue };
        let (Ok(n), Ok(bytes)) = (STANDARD.decode(n), STANDARD.decode(c)) else { continue };
        if bytes.is_empty() || bytes.len() as u64 > EACH { continue; }
        out.push(Picture { name: safe_name(&String::from_utf8_lossy(&n), out.len() + 1), bytes });
        if out.len() >= MOST { break; }
    }
    out
}
/// Letters, digits, dot, dash and underscore, so the name needs no escaping in the signed query; its picture kind kept.
pub fn safe_name(n: &str, i: usize) -> String {
    let ext = n.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let ext = if ["png", "jpg", "jpeg", "webp"].contains(&ext.as_str()) { ext } else { "png".into() };
    let stem: String = n.strip_suffix(&format!(".{}", n.rsplit('.').next().unwrap_or(""))).unwrap_or(n).chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).take(60).collect();
    let stem = stem.trim_matches('-');
    format!("{}.{ext}", if stem.is_empty() { format!("picture-{i}") } else { stem.to_string() })
}
fn media_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") { "png" => "image/png", "webp" => "image/webp", _ => "image/jpeg" }
}

/// Sends what was read, before the job is called done (the Gate takes a job's pictures while it runs, and a little
/// after). How many were taken; what went wrong is printed, never the job's failure.
pub async fn deliver(job: &str, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey) -> usize {
    let pics = { let mut w = wants(); let i = w.got.iter().position(|(j, _)| j == job); i.map(|i| w.got.remove(i).1).unwrap_or_default() };
    clear(job);
    let (base, mut sent) = (gate.trim_end_matches('/'), 0);
    let Ok(url) = reqwest::Url::parse(base) else { return 0 };
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    for p in pics {
        let path = format!("/p/{pavilion}/node/jobs/{job}/shown?name={}", p.name);
        let mut rb = crate::tls::client().put(format!("{base}{path}")).timeout(Duration::from_secs(60)).header("content-type", media_type(&p.name));
        for (k, v) in crate::signing::signed_headers(key, &host, "PUT", &path, &p.bytes) { rb = rb.header(k, v); }
        match rb.body(p.bytes).send().await {
            Ok(r) if r.status().is_success() => sent += 1,
            Ok(r) => { let s = r.status(); let e: serde_json::Value = r.json().await.unwrap_or_default(); eprintln!("show: {job}: {} not taken ({s} {})", p.name, e["error"].as_str().unwrap_or("")); if s.as_u16() == 429 || s.as_u16() == 409 { break; } }
            Err(e) => eprintln!("show: {job}: {} not sent ({e})", p.name),
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;
    fn line(n: &str, b: &[u8]) -> String { format!("F {} {}\n", STANDARD.encode(n), STANDARD.encode(b)) }

    #[test]
    fn reads_pictures_and_makes_names_safe() {
        let raw = format!("{}{}{}E\n", line("home page.png", b"\x89PNG1"), line("../../etc/x.JPG", b"jpeg"), line("ünïcode?.webp", b"w"));
        let p = parse(raw.as_bytes());
        assert_eq!(p.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["home-page.png", "etc-x.jpg", "n-code.webp"]);
        assert_eq!(p[0].bytes, b"\x89PNG1");
    }
    #[test]
    fn skips_broken_lines_empty_and_big_pictures() {
        let big = vec![0u8; EACH as usize + 1];
        let raw = format!("F nope\nF !!! ###\n{}{}{}junk\n", line("a.png", b""), line("b.png", &big), line("c.png", b"ok"));
        let p = parse(raw.as_bytes());
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, "c.png");
    }
    #[test]
    fn at_most_twelve() {
        let raw: String = (0..20).map(|i| line(&format!("p{i}.png"), b"x")).collect();
        assert_eq!(parse(raw.as_bytes()).len(), MOST);
    }
    #[test]
    fn a_name_with_nothing_left_gets_one() {
        assert_eq!(safe_name("???.png", 3), "picture-3.png");
        assert_eq!(safe_name("shot", 1), "shot.png");
        assert_eq!(safe_name("a b&c=d.WEBP", 1), "a-b-c-d.webp");
    }
    #[test]
    fn the_scripts_touch_only_the_folder() {
        assert!(START.contains("D=/tmp/pavilion-show") && COLLECT.contains("D=/tmp/pavilion-show"));
        assert!(COLLECT.contains("[ ! -L \"$f\" ]"), "never a link");
        assert!(COLLECT.contains("5242880") && COLLECT.contains("-lt 12"));
        assert_eq!(DIR, "/tmp/pavilion-show");
    }
}
