//! The files of a job that has no repository (docs/FILES.md §11, MACHINES.md §5c): an agent's job in an empty folder, or
//! a project's command. They go back to the pavilion before the job is called done, and the task's next run starts with
//! them, on this machine or another.
//!
//! The envelope says `keep: {back: n}` and nothing more: the scripts here are fixed, so a job's signature still covers
//! everything the pavilion can run in its sandbox. The Gate reads the answer as untrusted and checks every path, size and
//! secret again (gate/src/work-saves.ts, the same lines, `F <path> <content>`).
//!
//! They can't be delivered: the job failed, and its files are left here in a private folder, named in the job's note.
use std::{collections::HashMap, path::{Path, PathBuf}, sync::{Mutex, OnceLock}, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};

/// What is read of the script's answer (gate/src/work-saves.ts SAVE_LIMITS.wire).
const WIRE: usize = 29_000_000;
/// How long the reading may take; the script itself stops adding files a little earlier.
const READ: Duration = Duration::from_secs(30);
/// How long the pavilion is tried for before the job fails with its files left here.
const DELIVER: Duration = Duration::from_secs(600);
/// Files left here after a failed delivery are kept this long.
const LEFT_DAYS: u64 = 30;
/// File names that hold keys by convention, for `grep -Ei` (gate/src/work-saves.ts SECRET_GREP; a test there compares them).
pub const SECRET_GREP: &str = r"(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|\.netrc|_netrc|\.npmrc|\.pypirc|\.git-credentials|\.pgpass|\.htpasswd|credentials|credentials\.json|service-account.*\.json|.*\.(pem|key|p8|p12|pfx|jks|keystore|kdbx|ppk|mobileprovision))$|(^|/)\.(ssh|aws|gnupg|azure|gcloud|kube|docker)/";

/// The files under the work folder that git would call new or changed, with git's ignore rules where the image has git.
/// Folders nobody calls work are skipped. Any POSIX shell: the image is the project's own choice.
const LIST: &str = r#"export LC_ALL=C
K=${PAVILION_KEEP:-/tmp/.pavilion-keep}
X='-x node_modules/ -x __pycache__/ -x .venv/ -x venv/ -x .cache/ -x .npm/ -x .DS_Store -x .pavilion/ -x .pavilion-apps/ -x .pavilion-keep/'
G() { GIT_OPTIONAL_LOCKS=0 git -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.quotePath=false "$@" 2>/dev/null; }
names() { tr '\000' '\n' | grep . ; }
repo() {
  p=$1/; [ "$1" = . ] && p=
  { if [ -z "$(G -C "$1" remote)" ]; then G -C "$1" ls-files -z -c
    else G -C "$1" log -z --format= --name-only --no-renames -n 500 HEAD --branches --not --remotes; fi
    G -C "$1" ls-files -z -m -o --exclude-standard $X; } | names | while IFS= read -r n; do printf '%s%s\n' "$p" "$n"; done
}
list() {
  if command -v git >/dev/null 2>&1 && g=$(mktemp -d) && git init -q --bare "$g" >/dev/null 2>&1; then
    if [ -e .git ]; then repo .
    else
      GIT_DIR=$g GIT_WORK_TREE=$PWD G ls-files -z -o --exclude-standard $X | names > "$K/top"
      grep -v '/$' "$K/top"
      grep '/$' "$K/top" | head -n 20 | while IFS= read -r d; do repo "${d%/}"; done
    fi
    rm -rf "$g"
  else
    find . \( -name .git -o -name node_modules -o -name __pycache__ -o -name .venv -o -name venv -o -name .cache -o -name .npm -o -name .pavilion -o -name .pavilion-apps -o -name .pavilion-keep \) -prune -o -type f ! -name .DS_Store -print | sed 's#^\./##'
  fi | sort -u
}
"#;
/// Once, in a new sandbox: which folder the job works in, and what the image had there already. A command starts in its
/// image's own folder; one whose image has none (`/`) starts in /work.
const START: &str = r#"R=${1:-}
[ -n "$R" ] || { R=$(pwd); [ "$R" != / ] || R=/work; }
rm -rf "$K"; mkdir -p "$K" "$R" && chmod 700 "$K" && cd "$R" || exit 1
printf %s "$R" > "$K/root"
list > "$K/had"; : > "$K/start"
"#;
/// After the job: one line per file, `F <path> <content>` in base64, `L <path> <why>` for one left out, `E <n>` last.
/// Newest first, so a limit drops the oldest. Regular files only.
const COLLECT: &str = r#"until=$(($(date +%s) + 22))
R=$(cat "$K/root" 2>/dev/null) && cd "$R" 2>/dev/null || { echo "the work folder isn't there" >&2; exit 1; }
list > "$K/now"
if [ -s "$K/had" ]; then
  { grep -Fxv -f "$K/had" "$K/now"; while IFS= read -r f; do [ "$f" -nt "$K/start" ] && printf '%s\n' "$f"; done < "$K/now"; } | sort -u > "$K/new"
else cp "$K/now" "$K/new"; fi
st() { if stat -c %s / >/dev/null 2>&1; then xargs -0 stat -c '%Y %s %n'; else xargs -0 stat -f '%m %z %N'; fi 2>/dev/null; }
b() { base64 | tr -d '\n'; }
[ -s "$K/new" ] || { echo "E 0"; exit 0; }
head -n 20000 "$K/new" | sed 's#^#./#' | tr '\n' '\000' | st | sort -rn | {
  n=0 sum=0 more=0 told=0
  left() { if [ "$told" -lt 50 ]; then told=$((told+1)); printf 'L %s %s\n' "$(printf %s "$f" | b)" "$1"; else more=$((more+1)); fi; }
  while IFS= read -r l; do
    r=${l#* }; s=${r%% *}; f=${r#* }; f=${f#./}
    [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || continue
    if [ "$told" -ge 50 ] && { [ "$n" -ge 300 ] || [ "$(date +%s)" -ge "$until" ]; }; then more=$((more+1)); continue; fi
    if printf '%s\n' "$f" | grep -Ei '@SECRET@' | grep -qvi '\.env\.example$'; then left secret; continue; fi
    [ "$s" -le 10000000 ] || { left big; continue; }
    if [ "$n" -ge 300 ] || [ $((sum+s)) -gt 20000000 ] || [ "$(date +%s)" -ge "$until" ]; then left full; continue; fi
    printf 'F %s ' "$(printf %s "$f" | b)"; head -c "$s" < "$f" | b; echo
    n=$((n+1)) sum=$((sum+s))
  done
  echo "E $more"
}
"#;
/// What was kept goes back where it was; a file that is there already stays.
const BACK: &str = r#"R=$(cat "$K/root") && cd "$R" || exit 1
tar -xkf - 2>/dev/null || { command -v tar >/dev/null 2>&1 || { echo "its image has no tar" >&2; exit 1; }; }
"#;
pub fn start_script() -> String { format!("{LIST}{START}") }
pub fn collect_script() -> String { format!("{LIST}{}", COLLECT.replace("@SECRET@", SECRET_GREP)) }
fn back_script() -> String { format!("K=${{PAVILION_KEEP:-/tmp/.pavilion-keep}}\n{BACK}") }
/// A command whose image starts in `/` starts in the work folder instead, so what it writes is found.
pub fn in_work_folder(cmd: &str) -> String { format!("[ \"$(pwd)\" != / ] || cd /work || exit 70\n{cmd}") }

/* ---------- which jobs, and what was read of them ---------- */

struct Want { root: &'static str, back: bool, got: Option<Result<Vec<u8>, String>> }
fn wants() -> std::sync::MutexGuard<'static, HashMap<String, Want>> {
    static W: OnceLock<Mutex<HashMap<String, Want>>> = OnceLock::new();
    W.get_or_init(Default::default).lock().unwrap_or_else(|p| p.into_inner())
}
/// This job's files are kept. `root`: its folder, or empty for the one its image starts in. `back`: the task has files already.
pub fn want(job: &str, root: &'static str, back: bool) { wants().insert(job.into(), Want { root, back, got: None }); }
pub fn wanted(job: &str) -> bool { wants().contains_key(job) }
pub fn clear(job: &str) { wants().remove(job); }
/// Why this job's files couldn't be read, when they couldn't.
pub fn unread(job: &str) -> Option<String> { wants().get(job).and_then(|w| w.got.as_ref()?.as_ref().err().cloned()) }
/// COLLECT's word for a sandbox whose job hadn't started (`START` didn't run).
pub const NO_FOLDER: &str = "the work folder isn't there";

/// Before the job, in its sandbox: a new one gets the work folder and the files kept from the task's last run.
pub async fn before(job: &str, sandbox: &str, reused: bool, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey) -> Result<(), String> {
    let Some((root, back)) = wants().get(job).map(|w| (w.root, w.back)) else { return Ok(()) };
    if reused { return Ok(()); }
    crate::sandbox::exec_bytes(sandbox, &start_script(), root, None, 4096, READ).await.map_err(|e| format!("couldn't make the job's work folder: {e}"))?;
    if !back { return Ok(()); }
    let no = |e: String| format!("couldn't get the files kept from this task's last run: {e}");
    let mut raw = Err(String::new());
    for wait in [0, 2, 5, 15] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        raw = call(gate, pavilion, key, job, None).await.map_err(|(_, e)| e);
        if raw.is_ok() { break; }
    }
    let files = files_of(&raw.map_err(no)?);
    if files.is_empty() { return Ok(()); }
    crate::sandbox::exec_bytes(sandbox, &back_script(), "", Some(tar_of(&files)), 4096, READ).await.map(|_| ()).map_err(|e| no(e.to_string()))
}

/// Reads the job's files out of its sandbox, once, while nothing else may use or remove it.
pub async fn collect(job: &str, sandbox: &str, most: Duration) {
    if !wants().get(job).is_some_and(|w| w.got.is_none()) { return; }
    let r = crate::sandbox::exec_bytes(sandbox, &collect_script(), "", None, WIRE, most.min(READ)).await.map_err(|e| e.to_string());
    let r = r.and_then(|b| if complete(&b) { Ok(b) } else { Err("its sandbox stopped answering halfway".into()) });
    if let Some(w) = wants().get_mut(job) { w.got.get_or_insert(r); }
}
/// The script's last line is there, so nothing was cut off.
fn complete(b: &[u8]) -> bool { let t = b.strip_suffix(b"\n").unwrap_or(b); t[t.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1)..].starts_with(b"E ") && b.ends_with(b"\n") }

/// Hands the job's files to the pavilion. Err: the job failed, in these words. Nothing was read (the job never ran): Ok.
pub async fn deliver(job: &str, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey) -> Result<(), String> {
    let got = wants().get_mut(job).and_then(|w| w.got.take());
    let r = match got { Some(Ok(raw)) => send(job, raw, gate, pavilion, key, &left_dir(), DELIVER, Duration::from_secs(2)).await, Some(Err(e)) => Err(format!("its files couldn't be read ({e}); they stay in the task's sandbox until it is removed")), None => Ok(()) };
    clear(job);
    r
}
#[allow(clippy::too_many_arguments)]
async fn send(job: &str, raw: Vec<u8>, gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey, left: &Path, most: Duration, first: Duration) -> Result<(), String> {
    // On disk first: a node that stops in the middle of this leaves them for the person.
    let (dir, files) = (left.join(job), files_of(&raw));
    let here = if files.is_empty() { Ok(()) } else { leave(&dir, &files) };
    let until = std::time::Instant::now() + most;
    let mut wait = first;
    let why = loop {
        match call(gate, pavilion, key, job, Some(raw.clone())).await {
            Ok(_) => { let _ = std::fs::remove_dir_all(&dir); return Ok(()); }
            Err((last, e)) if last || std::time::Instant::now() + wait >= until => break e,
            Err(_) => { tokio::time::sleep(wait).await; wait = (wait * 2).min(Duration::from_secs(30)); }
        }
    };
    if files.is_empty() { return Err(format!("the pavilion didn't take its files: {why}")); }
    Err(match here { Ok(()) => format!("its files couldn't be saved: {why}. They are on this machine, in {}", shown(&dir)), Err(e) => format!("its files couldn't be saved: {why}. They couldn't be left on this machine either: {e}") })
}

/// One signed call: the task's kept files (no body), or this job's. Err's first: the pavilion said no, so asking again won't help.
async fn call(gate: &str, pavilion: &str, key: &ed25519_dalek::SigningKey, job: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>, (bool, String)> {
    let gate = gate.trim_end_matches('/');
    let path = format!("/p/{pavilion}/node/jobs/{job}/kept");
    let url = reqwest::Url::parse(gate).map_err(|_| (true, "the pavilion's address is wrong".to_string()))?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let (method, body) = match body { Some(b) => (reqwest::Method::PUT, b), None => (reqwest::Method::GET, vec![]) };
    let mut rb = crate::tls::client().request(method.clone(), format!("{gate}{path}")).timeout(Duration::from_secs(120));
    for (k, v) in crate::signing::signed_headers(key, &host, method.as_str(), &path, &body) { rb = rb.header(k, v); }
    let r = rb.body(body).send().await.map_err(|_| (false, "the pavilion can't be reached".to_string()))?;
    let s = r.status().as_u16();
    if r.content_length().unwrap_or(0) > WIRE as u64 * 2 { return Err((true, "the answer is too big".into())); }
    // An answer that doesn't say its size first is stopped at the same size.
    let b = crate::devices::standards::net::body_capped(r, WIRE * 2, "the answer").await.map_err(|e| (e.contains(" is over "), e))?;
    if s == 200 { return Ok(b); }
    let e = serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v["error"].as_str().map(|e| e.chars().take(200).collect())).unwrap_or_else(|| format!("the pavilion answered {s}"));
    Err(((400..500).contains(&s) && ![401, 408, 425, 429].contains(&s), e))
}

/* ---------- the files themselves ---------- */

/// A path this machine would write: plain, relative, no way up or out.
fn path_ok(p: &str) -> bool { !p.is_empty() && p.len() <= 1024 && !p.contains(['\0', '\\', ':']) && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".." && s.len() <= 255) }
fn files_of(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    raw.split(|b| *b == b'\n').filter_map(|l| {
        let mut f = l.splitn(3, |b| *b == b' ');
        if f.next()? != b"F" { return None; }
        let p = String::from_utf8(STANDARD.decode(f.next()?).ok()?).ok()?;
        Some((p, STANDARD.decode(f.next()?).ok()?)).filter(|(p, _)| path_ok(p))
    }).take(300).collect()
}
/// A tar of plain files (ustar, with GNU's long names), for the sandbox's own `tar`.
fn tar_of(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![];
    let mut put = |name: &[u8], kind: u8, b: &[u8]| {
        let mut h = [0u8; 512];
        h[..name.len().min(99)].copy_from_slice(&name[..name.len().min(99)]);
        h[100..107].copy_from_slice(b"0000644"); h[108..115].copy_from_slice(b"0000000"); h[116..123].copy_from_slice(b"0000000");
        h[124..135].copy_from_slice(format!("{:011o}", b.len()).as_bytes());
        h[136..147].copy_from_slice(format!("{:011o}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)).as_bytes());
        h[148..156].copy_from_slice(b"        "); h[156] = kind; h[257..265].copy_from_slice(b"ustar  \0");
        let sum: u32 = h.iter().map(|b| *b as u32).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h); out.extend_from_slice(b); out.resize(out.len().div_ceil(512) * 512, 0);
    };
    for (p, b) in files {
        let n = format!("./{p}");
        if n.len() > 99 { let mut l = n.clone().into_bytes(); l.push(0); put(b"././@LongLink", b'L', &l); }
        put(n.as_bytes(), b'0', b);
    }
    out.resize(out.len() + 1024, 0);
    out
}
fn left_dir() -> PathBuf { crate::state::dir().join("kept") }
/// Whether a file would make git take its folder for a repository. The job wrote these files, and a repository's config
/// can name programs: opening the folder with a git prompt, or `git status` there, would run them on this computer,
/// outside every sandbox (audit of 7 Dec 2026). That is anything in a `.git`, and the HEAD of a bare repository's layout
/// (`project::GitLayout`, the same check a project's files get).
fn git_trap(p: &str, layout: &crate::project::GitLayout) -> bool { p.split('/').any(crate::project::git_folder) || layout.head(p) }
/// Leaves the files in a new folder only this user can open. Nothing in it can be run by accident.
fn leave(dir: &Path, files: &[(String, Vec<u8>)]) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(dir);
    let layout = crate::project::GitLayout::of(files.iter().map(|(p, _)| p.as_str()));
    let one = |p: &str, b: &[u8]| -> std::io::Result<()> {
        let at = dir.join(p);
        let mut mk = std::fs::DirBuilder::new(); mk.recursive(true);
        #[cfg(unix)] { use std::os::unix::fs::DirBuilderExt; mk.mode(0o700); }
        mk.create(at.parent().unwrap_or(dir))?;
        let mut o = std::fs::OpenOptions::new(); o.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; o.mode(0o600); }
        std::io::Write::write_all(&mut o.open(at)?, b)
    };
    let bad: Vec<String> = files.iter().filter(|(p, _)| !git_trap(p, &layout)).filter_map(|(p, b)| one(p, b).err().map(|e| format!("{p}: {e}"))).collect();
    if bad.is_empty() { Ok(()) } else { Err(bad[0].chars().take(200).collect()) }
}
/// The folder as the pavilion's members read it: without the user's name.
fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    match std::env::var("HOME") { Ok(h) if h.len() > 1 && s.starts_with(&h) => format!("~{}", &s[h.len()..]), _ => s }
}
/// The commits of a job cut short that the pavilion no longer takes (cut.rs), as files git can read: one for each of its
/// code sources. Where they are, in words.
pub fn leave_bundles(job: &str, files: Vec<(String, Vec<u8>)>) -> Result<String, String> {
    let d = left_dir().join(job);
    leave(&d, &files).map_err(|e| format!("its commits couldn't be left on this machine: {e}"))?;
    Ok(match files.as_slice() {
        [(f, _)] => format!("what it had done is on this machine, in {} (git fetch reads it)", shown(&d.join(f))),
        _ => format!("what it had done is on this machine, in {} (one file for each code source; git fetch reads them)", shown(&d)),
    })
}
/// For a job cut short by a restart: where its files are, when they were already read out.
pub fn left_note(job: &str) -> Option<String> { let d = left_dir().join(job); d.is_dir().then(|| format!("its files are on this machine, in {}", shown(&d))) }
/// At start-up: what was left here over 30 days ago goes.
pub fn sweep() {
    for e in std::fs::read_dir(left_dir()).into_iter().flatten().flatten() {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a.as_secs() > LEFT_DAYS * 86_400);
        if old { let _ = std::fs::remove_dir_all(e.path()); }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What a hostile job may hand over: folders that git, run by the person who opens them, would take for a repository.
    #[test]
    fn files_left_here_never_make_a_git_repository() {
        let d = tmp("trap").join("job_x");
        let names = [".git/config", ".GIT/HEAD", "sub/.git/hooks/pre-commit", "a/.g\u{200c}it/config", "git~1/config", ".git./config", ".git",
            "HEAD", "config", "objects/x", "refs/x", "deep/Head", "deep/OBJECTS/x", "deep/refs/x",
            // Without `objects/` beside it: `commondir` names the folder that has it. And a name Windows shortens to HEAD.
            "linked/HEAD", "linked/commondir", "linked/config", "dots/HEAD.", "dots/objects/x"];
        let files: Vec<(String, Vec<u8>)> = names.iter().chain(&["notes/head", "src/.github/ci.yml", ".gitignore"]).map(|n| (n.to_string(), b"x".to_vec())).collect();
        leave(&d, &files).unwrap();
        for gone in [".git", "sub/.git", "a/.g\u{200c}it", "git~1", ".git.", "HEAD", "deep/Head", "linked/HEAD", "dots/HEAD."] { assert!(!d.join(gone).exists(), "{gone}"); }
        for here in ["config", "objects/x", "deep/refs/x", "notes/head", "src/.github/ci.yml", ".gitignore"] { assert!(d.join(here).is_file(), "{here}"); }
    }

    fn tmp(tag: &str) -> PathBuf { let d = std::env::temp_dir().join(format!("pav-keep-{tag}-{}-{}", std::process::id(), rand::random::<u32>())); std::fs::create_dir_all(&d).unwrap(); d }
    /// The scripts as a sandbox runs them, with this machine's shell; `git`: whether the image has git.
    async fn sh(t: &Path, script: &str, arg: &str, input: Option<Vec<u8>>, git: bool) -> anyhow::Result<Vec<u8>> {
        let mut c = tokio::process::Command::new("/bin/sh");
        let bin = t.join("bin");
        if !git && !bin.exists() {
            std::fs::create_dir_all(&bin).unwrap();
            for n in ["tr", "grep", "head", "sort", "find", "sed", "cat", "cp", "rm", "mkdir", "chmod", "stat", "xargs", "base64", "date", "mktemp", "tar", "printf"] {
                for d in ["/usr/bin", "/bin"] { let p = Path::new(d).join(n); if p.exists() { let _ = std::os::unix::fs::symlink(&p, bin.join(n)); break; } }
            }
        }
        c.env_clear().env("PATH", if git { "/usr/bin:/bin:/opt/homebrew/bin".to_string() } else { bin.display().to_string() }).env("HOME", t).env("PAVILION_KEEP", t.join("k")).env("GIT_CONFIG_NOSYSTEM", "1").args(["-c", script, "sh", arg]);
        crate::sandbox::bytes_of(c, input, WIRE, READ).await
    }
    fn put(p: PathBuf, s: &[u8]) { std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, s).unwrap(); }

    #[tokio::test]
    async fn what_a_job_made_is_read_out_and_put_back() {
        for git in [true, false] {
            let t = tmp("sh"); let w = t.join("work");
            put(w.join("image.txt"), b"the image's own"); put(w.join("config.txt"), b"old");
            sh(&t, &start_script(), w.to_str().unwrap(), None, git).await.unwrap();
            std::thread::sleep(Duration::from_millis(1100));
            let long = format!("{}/{}.txt", "d".repeat(80), "é".repeat(40));
            for (p, b) in [("report.md", &b"hello\n"[..]), ("a dir/relão '$(id)'.bin", &[0u8, 255, 10, 7]), (&long, b"x"), ("config.txt", b"new"), (".env", b"S=1"), ("k/server.pem", b"k"), (".env.example", b"S="),
                ("node_modules/x/i.js", b"no"), ("empty", b"")] { put(w.join(p), b); }
            std::os::unix::fs::symlink("/etc/passwd", w.join("link")).unwrap();
            let big = std::fs::File::create(w.join("big.iso")).unwrap(); big.set_len(10_000_001).unwrap();
            let raw = sh(&t, &collect_script(), "", None, git).await.unwrap();
            assert!(complete(&raw));
            let mut f = files_of(&raw); f.sort();
            let names: Vec<&str> = f.iter().map(|x| x.0.as_str()).collect();
            assert_eq!(names, [".env.example", "a dir/relão '$(id)'.bin", "config.txt", long.as_str(), "empty", "report.md"], "git: {git}");
            assert_eq!(f[1].1, [0, 255, 10, 7]);
            let text = String::from_utf8(raw.clone()).unwrap();
            let left = |p: &str, why: &str| text.contains(&format!("L {} {why}\n", STANDARD.encode(p)));
            assert!(left(".env", "secret") && left("k/server.pem", "secret") && left("big.iso", "big"), "git: {git}");
            // Into a new sandbox: what is there already stays.
            let t2 = tmp("back"); let w2 = t2.join("work"); put(w2.join("config.txt"), b"the new image's");
            sh(&t2, &start_script(), w2.to_str().unwrap(), None, git).await.unwrap();
            sh(&t2, &back_script(), "", Some(tar_of(&files_of(&raw))), true).await.unwrap();
            assert_eq!(std::fs::read(w2.join("report.md")).unwrap(), b"hello\n");
            assert_eq!(std::fs::read(w2.join(&long)).unwrap(), b"x");
            assert_eq!(std::fs::read(w2.join("config.txt")).unwrap(), b"the new image's");
            for d in [t, t2] { let _ = std::fs::remove_dir_all(d); }
        }
    }
    #[tokio::test]
    async fn a_clone_is_not_work_but_what_changed_in_it_is() {
        let t = tmp("repo"); let w = t.join("work");
        sh(&t, &start_script(), w.to_str().unwrap(), None, true).await.unwrap();
        let g = "cd \"$1\" && export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t && git init -q -b main ../up && (cd ../up && echo a > a && echo b > b && git add . && git commit -qm x) && git clone -q ../up code && cd code && echo c >> b && echo n > n && echo z > z && git add z && git commit -qm z";
        sh(&t, g, w.to_str().unwrap(), None, true).await.unwrap();
        let mut f: Vec<String> = files_of(&sh(&t, &collect_script(), "", None, true).await.unwrap()).into_iter().map(|x| x.0).collect(); f.sort();
        assert_eq!(f, ["code/b", "code/n", "code/z"]);
        let _ = std::fs::remove_dir_all(t);
    }
    #[tokio::test]
    async fn an_answer_without_an_end_is_not_kept_in_memory() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        crate::tls::install();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        let sent = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.read(&mut [0u8; 8192]).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n").await.unwrap();
            let (piece, mut n) = (vec![b'x'; 1 << 20], 0usize);
            while n < 2_000 << 20 && s.write_all(&piece).await.is_ok() { n += piece.len(); }
            n
        });
        let e = call(&at, "acme", &ed25519_dalek::SigningKey::from_bytes(&[7; 32]), "job_a", None).await.unwrap_err();
        assert!(e.0 && e.1.contains("is over"), "{e:?}");
        assert!(sent.await.unwrap() < 200 << 20);
    }

    #[test]
    fn paths_stay_inside_the_folder() {
        for p in ["", "/etc/x", "../x", "a/../b", "a//b", "a\0b", "./a", "C:\\x", "a/."] { assert!(!path_ok(p), "{p:?}"); }
        let raw = ["../../evil", "/abs", "ok/fine"].map(|p| format!("F {} {}\n", STANDARD.encode(p), STANDARD.encode("x"))).concat();
        assert_eq!(files_of(raw.as_bytes()), vec![("ok/fine".to_string(), b"x".to_vec())]);
        assert!(!complete(b"F YQ== YQ==\n") && !complete(b"F YQ== YQ==\nE") && complete(b"F YQ== YQ==\nE 0\n") && complete(b"E 12\n"));
    }

    /// A stand-in Gate: one step per connection. `cut` drops it in the middle of the upload, `lost` takes the whole upload
    /// and drops the answer, a number answers with that status.
    async fn gate(steps: &'static [&'static str]) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (at, got) = (format!("http://{}", l.local_addr().unwrap()), Arc::new(Mutex::new(vec![])));
        let g = got.clone();
        tokio::spawn(async move {
            for s in steps {
                let (mut c, _) = l.accept().await.unwrap();
                let (mut b, mut buf) = (vec![], [0u8; 4096]);
                if *s == "cut" { let _ = c.read(&mut buf[..200]).await; continue; }
                loop {
                    let n = c.read(&mut buf).await.unwrap(); b.extend_from_slice(&buf[..n]);
                    let Some(h) = b.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                    let head = String::from_utf8_lossy(&b[..h]).to_lowercase();
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse().unwrap());
                    if b.len() >= h + 4 + len { g.lock().unwrap().push(b[h + 4..].to_vec()); break; }
                }
                if *s == "lost" { continue; }
                let body = r#"{"error":"the pavilion’s storage is full"}"#;
                let _ = c.write_all(format!("HTTP/1.1 {s} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
        (at, got)
    }
    fn one(text: &str) -> Vec<u8> { format!("F {} {}\nE 0\n", STANDARD.encode("out/report.md"), STANDARD.encode(text)).into_bytes() }

    #[tokio::test]
    async fn a_connection_lost_in_the_middle_is_tried_again_and_nothing_stays_here() {
        crate::tls::install();
        let (at, got) = gate(&["cut", "lost", "503", "200"]).await;
        let (t, key, raw) = (tmp("send"), ed25519_dalek::SigningKey::from_bytes(&[7; 32]), one(&"x".repeat(50_000)));
        send("job_a", raw.clone(), &at, "acme", &key, &t, Duration::from_secs(20), Duration::from_millis(5)).await.unwrap();
        assert_eq!(*got.lock().unwrap(), vec![raw.clone(), raw.clone(), raw]); // whole each time, the same bytes
        assert!(!t.join("job_a").exists());
        let _ = std::fs::remove_dir_all(t);
    }
    #[tokio::test]
    async fn files_the_pavilion_cant_take_stay_on_this_machine_and_the_job_says_where() {
        use std::os::unix::fs::PermissionsExt;
        crate::tls::install();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        for (steps, why) in [(&["507", "507", "507", "507", "507", "507", "507", "507", "507"][..], "storage is full"), (&["409"][..], "storage is full"), (&[][..], "can't be reached")] {
            let (at, _g) = gate(steps).await; let t = tmp("left");
            let e = send("job_b", one("kept"), &at, "acme", &key, &t, Duration::from_millis(60), Duration::from_millis(5)).await.unwrap_err();
            assert!(e.starts_with("its files couldn't be saved") && e.contains(why) && e.contains("job_b"), "{e}");
            let f = t.join("job_b/out/report.md");
            assert_eq!(std::fs::read_to_string(&f).unwrap(), "kept");
            assert_eq!((std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, std::fs::metadata(t.join("job_b")).unwrap().permissions().mode() & 0o777), (0o600, 0o700));
            let _ = std::fs::remove_dir_all(t);
        }
    }
}
