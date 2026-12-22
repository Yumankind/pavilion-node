//! A project's files from this machine (gate/src/project-files.ts):
//!
//!   pavilion-node project push <project> <folder> [-m message] [--branch b]
//!   pavilion-node project pull <project> <folder> [--version n] [--branch b]
//!   pavilion-node project sync <project> <folder> [--branch b] [--every s] [--once]   (project_sync.rs)
//!
//! Push makes the project's tree equal to the folder, as one new version (history keeps the old ones). Files are hashed
//! here; only those the Gate doesn't have are sent (files over 50 MB in 16 MB parts, which a later push resumes).
//! Skipped: junk (.DS_Store, ._*), .git/, node_modules/, .env files, whatever .pavilionignore lists, and symlinks,
//! which are never followed, so nothing outside the folder is read. Pull writes the files of a version into a folder,
//! checking each one's hash, and leaves files that are only local alone. Every request is signed by this machine's key;
//! the Gate allows only projects that list this machine as a worker.
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const SINGLE_PUT: u64 = 50 * 1024 * 1024;
const MAX_FILES: usize = 50_000;
const MAX_BLOB: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const FILE: u32 = 0o100644;
pub(crate) const EXEC: u32 = 0o100755;
/// Skipped by default, as in the console (gate/src/files.ts DEFAULT_IGNORE).
pub const DEFAULT_IGNORE: &str = ".DS_Store\n._*\nThumbs.db\ndesktop.ini\n.git/\nnode_modules/\n__MACOSX/\n.Spotlight-V100/\n.Trashes/\n.env\n.env.*\n!.env.example\n";

/* ---------- what to skip: gitignore's common forms ---------- */

#[derive(Debug, Clone)]
pub struct Rule { pat: String, negate: bool, dir_only: bool, anchored: bool }

pub fn parse_ignore(text: &str) -> Vec<Rule> {
    let mut out = vec![];
    for line in text.lines() {
        let mut l = line.trim_end();
        if l.is_empty() || l.starts_with('#') { continue; }
        let negate = l.starts_with('!');
        if negate { l = &l[1..]; }
        let dir_only = l.ends_with('/');
        let l = l.trim_end_matches('/');
        let anchored = l.contains('/');
        let l = l.trim_start_matches('/');
        if l.is_empty() { continue; }
        out.push(Rule { pat: l.to_string(), negate, dir_only, anchored });
    }
    out
}

/// `*` and `?` stay inside one name; `**` crosses folders; `**/` is any number of folders, none included.
fn glob(p: &[u8], s: &[u8]) -> bool {
    if p.is_empty() { return s.is_empty(); }
    if p.starts_with(b"**/") {
        if glob(&p[3..], s) { return true; }
        return (0..s.len()).any(|i| s[i] == b'/' && glob(&p[3..], &s[i + 1..]));
    }
    if p.starts_with(b"**") { return (0..=s.len()).any(|i| glob(&p[2..], &s[i..])); }
    match p[0] {
        b'*' => {
            for i in 0..=s.len() {
                if glob(&p[1..], &s[i..]) { return true; }
                if i < s.len() && s[i] == b'/' { break; }
            }
            false
        }
        b'?' => !s.is_empty() && s[0] != b'/' && glob(&p[1..], &s[1..]),
        c => !s.is_empty() && s[0] == c && glob(&p[1..], &s[1..]),
    }
}

/// A name that holds secrets by convention: `.env`, or `.env.<anything>` except `.env.example`. Skipped whatever the
/// rules say — after them, so a `!.env` in a .pavilionignore (which sync may have brought from elsewhere) never sends a
/// machine's secrets up. The Gate refuses the same names on every upload (gate/src/files.ts `secretName`).
pub fn secret_name(name: &str) -> bool { let n = name.to_ascii_lowercase(); n == ".env" || (n.starts_with(".env.") && n != ".env.example") }

/// The name a file has while it is being downloaded (`fetch_to`), so a sync cut short never sends one up.
fn part_of(name: &str) -> String { format!(".{name}.pavilion-part") }
fn part_name(name: &str) -> bool { name.starts_with('.') && name.ends_with(".pavilion-part") }

/// The last rule that matches decides; a skipped folder skips everything in it. A secret name (`secret_name`) is
/// skipped before any rule is read.
pub fn ignored(path: &str, rules: &[Rule], is_dir: bool) -> bool {
    let segs: Vec<&str> = path.split('/').collect();
    // Never a git repository's own files either (they can hold a password for the remote, and the Gate refuses them),
    // nor a download this program left half-written.
    if segs.iter().any(|s| secret_name(s) || git_folder(s) || part_name(s)) { return true; }
    for i in 1..=segs.len() {
        let sub = segs[..i].join("/");
        let dir = i < segs.len() || is_dir;
        let mut hit = false;
        for r in rules {
            if r.dir_only && !dir { continue; }
            let target = if r.anchored { sub.as_str() } else { segs[i - 1] };
            if glob(r.pat.as_bytes(), target.as_bytes()) { hit = !r.negate; }
        }
        if hit { return true; }
    }
    false
}

/* ---------- the folder ---------- */

#[derive(Debug, Clone)]
pub struct Local { pub path: String, pub full: PathBuf, pub size: u64, pub sha256: String, pub mode: u32, pub mtime_ns: u64 }

/// What a scan already knows about a file (size and modification time when it was hashed), so an unchanged file
/// isn't read again: the sync's cache (project_sync.rs).
pub(crate) type Seen = std::collections::BTreeMap<String, (u64, u64, String)>;

/// A name the Gate takes: UTF-8, no control characters or backslashes, short enough.
pub(crate) fn name_ok(n: &str) -> bool { !n.is_empty() && n != "." && n != ".." && n.len() <= 255 && !n.chars().any(|c| c.is_control() || c == '\\') }

pub(crate) fn hash_file(p: &Path) -> Result<(String, u64)> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let (mut h, mut buf, mut n) = (Sha256::new(), vec![0u8; 1 << 20], 0u64);
    loop { let k = f.read(&mut buf)?; if k == 0 { break; } h.update(&buf[..k]); n += k as u64; }
    Ok((hex(&h.finalize()), n))
}
pub(crate) fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// A file's modification time in nanoseconds since 1970 (0 when the system can't say).
pub(crate) fn mtime_ns(m: &std::fs::Metadata) -> u64 {
    m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64).unwrap_or(0)
}
#[cfg(unix)]
pub(crate) fn mode_of(m: &std::fs::Metadata) -> u32 { use std::os::unix::fs::PermissionsExt; if m.permissions().mode() & 0o111 != 0 { EXEC } else { FILE } }
#[cfg(not(unix))]
pub(crate) fn mode_of(_m: &std::fs::Metadata) -> u32 { FILE }
#[cfg(unix)]
pub(crate) fn set_exec(p: &Path, exec: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(p)?.permissions();
    let had = perm.mode();
    // Only the "may be run" part changes: a file its owner closed to others (0600) stays closed.
    let want = if exec { had | ((had & 0o444) >> 2) } else { had & !0o111 };
    if want == had { return Ok(()); }
    perm.set_mode(want);
    Ok(std::fs::set_permissions(p, perm)?)
}
#[cfg(not(unix))]
pub(crate) fn set_exec(_p: &Path, _exec: bool) -> Result<()> { Ok(()) }

/// Every file to push, and what was skipped (and why). Symlinks are never followed.
pub fn scan(root: &Path) -> Result<(Vec<Local>, Vec<String>)> { scan_with(root, None).map(|(f, s, _)| (f, s)) }

/// The skip rules of a folder: the defaults, then its own .pavilionignore.
pub(crate) fn rules_of(root: &Path) -> Vec<Rule> {
    let mut text = DEFAULT_IGNORE.to_string();
    if let Ok(own) = std::fs::read_to_string(root.join(".pavilionignore")) { text.push_str(&own); }
    parse_ignore(&text)
}

/// A scan that reuses the hash of a file whose size and modification time haven't changed since `seen`, and returns
/// the rules it used.
pub(crate) fn scan_with(root: &Path, seen: Option<&Seen>) -> Result<(Vec<Local>, Vec<String>, Vec<Rule>)> {
    let root = std::fs::canonicalize(root).with_context(|| format!("{} doesn't exist", root.display()))?;
    if !root.is_dir() { bail!("{} isn't a folder", root.display()); }
    let rules = rules_of(&root);
    let (mut files, mut skipped) = (vec![], vec![]);
    let mut stack = vec![(root.clone(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        // An entry that can't be read stops the scan: left out, sync would take it for deleted (audit of 7 Dec 2026).
        let mut entries: Vec<_> = std::fs::read_dir(&dir)?.collect::<std::io::Result<_>>().with_context(|| format!("{} couldn't be read", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let Some(name) = e.file_name().to_str().map(str::to_string) else { skipped.push(format!("{rel}{} (not UTF-8)", e.file_name().to_string_lossy())); continue };
            let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if !name_ok(&name) || path.len() > 1024 { skipped.push(format!("{path} (name the Gate doesn't take)")); continue; }
            // symlink_metadata: the link itself, never what it points at.
            let md = std::fs::symlink_metadata(e.path())?;
            let ft = md.file_type();
            if ft.is_symlink() { skipped.push(format!("{path} (symlink, not followed)")); continue; }
            if ft.is_dir() {
                if ignored(&path, &rules, true) { skipped.push(format!("{path}/")); continue; }
                stack.push((e.path(), path));
            } else if ft.is_file() {
                if ignored(&path, &rules, false) { skipped.push(path); continue; }
                if md.len() > MAX_BLOB { skipped.push(format!("{path} (over 2 GB)")); continue; }
                let mt = mtime_ns(&md);
                let known = seen.and_then(|s| s.get(&path)).filter(|(sz, t, _)| *sz == md.len() && *t == mt && mt != 0).map(|(_, _, h)| h.clone());
                let (sha256, size) = match known { Some(h) => (h, md.len()), None => hash_file(&e.path())? };
                files.push(Local { path, full: e.path(), size, sha256, mode: mode_of(&md), mtime_ns: mt });
                if files.len() > MAX_FILES { bail!("more than {MAX_FILES} files; add a .pavilionignore or push a smaller folder"); }
            } else { skipped.push(format!("{path} (not a regular file)")); }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((files, skipped, rules))
}

/* ---------- talking to the Gate, signed ---------- */

pub struct Client { pub http: reqwest::Client, pub gate: String, pub host: String, pub pavilion: String, pub key: ed25519_dalek::SigningKey }

/// Percent-encodes a query value the way the Gate will see it (everything but unreserved characters).
pub fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

impl Client {
    pub fn from_state() -> Result<Client> {
        let s = crate::state::load()?;
        let key = crate::state::key()?;
        let u = reqwest::Url::parse(&s.gate)?;
        let host = u.host_str().unwrap_or_default().to_string() + &u.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(Client { http: crate::tls::client(), gate: s.gate.trim_end_matches('/').to_string(), host, pavilion: s.pavilion, key })
    }
    pub(crate) fn files(&self, project: &str, rest: &str) -> String { format!("/p/{}/node/projects/{project}/files/{rest}", self.pavilion) }
    pub(crate) async fn send(&self, method: reqwest::Method, path: &str, body: Vec<u8>, ctype: &str) -> Result<reqwest::Response> {
        let mut rb = self.http.request(method.clone(), format!("{}{path}", self.gate));
        if !body.is_empty() { rb = rb.header("content-type", ctype); }
        for (k, v) in crate::signing::signed_headers(&self.key, &self.host, method.as_str(), path, &body) { rb = rb.header(k, v); }
        Ok(rb.body(body).send().await?)
    }
    /// A JSON call that answers its HTTP status too, for callers that act on a 409 (the sync's commit).
    pub(crate) async fn json_status(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let bytes = body.map(|b| serde_json::to_vec(b)).transpose()?.unwrap_or_default();
        within(JSON_LIMIT, async {
            let r = self.send(method, path, bytes, "application/json").await?;
            let status = r.status().as_u16();
            Ok((status, answer(r).await?))
        }).await
    }
    pub(crate) async fn json(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let bytes = body.map(|b| serde_json::to_vec(b)).transpose()?.unwrap_or_default();
        within(JSON_LIMIT, async {
            let r = self.send(method, path, bytes, "application/json").await?;
            let status = r.status();
            let v = answer(r).await?;
            if !status.is_success() || v.get("error").is_some() { bail!("{}", v["error"].as_str().unwrap_or(status.as_str())); }
            Ok(v)
        }).await
    }
}

/// The longest one question to the Gate may take, answer included (joining a 2 GB upload's parts is the slowest).
const JSON_LIMIT: Duration = Duration::from_secs(300);
/// The longest wait for the next piece of a file being downloaded.
const PIECE_LIMIT: Duration = Duration::from_secs(60);
/// The largest list of files read (50,000 files with 1 KB paths fit).
const ANSWER_MAX: usize = 96 * 1024 * 1024;
/// The largest part of a big file the Gate may ask for: each is held in memory.
const PART_MAX: u64 = 128 * 1024 * 1024;

/// A connection that died (the computer slept, the network changed) says nothing for ever: every wait has an end.
async fn within<T>(limit: Duration, f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, f).await.unwrap_or_else(|_| Err(anyhow!("the Gate didn't answer in {} s", limit.as_secs())))
}
/// How long sending `size` bytes may take: at least 32 KB a second, and two minutes on top.
fn send_limit(size: u64) -> Duration { Duration::from_secs(120 + size / (32 * 1024)) }

/// The JSON of an answer. One that says it worked but can't be read (cut off halfway, a page from a proxy) is an error,
/// never an empty answer: an empty list of files would make a sync delete the whole folder (audit of 21 Dec 2026).
async fn answer(mut r: reqwest::Response) -> Result<Value> {
    let ok = r.status().is_success();
    let mut b: Vec<u8> = vec![];
    loop {
        match r.chunk().await {
            Ok(Some(c)) if b.len() + c.len() > ANSWER_MAX => bail!("the Gate's answer is too big"),
            Ok(Some(c)) => b.extend_from_slice(&c),
            Ok(None) => break,
            Err(e) if ok => return Err(anyhow!("the Gate's answer was cut off ({e})")),
            Err(_) => break,
        }
    }
    match serde_json::from_slice::<Value>(&b) {
        Ok(v) if v.is_object() || !ok => Ok(v),
        _ if ok => bail!("the Gate's answer couldn't be read"),
        _ => Ok(json!({})),
    }
}

/// Every file of a version, as the Gate's `tree` answer lists them. Anything missing from it is an error: a file that
/// isn't listed is a file someone deleted.
pub(crate) fn listed(v: &Value) -> Result<Vec<(String, String, u32)>> {
    let files = v["files"].as_array().ok_or_else(|| anyhow!("the Gate's list of files couldn't be read"))?;
    files.iter().map(|f| match (f["path"].as_str(), f["sha256"].as_str()) {
        (Some(p), Some(s)) => Ok((p.to_string(), s.to_string(), f["mode"].as_u64().unwrap_or(FILE as u64) as u32)),
        _ => bail!("the Gate's list of files couldn't be read"),
    }).collect()
}

pub struct PushReport { pub files: usize, pub uploaded: usize, pub bytes: u64, pub version: Option<u64>, pub unchanged: bool, pub skipped: Vec<String> }

/// Upload one file: whole when it's 50 MB or less, else in parts (resuming parts already sent).
pub(crate) async fn upload(c: &Client, project: &str, f: &Local) -> Result<()> {
    if f.size <= SINGLE_PUT {
        let bytes = std::fs::read(&f.full)?;
        if hex(&Sha256::digest(&bytes)) != f.sha256 { bail!("{} changed while pushing; push again", f.path); }
        return within(send_limit(f.size), async {
            let r = c.send(reqwest::Method::PUT, &c.files(project, &format!("blobs/{}", f.sha256)), bytes, "application/octet-stream").await?;
            if !r.status().is_success() { let v = answer(r).await?; bail!("{}: {}", f.path, v["error"].as_str().unwrap_or("upload refused")); }
            Ok(())
        }).await;
    }
    use std::io::{Read, Seek, SeekFrom};
    let u = c.json(reqwest::Method::POST, &c.files(project, "uploads"), Some(&json!({ "sha256": f.sha256, "size": f.size }))).await?;
    if u["exists"].as_bool() == Some(true) { return Ok(()); }
    let id = u["id"].as_str().ok_or_else(|| anyhow!("no upload id"))?.to_string();
    let part = u["part_size"].as_u64().filter(|p| (1..=PART_MAX).contains(p)).ok_or_else(|| anyhow!("the Gate gave no usable part size"))?;
    let done: Vec<u64> = u["parts"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64()).collect()).unwrap_or_default();
    let count = f.size.div_ceil(part);
    let mut file = std::fs::File::open(&f.full)?;
    for n in 1..=count {
        if done.contains(&n) { continue; }
        let len = if n < count { part } else { f.size - part * (count - 1) };
        let mut buf = vec![0u8; len as usize];
        file.seek(SeekFrom::Start(part * (n - 1)))?;
        file.read_exact(&mut buf)?;
        within(send_limit(len), async {
            let r = c.send(reqwest::Method::PUT, &c.files(project, &format!("uploads/{id}/parts/{n}")), buf, "application/octet-stream").await?;
            if !r.status().is_success() { let v = answer(r).await?; bail!("{} part {n}: {}", f.path, v["error"].as_str().unwrap_or("refused")); }
            Ok(())
        }).await?;
        eprint!("\r  {} part {n}/{count}", f.path);
    }
    eprintln!();
    c.json(reqwest::Method::POST, &c.files(project, &format!("uploads/{id}/complete")), None).await?;
    Ok(())
}

pub async fn push(c: &Client, project: &str, root: &Path, message: &str, branch: Option<&str>) -> Result<PushReport> {
    push_from(c, project, root, message, branch, cfg!(unix)).await
}
/// `marks`: whether this system's files say if they may be run. Windows' don't: a file the project has already keeps
/// its mark, or a push from Windows would take it off every script (audit of 21 Dec 2026).
async fn push_from(c: &Client, project: &str, root: &Path, message: &str, branch: Option<&str>, marks: bool) -> Result<PushReport> {
    let (mut files, skipped) = scan(root)?;
    if !marks {
        let q = branch.map(|b| format!("?branch={}", enc(b))).unwrap_or_default();
        // A branch that isn't there yet has no marks to keep.
        let had = match c.json_status(reqwest::Method::GET, &c.files(project, &format!("tree{q}")), None).await? {
            (404, _) => vec![],
            (s, v) if (200..300).contains(&s) => listed(&v)?,
            (s, v) => bail!("{}", v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("HTTP {s}"))),
        };
        let had: std::collections::HashMap<String, u32> = had.into_iter().map(|(p, _, m)| (p, m)).collect();
        for f in &mut files { if let Some(m) = had.get(&f.path) { f.mode = *m; } }
    }
    let mut uniq: Vec<&Local> = vec![];
    for f in &files { if !uniq.iter().any(|u| u.sha256 == f.sha256) { uniq.push(f); } }
    let mut missing: Vec<String> = vec![];
    for chunk in uniq.chunks(2000) {
        let v = c.json(reqwest::Method::POST, &c.files(project, "missing"), Some(&json!({ "hashes": chunk.iter().map(|f| &f.sha256).collect::<Vec<_>>() }))).await?;
        missing.extend(v["missing"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)));
    }
    let (mut uploaded, mut bytes) = (0, 0);
    for f in uniq.iter().filter(|f| missing.contains(&f.sha256)) {
        upload(c, project, f).await?;
        uploaded += 1; bytes += f.size;
    }
    let mut body = json!({ "message": message, "replace": true, "changes": files.iter().map(|f| json!({ "path": f.path, "sha256": f.sha256, "mode": f.mode })).collect::<Vec<_>>() });
    if let Some(b) = branch { body["branch"] = json!(b); }
    let v = c.json(reqwest::Method::POST, &c.files(project, "commit"), Some(&body)).await?;
    Ok(PushReport { files: files.len(), uploaded, bytes, version: v["version"].as_u64(), unchanged: v["unchanged"].as_bool() == Some(true), skipped })
}

/// Whether a folder or file of this name is `.git` to some file system: any case, with the characters HFS+ ignores, with
/// the dots and spaces Windows drops at the end, or by its short name there.
pub(crate) fn git_folder(name: &str) -> bool {
    let n = disk_name(name);
    n == ".git" || n == "git~1"
}
/// The plainest name some file system would give this file: in small letters, without the characters HFS+ ignores, and
/// without what Windows drops (dots and spaces at the end, a stream after `:`).
fn disk_name(name: &str) -> String {
    let n: String = name.chars().filter(|c| !matches!(*c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}')).collect();
    n.split(':').next().unwrap_or("").trim_end_matches([' ', '.']).to_ascii_lowercase()
}

/// The folders of a tree that git would take for a repository without any `.git` in the way: a HEAD beside `objects/`,
/// or beside a `commondir` that names another folder. Such a folder's own config can name programs, so a git prompt or
/// `git status` in it would run them on this computer, outside every sandbox (audits of 7 and 21 Dec 2026).
pub(crate) struct GitLayout(std::collections::BTreeSet<String>);
impl GitLayout {
    pub(crate) fn of<'a>(paths: impl Iterator<Item = &'a str>) -> GitLayout {
        let (mut heads, mut rest) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
        for p in paths {
            let segs: Vec<String> = p.split('/').map(disk_name).collect();
            for (i, s) in segs.iter().enumerate() {
                let last = i + 1 == segs.len();
                if last && s == "head" { heads.insert(segs[..i].join("/")); }
                if (last && s == "commondir") || (!last && s == "objects") { rest.insert(segs[..i].join("/")); }
            }
        }
        GitLayout(heads.intersection(&rest).cloned().collect())
    }
    /// The HEAD of one of these folders: without it git sees plain files.
    pub(crate) fn head(&self, p: &str) -> bool { self.part(p, &["head"]) }
    /// Any file of these folders that git reads as its own.
    pub(crate) fn own(&self, p: &str) -> bool { self.part(p, &["head", "commondir", "config", "config.worktree", "hooks", "objects", "refs", "info", "worktrees", "modules"]) }
    fn part(&self, p: &str, names: &[&str]) -> bool {
        if self.0.is_empty() { return false; }
        let segs: Vec<String> = p.split('/').map(disk_name).collect();
        segs.iter().enumerate().any(|(i, s)| names.contains(&s.as_str()) && self.0.contains(&segs[..i].join("/")))
    }
}

/// A path from the Gate as a place under `root`: relative, plain names only, never through a symlink.
pub(crate) fn local_path(root: &Path, rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) || rel.split('/').any(|s| !name_ok(s)) { bail!("refusing the path {rel:?}"); }
    // Never into a .git folder: a hook pulled there runs on this computer at the next commit, outside every sandbox
    // (security audit 23 Nov 2026 #6). The Gate refuses such paths too; this holds even if it didn't.
    if rel.split('/').any(git_folder) { bail!("refusing {rel:?}: a project's files never go into a .git folder"); }
    let mut at = root.to_path_buf();
    for c in p.components() {
        at.push(c);
        if let Ok(md) = std::fs::symlink_metadata(&at) { if md.file_type().is_symlink() { bail!("{} is a symlink; not writing through it", at.display()); } }
    }
    Ok(at)
}

pub struct PullReport { pub version: Option<u64>, pub written: usize, pub same: usize,
    /// Files left out because, together, git would take their folder for a repository.
    pub refused: Vec<String> }

pub async fn pull(c: &Client, project: &str, root: &Path, version: Option<u64>, branch: Option<&str>) -> Result<PullReport> {
    let q = match (version, branch) { (Some(v), _) => format!("?version={v}"), (None, Some(b)) => format!("?branch={}", enc(b)), _ => String::new() };
    let t = c.json(reqwest::Method::GET, &c.files(project, &format!("tree{q}")), None).await?;
    std::fs::create_dir_all(root)?;
    let root = std::fs::canonicalize(root)?;
    let ver = t["version"].as_u64();
    let (mut written, mut same, mut refused) = (0, 0, vec![]);
    let files = listed(&t)?;
    let git = GitLayout::of(files.iter().map(|(p, ..)| p.as_str()));
    for (rel, sha, mode) in &files {
        let (rel, sha, mode) = (rel.as_str(), sha.as_str(), *mode);
        let dest = local_path(&root, rel)?;
        if git.own(rel) { refused.push(rel.to_string()); continue; }
        if dest.is_file() && hash_file(&dest).map(|(h, _)| h == sha).unwrap_or(false) { set_exec(&dest, mode == EXEC)?; same += 1; continue; }
        fetch_to(c, project, rel, ver, &dest, sha, mode, &|| local_path(&root, rel).map(|_| ())).await?;
        written += 1;
    }
    Ok(PullReport { version: ver, written, same, refused })
}

/// A download in progress. Removed when it is dropped, however the download ended.
struct Part(PathBuf);
impl Drop for Part { fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); } }

/// One file of a version into `dest` (a place local_path gave): written beside, hashed as it comes, moved into place
/// only when the hash matches and `clear` still says yes (the download may have taken minutes). Never left half-written.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_to(c: &Client, project: &str, rel: &str, version: Option<u64>, dest: &Path, sha: &str, mode: u32, clear: &(dyn Fn() -> Result<()> + Sync)) -> Result<()> {
    if let Some(parent) = dest.parent() { std::fs::create_dir_all(parent)?; }
    let vq = version.map(|v| format!("&version={v}")).unwrap_or_default();
    let mut r = within(PIECE_LIMIT, c.send(reqwest::Method::GET, &c.files(project, &format!("raw?path={}{vq}", enc(rel))), vec![], "")).await?;
    if !r.status().is_success() { bail!("{rel}: {}", r.status()); }
    use std::io::Write;
    let tmp = Part(dest.with_file_name(part_of(&dest.file_name().ok_or_else(|| anyhow!("{rel} has no name"))?.to_string_lossy())));
    // One left by a program that died goes first; then a new file, never one that is there: a link under this name
    // would send the bytes to the place it points at.
    let _ = std::fs::remove_file(&tmp.0);
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp.0)?;
    let (mut h, mut n) = (Sha256::new(), 0u64);
    while let Some(chunk) = within(PIECE_LIMIT, async { Ok(r.chunk().await?) }).await? {
        n += chunk.len() as u64;
        if n > MAX_BLOB { bail!("{rel} is over 2 GB; not written"); }
        h.update(&chunk); out.write_all(&chunk)?;
    }
    out.sync_all()?;
    drop(out);
    if hex(&h.finalize()) != sha { bail!("{rel} didn't match its hash; not written"); }
    clear()?;
    // A file replaced keeps who may read it.
    #[cfg(unix)]
    if let Ok(had) = std::fs::symlink_metadata(dest) { if had.is_file() { std::fs::set_permissions(&tmp.0, had.permissions())?; } }
    set_exec(&tmp.0, mode == EXEC)?;
    std::fs::rename(&tmp.0, dest)?;
    Ok(())
}

pub async fn cli(args: &[String]) -> Result<()> {
    let usage = "usage: pavilion-node project push <project> <folder> [-m message] [--branch b]\n       pavilion-node project pull <project> <folder> [--version n] [--branch b]\n       pavilion-node project sync <project> <folder> [--branch b] [--every seconds] [--once]";
    let (Some(cmd), Some(project), Some(folder)) = (args.first(), args.get(1), args.get(2)) else { bail!("{usage}") };
    let flag = |f: &str| args.iter().position(|a| a == f).and_then(|i| args.get(i + 1)).cloned();
    if !project.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') || project.is_empty() { bail!("{project} isn't a project id"); }
    let c = Client::from_state()?;
    match cmd.as_str() {
        "push" => {
            let root = PathBuf::from(folder);
            let name = std::fs::canonicalize(&root).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or_else(|| folder.clone());
            let msg = flag("-m").unwrap_or_else(|| format!("Pushed {name} from this machine"));
            let r = push(&c, project, &root, &msg, flag("--branch").as_deref()).await?;
            if !r.skipped.is_empty() { eprintln!("skipped {}: {}", r.skipped.len(), r.skipped.iter().take(12).cloned().collect::<Vec<_>>().join(", ") + if r.skipped.len() > 12 { ", …" } else { "" }); }
            if r.unchanged { println!("{} files, {} uploaded: nothing changed in {project}", r.files, r.uploaded); }
            else { println!("{} files, {} uploaded ({} MB): {project} is now version {}", r.files, r.uploaded, r.bytes / 1_048_576, r.version.map(|v| v.to_string()).unwrap_or_default()); }
        }
        "pull" => {
            let v = flag("--version").map(|v| v.parse::<u64>()).transpose().map_err(|_| anyhow!("--version is a number"))?;
            let r = pull(&c, project, Path::new(folder), v, flag("--branch").as_deref()).await?;
            if !r.refused.is_empty() { eprintln!("not written, because git would take their folder for a repository and could run programs from it: {}", r.refused.iter().take(12).cloned().collect::<Vec<_>>().join(", ") + if r.refused.len() > 12 { ", …" } else { "" }); }
            match r.version { Some(v) => println!("version {v} of {project}: {} written, {} already the same", r.written, r.same), None => println!("{project} has no files yet") }
        }
        "sync" => {
            let every = flag("--every").map(|v| v.parse::<u64>()).transpose().map_err(|_| anyhow!("--every is a number of seconds"))?.unwrap_or(3).clamp(1, 3600);
            let st = crate::state::load()?;
            let opts = crate::project_sync::Opts { project: project.clone(), branch: flag("--branch"), every: std::time::Duration::from_secs(every),
                once: args.iter().any(|a| a == "--once"), copy_tag: crate::project_sync::tag_of(&st.name, &st.machine), who: st.name.clone() };
            crate::project_sync::run(&c, Path::new(folder), &opts).await?;
        }
        _ => bail!("{usage}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, Request, Response};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn pull_never_writes_into_a_git_folder() {
        let root = std::env::temp_dir().join(format!("pav-pull-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&root).unwrap();
        for bad in [".git/hooks/pre-commit", "app/.git/config", ".GIT/HEAD", "../x", "/etc/passwd", ""] { assert!(local_path(&root, bad).is_err(), "{bad}"); }
        for ok in [".github/workflows/ci.yml", "docs/.gitignore", "a.git/x"] { assert!(local_path(&root, ok).is_ok(), "{ok}"); }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ignore_rules() {
        let r = parse_ignore(&format!("{DEFAULT_IGNORE}*.log\n/build/\ndocs/**/draft-*.md\n!keep.log\n"));
        for p in [".DS_Store", "a/.DS_Store", "a/._x.png", ".git/config", "app/node_modules/x/index.js", ".env", "api/.env.local", "x/y.log", "build/out.js", "docs/a/b/draft-1.md", "docs/draft-2.md"] {
            assert!(ignored(p, &r, false), "{p}");
        }
        for p in ["src/main.rs", "node_modules.txt", ".env.example", "keep.log", "src/build/out.js", "build", "docs/a/final.md"] { assert!(!ignored(p, &r, false), "{p}"); }
        assert!(ignored("build", &r, true));
        // A user rule can't bring a secret back: `!.env` after the defaults still leaves .env out, in any folder.
        let r = parse_ignore(&format!("{DEFAULT_IGNORE}!.env\n!.env.local\n!config/.env\n"));
        for p in [".env", ".env.local", "config/.env", "app/.env.production", ".env/inner.txt", ".ENV", "x/.Env.Local"] { assert!(ignored(p, &r, false), "{p}"); }
        assert!(!ignored(".env.example", &r, false));
        assert!(!ignored("env.txt", &r, false) && !ignored(".envrc", &r, false));
    }
    #[test]
    fn paths_from_the_gate_stay_inside() {
        let d = std::env::temp_dir().join(format!("pv-proj-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(local_path(&d, "a/b.txt").is_ok());
        for bad in ["../x", "/etc/passwd", "a/../../x", "", "a//b", "a\\b"] { assert!(local_path(&d, bad).is_err(), "{bad}"); }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/tmp", d.join("link")).unwrap();
            assert!(local_path(&d, "link/x.txt").is_err());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn scan_skips_junk_and_never_follows_symlinks() {
        let d = std::env::temp_dir().join(format!("pv-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (root, outside) = (d.join("root"), d.join("outside"));
        for p in [root.join("src"), root.join("node_modules/dep"), root.join(".git"), outside.clone()] { std::fs::create_dir_all(p).unwrap(); }
        for (p, t) in [("src/a.rs", "fn a() {}"), ("node_modules/dep/x.js", "x"), (".git/HEAD", "ref"), (".DS_Store", "junk"), ("notes.log", "log"), (".pavilionignore", "*.log\n")] { std::fs::write(root.join(p), t).unwrap(); }
        std::fs::write(outside.join("secret.txt"), "secret").unwrap();
        #[cfg(unix)]
        { std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap(); std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("s.txt")).unwrap(); }
        let (files, skipped) = scan(&root).unwrap();
        assert_eq!(files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), vec![".pavilionignore", "src/a.rs"]);
        assert!(skipped.iter().any(|s| s.starts_with("escape") && s.contains("symlink")), "{skipped:?}");
        assert!(skipped.iter().any(|s| s == "node_modules/") && skipped.iter().any(|s| s == "notes.log"), "{skipped:?}");
        assert_eq!(files[1].sha256, hex(&Sha256::digest(b"fn a() {}")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A stand-in Gate: blobs by hash, one tree per commit; records which blobs were sent.
    #[derive(Default)]
    struct Fake { blobs: HashMap<String, Vec<u8>>, tree: Vec<Value>, puts: usize, version: u64 }
    async fn serve(state: Arc<Mutex<Fake>>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { break };
                let st = state.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let st = st.clone();
                        async move {
                            assert!(req.headers().contains_key("x-pavilion-signature"));
                            let (method, uri) = (req.method().clone(), req.uri().clone());
                            let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                            let path = uri.path().to_string();
                            let mut g = st.lock().unwrap();
                            let reply = if path.ends_with("/missing") {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                json!({ "missing": v["hashes"].as_array().unwrap().iter().filter(|h| !g.blobs.contains_key(h.as_str().unwrap())).collect::<Vec<_>>() }).to_string()
                            } else if let Some(sha) = path.split("/blobs/").nth(1) {
                                assert_eq!(hex(&Sha256::digest(&body)), sha);
                                g.blobs.insert(sha.to_string(), body); g.puts += 1; json!({ "ok": true }).to_string()
                            } else if path.ends_with("/commit") {
                                let v: Value = serde_json::from_slice(&body).unwrap();
                                let files = v["changes"].as_array().unwrap().clone();
                                if files == g.tree { json!({ "version": g.version, "unchanged": true }).to_string() } else { g.tree = files; g.version += 1; json!({ "version": g.version }).to_string() }
                            } else if path.ends_with("/tree") {
                                json!({ "version": g.version, "files": g.tree }).to_string()
                            } else if path.ends_with("/raw") {
                                let q = uri.query().unwrap_or("");
                                let want = q.split('&').find_map(|kv| kv.strip_prefix("path=")).unwrap().replace("%2F", "/");
                                let sha = g.tree.iter().find(|f| f["path"] == want.as_str()).unwrap()["sha256"].as_str().unwrap().to_string();
                                return Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(g.blobs[&sha].clone()))));
                            } else { panic!("{method} {path}") };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(reply))))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(s), svc).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn push_sends_only_new_files_and_pull_gets_them_back() {
        let st = Arc::new(Mutex::new(Fake::default()));
        let gate = serve(st.clone()).await;
        let c = Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate, pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]) };
        let d = std::env::temp_dir().join(format!("pv-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (src, dst) = (d.join("src"), d.join("dst"));
        std::fs::create_dir_all(src.join("a")).unwrap();
        std::fs::write(src.join("a/one.txt"), "same").unwrap();
        std::fs::write(src.join("two.txt"), "same").unwrap();
        std::fs::write(src.join("three.bin"), [0u8, 1, 2]).unwrap();
        let r = push(&c, "site", &src, "first", None).await.unwrap();
        assert_eq!((r.files, r.uploaded, r.version), (3, 2, Some(1)));
        let r = push(&c, "site", &src, "again", None).await.unwrap();
        assert!(r.unchanged && r.uploaded == 0);
        std::fs::write(src.join("two.txt"), "changed").unwrap();
        let r = push(&c, "site", &src, "edit", None).await.unwrap();
        assert_eq!((r.uploaded, r.version), (1, Some(2)));
        assert_eq!(st.lock().unwrap().puts, 3);
        let p = pull(&c, "site", &dst, None, None).await.unwrap();
        assert_eq!((p.written, p.same), (3, 0));
        for f in ["a/one.txt", "two.txt", "three.bin"] { assert_eq!(std::fs::read(src.join(f)).unwrap(), std::fs::read(dst.join(f)).unwrap()); }
        let p = pull(&c, "site", &dst, None, None).await.unwrap();
        assert_eq!((p.written, p.same), (0, 3));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Answers every request with these bytes, then closes.
    async fn answers(bytes: &'static [u8]) -> Client {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { while let Ok((mut s, _)) = l.accept().await { let _ = s.read(&mut [0u8; 8192]).await; let _ = s.write_all(bytes).await; } });
        Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate, pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]) }
    }
    #[tokio::test]
    async fn an_answer_that_cant_be_read_is_an_error() {
        // Cut off halfway, a proxy's page, nothing at all, a list that isn't one: never "no files".
        for bad in [&b"HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n{\"version\":1,\"files\":["[..], b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n<html>", b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"] {
            let c = answers(bad).await;
            assert!(c.json(reqwest::Method::GET, "/x", None).await.is_err());
            assert!(c.json_status(reqwest::Method::GET, "/x", None).await.is_err());
        }
        assert!(listed(&json!({ "version": 1 })).is_err() && listed(&json!({ "files": [{ "path": "a" }] })).is_err());
        // A refusal without words is still a refusal, with its number.
        let c = answers(b"HTTP/1.1 409 Conflict\r\ncontent-length: 0\r\n\r\n").await;
        assert_eq!(c.json_status(reqwest::Method::GET, "/x", None).await.unwrap().0, 409);
        assert!(c.json(reqwest::Method::GET, "/x", None).await.unwrap_err().to_string().contains("409"));
    }
    #[tokio::test]
    async fn a_part_size_of_nothing_is_refused_not_a_crash() {
        let d = std::env::temp_dir().join(format!("pv-part-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::File::create(d.join("big")).unwrap().set_len(SINGLE_PUT + 1).unwrap();
        let f = Local { path: "big".into(), full: d.join("big"), size: SINGLE_PUT + 1, sha256: "x".into(), mode: FILE, mtime_ns: 1 };
        let c = answers(b"HTTP/1.1 200 OK\r\ncontent-length: 35\r\n\r\n{\"id\":\"u\",\"part_size\":0,\"parts\":[]}").await;
        assert!(upload(&c, "site", &f).await.unwrap_err().to_string().contains("part size"));
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[tokio::test]
    async fn a_dead_gate_ends_a_question() {
        let e = within(Duration::from_millis(50), std::future::pending::<Result<()>>()).await.unwrap_err();
        assert!(e.to_string().contains("didn't answer"));
        assert!(send_limit(0) >= Duration::from_secs(60) && send_limit(SINGLE_PUT) > Duration::from_secs(1500));
    }
    #[tokio::test]
    async fn a_push_from_windows_keeps_the_projects_may_be_run_marks() {
        let st = Arc::new(Mutex::new(Fake::default()));
        let gate = serve(st.clone()).await;
        let c = Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate, pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]) };
        let d = std::env::temp_dir().join(format!("pv-marks-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        for f in ["run.sh", "new.txt"] { std::fs::write(d.join(f), f).unwrap(); }
        st.lock().unwrap().tree = vec![json!({ "path": "run.sh", "sha256": "old", "mode": EXEC })];
        push_from(&c, "site", &d, "m", None, false).await.unwrap();
        let g = st.lock().unwrap();
        let mode = |p: &str| g.tree.iter().find(|f| f["path"] == p).unwrap()["mode"].as_u64().unwrap() as u32;
        assert_eq!((mode("run.sh"), mode("new.txt")), (EXEC, FILE));
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[tokio::test]
    async fn files_pulled_never_make_a_git_repository() {
        let st = Arc::new(Mutex::new(Fake::default()));
        let gate = serve(st.clone()).await;
        let c = Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate, pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]) };
        {
            let mut g = st.lock().unwrap();
            let sha = hex(&Sha256::digest(b"x"));
            g.blobs.insert(sha.clone(), b"x".to_vec());
            g.tree = ["HEAD", "config", "objects/aa/x", "refs/heads/x", "hooks/post-checkout", "sub/HEAD", "sub/commondir", "ok/HEAD", "ok/config", "a.txt"].iter().map(|p| json!({ "path": p, "sha256": sha, "mode": FILE })).collect();
        }
        let d = std::env::temp_dir().join(format!("pv-git-{}", rand::random::<u32>()));
        let p = pull(&c, "site", &d, None, None).await.unwrap();
        assert_eq!((p.written, p.refused.len()), (3, 7), "{:?}", p.refused);
        assert!(!d.join("HEAD").exists() && !d.join("config").exists() && !d.join("sub").exists() && d.join("ok/HEAD").exists() && d.join("a.txt").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_never_goes_through_a_link_and_keeps_who_may_read_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let st = Arc::new(Mutex::new(Fake::default()));
        let gate = serve(st.clone()).await;
        let c = Client { http: crate::tls::client(), host: gate.trim_start_matches("http://").to_string(), gate, pavilion: "pv".into(), key: ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]) };
        let d = std::env::temp_dir().join(format!("pv-link-{}", rand::random::<u32>()));
        let root = d.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(d.join("mine"), "mine").unwrap();
        std::fs::write(root.join("a.txt"), "old").unwrap();
        std::fs::set_permissions(root.join("a.txt"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(d.join("mine"), root.join(part_of("a.txt"))).unwrap();
        let sha = hex(&Sha256::digest(b"new"));
        { let mut g = st.lock().unwrap(); g.blobs.insert(sha.clone(), b"new".to_vec()); g.tree = vec![json!({ "path": "a.txt", "sha256": sha, "mode": EXEC })]; }
        // Whoever saved the file meanwhile wins, and nothing is left beside it.
        let r = fetch_to(&c, "site", "a.txt", None, &root.join("a.txt"), &sha, EXEC, &|| bail!("changed")).await;
        assert!(r.is_err() && !root.join(part_of("a.txt")).exists());
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"old");
        std::os::unix::fs::symlink(d.join("mine"), root.join(part_of("a.txt"))).unwrap();
        pull(&c, "site", &root, None, None).await.unwrap();
        assert_eq!((std::fs::read(root.join("a.txt")).unwrap(), std::fs::read(d.join("mine")).unwrap()), (b"new".to_vec(), b"mine".to_vec()));
        assert_eq!(std::fs::metadata(root.join("a.txt")).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn git_folders_and_unfinished_downloads_never_go_up() {
        let r = parse_ignore(&format!("{DEFAULT_IGNORE}!.git\n!.git/\n!*\n"));
        for p in [".git/config", "app/.GIT/config", ".a.txt.pavilion-part", "x/.b.pavilion-part"] { assert!(ignored(p, &r, false), "{p}"); }
        assert!(!ignored(".gitignore", &r, false) && !ignored("a.pavilion-part", &r, false));
    }
}
