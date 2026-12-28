//! What the node keeps: its key, which pavilion it belongs to, the keys it pinned, and the last event seq.
//! The key: on macOS (release builds) in the login keychain (keychain.rs, security audit 3 Dec 2026 M4). A node that
//! still has the old `node.key` file gets a new key in its place once it has reached the pavilion (rekey.rs), so copies
//! of the file stop working; on Linux and Windows still `node.key`, a file readable only by this user (the TPM later).
//! On Windows the folder is %LOCALAPPDATA%\pavilion-node, and "only this user" is an ACL (icacls, platform/windows.rs).
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct State {
    /// e.g. https://pavilion-gate.powerhouse.workers.dev
    pub gate: String,
    pub pavilion: String,
    pub machine: String,
    pub name: String,
    /// The pavilion's job-signing key, pinned when joining.
    pub pavilion_key: String,
    /// The owner who confirmed this machine, pinned (end-to-end commands later).
    pub owner_key_id: String,
    pub owner_alg: String,
    pub owner_public_key: String,
    pub last_seq: u64,
}

/// The owner's stop switch (`pavilion-node pause`): while this file exists the node takes no work at all, of any
/// pavilion. It is the owner's at the machine; nothing the pavilion sends can remove it (security audit 23 Nov 2026 #4).
pub fn pause_file() -> PathBuf { root().join("paused") }
/// The pause of this one pavilion (`pavilion-node pause --pavilion <name>`): the others go on.
pub fn pause_here_file() -> PathBuf { dir().join("paused-pavilion") }
/// Whether this process's pavilion takes no work: the whole computer is paused, or this pavilion is, or it is being left.
pub fn paused() -> bool { pause_file().exists() || pause_here_file().exists() || dir().join("leaving").exists() }

/// A machine its pavilion removed (link.rs, security audit 3 Dec 2026 L3): while this file is here `run` stops at once
/// with its words, and `join` may replace the key. Written only by this node.
pub fn removed_file() -> PathBuf { dir().join("removed") }
pub fn removed() -> Option<String> { removed_in(&dir()) }
pub fn removed_in(d: &std::path::Path) -> Option<String> { std::fs::read_to_string(d.join("removed")).ok().map(|t| t.trim().to_string()) }

/// The folder a test node was given (`PAVILION_NODE_HOME`); None in a release, which has the one `dir` says. Everything
/// that treats such a node differently asks here: half of it used to read the variable in a release too, where the node
/// then ran on the computer's own folder but took itself for a test one (audit of 21 Dec 2026).
pub fn own_home() -> Option<String> { if cfg!(debug_assertions) || cfg!(test) { std::env::var("PAVILION_NODE_HOME").ok().filter(|h| !h.is_empty()) } else { None } }

/// The pavilion this process works for when it isn't the first one: its folder's name under `<root>/pavilions/`
/// (pavilions.rs, docs/MACHINES.md "One machine, several pavilions"). Set once, before anything is read, from this
/// program's own `--pavilion`; never from the environment, and never a path.
static CHOSEN: std::sync::RwLock<Option<&'static str>> = std::sync::RwLock::new(None);
/// Works for the pavilion in `<root>/pavilions/<id>` from here on. One per process; only a window that adds pavilions
/// goes back to the first one when it is done (`unchoose`).
pub fn choose(id: &str) -> Result<()> {
    if !folder_ok(id) { return Err(anyhow!("that isn't a pavilion on this computer")); }
    let mut c = CHOSEN.write().unwrap_or_else(|p| p.into_inner());
    if c.is_some_and(|c| c != id) { return Err(anyhow!("this command works for one pavilion at a time")); }
    *c = Some(Box::leak(id.to_string().into_boxed_str()));
    Ok(())
}
/// After a join (pavilions.rs `Joining`): never in a process that runs a pavilion's work.
pub fn unchoose() {
    *CHOSEN.write().unwrap_or_else(|p| p.into_inner()) = None;
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = None;
}
/// A folder name this node gives: `pv-` and 12 hex digits (pavilions.rs `folder_of`). Nothing else is ever joined to a path.
pub fn folder_ok(id: &str) -> bool { id.len() == 15 && id.starts_with("pv-") && id[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
/// The folder of the pavilion this process works for; None for the first one, whose folder is `root` itself.
pub fn chosen() -> Option<&'static str> { *CHOSEN.read().unwrap_or_else(|p| p.into_inner()) }
/// Whether this process works for the first pavilion: the one that also looks after the computer (updates, VM storage).
pub fn first() -> bool { chosen().is_none() }
/// Where the pavilions after the first one live.
pub fn pavilions_dir() -> PathBuf { root().join("pavilions") }
/// What a second pavilion's sandboxes carry in their names, so two pavilions can't meet in one name; nothing for the first.
pub fn box_tag() -> String { box_tag_of(chosen()) }
pub fn box_tag_of(id: Option<&str>) -> String { id.map(|i| format!("x{}-", &i[3..11])).unwrap_or_default() }

/// The folder of the pavilion this process works for: its key, its lists, its limits, its jobs' files.
pub fn dir() -> PathBuf { match chosen() { Some(id) => pavilions_dir().join(id), None => root() } }
/// The node's own folder on this computer: the first pavilion's, and what belongs to the computer (`MACHINE_KEYS`, the
/// pause of everything, who can see the screen, the line for its job places).
#[cfg_attr(windows, allow(unreachable_code))]
pub fn root() -> PathBuf {
    // Development and test builds only (security audit 23 Nov 2026): in a release, whatever can set this process's
    // environment (a LaunchAgent the user can edit) could point the node at another folder, past its pause file.
    if let Some(d) = own_home() { return PathBuf::from(d); }
    #[cfg(windows)]
    return crate::platform::windows::state_dir();
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    if cfg!(target_os = "macos") { PathBuf::from(home).join("Library/Application Support/pavilion-node") } else { PathBuf::from(home).join(".local/share/pavilion-node") }
}

/// The node's folder, made if it isn't there, for this user alone: a Linux home may be open to the computer's other users.
pub fn make_dir() -> Result<PathBuf> { let d = dir(); private_dir(&d)?; Ok(d) }
pub(crate) fn private_dir(d: &std::path::Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new(); b.recursive(true);
    #[cfg(unix)]
    { use std::os::unix::fs::DirBuilderExt; b.mode(0o700); }
    b.create(d)?;
    #[cfg(unix)]
    { // One made by an earlier version, with whatever the user's umask gave.
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(d)?.permissions().mode() & 0o077 != 0 { let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)); }
    }
    Ok(())
}

/// Held while a file is read, changed and written again, so the running node and a command typed beside it (or the
/// accounts app) don't undo each other's change. Let go when dropped. None when it can't be had: the change goes on.
pub(crate) fn file_lock(path: &std::path::Path) -> Option<std::fs::File> { file_lock_within(path, std::time::Duration::from_secs(5)) }
pub(crate) fn file_lock_within(path: &std::path::Path, wait: std::time::Duration) -> Option<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).truncate(false).read(true).write(true);
    let until = std::time::Instant::now() + wait;
    #[cfg(unix)]
    {
        use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
        let f = o.mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path).ok()?;
        while unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if std::time::Instant::now() > until { return None; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Some(f)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(0);
        loop {
            if let Ok(f) = o.open(path) { return Some(f); }
            if std::time::Instant::now() > until { return None; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// Beside `path`, a name nobody else writes to: two writers on one temporary file would mix their bytes.
fn tmp_beside(path: &std::path::Path) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    path.with_file_name(format!(".{name}.{}-{:08x}.tmp", std::process::id(), rand::random::<u32>()))
}

#[cfg(unix)]
pub(crate) fn write_private(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = tmp_beside(path);
    let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp)?;
    let r = f.write_all(bytes).and_then(|_| f.sync_all()).and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() { let _ = std::fs::remove_file(&tmp); }
    Ok(r?)
}

/// Windows: the folder is made owner-only first, so the file is born owner-only too; then the file itself.
#[cfg(windows)]
pub(crate) fn write_private(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| anyhow!("{} has no folder", path.display()))?;
    std::fs::create_dir_all(dir)?;
    crate::platform::windows::private(dir, true)?;
    let tmp = tmp_beside(path);
    let r = (|| {
        let mut f = std::fs::OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        crate::platform::windows::private(&tmp, false)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if r.is_err() { let _ = std::fs::remove_file(&tmp); }
    r
}

/* ---------------------------------------------------------------- the key */

/// Where the key lives besides the file: the macOS Keychain in a release build (keychain.rs). Tests give a stand-in.
pub trait KeyStore {
    fn get(&self) -> std::result::Result<Option<Vec<u8>>, String>;
    fn add(&self, secret: &[u8]) -> std::result::Result<(), String>;
    fn delete(&self) -> std::result::Result<bool, String>;
    /// In words, for errors and `pavilion-node status`.
    fn name(&self) -> String;
}
#[cfg(target_os = "macos")]
struct Keychain(String);
#[cfg(target_os = "macos")]
impl KeyStore for Keychain {
    fn get(&self) -> std::result::Result<Option<Vec<u8>>, String> { crate::keychain::get(crate::keychain::SERVICE, &self.0) }
    fn add(&self, secret: &[u8]) -> std::result::Result<(), String> { crate::keychain::add(crate::keychain::SERVICE, &self.0, "Pavilion node key", secret) }
    fn delete(&self) -> std::result::Result<bool, String> { crate::keychain::delete(crate::keychain::SERVICE, &self.0) }
    fn name(&self) -> String { format!("the login keychain (service {}, account {})", crate::keychain::SERVICE, self.0) }
}
/// The Keychain for this node's folder, when this build keeps its key there.
fn store() -> Option<Box<dyn KeyStore>> { store_for("") }
/// Where a new key waits while the pavilion is told about it (a key move, `rekey.rs`): its own Keychain item.
fn pending_store() -> Option<Box<dyn KeyStore>> { store_for("#next") }
#[allow(unused_variables)]
fn store_for(suffix: &str) -> Option<Box<dyn KeyStore>> {
    #[cfg(target_os = "macos")]
    if !cfg!(test) && (!cfg!(debug_assertions) || std::env::var("PAVILION_KEYCHAIN").as_deref() == Ok("1")) {
        return Some(Box::new(Keychain(format!("{}{suffix}", dir().to_string_lossy()))));
    }
    None
}
fn key_file() -> PathBuf { dir().join("node.key") }
/// The key once read: the Keychain is asked once per run (a keychain locked later doesn't stop a running node).
static CACHE: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);
/// The public key this run used before its key moved (rekey.rs), so anything still holding the old key signs with the
/// new one from then on (signing.rs `signed_headers` asks `current_key`): the pavilion refuses the old one.
static REPLACED: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);

pub fn new_key() -> Result<SigningKey> {
    make_dir()?;
    let k = new_key_in(store().as_deref(), &key_file(), removed().is_some())?;
    if let Some(p) = pending_store() { let _ = p.delete(); }
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some(k.to_bytes());
    Ok(k)
}
/// Before a join (a terminal's, or the Mac's window, setup.rs): a key with no pavilion (`state.json` is missing: a join that was
/// closed or never confirmed) is deleted, so the next join can make one. After a removal the old state goes aside first,
/// so a second join left half way isn't taken for a joined machine. A joined machine's key is never touched.
pub fn forget_unfinished_join() -> Result<bool> {
    let st = dir().join("state.json");
    if removed().is_some() { if st.exists() { std::fs::rename(&st, dir().join("state.removed.json"))?; } return Ok(false); }
    if st.exists() { return Ok(false); }
    forget_key_in(store().as_deref(), &key_file())
}
/// This pavilion's key goes for good, everywhere it is kept (pavilions.rs `leave`).
pub fn forget_keys() -> Result<()> {
    forget_key_in(store().as_deref(), &key_file())?;
    if let Some(p) = pending_store() { p.delete().map_err(|e| anyhow!(e))?; }
    Ok(())
}
fn forget_key_in(store: Option<&dyn KeyStore>, file: &std::path::Path) -> Result<bool> {
    let held = store.map_or(Ok(false), |s| s.delete()).map_err(|e| anyhow!(e))?;
    let filed = file.exists();
    if filed { scrub_file(file)?; }
    Ok(held || filed)
}
/// A new key, kept in `store` when there is one (else the file). A machine that has a key keeps it, unless its pavilion
/// removed it (`replace`): then the old key is deleted first, so `join` works again with one step.
pub fn new_key_in(store: Option<&dyn KeyStore>, file: &std::path::Path, replace: bool) -> Result<SigningKey> {
    let held = file.exists() || store.map_or(Ok(false), |s| s.get().map(|k| k.is_some())).map_err(|e| anyhow!(e))?;
    if held && !replace {
        return Err(anyhow!("this machine has a key already ({}). It is joined, or was: `pavilion-node status` says where. To join again, remove it from the pavilion in the console first", store.map(|s| s.name()).unwrap_or_else(|| file.display().to_string())));
    }
    if held {
        if let Some(s) = store { s.delete().map_err(|e| anyhow!(e))?; }
        let _ = std::fs::remove_file(file);
        let _ = std::fs::remove_file(file.with_file_name("removed"));
    }
    let k = SigningKey::generate(&mut rand::thread_rng());
    match store {
        Some(s) => s.add(&k.to_bytes()).map_err(|e| anyhow!(e))?,
        None => write_private(&file.to_path_buf(), &k.to_bytes())?,
    }
    Ok(k)
}

pub fn key() -> Result<SigningKey> {
    if let Some(b) = *CACHE.lock().unwrap_or_else(|p| p.into_inner()) { return Ok(SigningKey::from_bytes(&b)); }
    let (b, said) = key_in(store().as_deref(), &key_file())?;
    if let Some(s) = said { eprintln!("key: {s}"); }
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some(b);
    Ok(SigningKey::from_bytes(&b))
}
/// The key to sign with in place of `k`: the new one once this run moved its key away from `k`, else `k`.
pub fn current_key(k: &SigningKey) -> SigningKey {
    if *REPLACED.lock().unwrap_or_else(|p| p.into_inner()) == Some(k.verifying_key().to_bytes()) {
        if let Some(b) = *CACHE.lock().unwrap_or_else(|p| p.into_inner()) { return SigningKey::from_bytes(&b); }
    }
    k.clone()
}
/// Reads the key: from `store` once it holds one, else the old `node.key` file (which a key move replaces, rekey.rs:
/// the file's key keeps working until the pavilion took a new one). Returns the key and anything worth saying.
pub fn key_in(store: Option<&dyn KeyStore>, file: &std::path::Path) -> Result<([u8; 32], Option<String>)> {
    let read_file = || -> Result<Option<[u8; 32]>> {
        match std::fs::read(file) {
            Ok(b) => Ok(Some(b.as_slice().try_into().map_err(|_| anyhow!("{} is damaged", file.display()))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow!("can't read {}: {e}", file.display())),
        }
    };
    let Some(s) = store else {
        return read_file()?.map(|k| (k, None)).ok_or_else(|| anyhow!("no key at {}; run `pavilion-node join` first", file.display()));
    };
    match s.get() {
        Ok(Some(b)) => Ok((b.as_slice().try_into().map_err(|_| anyhow!("the key in {} is damaged", s.name()))?, None)),
        Ok(None) => read_file()?.map(|k| (k, Some(format!("using {} until this machine has reached the pavilion; then a new key goes into {}", file.display(), s.name()))))
            .ok_or_else(|| anyhow!("no key in {} or at {}; run `pavilion-node join` first", s.name(), file.display())),
        // The Keychain can't be asked now (locked): a file still there works; otherwise say how to fix it.
        Err(e) => read_file()?.map(|k| (k, Some(format!("used {}: {e}", file.display())))).ok_or_else(|| anyhow!(e)),
    }
}

/// A key move: the old key's bytes and the new key's.
pub type Move = ([u8; 32], [u8; 32]);
/// A key move to do (security audit 3 Dec 2026, M4 and its review): the old file key, and the new key that replaces it,
/// kept in `pending` until the pavilion has taken it (made now, or the one an interrupted move left there). None when
/// there is nothing to move: no store, or the store holds the key already, or no file.
pub fn rekey_plan_in(store: &dyn KeyStore, pending: &dyn KeyStore, file: &std::path::Path) -> std::result::Result<Option<Move>, String> {
    if store.get()?.is_some() { return Ok(None); }
    let old: [u8; 32] = match std::fs::read(file) {
        Ok(b) => b.as_slice().try_into().map_err(|_| format!("{} is damaged", file.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("can't read {}: {e}", file.display())),
    };
    let new: [u8; 32] = match pending.get()? {
        Some(b) => b.as_slice().try_into().map_err(|_| format!("the new key in {} is damaged", pending.name()))?,
        None => {
            let k = SigningKey::generate(&mut rand::thread_rng()).to_bytes();
            pending.add(&k)?;
            // Read back before the pavilion hears of it: a key it would switch to must be one this node can read again.
            if pending.get()?.as_deref() != Some(&k[..]) { let _ = pending.delete(); return Err(format!("{} gave back something else", pending.name())); }
            k
        }
    };
    if new == old { return Err("the new key is the old one".into()); }
    Ok(Some((old, new)))
}
/// The pavilion took the new key: it goes into `store`, the waiting copy and the old file go (written over first; on
/// APFS old blocks may survive that, which is why the key itself changed: the old one is refused by the pavilion now).
pub fn rekey_done_in(store: &dyn KeyStore, pending: &dyn KeyStore, file: &std::path::Path, new: &[u8; 32]) -> std::result::Result<String, String> {
    match store.get()? {
        Some(b) if b == new.as_slice() => {}
        Some(_) => return Err(format!("{} holds another key; the new one stays in {}", store.name(), pending.name())),
        None => store.add(new)?,
    }
    if store.get()?.as_deref() != Some(&new[..]) { return Err(format!("{} gave back something else; the new key stays in {}", store.name(), pending.name())); }
    let _ = pending.delete();
    Ok(match scrub_file(file) { Ok(()) => format!("this machine has a new key, in {}; the pavilion refuses the old one, and {} is removed", store.name(), file.display()),
        Err(e) => format!("this machine has a new key, in {}; the pavilion refuses the old one, but {} couldn't be removed ({e}): remove it by hand", store.name(), file.display()) })
}
/// Once the store holds the key: an old key file still there (its move was cut short after the pavilion took the new
/// key) goes, and so does a leftover waiting copy. Nothing when the store holds nothing.
pub fn tidy_in(store: &dyn KeyStore, pending: &dyn KeyStore, file: &std::path::Path) -> Option<String> {
    store.get().ok().flatten()?;
    if pending.get().ok().flatten().is_some() { let _ = pending.delete(); }
    if !file.exists() { return None; }
    Some(match scrub_file(file) { Ok(()) => format!("removed {}, an old key the pavilion no longer takes", file.display()), Err(e) => format!("{} couldn't be removed ({e}); remove it by hand", file.display()) })
}
fn scrub_file(file: &std::path::Path) -> std::io::Result<()> {
    if let Ok(mut h) = std::fs::OpenOptions::new().write(true).open(file) { let _ = std::io::Write::write_all(&mut h, &[0u8; 32]).and_then(|()| h.sync_all()); }
    match std::fs::remove_file(file) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e), _ => Ok(()) }
}
/// This node's key move, if it has one to do (rekey.rs): the old key and the new one.
pub fn rekey_plan() -> std::result::Result<Option<(SigningKey, SigningKey)>, String> {
    let (Some(s), Some(p)) = (store(), pending_store()) else { return Ok(None) };
    if let Some(said) = tidy_in(s.as_ref(), p.as_ref(), &key_file()) { eprintln!("key: {said}"); }
    Ok(rekey_plan_in(s.as_ref(), p.as_ref(), &key_file())?.map(|(o, n)| (SigningKey::from_bytes(&o), SigningKey::from_bytes(&n))))
}
/// Whether a move was cut short with a new key waiting (rekey.rs then finishes it before connecting).
pub fn rekey_waiting() -> bool { pending_store().is_some_and(|p| p.get().ok().flatten().is_some()) && store().is_some_and(|s| s.get().ok().flatten().is_none()) }
/// The pavilion took `new` in place of `old`: kept, and this run signs with it from now on.
pub fn rekey_done(old: &SigningKey, new: &SigningKey) -> std::result::Result<String, String> {
    let (Some(s), Some(p)) = (store(), pending_store()) else { return Err("no keychain".into()) };
    let said = rekey_done_in(s.as_ref(), p.as_ref(), &key_file(), &new.to_bytes());
    // Whatever was said about the files, the pavilion now takes only `new`: this run uses it.
    *CACHE.lock().unwrap_or_else(|p| p.into_inner()) = Some(new.to_bytes());
    *REPLACED.lock().unwrap_or_else(|p| p.into_inner()) = Some(old.verifying_key().to_bytes());
    said
}
/// Where the key is, in words, for `pavilion-node status`.
pub fn key_place() -> String {
    match store() {
        Some(s) if s.get().ok().flatten().is_some() => s.name(),
        Some(s) => format!("{} for now (readable only by this user); a new key goes into {} once this machine reaches the pavilion", key_file().display(), s.name()),
        None => format!("{} (readable only by this user)", key_file().display()),
    }
}

pub fn load() -> Result<State> { load_in(&dir()) }
pub fn load_in(d: &std::path::Path) -> Result<State> {
    let p = d.join("state.json");
    Ok(serde_json::from_slice(&std::fs::read(&p).with_context(|| format!("no state at {}; run `pavilion-node join` first", p.display()))?)?)
}
pub fn save(s: &State) -> Result<()> { write_private(&dir().join("state.json"), &serde_json::to_vec_pretty(s)?) }

/// The same, and it outlives a power cut: the file's bytes are on the disk (`write_private`), and here its new name too.
pub fn save_durably(s: &State) -> Result<()> { save(s)?; sync_dir(&dir()) }

/// The last job number taken, beside state.json (docs/MACHINES.md §5c): the pavilion sends every job after that number
/// again on each connection, so one that is forgotten is a job run twice. `seq` is a small file made once and written
/// over in place, which needs no free space, so a full disk can't make the node forget. Two halves, written in turn: a
/// power cut in the middle of one leaves the other. Bound to the machine and the pavilion's key: a new join starts over.
const SEQ_HALF: usize = 4096;
fn seq_tag(s: &State) -> String { crate::signing::sha256(format!("{}\n{}\n{}", s.pavilion, s.machine, s.pavilion_key).as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect() }
fn seq_line(tag: &str, seq: u64) -> String {
    let body = format!("{tag} {seq:020}");
    let sum: String = crate::signing::sha256(body.as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{body} {sum}\n")
}
/// What each half says for this join; None for one that is empty, torn or another join's.
fn seq_halves(bytes: &[u8], tag: &str) -> [Option<u64>; 2] {
    [0, 1].map(|h| {
        let l = std::str::from_utf8(bytes.get(h * SEQ_HALF..)?.split(|b| *b == b'\n').next()?).ok()?;
        let seq = l.split(' ').nth(1)?.parse().ok()?;
        (format!("{l}\n") == seq_line(tag, seq)).then_some(seq)
    })
}
fn seq_kept(path: &std::path::Path, tag: &str) -> u64 { seq_halves(&std::fs::read(path).unwrap_or_default(), tag).into_iter().flatten().max().unwrap_or(0) }
fn seq_keep(path: &std::path::Path, tag: &str, seq: u64) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let had = std::fs::read(path).unwrap_or_default();
    if had.len() != 2 * SEQ_HALF {
        let mut b = vec![0u8; 2 * SEQ_HALF];
        let l = seq_line(tag, seq); b[..l.len()].copy_from_slice(l.as_bytes());
        write_private(&path.to_path_buf(), &b)?;
        return path.parent().map_or(Ok(()), sync_dir);
    }
    let [a, b] = seq_halves(&had, tag);
    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(if a <= b { 0 } else { SEQ_HALF as u64 }))?;
    f.write_all(seq_line(tag, seq).as_bytes())?;
    Ok(f.sync_all()?)
}
/// Taken by this process, for this join: what counts while the disk takes nothing. `.2`: still to be written down.
static SEQ: std::sync::Mutex<(String, u64, bool)> = std::sync::Mutex::new((String::new(), 0, false));
/// state.json with the highest number this machine took, wherever it is kept.
pub fn load_seen() -> Result<State> {
    let mut s = load()?;
    let (tag, mine) = (seq_tag(&s), SEQ.lock().unwrap_or_else(|p| p.into_inner()).clone());
    s.last_seq = s.last_seq.max(seq_kept(&dir().join("seq"), &tag)).max(if mine.0 == tag { mine.1 } else { 0 });
    Ok(s)
}
/// Writes down the last number taken, so that it outlives a power cut. One of the two places is enough.
pub fn keep_seq(s: &State) -> Result<()> {
    let tag = seq_tag(s);
    let mark = seq_keep(&dir().join("seq"), &tag, s.last_seq);
    let r = match save_durably(s) { Err(e) if mark.is_err() => Err(e), _ => Ok(()) };
    *SEQ.lock().unwrap_or_else(|p| p.into_inner()) = (tag, s.last_seq, r.is_err());
    r
}
/// A number that couldn't be written down is tried again until it is (link.rs, every 30 seconds).
pub fn owe_seq(s: &State) { let owed = SEQ.lock().unwrap_or_else(|p| p.into_inner()).2; if owed && keep_seq(s).is_ok() { eprintln!("the disk takes writes again: the last job's number is kept"); } }
#[cfg(unix)]
fn sync_dir(d: &std::path::Path) -> Result<()> {
    match std::fs::File::open(d).and_then(|f| f.sync_all()) {
        // A file system that can't do this for a folder (some network and FUSE ones) isn't a failed save.
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP | libc::ENOTTY)) => Ok(()),
        r => Ok(r?),
    }
}
/// Windows has no such call for a folder; NTFS journals the rename.
#[cfg(windows)]
fn sync_dir(_: &std::path::Path) -> Result<()> { Ok(()) }

/// Settings that are the computer's, not a pavilion's: every pavilion on it reads them from the one file in `root`. The
/// rest (simulators, local models, programs, the network list…) says what a pavilion may use, so each has its own, and a
/// new one starts with none of the first one's.
pub const MACHINE_KEYS: [&str; 13] = ["guard", "vm_storage", "vm_storage_image", "model_storage", "models_off", "keep_awake", "update_wait_days", "release_url",
    "terminal_command", "macos_vm", "agent_image", "host_image", "rosetta_images"];
pub fn config_at(d: &std::path::Path) -> serde_json::Value {
    std::fs::read(d.join("config.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).filter(|v| v.is_object()).unwrap_or_else(|| serde_json::json!({}))
}
/// The settings as one pavilion sees them: its own, and the computer's from `machine`.
pub fn config_of(own: &serde_json::Value, machine: &serde_json::Value) -> serde_json::Value {
    let mut c = own.clone();
    if let Some(o) = c.as_object_mut() {
        for k in MACHINE_KEYS { o.remove(k); if let Some(v) = machine.get(k) { o.insert(k.into(), v.clone()); } }
        // A model of this computer goes to another pavilion only when it was switched on for that one (`"model_relay": "on"`).
        if own["model_relay"] != "on" { o.insert("model_relay".into(), "off".into()); }
        o.remove("live"); // live sessions run a server and firewall rules of the whole computer: the first pavilion's only
    }
    c
}
/// The node's settings (config.json): `vm_storage`, `model_storage`. Missing or damaged reads as empty.
pub fn config() -> serde_json::Value { if first() { config_at(&root()) } else { config_of(&config_at(&dir()), &config_at(&root())) } }
/// Sets one setting, keeping the others. Written owner-only like the key: it names where VM disks live and which disk
/// image the node attaches.
pub fn set_config(key: &str, value: serde_json::Value) -> Result<()> {
    make_dir()?;
    let d = if MACHINE_KEYS.contains(&key) { root() } else { dir() };
    let _one = file_lock(&d.join("config.lock"));
    let mut c = config_at(&d);
    c[key] = value;
    write_private(&d.join("config.json"), &serde_json::to_vec_pretty(&c)?)
}

/// One `pavilion-node run` per computer: two would hold the same machine's link and take turns being kicked off it
/// (the service started at login, and someone typing `pavilion-node run` too). The lock is an flock on `run.lock`,
/// held for the life of the process and let go by the kernel when it ends, however it ends. Ok(false) when another
/// run already holds it. Windows: the file kept open for writing, which no other process may then do.
pub fn run_lock() -> Result<bool> {
    use std::io::{Seek, Write};
    let path = make_dir()?.join("run.lock");
    // Tried for a second: whoever asks `run_holder` (the Monitor, every few seconds) holds it for an instant, and a node
    // that started just then would take itself for the second one and stop for good.
    for left in (0..10).rev() {
        if let Some(mut f) = try_lock(&path)? {
            f.set_len(0)?;
            f.rewind()?;
            write!(f, "{}", std::process::id())?;
            f.flush()?;
            Box::leak(Box::new(f));
            return Ok(true);
        }
        if left > 0 { std::thread::sleep(std::time::Duration::from_millis(100)); }
    }
    Ok(false)
}
#[cfg(unix)]
pub(crate) fn try_lock(path: &std::path::Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let f = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).mode(0o600).open(path)?;
    Ok((unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0).then_some(f))
}
#[cfg(windows)]
pub(crate) fn try_lock(path: &std::path::Path) -> Result<Option<std::fs::File>> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).share_mode(FILE_SHARE_READ).open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The pid of the `pavilion-node run` holding this pavilion's lock, if one does.
pub fn run_holder() -> Option<u32> { run_holder_in(&dir()) }
/// The same for another pavilion's folder on this computer: while its process lives, whatever became of its files.
#[cfg(unix)]
pub fn run_holder_in(d: &std::path::Path) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let f = std::fs::File::open(d.join("run.lock")).ok()?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 { return None; }
    std::fs::read_to_string(d.join("run.lock")).ok()?.trim().parse().ok()
}
#[cfg(windows)]
pub fn run_holder_in(d: &std::path::Path) -> Option<u32> {
    let path = d.join("run.lock");
    if !path.is_file() || std::fs::OpenOptions::new().write(true).open(&path).is_ok() { return None; }
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_place_reads_which_folder_a_test_node_has() {
        // A release ignores the variable (`own_home`); a second reader would half-honour it there.
        for (name, text) in [("main.rs", include_str!("main.rs")), ("sandbox.rs", include_str!("sandbox.rs")), ("platform/service.rs", include_str!("platform/service.rs")), ("sandbox/macos_vm.rs", include_str!("sandbox/macos_vm.rs"))] {
            assert!(!text.lines().any(|l| l.contains("env::var") && l.contains("PAVILION_NODE_HOME")), "{name}");
        }
    }
    use std::cell::RefCell;

    #[cfg(unix)]
    #[test]
    fn the_nodes_folder_and_files_are_this_users_alone_and_writers_do_not_mix() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("pav-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        private_dir(&d).unwrap();
        assert_eq!(mode(&d), 0o700);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap(); // as an earlier version left it
        private_dir(&d).unwrap();
        assert_eq!(mode(&d), 0o700);
        // Eight writers at once, each adding its own line under the lock: none is lost, and no temporary file stays.
        let f = d.join("list.json");
        let t: Vec<_> = (0..8).map(|i| { let (f, l) = (f.clone(), d.join("list.lock")); std::thread::spawn(move || for k in 0..5 {
            let _one = loop { if let Some(f) = file_lock(&l) { break f } }; // a slow disk may keep one waiting past the limit
            let mut v: Vec<u32> = std::fs::read(&f).ok().map(|b| serde_json::from_slice(&b).unwrap()).unwrap_or_default();
            v.push(i * 100 + k);
            write_private(&f, &serde_json::to_vec(&v).unwrap()).unwrap();
        }) }).collect();
        for t in t { t.join().unwrap(); }
        assert_eq!(serde_json::from_slice::<Vec<u32>>(&std::fs::read(&f).unwrap()).unwrap().len(), 40);
        assert_eq!(mode(&f), 0o600);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A stand-in Keychain: `fail_add` makes it refuse to take a key, `locked` makes every call fail.
    #[derive(Default)]
    struct Fake { held: RefCell<Option<Vec<u8>>>, fail_add: bool, locked: bool }
    impl KeyStore for Fake {
        fn get(&self) -> std::result::Result<Option<Vec<u8>>, String> { if self.locked { return Err("locked".into()) } Ok(self.held.borrow().clone()) }
        fn add(&self, b: &[u8]) -> std::result::Result<(), String> {
            if self.locked || self.fail_add { return Err("refused".into()) }
            if self.held.borrow().is_some() { return Err("already holds".into()) }
            *self.held.borrow_mut() = Some(b.to_vec()); Ok(())
        }
        fn delete(&self) -> std::result::Result<bool, String> { if self.locked { return Err("locked".into()) } Ok(self.held.borrow_mut().take().is_some()) }
        fn name(&self) -> String { "the fake keychain".into() }
    }
    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pav-state-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn an_old_key_file_is_replaced_by_a_new_key_only_once_the_pavilion_took_it() {
        let d = folder("move");
        let file = d.join("node.key");
        write_private(&file, &[5u8; 32]).unwrap();
        let (ks, pending) = (Fake::default(), Fake::default());
        // Before the pavilion was reached: the file's key, as before.
        let (k, said) = key_in(Some(&ks), &file).unwrap();
        assert_eq!(k, [5u8; 32]);
        assert!(said.unwrap().contains("until this machine has reached the pavilion"));
        // The move: a new key, waiting in its own item; asked again (a crash, a refusal), the same new key.
        let (old, new) = rekey_plan_in(&ks, &pending, &file).unwrap().unwrap();
        assert_eq!(old, [5u8; 32]);
        assert_ne!(new, old);
        assert_eq!(rekey_plan_in(&ks, &pending, &file).unwrap().unwrap().1, new);
        assert!(ks.held.borrow().is_none() && file.exists(), "nothing changes until the pavilion took it");
        assert_eq!(key_in(Some(&ks), &file).unwrap().0, old);
        // The pavilion took it: the new key is the machine's, the waiting copy and the file are gone.
        assert!(rekey_done_in(&ks, &pending, &file, &new).unwrap().contains("refuses the old one"));
        assert_eq!(ks.held.borrow().as_deref(), Some(&new[..]));
        assert!(pending.held.borrow().is_none() && !file.exists());
        assert_eq!(key_in(Some(&ks), &file).unwrap(), (new, None));
        assert_eq!(rekey_plan_in(&ks, &pending, &file).unwrap(), None);
        // Done twice (a crash after the store took it): the same.
        assert!(rekey_done_in(&ks, &pending, &file, &new).is_ok());
        // Without a store (Linux, Windows, development builds) the file is the key and never moves.
        write_private(&file, &[6u8; 32]).unwrap();
        assert_eq!(key_in(None, &file).unwrap(), ([6u8; 32], None));
    }

    #[test]
    fn a_move_cut_short_after_the_pavilion_took_the_key_is_tidied() {
        let d = folder("tidy");
        let file = d.join("node.key");
        write_private(&file, &[3u8; 32]).unwrap();
        let ks = Fake { held: RefCell::new(Some(vec![4u8; 32])), ..Default::default() };
        let pending = Fake { held: RefCell::new(Some(vec![4u8; 32])), ..Default::default() };
        // The store holds the key: the old file and the leftover waiting copy go; the store's key is used.
        assert!(tidy_in(&ks, &pending, &file).unwrap().contains("removed"));
        assert!(!file.exists() && pending.held.borrow().is_none());
        assert_eq!(key_in(Some(&ks), &file).unwrap(), ([4u8; 32], None));
        // A store holding nothing: nothing tidied.
        write_private(&file, &[3u8; 32]).unwrap();
        assert_eq!(tidy_in(&Fake::default(), &Fake::default(), &file), None);
        assert!(file.exists());
        // A store holding another key than the new one: refused, the new key stays waiting.
        let other = Fake { held: RefCell::new(Some(vec![9u8; 32])), ..Default::default() };
        let waiting = Fake { held: RefCell::new(Some(vec![8u8; 32])), ..Default::default() };
        assert!(rekey_done_in(&other, &waiting, &file, &[8u8; 32]).unwrap_err().contains("another key"));
        assert!(waiting.held.borrow().is_some());
    }

    #[test]
    fn a_keychain_that_refuses_or_is_locked_leaves_the_file_working() {
        let d = folder("refuse");
        let file = d.join("node.key");
        write_private(&file, &[9u8; 32]).unwrap();
        let refusing = Fake { fail_add: true, ..Default::default() };
        assert!(rekey_plan_in(&Fake::default(), &refusing, &file).is_err(), "no new key without a place to keep it");
        assert_eq!(key_in(Some(&refusing), &file).unwrap().0, [9u8; 32]);
        let locked = Fake { locked: true, ..Default::default() };
        assert_eq!(key_in(Some(&locked), &file).unwrap().0, [9u8; 32]);
        assert!(rekey_plan_in(&locked, &Fake::default(), &file).is_err());
        std::fs::remove_file(&file).unwrap();
        assert!(key_in(Some(&locked), &file).unwrap_err().to_string().contains("locked"));
        // Nothing anywhere: join first.
        assert!(key_in(Some(&Fake::default()), &file).unwrap_err().to_string().contains("join"));
    }

    #[test]
    fn after_a_move_anything_holding_the_old_key_signs_with_the_new() {
        let old = SigningKey::from_bytes(&[11u8; 32]);
        let new = SigningKey::from_bytes(&[12u8; 32]);
        let other = SigningKey::from_bytes(&[13u8; 32]);
        assert_eq!(current_key(&old).to_bytes(), old.to_bytes());
        *CACHE.lock().unwrap() = Some(new.to_bytes());
        *REPLACED.lock().unwrap() = Some(old.verifying_key().to_bytes());
        assert_eq!(current_key(&old).to_bytes(), new.to_bytes());
        assert_eq!(current_key(&other).to_bytes(), other.to_bytes(), "only the replaced key is mapped");
        *CACHE.lock().unwrap() = None;
        *REPLACED.lock().unwrap() = None;
    }

    #[test]
    fn the_last_jobs_number_outlives_a_full_disk_and_a_torn_write() {
        let (d, t) = (folder("seq"), seq_tag(&State { machine: "mch_a".into(), ..Default::default() }));
        let f = d.join("seq");
        assert_eq!(seq_kept(&f, &t), 0);
        for n in [4, 5, 9] { seq_keep(&f, &t, n).unwrap(); assert_eq!(seq_kept(&f, &t), n); }
        // Written over in place: no new file, so nothing to make room for (a folder that takes no new file stands in).
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let mode = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap(); mode(0o500); let r = seq_keep(&f, &t, 10); mode(0o700); r.unwrap(); }
        assert_eq!(seq_kept(&f, &t), 10);
        // Cut in the middle of the newer half: the one before it still counts.
        let mut b = std::fs::read(&f).unwrap();
        let newest = if seq_halves(&b, &t)[0] == Some(10) { 0 } else { SEQ_HALF };
        b[newest + 30] ^= 1; std::fs::write(&f, &b).unwrap();
        assert_eq!(seq_kept(&f, &t), 9);
        seq_keep(&f, &t, 12).unwrap(); assert_eq!(seq_kept(&f, &t), 12);
        assert_eq!(seq_kept(&f, &seq_tag(&State { machine: "mch_b".into(), ..Default::default() })), 0, "another join starts over");
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn a_join_left_half_way_leaves_no_key_in_the_way_of_the_next() {
        let d = folder("half");
        let (f, k) = (d.join("node.key"), Fake::default());
        new_key_in(Some(&k), &f, false).unwrap();
        assert!(new_key_in(Some(&k), &f, false).is_err());
        assert!(forget_key_in(Some(&k), &f).unwrap());
        new_key_in(Some(&k), &f, false).unwrap();
        // A build that keeps it in a file.
        new_key_in(None, &f, false).unwrap();
        assert!(forget_key_in(None, &f).unwrap() && !f.exists());
        assert!(!forget_key_in(None, &f).unwrap());
        // Every way to join goes through the one function that clears it, on every system.
        let main = include_str!("main.rs");
        let i = main.find("async fn join_with(").unwrap();
        assert!(main[i..].find("state::forget_unfinished_join()?").unwrap() < main[i..].find("state::new_key()?").unwrap());
        // A keychain that can't be asked: said, not passed over.
        assert!(forget_key_in(Some(&Fake { locked: true, ..Fake::default() }), &f).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn join_keeps_a_held_key_unless_the_pavilion_removed_the_machine() {
        let d = folder("join");
        let file = d.join("node.key");
        let ks = Fake::default();
        let first = new_key_in(Some(&ks), &file, false).unwrap();
        assert_eq!(ks.held.borrow().as_deref(), Some(&first.to_bytes()[..]));
        assert!(!file.exists(), "a new key never touches the file when a keychain is there");
        assert!(new_key_in(Some(&ks), &file, false).unwrap_err().to_string().contains("has a key already"));
        // Removed by its pavilion: `join` replaces the key and clears the marker.
        write_private(&d.join("removed"), b"removed").unwrap();
        let second = new_key_in(Some(&ks), &file, true).unwrap();
        assert_ne!(first.to_bytes(), second.to_bytes());
        assert_eq!(ks.held.borrow().as_deref(), Some(&second.to_bytes()[..]));
        assert!(!d.join("removed").exists());
        // No store: the file, owner-only.
        let f2 = d.join("other.key");
        new_key_in(None, &f2, false).unwrap();
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&f2).unwrap().permissions().mode() & 0o777, 0o600); }
        assert!(new_key_in(None, &f2, false).is_err());
    }
}
