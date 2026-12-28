//! One machine, several pavilions (docs/MACHINES.md, "One machine, several pavilions"; the owner, 28 Dec 2026).
//!
//!   pavilion-node join …                          the first pavilion, or one more beside those joined
//!   pavilion-node pavilions [--json]              the pavilions this computer works for, and how each is
//!   pavilion-node pavilions allow <pavilion> plans|devices|network     lets one use the person's Claude or Codex
//!   pavilion-node pavilions deny  <pavilion> plans|devices|network     sign-in, the devices, the private network
//!   pavilion-node pause|resume --pavilion <pavilion>
//!   pavilion-node leave <pavilion>                out of one; the others go on
//!   … --pavilion <pavilion>                       on any command that is about one pavilion
//!
//! **Kept apart by the process.** Each pavilion has its own folder (`<root>/pavilions/pv-…`: its key, the keys it
//! trusts, its limits, its jobs' files) and its own `run` process, which knows no other folder: what one process holds
//! in memory (its link, its jobs, its sandboxes, its tokens) isn't there for another to show. The first pavilion's
//! folder is the root itself, as before this existed: nothing of it moved. Its `run` starts the others' and watches them.
//!
//! **Shared, on purpose:** the guard's budget and the line for job places (turns.rs), the ceiling file, who can see this
//! screen (screen_here.rs), the pause of everything, the settings of the computer (state.rs `MACHINE_KEYS`), and, only
//! where the person at this computer said so, their Claude and Codex sign-ins (accounts.rs).
use crate::state::{self, State};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What the person at the computer may let a pavilion after the first one use. All off until they do.
pub const SHARES: [&str; 3] = ["plans", "devices", "network"];
fn share_words(s: &str) -> &'static str {
    match s { "plans" => "your Claude and Codex sign-ins on this computer", "devices" => "this computer's devices, within its limits", _ => "the private network addresses in this computer's limits" }
}

/// One pavilion this computer works for.
#[derive(Clone, Debug)]
pub struct Pav {
    /// None: the first one, in the root itself.
    pub id: Option<String>,
    pub dir: PathBuf,
    pub st: State,
    pub removed: Option<String>,
}
impl Pav {
    pub fn key(&self) -> &str { self.id.as_deref().unwrap_or(crate::turns::FIRST) }
    pub fn host(&self) -> String { host_of(&self.st.gate) }
}
/// The address a pavilion is at, as a person reads it.
pub fn host_of(gate: &str) -> String { reqwest::Url::parse(gate).ok().and_then(|u| u.host_str().map(|h| h.to_string() + &u.port().map(|p| format!(":{p}")).unwrap_or_default())).unwrap_or_else(|| gate.to_string()) }

/// The folder's name for a pavilion at an address: the same one every time, so nobody is joined twice.
pub fn folder_of(gate: &str, pavilion: &str) -> String {
    let h = crate::signing::sha256(format!("{}\n{pavilion}", gate.trim_end_matches('/').to_lowercase()).as_bytes());
    format!("pv-{}", h[..6].iter().map(|b| format!("{b:02x}")).collect::<String>())
}
/// A real folder of ours: never a link to somewhere else.
fn real(d: &Path) -> bool { std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir()) }
/// The folder of the pavilion called `id` in turns.rs.
pub fn folder(id: &str) -> Option<PathBuf> {
    if id == crate::turns::FIRST { return Some(state::root()); }
    state::folder_ok(id).then(|| state::pavilions_dir().join(id)).filter(|d| real(d))
}
const LEAVING: &str = "leaving";
pub fn leaving_in(d: &Path) -> bool { d.join(LEAVING).exists() }

/// Every pavilion joined in `root`, the first one first, the others by when they joined.
pub fn list_in(root: &Path) -> Vec<Pav> {
    let one = |id: Option<String>, dir: PathBuf| -> Option<Pav> {
        if leaving_in(&dir) { return None; }
        let st = state::load_in(&dir).ok().filter(|s| !s.pavilion.is_empty())?;
        Some(Pav { removed: state::removed_in(&dir), id, dir, st })
    };
    let mut more: Vec<(u64, Pav)> = std::fs::read_dir(root.join("pavilions")).into_iter().flatten().flatten()
        .filter_map(|e| e.file_name().into_string().ok()).filter(|n| state::folder_ok(n)).map(|n| (root.join("pavilions").join(&n), n)).filter(|(d, _)| real(d))
        .filter_map(|(d, n)| { let at = shares_in(&d)["joined_at"].as_u64().unwrap_or(0); Some((at, one(Some(n), d)?)) }).collect();
    more.sort_by(|a, b| (a.0, &a.1.id).cmp(&(b.0, &b.1.id)));
    one(None, root.to_path_buf()).into_iter().chain(more.into_iter().map(|(_, p)| p)).collect()
}
pub fn list() -> Vec<Pav> { list_in(&state::root()) }
/// Those besides the first, joined and not removed: each has a process of its own.
fn beside() -> Vec<Pav> { list().into_iter().filter(|p| p.id.is_some() && p.removed.is_none()).collect() }
/// Whether another pavilion than this process's works here now.
pub fn others_running() -> bool {
    if !state::pavilions_dir().is_dir() { return false; }
    let me = crate::turns::me();
    list().iter().any(|p| p.key() != me && p.removed.is_none() && state::run_holder_in(&p.dir).is_some())
}
/// The labels of the other pavilions' sandboxes here (sandbox.rs `node_of`).
pub fn other_nodes() -> Vec<String> {
    if !state::pavilions_dir().is_dir() { return vec![]; }
    list().iter().filter(|p| p.dir != state::dir()).map(|p| crate::sandbox::node_of(&p.dir)).collect()
}
pub fn any_joined() -> bool { list().iter().any(|p| p.removed.is_none()) }

/// The pavilion a person means: its name, its name and address (`acme@staging.example.net`) when two share a name, or
/// the folder's name (what the menu app sends).
pub fn find<'a>(all: &'a [Pav], said: &str) -> Result<&'a Pav> {
    let said = said.trim();
    let hits: Vec<&Pav> = all.iter().filter(|p| p.key() == said || p.st.pavilion.eq_ignore_ascii_case(said) || said.split_once('@').is_some_and(|(n, h)| p.st.pavilion.eq_ignore_ascii_case(n) && p.host().eq_ignore_ascii_case(h))).collect();
    match hits.as_slice() {
        [p] => Ok(p),
        [] if all.is_empty() => bail!("this computer hasn't joined a pavilion yet: run pavilion-node join first"),
        [] => bail!("this computer isn't in a pavilion called \"{}\". It is in: {}", said.chars().filter(|c| !c.is_control()).take(80).collect::<String>(), all.iter().map(|p| label(all, p)).collect::<Vec<_>>().join(", ")),
        many => bail!("two pavilions have that name here. Say which: {}", many.iter().map(|p| format!("{}@{}", p.st.pavilion, p.host())).collect::<Vec<_>>().join(" or ")),
    }
}
/// Its name, with its address when another one here has the same name.
pub fn label(all: &[Pav], p: &Pav) -> String {
    if all.iter().filter(|q| q.st.pavilion == p.st.pavilion).count() > 1 { format!("{}@{}", p.st.pavilion, p.host()) } else { p.st.pavilion.clone() }
}

/// A question to the person here, saying which pavilion asks it when this computer works for several. The name is the one
/// it was joined under, never what the message says.
pub fn said_by(a: &crate::devices::Ask) -> crate::devices::Ask {
    let mut a = a.clone();
    if cfg!(test) || !state::pavilions_dir().is_dir() { return a; }
    let all = list();
    if let Some(p) = all.iter().find(|p| p.dir == state::dir()).filter(|_| all.len() > 1) { a.detail = with_pavilion(&a.detail, &label(&all, p)); }
    a
}
fn with_pavilion(detail: &str, name: &str) -> String { format!("From the pavilion {name}.\n{detail}") }

/// Takes `--pavilion <name>` out of a command's words and works for that pavilion from here on (main.rs, before
/// anything else is read). Without it: the first pavilion, or the only one there is.
pub fn choose_from(args: Vec<String>) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(args.len());
    let (mut said, mut it) = (None, args.into_iter());
    while let Some(a) = it.next() {
        if a == "--pavilion" { said = Some(it.next().ok_or_else(|| anyhow!("--pavilion needs a name (pavilion-node pavilions lists them)"))?); }
        else if let Some(v) = a.strip_prefix("--pavilion=") { said = Some(v.to_string()); }
        else { out.push(a); }
    }
    // Without a folder of pavilions there is one, and nothing new is read.
    if said.is_none() && !state::pavilions_dir().is_dir() { return Ok(out); }
    let all = list();
    let cmd = out.first().map(String::as_str).unwrap_or_default();
    if let Some(s) = &said {
        // A bridge can be added before this computer joins anything: it has its own word for it (bridge.rs).
        if cmd == "bridge" && all.is_empty() { out.extend(["--pavilion".into(), s.clone()]); return Ok(out); }
        if !ABOUT_ONE.contains(&cmd) && !["run", "pause", "resume"].contains(&cmd) { bail!("`{cmd}` takes no --pavilion"); }
        NAMED.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let id = match said {
        Some(s) => find(&all, &s)?.id.clone(),
        None => unnamed(&all, cmd)?,
    };
    if let Some(id) = id { state::choose(&id)?; }
    Ok(out)
}

static NAMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Whether this command named a pavilion, the first one too: `pause` is then only that one's.
pub fn named() -> bool { NAMED.load(std::sync::atomic::Ordering::SeqCst) }
/// The commands that are about one pavilion. The rest are the computer's, or name the pavilion themselves.
const ABOUT_ONE: [&str; 13] = ["status", "top", "access", "accounts", "link", "owner-key", "login", "project", "devices", "sims", "cli-tools", "inventory", "bridge"];
/// Which one a command without `--pavilion` is about: the first, as ever. Once that one was left, the only other one;
/// of several, `status` shows the oldest and the rest ask which.
fn unnamed(all: &[Pav], cmd: &str) -> Result<Option<String>> {
    if all.is_empty() || all.iter().any(|p| p.id.is_none()) || !ABOUT_ONE.contains(&cmd) { return Ok(None); }
    if all.len() > 1 && !matches!(cmd, "status" | "top") { bail!("this computer works for several pavilions. Say which: --pavilion {}", all.iter().map(|p| label(all, p)).collect::<Vec<_>>().join(" or --pavilion ")); }
    Ok(all[0].id.clone())
}

/* ---------------------------------------------------------------- what one may use of this computer */

fn shares_path(d: &Path) -> PathBuf { d.join("shares.json") }
fn shares_in(d: &Path) -> Value { std::fs::read(shares_path(d)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(Value::is_object).unwrap_or_else(|| json!({})) }
fn allows_in(d: &Path, what: &str) -> bool { shares_in(d)[what] == true }
/// Whether this process's pavilion may use that. The first pavilion always could, and still may. A file that is missing
/// or damaged allows nothing. Read each time, so "no" counts at once.
pub fn allows(what: &str) -> bool { state::first() || allows_in(&state::dir(), what) }
/// Whose sign-ins it may use: the first pavilion's owner and the person signed in here, as they were when the person at
/// this computer said yes. Kept, so it goes on after the first pavilion is left; somebody else's sign-in is never lent.
pub fn lenders() -> Vec<String> { shares_in(&state::dir())["lenders"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(String::from)).collect() }
fn at_this_computer() -> Vec<String> {
    let mut v: Vec<String> = state::load_in(&state::root()).ok().map(|s| s.owner_key_id).into_iter().chain(crate::accounts_app::person_key_in(&state::root())).filter(|k| !k.is_empty()).collect();
    v.dedup();
    v
}
/// When this process's pavilion joined, for a choice made before that (screen_here.rs); None for the first.
pub fn joined_at() -> Option<u64> { if state::first() { None } else { Some(shares_in(&state::dir())["joined_at"].as_u64().unwrap_or(u64::MAX)) } }
fn set_share(d: &Path, what: &str, on: bool) -> Result<()> {
    let _one = state::file_lock(&d.join("shares.lock"));
    let mut v = shares_in(d);
    v[what] = json!(on);
    if what == "plans" { let who = at_this_computer(); if on && !who.is_empty() { v["lenders"] = json!(who); } }
    state::write_private(&shares_path(d), &serde_json::to_vec_pretty(&v)?)
}

/* ---------------------------------------------------------------- joining and leaving */

/// Where a new pavilion goes: the root when nothing is joined there (or its pavilion removed this computer), as ever;
/// else a folder of its own. Err when this computer is in it already.
pub fn place_in(root: &Path, gate: &str, pavilion: &str) -> Result<Option<String>> {
    let (all, id) = (list_in(root), folder_of(gate, pavilion));
    if let Some(p) = all.iter().find(|p| folder_of(&p.st.gate, &p.st.pavilion) == id) {
        if p.removed.is_none() { bail!("this computer is in {pavilion} at {} already", host_of(gate)); }
        return Ok(p.id.clone()); // removed there, and joining it again: in its old place
    }
    if leaving_in(root) || leaving_in(&root.join("pavilions").join(&id)) { bail!("this computer is still leaving a pavilion; try again in a minute"); }
    Ok(if all.iter().any(|p| p.id.is_none() && p.removed.is_none()) { Some(id) } else { None })
}
/// Before a join (main.rs `join_with`): this process works for the new pavilion's folder from here on. Returns whether
/// that is one beside the first.
pub fn begin_join(gate: &str, pavilion: &str) -> Result<Joining> {
    // The window or a command named a pavilion already: joining is never done in its name.
    if !state::first() { bail!("join takes no --pavilion: it adds one"); }
    let Some(id) = place_in(&state::root(), gate, pavilion)? else { return Ok(Joining { beside: !beside().is_empty() }) };
    if cfg!(windows) { bail!("on Windows a computer works for one pavilion for now. Leave the other one first: pavilion-node leave <pavilion>"); }
    state::private_dir(&state::pavilions_dir())?;
    state::choose(&id)?;
    state::make_dir()?;
    state::write_private(&shares_path(&state::dir()), &serde_json::to_vec_pretty(&json!({ "joined_at": crate::orders::now_ms() }))?)?;
    Ok(Joining { beside: true })
}
/// A join under way. However it ends, this process is the first pavilion's again after it (the window can join another).
pub struct Joining {
    /// This computer works for another pavilion too.
    pub beside: bool,
}
impl Joining {
    /// Whether the node that runs here takes the new pavilion up by itself: nothing is started again, no job is cut short.
    pub fn taken_up(&self) -> bool { self.beside && state::run_holder_in(&state::root()).is_some() }
}
impl Drop for Joining { fn drop(&mut self) { undo_join(); state::unchoose(); } }
/// A join that didn't finish leaves nothing of the new pavilion: not its key, not its folder.
fn undo_join() {
    if state::first() || state::load().is_ok() { return; }
    if let Err(e) = state::forget_unfinished_join() { eprintln!("the unfinished join's key couldn't be removed: {e}"); return; }
    let _ = remove_folder(&state::dir());
}
fn remove_folder(d: &Path) -> Result<()> {
    let ours = d.parent() == Some(state::pavilions_dir().as_path()) && d.file_name().and_then(|n| n.to_str()).is_some_and(state::folder_ok) && real(d);
    if !ours { bail!("{} isn't a pavilion's folder", d.display()); }
    Ok(std::fs::remove_dir_all(d)?)
}

/// The first pavilion's own files in the root. Everything else there is the computer's or the person's: settings, the
/// other pavilions, updates, sign-ins, models, macOS images, the project folders kept in step.
const FIRST_FILES: [&str; 35] = ["state.json", "state.removed.json", "removed", "node.key", "seq", "keys.json", "trust.json", "access.json", "access-pause.json", "access-uses.json",
    "orders-seen.json", "outbox.json", "link.json", "key-moves.json", "viewers.json", "remote-seen.json", "live-rooms.json", "media-ends.json", "live.json", "inventory-salt", "person.json",
    "paused-pavilion", "bridge.json", "bridge.key", "machine-update", "cut", "kept", "cli-work", "credits.json", "devices", "sims", "sync", "media/jobs", "media/warm", "media/warm-vm"];
fn erase_first(root: &Path) -> Result<()> {
    for n in FIRST_FILES {
        let p = root.join(n);
        let r = match std::fs::symlink_metadata(&p) { Err(_) => continue, Ok(m) if m.is_dir() => std::fs::remove_dir_all(&p), Ok(_) => std::fs::remove_file(&p) };
        r.map_err(|e| anyhow!("{} couldn't be removed ({e})", p.display()))?;
    }
    Ok(())
}
/// `run`, before anything else: the first pavilion was left, and this process took the place of the one that did it.
/// What a last task of that one still wrote goes too; then the root is free for another.
pub fn finish_leaving() {
    let r = state::root();
    if !state::first() || !leaving_in(&r) || r.join("state.json").exists() { return; }
    match erase_first(&r).and_then(|()| Ok(std::fs::remove_file(r.join(LEAVING))?)) { Ok(()) => {} Err(e) => eprintln!("leaving: {e:#}") }
}
/// This process's pavilion goes: its key first (its Keychain item too), then its files. Its sandboxes are gone already.
fn erase_mine() -> Result<()> {
    // Its sign-ins stay the person's, and theirs only: a slot that named nobody was this pavilion's owner's.
    if state::first() { crate::accounts::name_owner()?; }
    state::forget_keys()?;
    if state::first() { erase_first(&state::root()) } else { remove_folder(&state::dir()) }
}

/// `run`: looks each second whether the person takes this pavilion off the computer (`leave`), and does it: its jobs
/// and sandboxes stop, each reported while the link is up, and its files go. The others' work goes on.
pub fn watch_leaving(stop: impl std::future::Future<Output = usize> + Send + 'static) {
    tokio::spawn(async move {
        while !leaving_in(&state::dir()) { tokio::time::sleep(Duration::from_secs(1)).await; }
        eprintln!("leaving this pavilion, as the person at this computer asked");
        let n = stop.await;
        tokio::time::sleep(Duration::from_secs(2)).await; // the jobs' ends go out on the link
        crate::monitor::clear();
        crate::sandbox::sweep().await;
        eprintln!("stopped {n} job(s) and sandbox(es)");
        if let Err(e) = erase_mine() { eprintln!("leaving: {e:#}"); std::process::exit(1); }
        // The first pavilion's process looks after the others: it starts again without one of its own.
        if state::first() { again() }
        std::process::exit(0);
    });
}
/// This program again, in this process's place: the others' processes go on meanwhile (`ROOT_GONE`).
pub fn again() -> ! {
    match std::env::current_exe() { Ok(e) => crate::selfupdate::restart(&e), Err(_) => std::process::exit(75) }
}

async fn leave(args: &[String]) -> Result<()> {
    let yes = args.iter().any(|a| a == "--yes");
    let names: Vec<&String> = args.iter().filter(|a| *a != "--yes").collect();
    let [name] = names.as_slice() else { bail!("usage: pavilion-node leave <pavilion> [--yes]") };
    let all = list();
    let p = find(&all, name)?.clone();
    let words = label(&all, &p);
    if !yes {
        use std::io::{BufRead, IsTerminal};
        if !std::io::stdin().is_terminal() { bail!("add --yes to leave {words} without a question"); }
        eprint!("Leave {words} at {}? What this computer runs for it stops, and its key here is deleted. Type y to go on: ", p.host());
        let mut a = String::new();
        std::io::stdin().lock().read_line(&mut a)?;
        if !matches!(a.trim().to_lowercase().as_str(), "y" | "yes") { println!("Nothing changed."); return Ok(()); }
    }
    if let Some(id) = &p.id { if state::first() { state::choose(id)?; } }
    // From here on this process is that pavilion's, or it touches nothing: `--pavilion` named another one.
    if state::chosen() != p.id.as_deref() || state::dir() != p.dir { bail!("leave takes no --pavilion: name the pavilion once"); }
    state::write_private(&p.dir.join(LEAVING), b"")?;
    // Its running node does it; without one, or if it doesn't within a minute, this command does.
    let until = Instant::now() + Duration::from_secs(60);
    while state::run_holder_in(&p.dir).is_some() && p.dir.join("state.json").exists() {
        if Instant::now() > until { bail!("the node that runs didn't answer within a minute. Restart it (pavilion-node service restart), then run this again"); }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if p.dir.join("state.json").exists() { crate::sandbox::sweep().await; erase_mine()?; }
    if p.id.is_some() {
        // Its process has ended, or ends now; whatever it still wrote goes with the folder.
        while state::run_holder_in(&p.dir).is_some() && Instant::now() < until { tokio::time::sleep(Duration::from_millis(250)).await; }
        if real(&p.dir) { remove_folder(&p.dir)?; }
    } else if state::run_holder_in(&p.dir).is_none() { finish_leaving(); }
    println!("This computer left {words}. In its console it stays as offline until somebody removes it there (Machines).");
    let left = list();
    println!("{}", if left.is_empty() { "It is in no pavilion now.".to_string() } else { format!("Still in: {}.", left.iter().map(|p| label(&left, p)).collect::<Vec<_>>().join(", ")) });
    Ok(())
}
pub async fn leave_cli(args: &[String]) -> Result<()> { leave(args).await }

/* ---------------------------------------------------------------- the list */

/// Every pavilion here as the menu app and `status --json` read it. Only for the person at this computer.
pub fn view() -> Vec<Value> { view_in(&state::root(), &|d| state::run_holder_in(d)) }
fn view_in(root: &Path, holder: &dyn Fn(&Path) -> Option<u32>) -> Vec<Value> {
    let all = list_in(root);
    all.iter().map(|p| {
        let live = holder(&p.dir).and_then(|pid| crate::monitor::read_live_in(&p.dir, Some(pid)));
        let n = |k: &str| live.as_ref().and_then(|l| l["work"][k].as_array()).map_or(0, Vec::len);
        let connected = live.as_ref().is_some_and(|l| l["gate"]["connected"] == true);
        let (paused, all_paused) = (p.dir.join("paused-pavilion").exists(), root.join("paused").exists());
        let state = if p.removed.is_some() { "removed" } else if paused || all_paused { "paused" } else if live.is_none() { "stopped" } else if connected { "connected" } else { "connecting" };
        json!({
            "id": p.key(), "name": p.st.pavilion, "label": label(&all, p), "host": p.host(), "machine": p.st.machine, "first": p.id.is_none(), "state": state,
            "paused": paused, "why": p.removed.clone().or(live.as_ref().and_then(|l| l["gate"]["error"].as_str()).filter(|e| !connected && !e.is_empty()).map(String::from)),
            "running": n("running"), "waiting": n("waiting"),
            "shares": SHARES.iter().map(|s| (s.to_string(), json!(p.id.is_none() || allows_in(&p.dir, s)))).collect::<serde_json::Map<_, _>>(),
        })
    }).collect()
}
/// What each pavilion's process says it does now, for the one list of the person here; nothing while there is one pavilion.
pub struct Live { pub label: String, /** Its sandboxes' tag (state::box_tag), empty for the first. */ pub tag: String, pub live: Value }
pub fn lives() -> Vec<Live> {
    let all = list();
    if all.len() < 2 { return vec![]; }
    all.iter().map(|p| Live { label: label(&all, p), tag: state::box_tag_of(p.id.as_deref()).trim_end_matches('-').into(),
        live: state::run_holder_in(&p.dir).and_then(|pid| crate::monitor::read_live_in(&p.dir, Some(pid))).unwrap_or(Value::Null) }).collect()
}
pub fn line(v: &Value) -> String {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let how = match s("state").as_str() {
        "connected" => "connected".to_string(), "paused" => "paused".into(), "removed" => format!("removed by the pavilion ({})", s("why")), "stopped" => "not running".into(),
        _ => if s("why").is_empty() { "connecting".into() } else { format!("not connected: {}", s("why")) },
    };
    let (run, wait) = (v["running"].as_u64().unwrap_or(0), v["waiting"].as_u64().unwrap_or(0));
    let work = match (run, wait) { (0, 0) => String::new(), (r, 0) => format!(" · {r} running"), (r, w) => format!(" · {r} running, {w} waiting") };
    let may: Vec<&str> = if v["first"] == true { vec![] } else { SHARES.iter().filter(|k| v["shares"][**k] == true).copied().collect() };
    format!("{:<24} {:<32} {how}{work}{}", s("label"), s("host"), if may.is_empty() { String::new() } else { format!(" · may use: {}", may.join(", ")) })
}
pub async fn cli(args: &[String]) -> Result<()> {
    let w: Vec<&str> = args.iter().map(String::as_str).collect();
    match w.as_slice() {
        [] | ["list"] => {
            let all = view();
            if all.is_empty() { println!("This computer is in no pavilion yet: pavilion-node join"); }
            for v in &all { println!("{}", line(v)); }
            if all.len() == 1 { println!("\nTo work for another one too: pavilion-node join"); }
            Ok(())
        }
        ["--json"] => { println!("{}", serde_json::to_string(&json!({ "v": 1, "pavilions": view() }))?); Ok(()) }
        [op @ ("allow" | "deny"), name, what] if SHARES.contains(what) => {
            let all = list();
            let p = find(&all, name)?;
            if p.id.is_none() { bail!("{} is the first pavilion here: it uses this computer as its limits say (pavilion-node ceiling show)", label(&all, p)); }
            set_share(&p.dir, what, *op == "allow")?;
            println!("{} {} use {}.", label(&all, p), if *op == "allow" { "may" } else { "may not" }, share_words(what));
            Ok(())
        }
        _ => bail!("usage: pavilion-node pavilions [--json] | allow|deny <pavilion> {}", SHARES.join("|")),
    }
}

/* ---------------------------------------------------------------- the others' processes */

/// How long another pavilion's process goes on without the first one's: that one may be starting again (an update).
const ROOT_GONE: Duration = Duration::from_secs(60);
const LOOK: Duration = Duration::from_secs(2);

struct Kid { child: std::process::Child, since: Instant }
/// When a process that ended is started again: at once after a minute's life, else 5 s, 10 s… up to 5 minutes.
fn wait_after(fails: u32) -> Duration { Duration::from_secs((5u64 << fails.min(6)).min(300)) }

fn start(p: &Pav) -> Result<std::process::Child> {
    let id = p.id.as_deref().ok_or_else(|| anyhow!("the first pavilion's process is this one"))?;
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; o.mode(0o600).custom_flags(libc::O_NOFOLLOW); }
    let log = o.open(log_in(&p.dir))?;
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.args(["run", "--pavilion", id]).stdout(log.try_clone()?).stderr(log);
    // Windows has no way to ask a program of ours to stop: this pipe closing says it (`watch_parent`).
    c.stdin(if cfg!(windows) { std::process::Stdio::piped() } else { std::process::Stdio::null() });
    Ok(c.spawn()?)
}
/// Its own words go in its own folder, never among another pavilion's.
pub fn log_in(d: &Path) -> PathBuf { d.join("node.err.log") }

static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The first `run` keeps one process for each other pavilion, for as long as it runs. One that is there already (this
/// program started again in its place) is left as it is; one of an older version is asked to stop, and started again.
pub async fn supervise() {
    let mut kids: std::collections::HashMap<String, Kid> = Default::default();
    let mut fails: std::collections::HashMap<String, (u32, Instant)> = Default::default();
    loop {
        if STOPPING.load(std::sync::atomic::Ordering::SeqCst) { return; }
        let want = beside();
        // Those that ended, this program's own children from before a restart in place too.
        kids.retain(|id, k| match k.child.try_wait() {
            Ok(None) => true,
            r => {
                let long = k.since.elapsed() > Duration::from_secs(60);
                let n = if long { 0 } else { fails.get(id).map_or(0, |f| f.0) + 1 };
                fails.insert(id.clone(), (n, Instant::now()));
                if want.iter().any(|p| p.id.as_deref() == Some(id)) { eprintln!("a pavilion's process ended ({}); it starts again", r.ok().flatten().map(|s| s.to_string()).unwrap_or_default()); }
                false
            }
        });
        for p in &want {
            let id = p.id.clone().unwrap_or_default();
            if let Some(pid) = state::run_holder_in(&p.dir) {
                if !kids.contains_key(&id) {
                    let v = crate::monitor::read_live_in(&p.dir, Some(pid));
                    if v.as_ref().is_some_and(|v| v["version"] != env!("CARGO_PKG_VERSION")) { ask_to_stop(pid); }
                }
                continue;
            }
            if kids.contains_key(&id) || fails.get(&id).is_some_and(|(n, at)| at.elapsed() < if *n == 0 { Duration::ZERO } else { wait_after(*n - 1) }) { continue; }
            match start(p) {
                Ok(child) => { eprintln!("started a process for another pavilion of this computer (pid {})", child.id()); kids.insert(id, Kid { child, since: Instant::now() }); }
                Err(e) => { let n = fails.get(&id).map_or(0, |f| f.0) + 1; if n == 1 { eprintln!("couldn't start a process for another pavilion: {e:#}"); } fails.insert(id, (n, Instant::now())); }
            }
        }
        #[cfg(unix)]
        reap_adopted(&kids);
        tokio::time::sleep(LOOK).await;
    }
}
/// Children this process had before it started again in its own place: their ends are read, or they would stay listed.
/// Only by a number that isn't one of the children it knows, so nobody else's wait is taken away.
#[cfg(unix)]
fn reap_adopted(kids: &std::collections::HashMap<String, Kid>) {
    static SEEN: std::sync::Mutex<std::collections::BTreeSet<u32>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
    for p in beside() { if let Some(pid) = state::run_holder_in(&p.dir) { seen.insert(pid); } }
    seen.retain(|pid| !kids.values().any(|k| k.child.id() == *pid) && unsafe { libc::waitpid(*pid as i32, std::ptr::null_mut(), libc::WNOHANG) } == 0);
}
#[cfg(unix)]
fn ask_to_stop(pid: u32) { if pid > 1 { unsafe { libc::kill(pid as i32, libc::SIGTERM); } } }
#[cfg(not(unix))]
fn ask_to_stop(_: u32) {}

/// The first `run` is stopping (or starts a new version): the others' processes save their work and stop too.
/// `ask`: said to them; `wait`: until they have, so launchd or systemd doesn't end them first.
pub fn stop_ask() {
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    if !state::first() { return; }
    for p in list().iter().filter(|p| p.id.is_some()) { if let Some(pid) = state::run_holder_in(&p.dir) { ask_to_stop(pid); } }
}
pub fn stop_wait(most: Duration) {
    if !state::first() { return; }
    let until = Instant::now() + most;
    let dirs: Vec<PathBuf> = list().into_iter().filter(|p| p.id.is_some()).map(|p| p.dir).collect();
    while Instant::now() < until && dirs.iter().any(|d| state::run_holder_in(d).is_some()) { std::thread::sleep(Duration::from_millis(200)); }
}

/// `run` when this computer left its first pavilion and still works for others: it looks after them and the computer, and
/// starts again as before once it joins one in that place.
pub async fn look_after() -> Result<()> {
    eprintln!("this process looks after this computer's other pavilions");
    crate::monitor::spawn_writer();
    tokio::spawn(crate::selfupdate::run_loop());
    tokio::spawn(crate::packages::run_loop());
    tokio::spawn(supervise());
    tokio::spawn(async {
        #[cfg(unix)]
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        #[cfg(unix)]
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        #[cfg(windows)]
        crate::platform::windows::wait_for_stop().await;
        stop_ask();
        crate::monitor::clear();
        stop_wait(Duration::from_secs(17));
        std::process::exit(0);
    });
    let (mut watch, mut proved) = (crate::guard::Watch::default(), false);
    loop {
        tokio::time::sleep(LOOK).await;
        if state::load().is_ok() && state::removed().is_none() { eprintln!("this computer joined a pavilion in the first place again"); again(); }
        let s = crate::guard::sample();
        let growth = watch.push(s.clone());
        let (level, why) = watch.level(&s, &crate::guard::Limits::configured(&s), growth);
        crate::monitor::guard_level(level, &why, growth);
        crate::selfupdate::set_jobs(crate::turns::others_jobs());
        // A new version proves itself when one of the pavilions' links is up.
        if !proved && beside().iter().any(|p| state::run_holder_in(&p.dir).and_then(|pid| crate::monitor::read_live_in(&p.dir, Some(pid))).is_some_and(|v| v["gate"]["connected"] == true && v["version"] == env!("CARGO_PKG_VERSION"))) {
            proved = true; crate::rollback::healthy();
        }
    }
}
/// Whether the first place is empty while others are joined.
pub fn only_beside() -> bool { !list().iter().any(|p| p.id.is_none() && p.removed.is_none()) && !beside().is_empty() }

/// In another pavilion's process: resolves when the first `run` is gone for good, however that ended, so nothing works
/// on without the pause, the updates and the guard's line it looks after.
pub async fn parent_gone() {
    if state::first() { return std::future::pending().await; }
    #[cfg(windows)]
    { use tokio::io::AsyncReadExt; let mut b = [0u8; 1]; while matches!(tokio::io::stdin().read(&mut b).await, Ok(n) if n > 0) {} }
    #[cfg(not(windows))]
    {
        let mut gone: Option<Instant> = None;
        loop {
            if state::run_holder_in(&state::root()).is_some() { gone = None; } else if gone.get_or_insert_with(Instant::now).elapsed() > ROOT_GONE { return; }
            tokio::time::sleep(LOOK).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pav-many-{n}-{}-{:x}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn st(gate: &str, pavilion: &str) -> State { State { gate: gate.into(), pavilion: pavilion.into(), machine: "mch_1".into(), name: "mac".into(), pavilion_key: "k".into(), ..Default::default() } }
    fn put(d: &Path, s: &State) { std::fs::create_dir_all(d).unwrap(); state::write_private(&d.join("state.json"), &serde_json::to_vec(s).unwrap()).unwrap(); }
    const PROD: &str = "https://cloudpavilion.net";
    const STAGING: &str = "https://staging.cloudpavilion.net";
    fn two(n: &str) -> (PathBuf, String) {
        let r = root(n);
        put(&r, &st(PROD, "acme"));
        let id = folder_of(STAGING, "acme");
        put(&r.join("pavilions").join(&id), &st(STAGING, "acme"));
        (r, id)
    }

    #[test]
    fn todays_single_pavilion_is_the_first_and_stays_where_it_is() {
        let r = root("one");
        put(&r, &st(PROD, "acme"));
        let before = std::fs::read(r.join("state.json")).unwrap();
        let all = list_in(&r);
        assert_eq!((all.len(), all[0].id.clone(), all[0].dir.clone()), (1, None, r.clone()));
        assert_eq!(std::fs::read(r.join("state.json")).unwrap(), before);
        assert!(!r.join("pavilions").exists() && !r.join("machine").exists(), "nothing new is made for one pavilion");
        // The next one goes beside it, never over it; the same one isn't joined twice.
        let id = place_in(&r, STAGING, "acme").unwrap().unwrap();
        assert!(state::folder_ok(&id));
        assert!(place_in(&r, PROD, "acme").unwrap_err().to_string().contains("already"));
        assert!(place_in(&r, "https://CloudPavilion.net/", "acme").is_err(), "the same address, written differently");
        // Removed by its pavilion: its place is free again, as before.
        std::fs::write(r.join("removed"), "removed").unwrap();
        assert_eq!(place_in(&r, STAGING, "acme").unwrap(), None);
        assert_eq!(place_in(&r, PROD, "acme").unwrap(), None);
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn a_name_two_share_needs_its_address() {
        let (r, id) = two("names");
        let all = list_in(&r);
        assert_eq!(all.iter().map(|p| label(&all, p)).collect::<Vec<_>>(), ["acme@cloudpavilion.net", "acme@staging.cloudpavilion.net"]);
        assert!(find(&all, "acme").unwrap_err().to_string().contains("Say which"));
        assert_eq!(find(&all, "ACME@staging.cloudpavilion.net").unwrap().id.as_deref(), Some(id.as_str()));
        assert_eq!(find(&all, &id).unwrap().st.gate, STAGING);
        assert_eq!(find(&all, "first").unwrap().st.gate, PROD);
        assert!(find(&all, "../..").unwrap_err().to_string().contains("isn't in a pavilion"));
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn only_folders_this_node_names_count_and_never_a_link() {
        let (r, id) = two("links");
        let pavs = r.join("pavilions");
        for bad in ["..", "pv-", "pv-0123456789AB", "pv-0123456789abc", "acme", "pv-01234567/9ab"] { assert!(!state::folder_ok(bad), "{bad}"); }
        put(&pavs.join("somebody"), &st(PROD, "other"));
        #[cfg(unix)] std::os::unix::fs::symlink(&r, pavs.join("pv-ffffffffffff")).unwrap();
        assert_eq!(list_in(&r).iter().map(|p| p.id.clone()).collect::<Vec<_>>(), [None, Some(id)]);
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn a_second_pavilion_may_use_nothing_of_the_persons_until_they_say_so() {
        let (r, id) = two("shares");
        let d = r.join("pavilions").join(&id);
        for s in SHARES { assert!(!allows_in(&d, s)); }
        std::fs::write(d.join("shares.json"), "{oops").unwrap();
        for s in SHARES { assert!(!allows_in(&d, s), "damaged: nothing"); }
        std::fs::remove_file(d.join("shares.json")).unwrap();
        set_share(&d, "plans", true).unwrap();
        assert!(allows_in(&d, "plans") && !allows_in(&d, "devices") && !allows_in(&d, "network"));
        set_share(&d, "plans", false).unwrap();
        assert!(!allows_in(&d, "plans"));
        let v = view_in(&r, &|_| None);
        assert_eq!((v[0]["shares"]["plans"].clone(), v[1]["shares"]["plans"].clone()), (json!(true), json!(false)));
        assert_eq!((v[0]["state"].as_str(), v[1]["label"].as_str()), (Some("stopped"), Some("acme@staging.cloudpavilion.net")));
        let _ = std::fs::remove_dir_all(&r);
    }
    #[test]
    fn leaving_the_first_removes_its_own_files_and_nothing_else() {
        let (r, id) = two("leave");
        for f in ["node.key", "keys.json", "outbox.json", "config.json", "accounts.json", "service-keys.json", "screen-here.json", "paused", "run.lock"] { std::fs::write(r.join(f), "x").unwrap(); }
        for d in ["cut", "kept", "macos-vm", "update-keep", "models", "sync", "machine", "plan-locks"] { std::fs::create_dir_all(r.join(d)).unwrap(); std::fs::write(r.join(d).join("f"), "x").unwrap(); }
        std::fs::write(r.join(LEAVING), "").unwrap();
        assert_eq!(list_in(&r).len(), 1, "one that is being left is not counted any more");
        assert!(place_in(&r, "https://third.example", "x").unwrap_err().to_string().contains("still leaving"));
        erase_first(&r).unwrap();
        for gone in ["state.json", "node.key", "keys.json", "outbox.json", "cut", "kept", "sync"] { assert!(!r.join(gone).exists(), "{gone}"); }
        for kept in ["config.json", "accounts.json", "service-keys.json", "screen-here.json", "paused", "run.lock", "macos-vm/f", "update-keep/f", "models/f", "machine/f", "plan-locks/f"] { assert!(r.join(kept).exists(), "{kept}"); }
        std::fs::remove_file(r.join(LEAVING)).unwrap();
        let all = list_in(&r);
        assert_eq!((all.len(), all[0].id.as_deref()), (1, Some(id.as_str())));
        // With the first gone, a command means the only one left; the computer's own commands mean the computer.
        assert_eq!(unnamed(&all, "status").unwrap().as_deref(), Some(id.as_str()));
        assert_eq!((unnamed(&all, "pause").unwrap(), unnamed(&all, "run").unwrap()), (None, None));
        assert_eq!(place_in(&r, "https://third.example", "x").unwrap(), None, "the root is free for the next");
        let _ = std::fs::remove_dir_all(&r);
    }
    /// A file the node starts keeping in a pavilion's folder has to be thought of here: its own, or the computer's.
    #[test]
    fn every_file_the_node_keeps_is_known_to_be_one_pavilions_or_the_computers() {
        const COMPUTERS: [&str; 23] = ["config.json", "config.lock", "paused", "run.lock", "accounts.lock", "plan-locks", "to-erase", "slots", "media", "models", "openh264",
            "macos-vm", "update", "release-seen.json", "packages.json", "updates.sh", "container-apiserver.plist", "firewall/firewall.sh", "task.xml", "screen-here.json", "screen-taken.json", "config.json", "shares.lock"];
        let src = [include_str!("access.rs"), include_str!("accounts.rs"), include_str!("cli.rs"), include_str!("cut.rs"), include_str!("devices/mod.rs"), include_str!("guard.rs"), include_str!("keep.rs"),
            include_str!("key_moves.rs"), include_str!("link_sign.rs"), include_str!("live_calls.rs"), include_str!("machine_update.rs"), include_str!("main.rs"), include_str!("media/catalog.rs"),
            include_str!("media/ends.rs"), include_str!("media/mod.rs"), include_str!("monitor.rs"), include_str!("openh264.rs"), include_str!("orders.rs"), include_str!("outbox.rs"), include_str!("packages.rs"),
            include_str!("platform/mod.rs"), include_str!("probe.rs"), include_str!("project_sync.rs"), include_str!("remote.rs"), include_str!("sandbox/macos_vm.rs"), include_str!("screen_here.rs"),
            include_str!("selfupdate.rs"), include_str!("sims.rs"), include_str!("state.rs"), include_str!("viewer.rs")];
        let mut seen = 0;
        for s in src {
            for part in s.split("state::dir().join(\"").skip(1).chain(s.split("fn key_file() -> PathBuf { dir().join(\"").skip(1)) {
                let n = part.split('"').next().unwrap();
                seen += 1;
                assert!(FIRST_FILES.contains(&n) || COMPUTERS.contains(&n), "{n}: is it one pavilion's (FIRST_FILES) or the computer's?");
            }
        }
        assert!(seen > 20, "{seen}");
    }
    #[test]
    fn a_process_that_keeps_ending_is_started_less_and_less_often() {
        assert_eq!([0, 1, 3, 6, 60].map(|n| wait_after(n).as_secs()), [5, 10, 40, 300, 300]);
    }
}
