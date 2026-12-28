//! pavilion-node: your own machine in a Cloud Pavilion (docs/MACHINES.md). Phase 0.
//!
//!   pavilion-node join [<CODE>|<link>]   the eight characters from Machines › Pair a machine (or its QR), or the link
//!                             from Machines › Add a machine; with neither, paste one when asked (kept out of shell
//!                             history). A link shows a 6-digit code to type in the console (onboard.rs, ONBOARDING.md §5)
//!   pavilion-node accounts [add claude|codex|gemini <label>|disable|enable|remove <label>]   your own plan kept on this
//!                             machine as a named slot; the pavilion sees the label, the provider and its state only
//!                             (accounts.rs, slot_auth.rs, WORK-ROUTING §9). Plan logins stay on your machine; the
//!                             pavilion's vault holds API keys only
//!   pavilion-node login claude|codex   the same as `accounts add` (it says so): the vault path for plan logins is
//!                             retired (onboard.rs, ONBOARDING §6)
//!   pavilion-node run         stay connected; run jobs in fresh sandboxes; guard memory and disk; host the Steward and orchestrators (roles.rs)
//!   pavilion-node inventory [software|lan]   print exactly what this machine reports (its software list and LAN devices go separately)
//!   pavilion-node guard       memory, disk, level and slots right now
//!   pavilion-node pavilions   the pavilions this computer works for; `join` adds one, `leave <pavilion>` takes it out of
//!                             one, `--pavilion <pavilion>` says which one a command is about (pavilions.rs)
//!   pavilion-node status      which pavilion this machine belongs to
//!   pavilion-node status --json [--follow]   everything this computer does for the pavilion, as JSON, read only:
//!                             VMs, work, guard, CPU, memory, drives, network, Gate link (monitor.rs, MACHINES.md §5d)
//!   pavilion-node top         the same, live in the terminal
//!   pavilion-node monitor     macOS: the same in a window and the menu bar (Pavilion Monitor.app, inside Pavilion Node.app),
//!                             with Start, Pause, Resume and Restart, which run these same commands
//!   pavilion-node storage [folder]   where VM images and disks live, e.g. a folder on an external drive
//!   pavilion-node space [--json] | free <id>… --yes | grow <GiB> --yes | connect <disk>   macOS: what fills that storage,
//!                             removing what nothing uses, making it bigger, and this computer's disks (space.rs)
//!   pavilion-node models …    the media model catalog, where models live, add and verify one (media/store.rs)
//!   pavilion-node wsl …       Windows: install, check or remove the WSL distro jobs run in (sandbox/wsl.rs)
//!   pavilion-node service install|uninstall|status   start `run` by itself at login: a LaunchAgent on macOS, a systemd
//!                             user unit on Linux (platform/service.rs), Task Scheduler on Windows (platform/windows.rs).
//!                             `join` installs it
//!   pavilion-node service start|stop|restart   the same service, now, as this user (start installs it if it isn't;
//!                             never a second node beside a running one). The monitor's Start button runs `service start`
//!   pavilion-node update helper      (Linux) the script that updates packages, for an administrator to install (packages.rs)
//!   pavilion-node update [--check]   look for a newer release signed by a release key and still current, and install it (selfupdate.rs)
//!   pavilion-node project push|pull <project> <folder>   a project's files to and from the pavilion (project.rs)
//!   pavilion-node project sync <project> <folder>        keeps a folder and a project's files in step until stopped (project_sync.rs)
//!   pavilion-node devices status|history|scan …   device actions on this computer (devices/, docs/DEVICES.md)
//!   pavilion-node bridge add <broker> … | code | status | run | remove   a LAN broker's plugs and sensors as connected
//!                             devices, with this machine as their gateway (bridge.rs, docs/IOT.md step 6)
//!   pavilion-node setup       macOS: the window that installs, joins and loads the firewall rule (setup.rs). Opening
//!                             Pavilion Node.app from Finder opens it too, or the monitor once this computer has joined
//!   pavilion-node h264 on|off|status|license   Cisco's openh264 for H.264 sandbox streams, downloaded from Cisco
//!                             only when the owner switches it on (openh264.rs, docs/STREAMS.md step 7)
mod access;
mod accounts;
mod accounts_app;
mod add_ssh;
mod blake2b;
mod bridge;
mod mqtt_ws;
mod agent;
mod broker;
mod bzip2;
mod ceiling;
mod crowd;
mod cut;
mod cli;
mod devices;
mod guard;
mod hardware;
mod asc;
#[cfg(unix)]
mod ios;
mod keep;
mod inventory;
mod lan;
mod probe;
mod pty;
mod software;
mod link;
mod link_sign;
mod key_moves;
mod one_shot;
mod live;
mod live_agent;
mod live_calls;
mod media;
mod minisign;
mod model_guard;
mod visible;
mod visible_tables;
mod monitor;
mod onboard;
mod openh264;
mod orders;
mod outbox;
mod packages;
mod pavilions;
mod plan_box;
mod agent_image;
mod job_sources;
mod plan_usage;
mod platform;
mod project;
mod project_sync;
mod relay;
mod remote;
mod release_keys;
mod roles;
mod rollback;
mod rtc;
mod sandbox;
mod show;
mod spent;
mod screen;
mod screen_here;
mod selfupdate;
mod stream;
mod signing;
mod rekey;
#[cfg(target_os = "macos")]
mod setup;
#[cfg(target_os = "macos")]
mod terminal;
mod viewer;
#[cfg(target_os = "macos")]
mod keychain;
mod sims;
mod slot_auth;
mod space;
mod state;
mod task_door;
mod tls;
mod turns;
mod proxy;
mod machine_update;
mod private_net;

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use signing::{b64, commit_to, join_code, key_id, random_b64, sha256, signed_headers, verify_member};
use std::time::Duration;

/// A path set in the environment, for a development build only: in a release any program of the same user could set it
/// (`launchctl setenv`) and put its own helper in the place of the one that asks the person (audit, 27 Dec 2026).
fn dev_env(name: &str) -> Option<String> { if cfg!(debug_assertions) { std::env::var(name).ok().filter(|v| !v.is_empty()) } else { None } }

/// `pavilion-node link [accept-unsigned]` (link_sign.rs, docs/STREAMS.md §2d): whether the pavilion signs its stream, media,
/// role and stop messages; `accept-unsigned` takes them unsigned again, after a pavilion went back to an older version.
fn link_cmd(args: &[String]) -> Result<()> {
    let st = state::load()?;
    match args.first().map(String::as_str) {
        None => println!("{}", link_sign::status_line(&st)),
        Some("accept-unsigned") => println!("{}", if link_sign::forget()? { "This machine takes the pavilion's messages unsigned until it sees them signed again. Only right if its owner knows the pavilion went back to an older version." } else { "Nothing to change: this machine doesn't require them signed." }),
        _ => bail!("usage: pavilion-node link [accept-unsigned]"),
    }
    Ok(())
}

/// `pavilion-node owner-key <key id> <public key> [Ed25519|P-256]`: the owner lost the browser that confirmed this machine,
/// so it trusts another of their own browser keys instead (docs/MACHINE-ACCESS.md §4b). Run at the machine: being here is
/// what lets you. Only before any allow list (after one, the list's owners sign its next version). The Gate follows it
/// only when the new key is the same person's, still a member (src/machine-access-store.ts followOwnerKey). The machine's
/// settings page in the console shows this command, filled in for the browser it is open in.
fn owner_key(args: &[String]) -> Result<()> {
    let (Some(id), Some(public)) = (args.first(), args.get(1)) else { bail!("usage: pavilion-node owner-key <key id> <public key> [Ed25519|P-256]") };
    let alg = args.get(2).map(String::as_str).unwrap_or("Ed25519");
    if orders::key_id_of(alg, public).as_deref() != Some(id.as_str()) { bail!("that public key isn't the key {id} ({alg}): nothing changed"); }
    let mut st = state::load()?;
    if !matches!(access::load(&st), access::Held::None) { bail!("this machine holds an allow list: one of its owners signs the next version in the console. Nothing changed"); }
    if st.owner_key_id == *id { println!("It already trusts {id}."); return Ok(()); }
    let before = std::mem::replace(&mut st.owner_key_id, id.clone());
    st.owner_alg = alg.into();
    st.owner_public_key = public.clone();
    state::save(&st)?;
    println!("It now trusts {id} instead of {before}. Restart the node (pavilion-node service restart) so it reports the change; the pavilion follows it only if {id} is the same person's key.");
    Ok(())
}

#[tokio::main]
async fn main() {
    // Every TLS connection after this one uses aws-lc-rs with hybrid post-quantum key exchange first (tls.rs).
    tls::install();
    // `--pavilion <name>`: which one a command is about, when this computer works for several (pavilions.rs).
    let mut args = match pavilions::choose_from(std::env::args().skip(1).collect()) { Ok(a) => a, Err(e) => { eprintln!("error: {e:#}"); std::process::exit(1) } };
    let cmd = if args.is_empty() { String::new() } else { args.remove(0) };
    let r = match cmd.as_str() {
        #[cfg(target_os = "macos")]
        "" if setup::opened_as_app() => setup::opened(),
        #[cfg(target_os = "macos")]
        "setup" => setup::cli(&args).await,
        "version" | "--version" | "-V" => { println!("pavilion-node {}", env!("CARGO_PKG_VERSION")); Ok(()) }
        "pause" => pause(true).await,
        "link" => link_cmd(&args),
        "owner-key" => owner_key(&args),
        "resume" => pause(false).await,
        "access" => access::cli(&args),
        "screen" => screen_here::cli(&args),
        "pavilions" => pavilions::cli(&args).await,
        "leave" => pavilions::leave_cli(&args).await,
        "join" => onboard::join(&args).await,
        "add" => add_ssh::cli(&args).await,
        "login" => onboard::login(&args).await,
        "accounts" => accounts::cli(&args).await,
        "agent-image" => agent_image::cli().await,
        "run" => run().await,
        "inventory" => inventory::cli(args.first().map(String::as_str)).await,
        "guard" => { guard_now(); Ok(()) }
        "storage" => storage(args.first().cloned()).await,
        "space" => space::cli(&args).await,
        #[cfg(unix)]
        "macos-image" => sandbox::macos_image::cli(&args).await,
        "exposure" => exposure().await,
        "live" => live_agent::cli(&args),
        "models" => media::store::cli(&args).await,
        "project" => project::cli(&args).await,
        "devices" => devices::cli(&args).await,
        "bridge" => bridge::cli(&args).await,
        "cli-tools" => cli::cli(&args),
        "h264" => openh264::cli(&args).await,
        "sims" => sims::cli(&args),
        "ceiling" if args.first().map(String::as_str) == Some("remote") => match ceiling::remote_lines(&args[1..]) {
            Ok(s) => { println!("Add this to {} (root's file; this command never writes it):\n\n{s}", ceiling::path().display()); Ok(()) }
            Err(e) => Err(anyhow!(e)),
        },
        "ceiling" if args.first().map(String::as_str) == Some("network") => match ceiling::network_lines(&args[1..]) {
            Ok(s) => { println!("Put this in {} in place of any network: section there (root's file; this command never writes it, e.g. sudo nano it), then pavilion-node status shows what it reaches:\n\n{s}", ceiling::path().display()); Ok(()) }
            Err(e) => Err(anyhow!(e)),
        },
        "ceiling" if args.first().map(String::as_str) == Some("jobs") => match ceiling::jobs_lines(&args[1..]) {
            Ok(s) => { println!("Put this in {} in place of any jobs: section there (root's file; this command never writes it, e.g. sudo nano it), then pavilion-node status shows it:\n\n{s}\nKinds: {}\nImages: only this node's own, unless the section lists others (images: name, name) or says images: any", ceiling::path().display(), ceiling::JOB_KINDS.join(", ")); Ok(()) }
            Err(e) => Err(anyhow!(e)),
        },
        "ceiling" if args.first().map(String::as_str) == Some("unsupervised") => {
            println!("Before this computer joins, add this line to {} (root's file; this command never writes it):\n\nsupervised: no\n\nIt then shares everything it can do with everyone in the pavilion, and only installing and joining it again changes that.", ceiling::path().display());
            Ok(())
        }
        "ceiling" => ceiling::cli(&args),
        "status" if args.iter().any(|a| a == "--json") => monitor::status_json(args.iter().any(|a| a == "--follow")).await,
        "top" => monitor::top().await,
        "monitor" => open_monitor(),
        "keep-awake" => platform::awake::cli(&args),
        "settings" => monitor::settings_cli(&args),
        "update" => selfupdate::cli(&args).await,
        "status" => state::load().map(|s| println!("{}{}{} · pavilion {} · machine {} · last event {}\nkey: {}\n{}\n{}",
                state::removed().map(|w| format!("REMOVED: {w}\n")).unwrap_or_default(), if state::paused() { "PAUSED (pavilion-node resume starts it again)\n" } else { "" },
                s.name, s.pavilion, s.machine, s.last_seq, state::key_place(), guard::SwapRule::configured().describe(), ceiling::status_line()))
            .map(|()| println!("{}\n{}\nupdates: {}", orders::status_line(), access::status_line(), selfupdate::status()))
            .map(|()| if pavilions::list().len() > 1 { println!("\nThis computer works for {} pavilions:", pavilions::list().len()); for v in pavilions::view() { println!("  {}", pavilions::line(&v)); } }),
        #[cfg(windows)]
        "wsl" => sandbox::wsl::cli(&args).await,
        #[cfg(windows)]
        "service" => platform::windows::service(&args),
        #[cfg(unix)]
        "service" => platform::service::cli(&args),
        #[cfg(not(windows))]
        "wsl" => Err(anyhow!("`{cmd}` is for Windows")),
        _ => { eprintln!("usage: pavilion-node version | pause [--pavilion <pavilion>] | resume [--pavilion <pavilion>] | pavilions [--json | allow|deny <pavilion> plans|devices|network] | leave <pavilion> [--yes] | access [--json|pause [<why>]|resume] | screen [nobody|ask|let] | join [<CODE> [--gate <url>] | <link>] | link [accept-unsigned] | owner-key <key id> <public key> | add ssh [user@]host [--port N] | login claude|codex | accounts [add claude <label>|disable|enable|remove <label>] | run | inventory [software|lan] | guard | status [--json [--follow]] | top | monitor | settings [--json] | keep-awake [off|working|always] | storage [folder] | macos-image [create|prepare|finish|remove <name>] | exposure | models [storage|add|verify] | project push|pull|sync <project> <folder> | devices status|history|scan … | bridge add <broker>|code|status|run|remove | cli-tools [list|add|remove] | h264 [on|off|status|license] | sims [on|off|status|urls public|local] | ceiling show|draft|jobs [kinds]|unsupervised|remote …|network host:port… | update [--check|helper] | service [install|uninstall|status|start|stop|restart]{}",
            if cfg!(windows) { " | wsl [install <rootfs.tar>|status|remove]" } else { "" }); std::process::exit(2) }
    };
    if let Err(e) = r { eprintln!("error: {e:#}"); std::process::exit(1); }
}

/// The owner's stop switch, at the machine (security audit 3 Dec 2026, M6): a full stop. The running node, within two
/// seconds, stops every job (each reported as stopped), every sandbox and VM it started (warm ones, roles, live sessions),
/// media work on the host and model calls, ends every stream, and reads nothing from the pavilion but what shows it
/// paused and ends work (link.rs `while_paused`); the pavilion sees it as unable to take work. Sandboxes are removed here
/// too, in case no node runs. Only `pavilion-node resume`, here, undoes it.
///
/// With `--pavilion` it is one pavilion's: what runs for it stops, and the others go on.
async fn pause(on: bool) -> Result<()> {
    if pavilions::named() { return pause_one(on).await; }
    let f = state::pause_file();
    if on {
        std::fs::create_dir_all(state::root())?;
        state::write_private(&f, b"paused by this computer's owner\n")?;
        // Every sandbox a node starts is named pav-… (jobs, roles, probes, any node's on this computer): all stopped, as
        // before; then this node's own are removed, VMs included (sandbox::sweep). Apple's `container ls -q` prints names.
        let tool = if cfg!(target_os = "macos") { "container" } else { "podman" };
        let list: &[&str] = if cfg!(target_os = "macos") { &["ls", "-q"] } else { &["ps", "--format", "{{.Names}}"] };
        let mut stopped = std::process::Command::new(tool).args(list).output().ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().filter(|n| n.starts_with("pav-")).map(String::from).collect::<Vec<_>>()).unwrap_or_default();
        for n in &stopped { let _ = std::process::Command::new(tool).args(["stop", n]).output(); }
        for n in sandbox::sweep().await { if !stopped.contains(&n) { stopped.push(n); } }
        println!("Paused: this computer takes no pavilion work until you run `pavilion-node resume` here. A running node stops all it runs for the pavilion within a few seconds.{}", if stopped.is_empty() { String::new() } else { format!(" Stopped {} sandbox(es).", stopped.len()) });
    } else {
        match std::fs::remove_file(&f) { Ok(()) => println!("Resumed: this computer takes pavilion work again."), Err(_) => println!("It wasn't paused.") }
    }
    Ok(())
}

async fn pause_one(on: bool) -> Result<()> {
    let (f, name) = (state::pause_here_file(), state::load()?.pavilion);
    if on {
        state::write_private(&f, b"paused by this computer's owner\n")?;
        let n = sandbox::sweep().await.len();
        println!("Paused for {name}: this computer takes no work of it until you run `pavilion-node resume --pavilion {name}` here. Its other pavilions go on.{}", if n > 0 { format!(" Stopped {n} sandbox(es).") } else { String::new() });
    } else {
        match std::fs::remove_file(&f) { Ok(()) => println!("Resumed for {name}."), Err(_) => println!("It wasn't paused for {name}.") }
        if state::pause_file().exists() { println!("This computer is still paused for every pavilion: pavilion-node resume"); }
    }
    Ok(())
}

/// Opens the monitor window (macOS): Pavilion Monitor.app beside this binary in Pavilion Node.app. It reads, and its
/// buttons run this binary's own `service start`, `service restart`, `pause` and `resume`.
fn open_monitor() -> Result<()> {
    if !cfg!(target_os = "macos") { bail!("the monitor window is macOS only for now; `pavilion-node top` shows the same in a terminal"); }
    let exe = std::env::current_exe()?;
    let app = exe.parent().and_then(|d| d.parent()).map(|c| c.join("Helpers/Pavilion Monitor.app")).filter(|a| a.is_dir())
        .ok_or_else(|| anyhow!("no Pavilion Monitor.app beside {} (it comes with Pavilion Node.app); `pavilion-node top` shows the same in a terminal", exe.display()))?;
    if !std::process::Command::new("open").arg(&app).status()?.success() { bail!("couldn't open {}", app.display()); }
    Ok(())
}

fn guard_now() {
    let s = guard::sample();
    let l = guard::Limits::configured(&s);
    let (lvl, why) = guard::judge(&s, &l, 0.0, false);
    println!("{}", serde_json::to_string_pretty(&json!({ "level": lvl, "why": why, "sample": s, "limits": l,
        "vm_budget_mib": l.vm_budget_mib(&s), "slots_1gib": guard::slots(&s, &l, 1024), "slots_3gib": guard::slots(&s, &l, 3072) })).unwrap());
}

/// Where VM images and disks live. With a folder: check the drive, move Apple container's data there, remember it.
/// On Windows: where the WSL distro's disk lives (platform/windows.rs).
#[cfg_attr(windows, allow(unreachable_code))]
async fn storage(path: Option<String>) -> Result<()> {
    let Some(path) = path else {
        let s = guard::sample();
        println!("VM storage: {} · {} GiB free of {} GiB{}", s.storage, s.disk_free_mib / 1024, s.disk_total_mib / 1024, if s.storage_missing { " · NOT MOUNTED" } else { "" });
        return Ok(());
    };
    #[cfg(windows)]
    return platform::windows::storage(&path).await;
    if !cfg!(target_os = "macos") { bail!("on Linux, set Podman's graphroot in storage.conf (phase 1)"); }
    let p = std::fs::canonicalize(&path).map_err(|_| anyhow!("{path} doesn't exist; make the folder first"))?;
    if !p.is_dir() { bail!("{} isn't a folder", p.display()); }
    let info = String::from_utf8_lossy(&std::process::Command::new("diskutil").arg("info").arg(&p).output()?.stdout).to_string();
    let field = |k: &str| info.lines().find(|l| l.trim_start().starts_with(k)).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let (fs, encrypted, location) = (field("File System Personality"), field("FileVault").to_lowercase() == "yes" || field("Encrypted").to_lowercase() == "yes", field("Device Location"));
    println!("{} · {fs} · {} · {}", p.display(), if location.is_empty() { "location unknown".into() } else { location }, if encrypted { "encrypted" } else { "NOT encrypted" });
    if !fs.contains("APFS") { bail!("VM storage must be APFS (Apple container clones image files, which needs APFS); this is {fs}"); }
    if !encrypted { eprintln!("warning: this drive isn't encrypted. VM disks hold job workspaces; anyone who unplugs the drive can read them. Encrypt it in Disk Utility."); }
    let busy = String::from_utf8_lossy(&std::process::Command::new("container").args(["list", "--format", "json"]).output()?.stdout).contains("pavilion.job");
    if busy { bail!("jobs are running; stop the node (or wait) before moving VM storage"); }
    #[cfg(target_os = "macos")]
    if let Some(why) = move_refusal(state::own_home().is_some(), container_root().is_some() || container_alive(), sandboxes_running) { bail!(why); }
    let root = p.join("pavilion-vms");
    std::fs::create_dir_all(&root)?;
    eprintln!("Restarting Apple container with its data in {} (images are downloaded again there)…", root.display());
    let _ = std::process::Command::new("container").args(["system", "stop"]).status();
    start_container_at(&root)?;
    state::set_config("vm_storage", json!(p.to_string_lossy()))?;
    let s = guard::sample();
    println!("VM storage is now {} · {} GiB free. The guard watches this drive, and stops every job if it's unplugged.", s.storage, s.disk_free_mib / 1024);
    Ok(())
}

/// Which of this machine's services a sandbox can reach. Anything but "none" means the firewall rule is missing.
async fn exposure() -> Result<()> {
    println!("listening beyond this machine: {:?}", sandbox::exposed_ports());
    let open = sandbox::probe_exposure().await?;
    if open.is_empty() { println!("a sandbox can reach none of them"); }
    else { println!("a sandbox CAN reach: {}\nLoad the firewall rule: {}", open.join(", "), platform::firewall_hint()); }
    Ok(())
}

async fn post(http: &reqwest::Client, gate: &str, host: &str, key: &ed25519_dalek::SigningKey, path: &str, body: &Value) -> Result<Value> {
    let bytes = serde_json::to_vec(body)?;
    let mut rb = http.post(format!("{gate}{path}")).header("content-type", "application/json");
    for (k, v) in signed_headers(key, host, "POST", path, &bytes) { rb = rb.header(k, v); }
    let r = rb.body(bytes).send().await?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() || v.get("error").is_some() { bail!("{}", v["error"].as_str().unwrap_or(status.as_str())); }
    Ok(v)
}

/// The join protocol itself (MACHINES.md §3): a new key, the commit, the reveal, the 6 digits, the owner's signed
/// confirmation checked and pinned. `on` hears each step (the Mac's window, setup.rs); a terminal's is empty. Reached from a machine link, or from a pairing code exchanged for one (onboard.rs join).
async fn join_with(gate: &str, pavilion: &str, token: &str, name: &str, on: onboard::On<'_>) -> Result<()> {
    let (gate, pavilion) = (gate.to_string(), pavilion.to_string());
    onboard::gate_ok(&gate).map_err(|w| anyhow!(w))?;
    let host = reqwest::Url::parse(&gate)?.host_str().unwrap_or_default().to_string() + &reqwest::Url::parse(&gate)?.port().map(|p| format!(":{p}")).unwrap_or_default();
    // Say which Gate this machine is about to trust: a link to a look-alike address would pin someone else's keys.
    if gate != onboard::DEFAULT_GATE { eprintln!("\n  Joining the pavilion {pavilion} at {gate} — not cloudpavilion.net. Go on only if that is the address your console shows.\n"); }
    let http = crate::tls::client();

    // One more pavilion gets a folder of its own beside the first one's (pavilions.rs), and nothing of the first is touched.
    let joining = pavilions::begin_join(&gate, &pavilion)?;
    if joining.beside { eprintln!("  This computer goes on working for the pavilions it is in. {pavilion} sees nothing of them.\n"); }

    // A join left half way (closed, or nobody confirmed it) leaves a key that no pavilion knows: it would stop this one.
    // Never while a joined node runs here, and never a joined machine's key (state.rs).
    state::forget_unfinished_join()?;
    let key = state::new_key()?;
    let pubkey = b64(key.verifying_key().as_bytes());
    let my_id = key_id(&key.verifying_key());
    let node_nonce = random_b64(32);

    // Chosen at the install, in root's file, and kept by the pavilion for as long as this machine is joined.
    let supervised = ceiling::supervised();
    if !supervised { eprintln!("\n  This computer is unsupervised (supervised: no in {}): it shares everything it can do with everyone in {pavilion}. Only installing and joining it again changes that.\n", ceiling::path().display()); }

    // 1. Our key and a commitment to our random value.
    let j = post(&http, &gate, &host, &key, &format!("/p/{pavilion}/node/join"),
        &json!({ "token": token, "alg": "Ed25519", "publicKey": pubkey, "name": "machine", "commit": commit_to(&node_nonce), "supervised": supervised })).await?;
    let (machine, pav_nonce, pavilion_key, owner) = (j["machine"].as_str().unwrap_or_default().to_string(), j["pavNonce"].as_str().unwrap_or_default().to_string(),
        j["pavilionKey"].as_str().unwrap_or_default().to_string(), j["owner"].as_str().unwrap_or_default().to_string());
    // 2. Reveal it. Both sides now know the code; the pavilion never shows it.
    post(&http, &gate, &host, &key, &format!("/p/{pavilion}/node/join/reveal"), &json!({ "nodeNonce": node_nonce })).await?;
    let code = join_code(&node_nonce, &pav_nonce, &pubkey, &pavilion_key, &owner);
    eprintln!("\n  Type this code in the console, on the machine waiting to join:\n\n      {} {}\n", &code[..3], &code[3..]);
    on(json!({ "step": "digits", "digits": code, "pavilion": pavilion, "name": name, "supervised": supervised }));

    // 3. Wait for the owner, then check their signed confirmation ourselves.
    let path = format!("/p/{pavilion}/node/join/status");
    let mut offline = false;
    for _ in 0..300 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut rb = http.get(format!("{gate}{path}"));
        for (k, v) in signed_headers(&key, &host, "GET", &path, b"") { rb = rb.header(k, v); }
        // A network that drops for a moment doesn't end the wait: the owner may be typing the code right now, and the
        // pavilion would then hold a machine that never joined (audit of 7 Dec 2026).
        let v: Value = match rb.timeout(Duration::from_secs(30)).send().await {
            Ok(r) => { offline = false; r.json().await.unwrap_or(json!({})) }
            Err(e) => { if !std::mem::replace(&mut offline, true) { eprintln!("  The pavilion doesn't answer ({}); still waiting.", e.without_url()); } continue }
        };
        match v["status"].as_str() {
            Some("active") => {
                let c = &v["confirm"];
                let (alg, pk, kid) = (c["alg"].as_str().unwrap_or(""), c["publicKey"].as_str().unwrap_or(""), c["keyId"].as_str().unwrap_or(""));
                let msg = signing::canonical(c["host"].as_str().unwrap_or(""), c["method"].as_str().unwrap_or(""), c["path"].as_str().unwrap_or(""),
                    c["time"].as_str().unwrap_or(""), c["nonce"].as_str().unwrap_or(""), c["body"].as_str().unwrap_or("").as_bytes());
                let body: Value = serde_json::from_str(c["body"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                let derived = b64(&sha256(&[format!("{alg}:").as_bytes(), &signing::unb64(pk).unwrap_or_default()].concat()))[..22].to_string();
                if !verify_member(alg, pk, &msg, c["signature"].as_str().unwrap_or("")) || derived != kid
                    || body["code"].as_str() != Some(&code) || body["machineKey"].as_str() != Some(&my_id) || owner.is_empty() || kid != owner {
                    bail!("the confirmation isn't signed by the owner for this code and this machine; not joining");
                }
                // Signed mode from the start (orders.rs, security audit 3 Dec 2026 H2): this owner's signature is needed on
                // command jobs and simulator actions, and the ceiling's job kinds default to the short list. Written
                // before the state, so a machine is never joined without it.
                orders::set_signed(&format!("joined, confirmed by owner key {kid}"))?;
                // This computer's own screen only to a person's signed device (viewer.rs), unless its ceiling says otherwise.
                viewer::set_new_machine()?;
                state::save(&state::State { gate: gate.clone(), pavilion: pavilion.clone(), machine: machine.clone(), name: name.into(), pavilion_key,
                    owner_key_id: kid.into(), owner_alg: alg.into(), owner_public_key: pk.into(), last_seq: 0 })?;
                eprintln!("Joined {pavilion} as {machine}. Confirmed by {} ({kid}).", c["name"].as_str().unwrap_or("the owner"));
                eprintln!("It is in signed mode: it runs command jobs and simulator actions only when that owner's device (or one on a key list they sign) signed them, and {} jobs only unless its ceiling lists more (pavilion-node ceiling jobs).", ceiling::DEFAULT_KINDS.join(", "));
                // A member's own computer (docs/MACHINE-ACCESS.md §2b): it connects once a pavilion owner approves it.
                if v["approval"].as_str() == Some("waiting") {
                    eprintln!("It waits for a pavilion owner to approve it: until then it runs nothing, and it connects by itself once approved.");
                }
                // Start it now and at every login (said to the window once it is done), so a restart or a power cut doesn't leave the machine offline.
                #[cfg(unix)]
                let started = if joining.taken_up() { eprintln!("The node that runs here connects to {pavilion} within a few seconds."); true } else { match platform::service::install_after_join() {
                    Ok(said) => { eprintln!("{said} `pavilion-node service uninstall` stops that."); true }
                    Err(e) => { eprintln!("Couldn't set it to start by itself ({e:#}). Run `pavilion-node run` to stay connected."); false }
                } };
                #[cfg(windows)]
                let started = false;
                on(json!({ "step": "joined", "pavilion": pavilion, "name": name, "by": c["name"], "started": started, "approval": v["approval"].as_str() == Some("waiting") }));
                #[cfg(windows)]
                eprintln!("Run `pavilion-node run` to stay connected, or `pavilion-node service install` to start it at every logon.");
                return Ok(());
            }
            Some("revoked") => bail!("the pavilion cancelled this join"),
            _ => {}
        }
    }
    bail!("nobody confirmed the code within 15 minutes")
}

/// Where the running Apple container service keeps its data (`paths.appRoot`), or None when it isn't running or doesn't
/// answer (`container_alive` tells the two apart).
#[cfg(target_os = "macos")]
fn container_root() -> Option<std::path::PathBuf> {
    let out = std::process::Command::new("container").args(["system", "status"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let running = text.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["status", "running"]);
    let root = text.lines().find_map(|l| l.strip_prefix("paths.appRoot").map(|v| v.trim().trim_end_matches('/').to_string()))?;
    running.then(|| std::path::PathBuf::from(root))
}

/// How long a service that runs but doesn't answer is left alone.
#[cfg(target_os = "macos")]
const SILENT: Duration = Duration::from_secs(600);

/// What macOS itself says: whether Apple container's service runs now, whatever its own tool answers.
#[cfg(target_os = "macos")]
fn container_alive() -> bool {
    let target = format!("gui/{}/com.apple.container.apiserver", unsafe { libc::getuid() });
    std::process::Command::new("/bin/launchctl").args(["print", &target]).output().is_ok_and(|o| o.status.success() && launchd_running(&String::from_utf8_lossy(&o.stdout)))
}
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn launchd_running(print: &str) -> bool { print.lines().any(|l| l == "\tstate = running") }

/// Whether the node may start Apple container when its tool gives no answer. Starting it again ends every sandbox on this
/// computer, so a service that runs is left alone; only one silent for `SILENT`, with no sandbox running, is started again
/// (7 Dec 2026: a status that failed for a moment restarted a working service).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn may_start(alive: bool, silent: Duration, limit: Duration, sandboxes: impl FnOnce() -> bool) -> bool { !alive || (silent >= limit && !sandboxes()) }

/// Whether the node may stop a running Apple container service to bring it back to its VM storage. Stopping it ends every
/// sandbox on this computer, whoever started it, so: never while one runs, and never from a home of its own
/// (`PAVILION_NODE_HOME`), which isn't the computer's node (8 Dec 2026: a test node stopped the installed node's Stewards).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn may_move(first: bool, own_home: bool, sandboxes: impl FnOnce() -> bool) -> bool { first && !own_home && !sandboxes() }

/// The same rule for `pavilion-node storage <folder>` (and the Monitor's Move…), which someone asked for just now: why it
/// may not move VM storage, if so. `service`: Apple container runs.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn move_refusal(own_home: bool, service: bool, sandboxes: impl Fn() -> bool) -> Option<&'static str> {
    if sandboxes() { return Some("a container is running on this computer, and moving VM storage would stop it; stop it first"); }
    (service && !may_move(true, own_home, sandboxes)).then_some("only this computer's own node moves a container service that runs, not one with its own folder (PAVILION_NODE_HOME)")
}

/// A sandbox is a process of its own (`container-runtime-linux`), so it shows even when the service doesn't answer.
/// Anything but a clear "none" counts as one.
#[cfg(target_os = "macos")]
fn sandboxes_running() -> bool { std::process::Command::new("/usr/bin/pgrep").args(["-f", "container-runtime-linux"]).output().map_or(true, |o| o.status.code() != Some(1)) }

/// Starts Apple container with its data in `root`. `container system start --app-root` writes the service's launchd
/// file into the app root, and launchd refuses to load one from an external volume ("Bootstrap failed: 5: Input/output
/// error", seen 13 Nov 2026 with ownership on or off). So when the plain start doesn't come up there, the same file is
/// copied into the node's own folder on the boot disk and loaded from that copy, then the kernel is installed if the new
/// root has none. Nothing else about the service changes.
#[cfg(target_os = "macos")]
fn start_container_at(root: &std::path::Path) -> Result<()> {
    use std::process::Command;
    let want = root.to_path_buf();
    let here = |r: &Option<std::path::PathBuf>| r.as_ref().map_or(false, |r| std::fs::canonicalize(r).ok() == std::fs::canonicalize(&want).ok());
    if Command::new("container").args(["system", "start", "--enable-kernel-install", "--app-root"]).arg(root).status()?.success() && here(&container_root()) {
        return Ok(());
    }
    let plist = root.join("apiserver/apiserver.plist");
    if !plist.exists() { bail!("container system start --app-root {} failed, and it wrote no launchd file to load instead", root.display()); }
    std::fs::create_dir_all(state::root())?;
    let local = state::root().join("container-apiserver.plist");
    std::fs::copy(&plist, &local)?;
    let uid = String::from_utf8_lossy(&Command::new("id").arg("-u").output()?.stdout).trim().to_string();
    let _ = Command::new("launchctl").args(["bootout", &format!("gui/{uid}/com.apple.container.apiserver")]).status();
    if !Command::new("launchctl").args(["bootstrap", &format!("gui/{uid}")]).arg(&local).status()?.success() {
        bail!("launchctl couldn't load {} either", local.display());
    }
    for _ in 0..20 {
        if here(&container_root()) { break; }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if !here(&container_root()) { bail!("Apple container didn't come up with its data in {}", root.display()); }
    // A new app root has no kernel yet; installing the recommended one is what `--enable-kernel-install` would have done.
    let has_kernel = std::fs::read_dir(root.join("kernels")).map_or(false, |mut d| d.next().is_some());
    if !has_kernel { let _ = Command::new("container").args(["system", "kernel", "set", "--recommended"]).status(); }
    eprintln!("Apple container runs with its data in {} (loaded from {}, since launchd won't load it from that drive)", root.display(), local.display());
    Ok(())
}
#[cfg(not(target_os = "macos"))]
fn start_container_at(_root: &std::path::Path) -> Result<()> { Ok(()) }

/// `pavilion-node run`: one per computer (state::run_lock), then VM storage, then the link. A second run, such as the
/// service started at login while someone has one open in a terminal, says so and exits cleanly, which also tells
/// launchd and systemd not to start it again.
async fn run() -> Result<()> {
    // Another pavilion's process (pavilions.rs): started and looked after by the first one's.
    if !state::first() && state::run_holder_in(&state::root()).is_none() { bail!("run `pavilion-node run` without --pavilion: it works for every pavilion this computer is in"); }
    if !state::run_lock()? {
        eprintln!("pavilion-node run is already running on this computer{}; this one stops.",
            state::run_holder().map(|p| format!(" (pid {p})")).unwrap_or_default());
        return Ok(());
    }
    if !state::first() { return link::run_forever().await; }
    pavilions::finish_leaving();
    // A new version on trial after a self-update: counts this start, rolls it back if it keeps stopping, and watches it
    // until it reaches the Gate (rollback.rs). First, before anything else that could fail.
    rollback::boot();
    for (_, line) in platform::gaps::all(platform::gaps::HERE, platform::awake::mode() != platform::awake::Mode::Off) { eprintln!("On this computer: {line}."); }
    #[cfg(target_os = "macos")]
    std::thread::spawn(vm_storage_watch);
    if pavilions::only_beside() { return pavilions::look_after().await; }
    link::run_forever().await?;
    // The first pavilion removed this computer, and there are others: this process goes on for them.
    if pavilions::only_beside() { pavilions::again(); }
    Ok(())
}

/// Keeps Apple container on the VM storage the owner chose (`vm_storage`). After a restart the service isn't running at
/// all, and the drive may come later than the node (an external disk, or a disk image no one attached), so this looks
/// again every 15 seconds until both are there, then every minute in case either goes away. While the drive is missing
/// the guard refuses work (guard.rs); this only brings things back. It never moves the service off another folder
/// after the first look: that would fight someone who did it on purpose.
#[cfg(target_os = "macos")]
fn vm_storage_watch() {
    let mut first = true;
    let mut said = String::new();
    let mut silent = None;
    loop {
        let Some(base) = state::config()["vm_storage"].as_str().map(std::path::PathBuf::from) else { return };
        let (ready, say) = vm_storage_step(&base, first, &mut silent);
        if !say.is_empty() && say != said { eprintln!("{say}"); }
        said = say;
        first = false;
        std::thread::sleep(Duration::from_secs(if ready { 60 } else { 15 }));
    }
}

/// One look. Returns whether Apple container now runs on `base`/pavilion-vms, and what to say (said once per change).
#[cfg(target_os = "macos")]
fn vm_storage_step(base: &std::path::Path, first: bool, silent: &mut Option<std::time::Instant>) -> (bool, String) {
    let image = state::config()["vm_storage_image"].as_str().map(std::path::PathBuf::from);
    if !base.is_dir() {
        // The drive is a disk image the node has seen it on: attach it, if the disk holding the image is there.
        match image.filter(|i| i.exists()) {
            Some(i) => {
                let ok = std::process::Command::new("hdiutil").args(["attach", "-nobrowse"]).arg(&i)
                    .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map_or(false, |s| s.success());
                if !ok || !base.is_dir() { return (false, format!("VM storage {} isn't mounted and attaching {} didn't work; jobs wait until it is", base.display(), i.display())); }
                eprintln!("attached {} for VM storage {}", i.display(), base.display());
            }
            None => return (false, format!("VM storage {} isn't mounted; jobs wait until it is", base.display())),
        }
    } else if image.is_none() {
        // Learn which disk image backs it, so the next restart can attach it.
        if let Some(i) = image_backing(base) { let _ = state::set_config("vm_storage_image", json!(i)); }
    }
    let root = base.join("pavilion-vms");
    let same = |r: &std::path::Path| std::fs::canonicalize(r).ok() == std::fs::canonicalize(&root).ok();
    let at = container_root();
    if at.is_none() && !may_start(container_alive(), silent.get_or_insert_with(std::time::Instant::now).elapsed(), SILENT, sandboxes_running) {
        return (false, "Apple container is running but doesn't answer; leaving it alone, and looking again".into());
    }
    *silent = None;
    match at {
        Some(r) if same(&r) => (true, String::new()),
        Some(r) if !may_move(first, state::own_home().is_some(), sandboxes_running) => (false, format!("Apple container runs with its data in {}, not on VM storage {}; leaving it (`pavilion-node storage {}` moves it back)", r.display(), root.display(), base.display())),
        running => {
            if running.is_some() { let _ = std::process::Command::new("container").args(["system", "stop"]).status(); }
            match start_container_at(&root) {
                Ok(()) => { eprintln!("Apple container is running with its data on VM storage {}", root.display()); (true, String::new()) }
                Err(e) => (false, format!("couldn't start Apple container on {}: {e:#}", root.display())),
            }
        }
    }
}

/// The disk image (`hdiutil info`) mounted at `mount`, if `mount` is one.
#[cfg(target_os = "macos")]
fn image_backing(mount: &std::path::Path) -> Option<String> {
    let plist = std::process::Command::new("hdiutil").args(["info", "-plist"]).output().ok()?.stdout;
    image_for_mount(&space::plist_json(&plist)?, mount)
}

/// From `hdiutil info` as JSON: the image whose volume is mounted at `mount`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn image_for_mount(info: &Value, mount: &std::path::Path) -> Option<String> {
    let want = mount.to_string_lossy().trim_end_matches('/').to_string();
    info["images"].as_array()?.iter().find(|img| img["system-entities"].as_array().map_or(false, |es| es.iter()
        .any(|e| e["mount-point"].as_str().map(|m| m.trim_end_matches('/')) == Some(want.as_str()))))
        .and_then(|img| img["image-path"].as_str()).filter(|p| p.starts_with('/')).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_service_that_runs_is_not_started_again_because_its_tool_gave_no_answer() {
        assert!(launchd_running("gui/501/com.apple.container.apiserver = {\n\tactive count = 2\n\tstate = running\n\n\tprogram = /x\n"));
        assert!(!launchd_running("gui/501/x = {\n\tstate = not running\n\tendpoints = {\n\t\tstate = running\n") && !launchd_running(""));
        let (m, limit) = (Duration::from_secs(60), Duration::from_secs(600));
        assert!(may_start(false, Duration::ZERO, limit, || true), "not running: started, as after a restart of the computer");
        assert!(!may_start(true, m * 9, limit, || false), "running, silent for a while: left alone");
        assert!(!may_start(true, m * 60, limit, || true), "never while a sandbox runs");
        assert!(may_start(true, m * 10, limit, || false), "silent for ten minutes and nothing to lose");
    }

    #[test]
    fn a_running_container_service_is_moved_only_by_the_computers_own_node_and_only_when_nothing_runs() {
        assert!(may_move(true, false, || false));
        assert!(!may_move(true, false, || true), "somebody's sandbox runs");
        assert!(!may_move(true, true, || false), "a test's own home");
        assert!(!may_move(false, false, || false), "after the first look it is left where it is");
        // Asked for by a person, from the terminal or the Monitor's Settings: the same two conditions.
        assert_eq!(move_refusal(false, true, || false), None);
        assert!(move_refusal(false, true, || true).unwrap().contains("a container is running"));
        assert!(move_refusal(false, false, || true).is_some(), "a sandbox counts even when the service doesn't answer");
        assert!(move_refusal(true, true, || false).unwrap().contains("own node"), "a test's own home");
        assert_eq!(move_refusal(true, false, || false), None, "nothing runs: nothing to stop");
    }

    #[test]
    fn the_disk_image_is_the_one_mounted_at_vm_storage_and_nothing_else() {
        let info = json!({ "images": [
            { "image-path": "/Volumes/Extreme SSD/other.sparsebundle", "system-entities": [{}, { "mount-point": "/Volumes/PavilionModelsOld" }] },
            { "image-path": "/Volumes/Extreme SSD/pavilion-models.sparsebundle", "system-entities": [{}, {}, { "mount-point": "/Volumes/PavilionModels" }] },
            { "image-path": "relative.dmg", "system-entities": [{ "mount-point": "/Volumes/Rel" }] }
        ] });
        assert_eq!(image_for_mount(&info, std::path::Path::new("/Volumes/PavilionModels/")).as_deref(), Some("/Volumes/Extreme SSD/pavilion-models.sparsebundle"));
        assert_eq!(image_for_mount(&info, std::path::Path::new("/Volumes/Pavilion")), None);
        assert_eq!(image_for_mount(&info, std::path::Path::new("/Volumes/Rel")), None, "only an absolute image path is kept");
        assert_eq!(image_for_mount(&json!({}), std::path::Path::new("/Volumes/PavilionModels")), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_second_run_on_the_same_computer_is_turned_away() {
        let dir = std::env::temp_dir().join(format!("pav-runlock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // flock is per open file, so a second open in this process stands in for a second process.
        let f = std::fs::OpenOptions::new().create(true).write(true).open(dir.join("run.lock")).unwrap();
        use std::os::unix::io::AsRawFd;
        assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let g = std::fs::File::open(dir.join("run.lock")).unwrap();
        assert_ne!(unsafe { libc::flock(g.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0, "a second holder must be refused");
        drop(f);
        assert_eq!(unsafe { libc::flock(g.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0, "and let in once the first is gone");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
