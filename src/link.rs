//! The link to the pavilion: one WebSocket out (no open ports here), numbered events with resume, signed jobs,
//! and the resource guard running alongside.
use crate::guard::{self, Level};
use crate::sandbox;
use crate::signing::{signed_headers, unb64, verify_pavilion};
use crate::state::{self, State};
use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};

struct Running { started_ms: u64, memory_mib: u64 }

/// What a sandbox could reach on this machine at the last probe. Jobs are refused unless it's empty.
#[derive(Clone, Default)]
struct Exposure { ports: Vec<u16>, open: Vec<String>, checked: bool, error: Option<String>, rule: Option<std::time::SystemTime>, at: Option<std::time::SystemTime> }

/// The check is repeated after this long even when nothing seems to have changed: a rule someone flushed (`pfctl -F`, a
/// firewall restarted), or an address this computer got since, shows neither in the ports nor in the rule's file.
const EXPOSURE_EVERY: Duration = Duration::from_secs(4 * 3600);
/// Whether the last check no longer counts as recent. By the clock, so a night asleep counts; a clock set back does too.
fn exposure_old(x: &Exposure, now: std::time::SystemTime) -> bool { x.at.map_or(true, |t| now.duration_since(t).map_or(true, |d| d >= EXPOSURE_EVERY)) }

/// The last reason the exposure probe couldn't run, so it is said once, and its recovery said too.
static PROBE_SAID: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

async fn check_exposure() -> Exposure {
    let at = Some(std::time::SystemTime::now());
    let (ports, rule) = (sandbox::exposed_ports_now().await, crate::platform::firewall_stamp());
    match sandbox::probe_exposure().await {
        Ok(open) => {
            if !open.is_empty() { eprintln!("exposure: sandboxes can reach {}", open.join(", ")); }
            else if !std::mem::take(&mut *PROBE_SAID.lock().unwrap_or_else(|p| p.into_inner())).is_empty() { eprintln!("exposure probe runs again: a sandbox can reach nothing here, jobs can start"); }
            sandbox::set_contained(open.is_empty());
            Exposure { ports, open, checked: true, error: None, rule, at }
        }
        Err(e) => {
            // Said once per different reason: while the probe can't run it is tried again every minute (below).
            let mut said = PROBE_SAID.lock().unwrap_or_else(|p| p.into_inner());
            if *said != e.to_string() { eprintln!("exposure probe: {e}"); *said = e.to_string(); }
            sandbox::set_contained(false);
            Exposure { ports, open: vec![], checked: false, error: Some(e.to_string()), rule, at }
        }
    }
}
fn exposure_json(x: &Exposure) -> Value { json!({ "checked": x.checked, "open": x.open, "listening": x.ports, "error": x.error }) }

/// How a session with the Gate ended.
#[derive(Debug, PartialEq)]
pub enum End {
    /// The link dropped or closed: connect again.
    Again,
    /// The pavilion removed this machine (close 4001, or a 401 that says so): never again (security audit 3 Dec 2026 L3).
    Removed(String),
}

/// Whether a close frame means the pavilion removed this machine: 4001 is only ever sent for that (or for the whole
/// pavilion deleted); 4000 is "replaced by a newer connection" and anything else a drop.
pub fn close_removed(code: u16, reason: &str) -> Option<String> {
    (code == 4001).then(|| if reason.is_empty() { "removed from the pavilion".to_string() } else { reason.chars().filter(|c| !c.is_control()).take(120).collect() })
}
/// Whether a refused connection means the pavilion removed this machine: 401 with the Gate's own words for it.
pub fn refused_removed(status: u16, body: &str) -> Option<String> {
    (status == 401 && body.contains("this machine was removed from the pavilion")).then(|| "this machine was removed from the pavilion".to_string())
}

/// Everything this node runs for the pavilion stops: running jobs (each reported, through the outbox, in `why`'s
/// words), every sandbox and VM it started (warm ones, roles and live sessions too), media work on the host, model calls.
/// For a pause (M6) and a removal (L3). Returns how many jobs and sandboxes it stopped.
async fn stop_everything(why: &str, running: &Arc<Mutex<HashMap<String, Running>>>) -> usize {
    crate::media::kill_running();
    crate::relay::cancel_all("machine_offline", why);
    line_ends(why);
    let jobs: Vec<String> = running.lock().await.drain().map(|(k, _)| k).collect();
    for j in &jobs {
        crate::monitor::end("job", j, "failed", why);
        crate::outbox::end(json!({ "t": "job", "job": j, "status": "failed", "note": format!("stopped: {why}") }));
    }
    let swept = sandbox::sweep().await; // not what is left of a job cut short before: a pause only stops it (cut.rs)
    jobs.len() + swept.len()
}

/// The words of a removal, kept so `run` stops at once next time too (state::removed), and what to do next.
fn removed_words(why: &str) -> String {
    format!("{why}. This machine stopped everything it ran for the pavilion and won't connect again. To join a pavilion again: pavilion-node join")
}

pub async fn run_forever() -> Result<()> {
    let first = state::first(); // the others leave the computer's own upkeep to it (pavilions.rs)
    // Removed earlier (L3): say so and stop, cleanly, so the service isn't started again and again.
    if let Some(why) = state::removed() { eprintln!("{why}"); crate::monitor::link_down(&why); return Ok(()); }
    // A key move cut short with a new key waiting (rekey.rs): finished first, since the Gate may refuse the old key now.
    if state::rekey_waiting() { if let Ok(st) = state::load() { if let Some(s) = crate::rekey::run(&st).await { eprintln!("key: {s}"); } } }
    // The owner's swap rule for this machine (config.json `guard`): anything set aside is said once, here.
    for p in guard::SwapRule::configured().problems { eprintln!("guard: config.json: {p}"); }
    // Jobs this node was running when it last stopped. Those with work in their sandboxes keep them, and it is saved from
    // there (cut.rs). The others' go in the sweep below, so each is reported as cut short, through the outbox (outbox.rs).
    crate::keep::sweep();
    let left = crate::cut::find(crate::outbox::has_end);
    let cut = crate::outbox::recover(&left.iter().map(|c| c.job.clone()).collect::<Vec<_>>());
    if !cut.is_empty() { eprintln!("{} job(s) were running when this node last stopped; reported as cut short: {}", cut.len(), cut.join(", ")); }
    let swept = sandbox::sweep().await;
    if !swept.is_empty() { eprintln!("stopped {} sandbox(es) left over from an earlier run: {}", swept.len(), swept.join(", ")); }
    crate::cut::recover(left);
    tokio::spawn(crate::accounts::erase_left()); // logins whose slot was removed while they were in use
    // Live sessions' packet-filter rules left by a node that stopped mid-session go with their sandboxes (live_agent.rs).
    if first {
        crate::live_agent::flush_stale();
        crate::live_calls::global().restore(); // calls between people that were open: LiveKit kept them
    }
    // Stopping the node (Ctrl-C, or a service stop): its jobs save what they have, then its sandboxes go, warm ones included.
    // What this computer does, for the monitor on this computer (monitor.rs): an owner-only file, no port.
    crate::monitor::spawn_writer();
    tokio::spawn(async {
        #[cfg(unix)]
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        #[cfg(unix)]
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {}, _ = crate::pavilions::parent_gone() => {} }
        #[cfg(windows)]
        crate::platform::windows::wait_for_stop().await;
        crate::pavilions::stop_ask(); // the other pavilions' processes save and stop at the same time as this one
        crate::media::kill_running();
        line_ends("this computer's node stopped");
        crate::cut::save_before_stop().await;
        crate::monitor::clear();
        let n = sandbox::sweep().await.len();
        crate::pavilions::stop_wait(Duration::from_secs(4));
        eprintln!("stopping: removed {n} sandbox(es)");
        std::process::exit(0);
    });
    // Media jobs come over HTTP, alongside the socket (docs/MEDIA.md): one at a time, while the guard allows. Their models
    // run on the host itself and one at a time, so they are the first pavilion's only.
    if first {
        if let Err(e) = crate::media::store::ensure_attached() { eprintln!("models: {e}"); }
        tokio::spawn(crate::media::run_loop());
    }
    // The host role (roles.rs): the Steward and project orchestrators in long-lived sandboxes, when an owner chose this machine.
    tokio::spawn(crate::roles::run_loop());
    // Device actions (docs/DEVICES.md): the inbox is polled as a fallback for socket messages, and the ceiling mirrored.
    tokio::spawn(crate::devices::run_loop());
    // A LAN broker's plugs and sensors as connected devices, this machine their gateway (bridge.rs, IOT.md step 6).
    tokio::spawn(crate::bridge::run_loop());
    if first {
        // Signed self-update (selfupdate.rs): a daily look; it replaces itself only when the ceiling says updates: node-only.
        tokio::spawn(crate::selfupdate::run_loop());
        // Counts what Homebrew has out of date, on a Mac whose ceiling says updates: all (packages.rs).
        tokio::spawn(crate::packages::run_loop());
        // A process for each other pavilion this computer is in (pavilions.rs).
        tokio::spawn(crate::pavilions::supervise());
    }
    // macOS's "about to sleep" notice becomes `machine.sleep` on the link (platform/sleep.rs, docs/MODEL-ACCOUNTS.md §7.3).
    crate::platform::sleep::watch();
    let running: Arc<Mutex<HashMap<String, Running>>> = Arc::default();
    // The person at this computer takes this pavilion off it (`pavilion-node leave`).
    let r = running.clone();
    crate::pavilions::watch_leaving(async move { stop_everything("this computer left the pavilion", &r).await });
    let mut backoff = 0u64;
    loop {
        let began = std::time::Instant::now();
        let ended = session(running.clone()).await;
        backoff = wait_after(backoff, began.elapsed());
        match ended {
            Ok(End::Again) => { crate::monitor::link_down("the Gate closed the link"); }
            Ok(End::Removed(why)) => {
                // Nothing keeps running for a pavilion that removed this machine, and it stops asking (L3).
                crate::cut::forget_all();
                let n = stop_everything(&why, &running).await;
                crate::live_calls::global().close_all(Duration::from_secs(10)).await; // calls between people too
                let words = removed_words(&why);
                if let Err(e) = state::write_private(&state::removed_file(), words.as_bytes()) { eprintln!("link: couldn't note the removal ({e})"); }
                eprintln!("link: {words} (stopped {n} job(s) and sandbox(es))");
                crate::monitor::link_down(&words);
                crate::relay::cancel_all("machine_offline", "the machine was removed");
                return Ok(());
            }
            Err(e) => { eprintln!("link: {e}"); crate::monitor::link_down(&e.to_string()); }
        }
        // A model call's frames go on the socket that is gone: stop them (the Gate has failed them already).
        crate::relay::cancel_all("machine_offline", "the machine's link dropped");
        crate::roles::socket_down(); // host renewals go back to HTTP until the socket is up again
        crate::outbox::socket_down(); // job ends wait on disk until the next socket (outbox.rs)
        crate::live::socket_down();
        crate::media::link_down(); // nobody says when there is media work: asked for every few seconds again
        crate::platform::sleep::link_down();
        let jitter = rand::random::<u64>() % 1000;
        tokio::time::sleep(Duration::from_millis(backoff * 1000 + jitter)).await;
    }
}
/// Seconds to wait before connecting again: twice as long each time, a minute at most, and one second after a connection
/// that lasted a minute. However it ended: a Gate that accepts and closes at once isn't asked every second by every
/// machine, and one that breaks after hours is asked again at once (audit of 21 Dec 2026).
fn wait_after(last: u64, lasted: Duration) -> u64 { if lasted >= Duration::from_secs(60) { 1 } else { (last * 2).clamp(1, 60) } }

async fn session(running: Arc<Mutex<HashMap<String, Running>>>) -> Result<End> {
    let st = state::load_seen()?;
    let key = state::key()?;
    let url = reqwest::Url::parse(&st.gate)?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = format!("/p/{}/node/socket", st.pavilion);
    let ws_url = format!("{}{}", st.gate.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1).trim_end_matches('/'), path);
    let mut req = ws_url.into_client_request()?;
    let headers = signed_headers(&key, &host, "GET", &path, b"");
    // What the pavilion signs on this connection names its nonce (link_sign.rs, docs/STREAMS.md §2d).
    let mut conn = crate::link_sign::Conn::new(&headers);
    for (k, v) in headers { req.headers_mut().insert(k, v.parse()?); }
    let connected = tokio::time::timeout(SEND_WAIT, crate::proxy::connect_ws(req)).await.map_err(|_| anyhow!("connecting: no answer in {} s", SEND_WAIT.as_secs()))?;
    let (ws, _) = match connected {
        Ok(x) => x,
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => {
            let body = r.body().as_deref().map(String::from_utf8_lossy).unwrap_or_default().to_string();
            if let Some(why) = refused_removed(r.status().as_u16(), &body) { return Ok(End::Removed(why)); }
            return Err(anyhow!("connecting: the Gate answered {}: {}", r.status(), body.chars().take(200).collect::<String>()));
        }
        Err(e) => return Err(anyhow!("connecting: {e}")),
    };
    let (mut tx, mut rx) = ws.split();
    eprintln!("connected to {} as {} ({})", st.pavilion, st.name, st.machine);
    crate::monitor::link_up();
    crate::roles::nudge(); // renew host roles at once after a reconnect

    // `jobs`: the jobs running here now, so the Gate closes any it thinks run here that don't (job_list, WORK-ROUTING §4).
    say(&mut tx, json!({ "t": "hello", "lastSeq": st.last_seq, "jobs": job_list(&running).await }).to_string()).await?;
    // What this machine is, first; then what its sandboxes can reach. No jobs until that check is clean. Collected in its
    // own task (`Collect`): a tool that hangs would otherwise stop this loop, its heartbeat and every stop with it.
    let mut inventory = Collect::default();
    inventory.ask();
    // The probe runs a container (~10 s): in its own task, so the Gate's messages (a stream opened now) are read meanwhile.
    // Until it answers, `exposure` is unchecked, so jobs are refused as before.
    let mut exposure = Exposure::default();
    let mut probing: Option<tokio::task::JoinHandle<Exposure>> = Some(tokio::spawn(check_exposure()));
    let mut recheck = tokio::time::interval(Duration::from_secs(60));
    // Media models change when one is verified, added or its drive comes and goes, and with the loaded model: checked
    // every 15 s, sent only when something changed.
    let mut media_check = tokio::time::interval(Duration::from_secs(15));
    let mut net_fp = crate::private_net::fingerprint();
    crate::media::inventory_changed();
    let mut reap = tokio::time::interval(Duration::from_secs(30));
    // The full record again every 15 minutes (docs/WORK-ROUTING.md §4): power and simulators change without an event.
    let mut full = tokio::time::interval(Duration::from_secs(900));
    full.tick().await;
    recheck.tick().await;

    // Everything that wants to talk to the pavilion goes through one channel.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    // The host role renews on this socket rather than posting every 30 s (docs/COSTS.md §5, finding 4).
    crate::roles::socket_up(out_tx.clone());
    crate::live::socket_up(out_tx.clone()); // the live line and model limits (live.rs, docs/WORK-ROUTING.md §4, §8)
    crate::platform::sleep::link_up(out_tx.clone());
    // Job ends the Gate hasn't acknowledged (outbox.rs): sent again now, after `hello`, and on every reconnect.
    crate::outbox::socket_up(out_tx.clone());
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    // After a stall (a sleeping computer, a long step here) one ping goes, not a burst of them.
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut silence = Silence::default();
    let mut reaping: Option<tokio::task::JoinHandle<()>> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let mut watch = guard::Watch::default();
    let mut last_level = Level::Green;
    let mut last_reason = String::new(); // the kind of reason said last: the same level can go on for another one (memory, then disk)
    let mut level_said = false; // said once on every connection: the Gate may still hold what was true before a crash
    // The software list (software.rs, docs/MACHINES.md §4b): on connect, whenever a package database changes (checked
    // every 15 minutes), and at least daily. Devices on the network (lan.rs): only when switched on here, every 15 minutes.
    let mut soft = tokio::time::interval(Duration::from_secs(900));
    let (mut soft_fp, mut soft_at): (String, Option<std::time::Instant>) = (String::new(), None);
    let mut st = st;
    let (mut got_ready, mut got_pong, mut proved) = (false, false, false);
    // The owner's pause (M6), as last seen by the guard's tick: while on, only `while_paused` messages are read.
    let mut paused = state::paused();
    let mut owe = std::time::Instant::now();
    let mut dropped: std::collections::BTreeSet<String> = Default::default();
    let mut unsigned_said: std::collections::BTreeSet<String> = Default::default();
    // A probe of what a sandbox can reach (on connect, then again when ports change) runs in its own task, so this loop
    // keeps reading the Gate (found 30 Nov: a stream opened right after connecting waited ~12 s for it).

    loop {
        tokio::select! {
            done = async { probing.as_mut().expect("checked by the guard").await }, if probing.is_some() => {
                probing = None;
                if let Ok(e) = done { exposure = e; inventory.ask(); }
            }
            done = async { inventory.task.as_mut().expect("checked by the guard").await }, if inventory.task.is_some() => {
                // What sandboxes reach and what runs here, as they are now, not as they were when the collecting began.
                if let Some(mut inv) = inventory.done(done.ok().flatten()) {
                    inv["sandbox_exposure"] = exposure_json(&exposure);
                    say(&mut tx, json!({ "t": "inventory", "inventory": inv, "jobs": job_list(&running).await }).to_string()).await?;
                }
            }
            m = rx.next() => {
                let Some(m) = m else { return Ok(End::Again) };
                let m = m?;
                silence.heard();
                let Message::Text(t) = m else {
                    if let Message::Close(f) = m {
                        if let Some(why) = f.as_ref().and_then(|f| close_removed(u16::from(f.code), &f.reason)) { return Ok(End::Removed(why)); }
                        return Ok(End::Again);
                    }
                    continue
                };
                let Ok(v) = serde_json::from_str::<Value>(&t) else { continue };
                // Signed by the pavilion where it must be (link_sign.rs): from here on only what the signature covers.
                let v = match conn.judge(v.clone(), &st, crate::orders::now_ms()) {
                    Ok(v) => v,
                    Err(why) => {
                        let kind = v["t"].as_str().unwrap_or_default().chars().take(30).collect::<String>();
                        if unsigned_said.insert(kind.clone()) { eprintln!("link: {kind} {why}"); }
                        // While paused nothing is answered but what `while_paused` lets in.
                        if !paused { refuse_message(&v, &why, &out_tx); }
                        continue;
                    }
                };
                if v["t"] == "ready" || v["t"] == "pong" {
                    // The Gate took this machine's hello (`ready`) and answered a heartbeat (`pong`): a new version on
                    // trial after a self-update has proved itself (rollback.rs).
                    if v["t"] == "ready" { got_ready = true; crate::media::link_up(&v) } else { got_pong = true }
                    if got_ready && got_pong && !proved {
                        proved = true; crate::rollback::healthy(); crate::machine_update::again(&out_tx);
                        // Only now: going back to the version before this one would still need them.
                        match crate::accounts::drop_old_logins() { Ok(0) => {} Ok(n) => eprintln!("accounts: {n} sign-in(s) kept by an older version deleted; sign in again in the accounts app"), Err(e) => eprintln!("accounts: {e}") }
                        // A key moving into the Keychain gets a new key now (rekey.rs); the Gate then closes this link
                        // (4000) and the next one uses the new key.
                        let st2 = st.clone();
                        tokio::spawn(async move { if let Some(s) = crate::rekey::run(&st2).await { eprintln!("key: {s}"); } });
                    }
                } else if paused && !while_paused(v["t"].as_str().unwrap_or_default()) {
                    // Paused by the owner at this computer (M6): no door is open but what shows it paused, ends work and
                    // acknowledges what it sent. Said once per kind.
                    let t = v["t"].as_str().unwrap_or_default().chars().take(30).collect::<String>();
                    if dropped.insert(t.clone()) { eprintln!("paused: not taking {t} from the pavilion"); }
                } else if crate::orders::incoming(&v, &out_tx) || crate::access::incoming(&v, &out_tx) || crate::selfupdate::signal(&v) || crate::machine_update::incoming(&v, &out_tx) {
                    // the pavilion's key list, signed by an owner (orders.rs); this machine's allow list, signed by its owner
                    // (access.rs, docs/MACHINE-ACCESS.md §4); "there's a new node" (selfupdate.rs); updates an Owner signed (machine_update.rs)
                } else if crate::openh264::incoming(&v, &out_tx) {
                    // the owner's H.264 switch from the console (openh264.rs, STREAMS.md step 7): exactly `h264 on|off`
                } else if crate::sims::incoming(&v, || crate::sims::ctx_from_state(&out_tx)) {
                    // a simulator or emulator action (sims.rs, MACHINES.md §4d): checked, then done one at a time
                } else if crate::devices::incoming(&v) {
                    // a device action: checked, asked and done in devices/ (one at a time)
                } else if v["t"] == "event" && v["event"]["t"] == "job" {
                    handle_job(&mut st, &v["event"], &running, &out_tx, last_level, &exposure).await;
                } else if v["t"] == "remote.asked" {
                    // The pavilion asked this computer's owner about a member's agent's work (remote.rs): noted now, so an
                    // unattended machine's own timer runs from here, never from a time the pavilion says.
                    if let Some(w) = v["work"].as_str() { if crate::remote::note_seen(w, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)) { let _ = out_tx.send(json!({ "t": "remote.seen", "work": w })); } }
                } else if v["t"] == "job.stop" {
                    // The pavilion paused or cancelled this job (a model limit, WORK-ROUTING §8): the machine is free at once.
                    // Only a job this node started, by its id; it then reports it like any stopped job.
                    if let Some(job) = v["job"].as_str().filter(|j| j.len() <= 40) {
                        if leave_line(job, "the pavilion stopped it before it started") {}
                        else if crate::cut::stop(job) { eprintln!("{job} was stopped by the pavilion while its work was being saved"); }
                        else if running.lock().await.contains_key(job) {
                            eprintln!("stopping {job}: {}", v["why"].as_str().unwrap_or("the pavilion asked").chars().take(120).collect::<String>());
                            // `save`: the pavilion ends it at a budget, with the job still open there: its work is pushed first.
                            let (j, save) = (job.to_string(), v["save"] == true);
                            tokio::spawn(async move { if save { sandbox::stop_saved(&j, std::time::Duration::from_secs(45)).await } else { sandbox::stop(&j).await } });
                        }
                    }
                } else if v["t"] == "job.ack" {
                    // The Gate has a job's end (outbox.rs): it isn't sent again.
                    if let Some(job) = v["job"].as_str().filter(|j| j.len() <= 64) { crate::outbox::ack(job); }
                } else if v["t"] == "host" {
                    crate::roles::called(); // a role changed, or work is waiting for one this machine holds
                } else if v["t"] == "media.wake" {
                    crate::media::wake(); // media work may wait for this machine: it asks now (media/mod.rs run_loop)
                } else if v["t"] == "host.roles" {
                    crate::roles::socket_answer(&v); // the answer to a renewal sent on this socket
                } else if v["t"] == "model.call" {
                    // A local model, used from elsewhere in the pavilion (relay.rs): checked, then streamed back as frames.
                    let cfg = crate::state::config();
                    let cx = crate::relay::Ctx { reg: crate::relay::global().clone(), pavilion_key: st.pavilion_key.clone(), pavilion: st.pavilion.clone(), machine: st.machine.clone(),
                        level: last_level, out: out_tx.clone(), bases: crate::relay::Bases::from_config(&cfg), settings: crate::relay::settings_from(&cfg), timing: Default::default() };
                    tokio::spawn(async move { crate::relay::handle(&v, cx).await });
                } else if v["t"] == "still.lease" {
                    // A glimpse asks for low-rate stills of an agent's screen (CONSOLE-REDESIGN §8 step 13): the display of
                    // the sandbox that runs the lease's turn, when it has one (screen.rs), else `still.none` with why.
                    // It never answers with the host's own screen (that is devices/, owner-only, with its preview).
                    let out = out_tx.clone();
                    // A lease naming an emulator (`device`, signed by the pavilion) is watching an Android build live
                    // (APP-BUILDS.md §7): that emulator's screen through adb (sims.rs `emulator_still`).
                    tokio::spawn(async move {
                        let a = if v["device"].is_string() { crate::sims::emulator_still(&v).await } else { crate::screen::answer(&v).await };
                        if let Some(a) = a { let _ = out.send(a); }
                    });
                } else if v["t"] == "still.sealed" || v["t"] == "screen.sealed" {
                    // The same still, or the list of this computer's windows, encrypted to the viewer who asked (one_shot.rs).
                    let out = out_tx.clone();
                    tokio::spawn(async move { if let Some(a) = crate::one_shot::answer(&v).await { let _ = out.send(a); } });
                } else if v["t"] == "stream.open" {
                    // A member opened a live stream of an agent's screen (docs/STREAMS.md): sent on its own socket to its relay.
                    tokio::spawn(async move { crate::monitor::stream_opened(); crate::stream::open(v).await; crate::monitor::stream_closed(); });
                } else if v["t"] == "screen.sources" {
                    // An owner picks what of this computer's own screen to watch (docs/STREAMS.md §2b): its displays and
                    // windows, names and sizes only, and only while the ceiling says `screen: watch: on` (stream.rs).
                    let out = out_tx.clone();
                    tokio::spawn(async move { if let Some(a) = crate::stream::sources(&v).await { let _ = out.send(a); } });
                } else if v["t"] == "live.start" {
                    // A live session placed here (docs/LIVE.md §11, live_agent.rs): checked, then its agent in a sandbox.
                    let exposure = if !exposure.open.is_empty() { Err(format!("sandboxes on this machine can reach its own services ({}). Load the firewall rule: {}", exposure.open.join(", "), crate::platform::firewall_hint())) }
                        else if !exposure.checked { Err(format!("couldn't check whether sandboxes can reach this machine's services: {}", exposure.error.clone().unwrap_or_else(|| "not checked yet".into()))) } else { Ok(()) };
                    tokio::spawn(crate::live_agent::start(v, crate::live_agent::Ctx { level: last_level, exposure, out: out_tx.clone() }));
                } else if v["t"] == "live.end" {
                    crate::live_agent::end(&v); // the session's end: a closing sentence's grace, then its sandbox stops, then its room
                } else if v["t"] == "live.consent" || v["t"] == "live.room" {
                    // The session's room on this machine's LiveKit (live_agent.rs `room`): a person narrowed, the room
                    // deleted, or an event's call opened or a person kept out of it (live_calls.rs).
                    // Pavilion-signed with a room-admin token for that room; the node process alone calls its loopback API.
                    crate::live_agent::room(v, last_level);
                } else if v["t"] == "turn.stop" {
                    // An operator stopped an agent's turn (docs/STREAMS.md §4c). Only a turn this node runs now, by its
                    // id: anything else is refused here (roles.rs `stop_turn`). Its result then goes back as usual.
                    tokio::spawn(crate::roles::stop_turn(v));
                } else if v["t"] == "model.cancel" {
                    crate::relay::cancel(v["id"].as_str().unwrap_or_default(), v["reason"].as_str().map(|r| match r { "client-gone" => "the caller went away", "deadline" => "the call ran past its deadline", "stopped" => "the owner stopped it", _ => "cancelled" }).unwrap_or("cancelled"));
                }
            }
            Some(v) = out_rx.recv() => { say(&mut tx, v.to_string()).await?; }
            _ = ping.tick() => {
                if silence.ping() { return Err(anyhow!("the Gate answered none of the last {UNANSWERED} heartbeats: connecting again")); }
                say(&mut tx, r#"{"t":"ping"}"#).await?; }
            _ = full.tick() => { inventory.ask(); }
            _ = soft.tick() => {
                let Ok(fp) = tokio::time::timeout(Duration::from_secs(10), tokio::task::spawn_blocking(crate::software::fingerprint)).await else { continue };
                let fp = fp.unwrap_or_default();
                if fp != soft_fp || soft_at.map_or(true, |t| t.elapsed() > Duration::from_secs(86_400)) {
                    (soft_fp, soft_at) = (fp, Some(std::time::Instant::now()));
                    let out = out_tx.clone();
                    tokio::spawn(async move { if let Ok(sw) = tokio::task::spawn_blocking(crate::software::collect).await { let _ = out.send(json!({ "t": "software", "software": sw })); } });
                }
                let out = out_tx.clone();
                tokio::spawn(async move { if let Some(lan) = crate::lan::collect().await { let _ = out.send(json!({ "t": "lan", "lan": lan })); } });
            }
            _ = reap.tick() => if reaping.as_ref().map_or(true, |h| h.is_finished()) {
                reaping = Some(tokio::spawn(async { let n = sandbox::reap_warm(false).await; if n > 0 { eprintln!("removed {n} warm sandbox(es) idle past their time"); } }));
            },
            _ = media_check.tick() => {
                // The ceiling's private destinations changed (a line added or removed, docs/PRIVATE-NETWORKS.md): the
                // inventory again at once, with a fresh reachability check, so the machine page and the scheduler follow.
                let net = crate::private_net::fingerprint();
                let net_changed = net != net_fp;
                net_fp = net;
                if crate::media::inventory_changed() | crate::inventory::loaded_changed() | net_changed { inventory.ask(); }
            }
            _ = recheck.tick() => {
                // Probe again when the set of listening ports changes (a new dev server, Screen Sharing turned on…), when the
                // firewall rule was loaded or removed since (else jobs stayed refused until the next start), and
                // while the last probe couldn't run at all (Apple container not up yet after a restart): jobs stay
                // refused until one succeeds, so without this a slow start would keep the machine idle until the next run.
                // And every few hours while no job runs (`exposure_old`): one that fails refuses jobs, as at the start.
                if probing.is_none() && (sandbox::exposed_ports_now().await != exposure.ports || !exposure.checked || crate::platform::firewall_stamp() != exposure.rule || exposure_old(&exposure, std::time::SystemTime::now())) && running.lock().await.is_empty() {
                    probing = Some(tokio::spawn(check_exposure()));
                }
            }
            _ = tick.tick() => {
                let s = guard::sample();
                let growth = watch.push(s.clone());
                let judged = watch.level(&s, &guard::Limits::configured(&s), growth);
                // Paused (M6): the pavilion sees the machine as unable to take anything (critical, with why), and the
                // first tick after `pavilion-node pause` stops everything still running.
                if owe.elapsed() > Duration::from_secs(30) { owe = std::time::Instant::now(); state::owe_seq(&st); }
                let now_paused = state::paused();
                if now_paused && !paused {
                    let n = stop_everything("this computer's owner paused pavilion-node", &running).await;
                    eprintln!("paused by this computer's owner: stopped {n} job(s) and sandbox(es); `pavilion-node resume` here starts it again");
                    dropped.clear();
                } else if paused && !now_paused { eprintln!("resumed by this computer's owner"); }
                paused = now_paused;
                let (lvl, why) = if paused { (Level::Critical, "paused by this computer's owner (pavilion-node resume, on it, starts it again)".to_string()) } else { judged };
                // Said as amber, so the pavilion places nothing here, idle warm sandboxes go and what runs goes on.
                let (lvl, why) = if lvl == Level::Green && crate::packages::busy() { (Level::Amber, "this computer is installing its package updates: new jobs wait".to_string()) } else { (lvl, why) };
                let reason = guard::reason_kind(&why);
                if lvl != last_level || !level_said || reason != last_reason {
                    if lvl != last_level { eprintln!("guard: {:?} → {:?} ({why})", last_level, lvl); }
                    level_said = true;
                    say(&mut tx, json!({ "t": "pressure", "level": lvl, "why": why, "sample": s }).to_string()).await?;
                    last_level = lvl;
                    last_reason = reason;
                }
                crate::monitor::guard_level(lvl, &why, growth);
                crate::media::set_level(lvl);
                crate::relay::on_level(lvl);
                shed(lvl, &why, &running).await;
                if !paused { serve_line(&mut st, &running, &out_tx, last_level, &exposure).await; }
                // The live line, when it is due (live.rs): what the router reads to place work here.
                let (n, used, jobs) = { let r = running.lock().await; (r.len(), r.values().map(|x| x.memory_mib).sum::<u64>(), r.keys().cloned().collect::<Vec<_>>()) };
                // An update waits until nothing runs, for any pavilion.
                crate::selfupdate::set_jobs(n + crate::cut::saving().len() + in_line() + crate::turns::others_jobs());
                let (fixed, warm) = (crate::roles::memory_mib() + crate::live_agent::memory_mib(), sandbox::warm_idle_memory_mib().await);
                // The other pavilions of this computer (turns.rs): what they hold is in use here too.
                let mine = ledger(&running, fixed, warm).await;
                let others = crate::turns::beat(mine.clone());
                if warm > 0 && others.iter().any(|o| o.waiting > 0) { sandbox::reap_warm(true).await; } // somebody waits for that memory
                let used = used + fixed + warm + others.iter().map(crate::turns::Entry::held).sum::<u64>();
                let limits = guard::Limits::defaults(&s);
                let mut line = crate::live::line(&s, &limits, lvl, n, used, crate::media::loaded_model(), sandbox::warm_keys().await, crate::accounts::current());
                if lvl == Level::Green && !others.is_empty() { crate::turns::shape(&mut line, &mine, &others.iter().collect::<Vec<_>>(), limits.vm_budget_mib(&s)); }
                let jobs = listed(jobs);
                line["jobs"] = json!(jobs); // which jobs run here: the Gate's reconcile (WORK-ROUTING §4)
                line["live_agent"] = crate::live_agent::line_now(); // live sessions' lease: on, places free, the LiveKit server (LIVE.md §3)
                if let Some(m) = crate::live::tick(line) { say(&mut tx, m.to_string()).await?; }
            }
        }
    }
}

/// How long connecting, or handing one message to the socket, may take before the link is taken for dead.
const SEND_WAIT: Duration = Duration::from_secs(60);
/// Sends one message, or ends the session: on a dead connection with a full buffer a send never returns, and the loop
/// with it (audit 7 Dec 2026).
async fn say<S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin>(tx: &mut S, text: impl Into<String>) -> Result<()> { say_within(tx, text.into(), SEND_WAIT).await }
async fn say_within<S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin>(tx: &mut S, text: String, most: Duration) -> Result<()> {
    Ok(tokio::time::timeout(most, tx.send(Message::text(text))).await.map_err(|_| anyhow!("the link took no message for {} s: connecting again", most.as_secs()))??)
}

/// Heartbeats the Gate left unanswered. Every Gate answers `{"t":"ping"}` (Cloudflare does it without waking the pavilion),
/// so this many in a row, 30 s apart, with nothing else read either, is a dead connection: a cable pulled, a router's
/// forgotten connection. Without it the machine looked connected to itself until TCP gave up, or for ever.
const UNANSWERED: u8 = 3;
#[derive(Default)]
struct Silence(u8);
impl Silence {
    fn heard(&mut self) { self.0 = 0; }
    /// Before each ping; true: the last `UNANSWERED` brought nothing.
    fn ping(&mut self) -> bool { if self.0 >= UNANSWERED { return true; } self.0 += 1; false }
}

/// The inventory, collected beside the link's loop: one at a time, 2 minutes at most, and once more when asked meanwhile.
#[derive(Default)]
struct Collect { task: Option<tokio::task::JoinHandle<Option<Value>>>, again: bool }
impl Collect {
    fn ask(&mut self) { self.ask_with(crate::inventory::collect, Duration::from_secs(120)) }
    fn ask_with<F: std::future::Future<Output = Value> + Send + 'static>(&mut self, collect: impl FnOnce() -> F, most: Duration) {
        if self.task.is_some() { self.again = true; return; }
        let f = collect();
        self.task = Some(tokio::spawn(async move { tokio::time::timeout(most, f).await.map_err(|_| eprintln!("link: this machine's inventory took over {} s: not sent this time", most.as_secs())).ok() }));
    }
    fn done(&mut self, inv: Option<Value>) -> Option<Value> {
        self.task = None;
        if std::mem::take(&mut self.again) { self.ask(); }
        inv
    }
}

/// A message refused for its signature (link_sign.rs): whoever waits for an answer in the console gets the reason.
fn refuse_message(v: &Value, why: &str, out: &mpsc::UnboundedSender<Value>) {
    match v["t"].as_str().unwrap_or_default() {
        "stream.open" => { let (v, why) = (v.clone(), why.to_string()); tokio::spawn(async move { crate::stream::refuse_open(&v, &why).await }); }
        t => if let Some(a) = refusal(t, v, why) { let _ = out.send(a); }
    }
}
fn refusal(t: &str, v: &Value, why: &str) -> Option<Value> {
    let s = |k: &str| v[k].as_str().map(|x| x.chars().take(80).collect::<String>());
    match t {
        "screen.sources" => Some(json!({ "t": t, "id": s("id")?, "none": why })),
        "still.sealed" | "screen.sealed" => crate::one_shot::none(v, why),
        "still.lease" => Some(json!({ "t": "still.none", "lease": s("lease")?, "agent": s("agent")?, "why": why })),
        "h264.set" => Some(json!({ "t": "h264.state", "id": s("id")?, "ok": false, "error": why, "h264": crate::openh264::state() })),
        _ => None,
    }
}

/// What the link still reads while the owner paused the node (M6): the Gate's answers (`ready`, `pong`, a renewal's
/// answer, an acknowledged end), job events (refused, in words, by the ceiling's pause check, so the pavilion learns),
/// owner-signed key and allow lists (they only say who is believed), and anything that only ends work.
pub fn while_paused(t: &str) -> bool {
    matches!(t, "ready" | "pong" | "event" | "job.ack" | "host.roles" | "keys" | "access" | "job.stop" | "turn.stop" | "live.end" | "model.cancel")
}

/// A job starts on this node: in the running list, and in the outbox's (outbox.rs), so a restart reports it cut short.
async fn begin(running: &Arc<Mutex<HashMap<String, Running>>>, job: impl Into<String>, r: Running) {
    let job = job.into();
    crate::outbox::started(&job);
    sandbox::not_stopped(&job); // sent again after a stop: that stop is over
    running.lock().await.insert(job, r);
}
/// The jobs running here now, for `hello`, the inventory and the live line: the Gate closes any it thinks run here that
/// aren't listed, after a grace for their end to arrive (docs/WORK-ROUTING.md §4). An older Gate ignores the field.
async fn job_list(running: &Arc<Mutex<HashMap<String, Running>>>) -> Vec<String> { listed(running.lock().await.keys().cloned().collect()) }
/// With those cut short whose work is being saved (cut.rs): they have no end yet.
fn listed(mut v: Vec<String>) -> Vec<String> { v.extend(crate::cut::saving()); v.extend(line().iter().map(|h| h.job.clone())); v.sort(); v.dedup(); v }

/* ---------------------------------------------------------------- waiting for a place on a shared computer (turns.rs) */

/// A job taken and checked (its signature, its machine, its number, its order), that waits here for its turn. Only when
/// this computer works for several pavilions: with one, a job without room is refused as ever and the pavilion places it.
struct Held { job: String, kind: String, env: Value, signed: bool, since: u64, need: u64, said: bool }
static LINE: std::sync::Mutex<std::collections::VecDeque<Held>> = std::sync::Mutex::new(std::collections::VecDeque::new());
fn line() -> std::sync::MutexGuard<'static, std::collections::VecDeque<Held>> { LINE.lock().unwrap_or_else(|p| p.into_inner()) }
fn in_line() -> usize { line().len() }
/// What the job that was just told to wait needs, in MiB (`admit_job` says it, `start_job` reads it: one task, one after the other).
static NEEDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Whether the job being started waited already: it goes on waiting when the other pavilion left meanwhile.
static WAITED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn wait_here(need: u64) { NEEDS.store(need.max(1), std::sync::atomic::Ordering::SeqCst); }
/// The monitor's words for it. Never whose work it waits for: that is another pavilion's.
const IN_LINE: &str = "Waiting for a free place on this computer";
fn epoch_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// Why a job that waited since `since` can't start any more; None while it can. Its keys end a minute after the time it
/// was given, counted from when the pavilion sent it, so what it waited comes off its time: one that waited for more than
/// half of it is given back instead, and so is one that expired.
fn too_late(env: &Value, since: u64, now: u64) -> Option<&'static str> {
    let half = env["timeoutS"].as_u64().unwrap_or(600) * 500;
    (now > env["expiresAt"].as_u64().unwrap_or(0) || now.saturating_sub(since) > half).then_some("this computer was busy for too long: the job never got a free place")
}
/// Its time, less what it waited.
fn less_wait(env: &mut Value, waited_ms: u64) { let t = env["timeoutS"].as_u64().unwrap_or(600); if waited_ms >= 1000 { env["timeoutS"] = json!(t.saturating_sub(waited_ms / 1000).max(60)); } }

fn put_in_line(mut h: Held, front: bool) {
    if !std::mem::replace(&mut h.said, true) {
        crate::outbox::started(&h.job); // a restart says it was cut short, so the pavilion places it again
        crate::monitor::waiting(&h.kind, &h.job, "", IN_LINE);
    }
    let mut l = line();
    if front { l.push_front(h) } else { l.push_back(h) }
}
fn end_waiting(h: &Held, status: &str, why: &str) {
    crate::monitor::end(&h.kind, &h.job, status, why);
    crate::outbox::end(json!({ "t": "job", "job": h.job, "status": status, "note": why }));
}
/// One job leaves the line without having run. False: it isn't in it.
fn leave_line(job: &str, why: &str) -> bool {
    let h = { let mut l = line(); l.iter().position(|h| h.job == job).and_then(|i| l.remove(i)) };
    if let Some(h) = &h { eprintln!("{job}: {why}"); end_waiting(h, "failed", why); }
    h.is_some()
}
/// Nobody waits here any more: a pause, a removal, a stop of the node. Refused, not failed: nothing of it ran.
fn line_ends(why: &str) { let all: Vec<Held> = line().drain(..).collect(); for h in &all { end_waiting(h, "refused", &format!("{why} before the job started")); } }

/// The first in this pavilion's line, as long as there is room and it is this pavilion's turn (turns.rs `ask`).
async fn serve_line(st: &mut State, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>, level: Level, exposure: &Exposure) {
    let now = epoch_ms();
    let late: Vec<Held> = { let mut l = line(); let (gone, stay) = std::mem::take(&mut *l).into_iter().partition(|h| too_late(&h.env, h.since, now).is_some()); *l = stay; gone.into() };
    for h in &late { eprintln!("{}: it waited too long for a free place", h.job); end_waiting(h, "refused", too_late(&h.env, h.since, now).unwrap_or(IN_LINE)); }
    while level == Level::Green && !crate::cut::stopping() {
        let Some(need) = line().front().map(|h| h.need) else { return };
        // Asked cheaply first: every check of a job again each two seconds would be work for nothing.
        let s = guard::sample();
        if need > 0 && !crate::turns::may_try(need, guard::Limits::defaults(&s).vm_budget_mib(&s)) { return; }
        let Some(h) = line().pop_front() else { return };
        if !start_job(st, h, running, out, level, exposure).await { return; }
    }
}
/// What this pavilion holds of the computer now, for the others (turns.rs).
async fn ledger(running: &Arc<Mutex<HashMap<String, Running>>>, fixed_mib: u64, warm_mib: u64) -> crate::turns::Entry {
    let r = running.lock().await;
    let (waiting, need_mib) = { let l = line(); (l.len() as u32, l.front().map_or(0, |h| h.need)) };
    crate::turns::Entry { jobs: r.len() as u32, jobs_mib: r.values().map(|x| x.memory_mib).sum(), fixed_mib, warm_mib, newest_ms: r.values().map(|x| x.started_ms).max().unwrap_or(0),
        stopping: r.keys().any(|j| crate::outbox::is_stopping(j)), waiting, need_mib, served_ms: 0 }
}

/// Red: stop the newest job (least work lost), one at a time. Critical: stop them all. Never anything the node didn't start.
async fn shed(lvl: Level, why: &str, running: &Arc<Mutex<HashMap<String, Running>>>) {
    if lvl < Level::Amber { return; }
    // Idle sandboxes go first: warm ones kept for a task's next step give their memory back before any job is stopped.
    let freed = sandbox::reap_warm(true).await;
    if freed > 0 { eprintln!("guard: removed {freed} idle warm sandbox(es) ({why})"); }
    if lvl < Level::Red { return; }
    let victims: Vec<String> = {
        let r = running.lock().await;
        let mut v: Vec<(&String, &Running)> = r.iter().collect();
        v.sort_by_key(|(_, x)| std::cmp::Reverse((x.started_ms, x.memory_mib)));
        if lvl == Level::Critical { v.iter().map(|(k, _)| (*k).clone()).collect() } else { v.first().map(|(k, _)| vec![(*k).clone()]).unwrap_or_default() }
    };
    // Red: one at a time, so while one is saving its work no other is stopped.
    let saving: Vec<String> = running.lock().await.keys().filter(|j| crate::outbox::is_stopping(j)).cloned().collect();
    if lvl == Level::Red && !saving.is_empty() { return; }
    // The computer's newest job, whichever pavilion's: the others stop theirs, or theirs is being saved now (turns.rs).
    if lvl == Level::Red && !victims.is_empty() && crate::turns::shared() && !crate::turns::with(|b| crate::turns::stops_first(b, &crate::turns::me())).unwrap_or(true) { return; }
    for job in victims {
        if saving.contains(&job) { tokio::spawn(async move { sandbox::stop_within(&job, std::time::Duration::from_secs(5)).await }); continue; } // it got worse meanwhile: no more time
        eprintln!("guard: stopping {job} ({why})");
        let note = format!("stopped by this machine's resource guard: {why}");
        crate::outbox::stopping(&job, &note);
        // An agent's job commits and pushes what it has first (sandbox.rs stop_saved), for 45 s, or 10 s when it is critical.
        let wait = std::time::Duration::from_secs(if lvl == Level::Critical { 10 } else { 45 });
        let running = running.clone();
        tokio::spawn(async move {
            sandbox::stop_saved(&job, wait).await;
            // Its own task reports its end, with what it pushed. If it doesn't soon, the guard does: the first end wins (outbox.rs).
            // A job whose files are on their way to the pavilion (keep.rs) gets a minute for that.
            for n in 0..240 { if !running.lock().await.contains_key(&job) || (n >= 20 && !crate::keep::wanted(&job)) { break; } tokio::time::sleep(std::time::Duration::from_millis(250)).await; }
            if crate::outbox::is_stopping(&job) { crate::outbox::end(json!({ "t": "job", "job": job, "status": "failed", "note": note })); }
        });
    }
}

/// Takes a job's number. None: one this machine had already (replayed on reconnect). Err: it couldn't be written down, so
/// the job isn't run: after a restart it would run again, until it expires (7 Dec 2026). It counts as used for as long as
/// this node runs either way, and is written down as soon as the disk takes it (state.rs `owe_seq`).
fn take_seq(st: &mut State, seq: u64, save: impl FnOnce(&State) -> Result<()>) -> Option<Result<(), String>> {
    if seq <= st.last_seq { return None; }
    st.last_seq = seq;
    Some(save(st).map_err(|e| format!("this computer couldn't write down that it took the job ({e}), so it didn't start it. Is its disk full?")))
}

/// The kind of a job (`agent`, `command`, `cli`), for the monitor, from its payload; `job` when it can't be read.
fn ev_kind(payload: &str) -> String {
    unb64(payload).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|e| e["kind"].as_str().filter(|k| k.len() <= 12).map(String::from)).unwrap_or_else(|| "job".into())
}

/// A job from the pavilion: checked once, then started, or kept in line for its turn when this computer is shared.
async fn handle_job(st: &mut State, ev: &Value, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>, level: Level, exposure: &Exposure) {
    if crate::cut::stopping() { return; } // its number isn't taken: the pavilion sends it again at the next start
    let (payload, sig) = (ev["payload"].as_str().unwrap_or_default(), ev["sig"].as_str().unwrap_or_default());
    let kind = ev_kind(payload);
    let report = |job: &str, status: &str, extra: Value| {
        // The monitor on this computer (monitor.rs) sees the same as the pavilion: running, and how each one ended.
        if status == "running" { crate::monitor::begin(&kind, job, ""); } else { crate::monitor::end(&kind, job, status, extra["note"].as_str().unwrap_or("")); }
        let mut m = json!({ "t": "job", "job": job, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        if status == "running" { let _ = out.send(m); } else { crate::outbox::end(m); } // an end, however it ended, through the outbox
    };
    // Signed by the pavilion's key pinned when joining; for this machine; newer than anything seen; not expired.
    if !verify_pavilion(&st.pavilion_key, payload, sig) { eprintln!("refused a job with a bad signature"); return; }
    let Ok(env) = unb64(payload).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string())) else { return };
    let job = env["job"].as_str().unwrap_or_default().to_string();
    let seq = env["seq"].as_u64().unwrap_or(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    // The id names sandboxes, folders and log lines here (security audit 3 Dec 2026, low): letters, digits, _ and - only.
    if !crate::agent::job_id_ok(&job) { eprintln!("refused a job whose id isn't letters, digits, _ and -"); return; }
    if env["machine"] != st.machine.as_str() { report(&job, "refused", json!({ "note": "meant for another machine" })); return; }
    match take_seq(st, seq, state::keep_seq) {
        None => return,
        Some(Err(why)) => { eprintln!("refused job {job}: {why}"); report(&job, "refused", json!({ "note": why })); return; }
        Some(Ok(())) => {}
    }
    if now > env["expiresAt"].as_u64().unwrap_or(0) { report(&job, "refused", json!({ "note": "the job expired before it arrived" })); return; }
    // A member's own signature beside the job (orders.rs, MACHINES.md phase 4): needed once the key list asks for it.
    let checked = crate::orders::check_job(st, &env);
    // Agent jobs are one of the people's uses of this machine: logged for the person at it (access.rs, the monitor).
    if env["kind"] == "agent" {
        let key = env["order"]["key"].as_str();
        match &checked { Ok(by) => crate::access::note_use("agent", by.as_deref().or(Some("the pavilion's word")), key, None), Err(why) => crate::access::note_use("agent", None, key, Some(why)) }
    }
    let signed = match checked {
        Ok(Some(by)) => { eprintln!("job {job}: signed by {by}"); true }
        Ok(None) => false,
        Err(why) => { eprintln!("refused job {job}: {why}"); report(&job, "refused", json!({ "note": why })); return; }
    };
    let h = Held { job, kind, env, signed, since: now, need: 0, said: false };
    // After those that came before it. A release takes no memory: nothing to wait for.
    if in_line() > 0 && h.env["kind"] != "ios-release" { return put_in_line(h, false); }
    start_job(st, h, running, out, level, exposure).await;
}

/// Starts a job that was checked, refuses it in words, or puts it (back) at the front of the line. False: it waits.
async fn start_job(st: &mut State, h: Held, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>, level: Level, exposure: &Exposure) -> bool {
    NEEDS.store(0, std::sync::atomic::Ordering::SeqCst);
    WAITED.store(h.said, std::sync::atomic::Ordering::SeqCst);
    let mut env = h.env.clone();
    less_wait(&mut env, epoch_ms().saturating_sub(h.since));
    run_job(st, env, h.job.clone(), h.kind.clone(), h.signed, running, out, level, exposure).await;
    let need = NEEDS.swap(0, std::sync::atomic::Ordering::SeqCst);
    if need > 0 { put_in_line(Held { need, ..h }, true); }
    need == 0
}

#[allow(clippy::too_many_arguments)]
async fn run_job(st: &mut State, env: Value, job: String, kind: String, signed: bool, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>, level: Level, exposure: &Exposure) {
    let now = epoch_ms();
    let report = |job: &str, status: &str, extra: Value| {
        if status == "running" { crate::monitor::begin(&kind, job, ""); } else { crate::monitor::end(&kind, job, status, extra["note"].as_str().unwrap_or("")); }
        let mut m = json!({ "t": "job", "job": job, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        if status == "running" { let _ = out.send(m); } else { crate::outbox::end(m); } // an end, however it ended, through the outbox
    };
    // The local ceiling's `jobs:` section (ceiling.rs), read once for this job: the kind first, the image once it's known.
    // A section the node can't use refuses every job, with why.
    let limits = crate::ceiling::load_jobs();
    if let Some(kind) = env["kind"].as_str().filter(|k| ["command", "agent", "cli", "remote", "ios-build", "ios-release"].contains(k)) {
        if let Err(why) = limits.as_ref().map_err(Clone::clone).and_then(|j| j.allows_kind(kind)) { report(&job, "refused", json!({ "note": why })); return; }
    }
    // Command jobs, agent jobs (agent.rs: Claude Code on a task branch), a CLI connector's operation (cli.rs), and work a
    // member's own agent sent (remote.rs: always in a fresh VM in this node's own image). Nothing else.
    let mut cli_job = None;
    if env["kind"] == "remote" {
        let r = match crate::remote::validate(&env, now) { Ok(r) => r, Err(why) => { report(&job, "refused", json!({ "note": why })); return; } };
        return handle_remote(st, r, crate::accounts::askers(&env), &job, &kind, running, out, level, exposure, limits).await;
    }
    // A client's iOS app (ios.rs): built in a macOS VM, or signed and sent to TestFlight outside any VM.
    if env["kind"] == "ios-build" || env["kind"] == "ios-release" {
        if signed { report(&job, "refused", json!({ "note": "iOS jobs can't carry a member's signature yet" })); return; }
        // The owner's list of images, as for every job (review, plausible #4).
        if env["kind"] == "ios-build" { if let Err(why) = limits.as_ref().map_err(Clone::clone).and_then(|j| j.allows_image(env["image"].as_str().unwrap_or_default())) { report(&job, "refused", json!({ "note": why })); return; } }
        return handle_ios(st, env, &job, &kind, now, running, out, level).await;
    }
    let mut agent = match env["kind"].as_str() {
        Some("command") => None,
        Some("agent") => match crate::agent::validate(&env, now) { Ok(a) => Some(a), Err(why) => { report(&job, "refused", json!({ "note": why })); return; } },
        Some("cli") => match crate::cli::validate(&env, &crate::cli::configured_tools()) { Ok(c) => { cli_job = Some(c); None } Err(why) => { report(&job, "refused", json!({ "note": why })); return; } },
        _ => { report(&job, "refused", json!({ "note": "this node runs command, agent, cli and remote jobs only" })); return; }
    };
    // The image the sandbox would actually run: the node's own for an agent job, the configured tool's for a cli job,
    // the job's for a command. Checked against the ceiling's image list (and always for a sane name).
    // An agent job for a macOS VM names the Xcode image its VM is cloned from (and a signature over it covers it, orders.rs).
    let macos = env["sandbox"] == "macos-vm";
    let mut agent_image: Option<String> = None;
    let image = match (&agent, &cli_job) {
        (Some(_), _) if macos => env["image"].as_str().unwrap_or_default().to_string(),
        // The one here with its CLI, maybe an older one of ours; none here is refused below, in its own words.
        (Some(a), _) => { let i = crate::agent::image_for(a.harness).await; agent_image = i.clone(); i.unwrap_or_else(crate::agent::image) }
        (_, Some(c)) => c.image.clone(),
        _ => env["image"].as_str().unwrap_or_default().to_string(),
    };
    if let Err(why) = limits.and_then(|j| j.allows_image(&image)) { report(&job, "refused", json!({ "note": why })); return; }
    // Private destinations (docs/PRIVATE-NETWORKS.md): only those this computer's ceiling lists, for a Linux sandbox's
    // broker. The broker checks the ceiling again at every connection; this says no before anything starts.
    let private = match crate::private_net::job_dests(&env) { Ok(p) => p, Err(why) => { report(&job, "refused", json!({ "note": why })); return; } };
    if !private.is_empty() {
        if let Some(why) = private_refusal(&private, cli_job.is_some(), env["sandbox"] == "macos-vm") { report(&job, "refused", json!({ "note": why })); return; }
        if let Some(a) = agent.as_mut() { a.private = private.clone(); }
    }

    // A command or an agent job for a macOS VM (sandbox/macos_vm.rs, MACHINES.md §13c): its image is one of this Mac's
    // Xcode images, it has no network device (so the exposure probe, which is about job networks, doesn't apply), and it
    // takes one of the (at most two) macOS VM places as well as the guard's memory. A member's signature covers the
    // sandbox (orders.rs OPTIONAL), so signed work runs here only when it was signed for here.
    if macos {
        if cli_job.is_some() { report(&job, "refused", json!({ "note": "only command, agent and iOS build jobs run in macOS VMs on this node" })); return; }
        return handle_macos_command(st, env, agent, &job, &kind, image, signed, running, out, level).await;
    }

    if !exposure.open.is_empty() {
        report(&job, "refused", json!({ "note": format!("sandboxes on this machine can reach its own services ({}). Load the firewall rule: {}", exposure.open.join(", "), crate::platform::firewall_hint()) }));
        return;
    }
    if !exposure.checked {
        report(&job, "refused", json!({ "note": format!("couldn't check whether sandboxes can reach this machine's services: {}", exposure.error.clone().unwrap_or_else(|| "not checked yet".into())) }));
        return;
    }
    if let Some(a) = &agent {
        match agent_image {
            Some(_) => {}
            None if !crate::agent::ready().await => { report(&job, "refused", json!({ "note": format!("this machine has no agent image ({}); build it with node/images/dev/build.sh", crate::agent::image()) })); return; }
            None => { report(&job, "refused", json!({ "note": format!("this machine's agent image has no {} CLI; rebuild it with node/images/dev/build.sh", a.harness) })); return; }
        }
    }
    let memory_mib = cli_job.as_ref().map(|c| c.memory_mib).unwrap_or_else(|| agent.as_ref().map_or(env["memoryMiB"].as_u64().unwrap_or(1024), |a| a.memory_mib));
    // On a subscription, its login VM runs beside the job's (plan_box.rs).
    let login = crate::plan_box::memory_mib(agent.as_ref().and_then(|a| a.slot.as_deref()));
    // A first pull unpacks the image; count 3 GiB of disk for it (we saw 2.2 GB for a 5 MB image).
    let keep = match &agent { Some(a) => Some(crate::agent::warm_key(a)), None => env["warm"]["key"].as_str().map(String::from) };
    if let Err(why) = admit_job(running, level, memory_mib + login, 3 * 1024, keep.as_deref()).await {
        if let Some(why) = why { report(&job, "refused", json!({ "note": why })); } return;
    }
    let grants = crate::agent::grants_of(&env);
    // The files of a job without a repository go back to the pavilion (keep.rs). A signed command runs as it was signed,
    // in a fresh sandbox, and keeps nothing.
    let keeps = env["keep"].is_object() && match &agent { Some(a) => a.scratch, None => cli_job.is_none() && !signed && env["warm"]["key"].is_string() };
    let cmd = env["cmd"].as_str().unwrap_or_default();
    let spec = sandbox::JobSpec {
        job: job.clone(), project: env["project"].as_str().unwrap_or("default").into(), image,
        cmd: if keeps && agent.is_none() { crate::keep::in_work_folder(cmd) } else { cmd.into() }, cpus: env["cpus"].as_u64().unwrap_or(2) as u32, memory_mib, timeout_s: env["timeoutS"].as_u64().unwrap_or(600), grants,
        // A command job's package door (docs/MACHINES.md §5f): its clients pointed at the broker, for the registries the envelope names.
        env: crate::agent::package_env(&crate::agent::packages_of(&env)),
        // A signed command runs in a fresh sandbox: the signature doesn't cover a warm one, which something else may have
        // left behind (review of 30 Nov 2026).
        warm: if signed { None } else { env["warm"]["key"].as_str().filter(|k| k.len() <= 200).map(|k| sandbox::Warm { key: k.to_string(), keep_s: env["warm"]["keepS"].as_u64().unwrap_or(600) }) },
        slot: None, packages: crate::agent::packages_of(&env), rosetta: false, private,
    };
    // An agent job on one of this machine's account slots takes the slot now: one job per slot at a time, whatever the
    // pavilion's lease says (accounts.rs). It is given back when the job ends, however it ends.
    let slot = agent.as_ref().and_then(|a| a.slot.clone());
    if let (Some(s), Some(a)) = (&slot, &agent) { if let Err(why) = crate::accounts::take(s, &job, a.harness, &crate::accounts::askers(&env), &st.owner_key_id) { report(&job, "refused", json!({ "note": why })); return; } }
    begin(running, job.clone(), Running { started_ms: now, memory_mib: memory_mib + login }).await;
    report(&job, "running", json!({}));
    let what = match (&agent, &cli_job) { (Some(a), _) => a.harness.to_string(), (_, Some(c)) => c.image.clone(), _ => spec.image.clone() };
    crate::monitor::begin(&kind, &job, &what);
    let (gate, pavilion, running) = (st.gate.clone(), st.pavilion.clone(), running.clone());
    // No key: the job ends here, and leaves the running list (it used to stay there) and gives its slot back.
    let key = match state::key() { Ok(k) => k, Err(e) => { if let Some(s) = &slot { crate::accounts::release(s, &job); } running.lock().await.remove(&job); report(&job, "failed", json!({ "note": e.to_string() })); return; } };
    if let Some(c) = cli_job {
        // A CLI connector's operation: its own sandbox, no network, an argument array (cli.rs).
        tokio::spawn(async move {
            let msg = crate::cli::run(c, &gate, &pavilion, key).await;
            running.lock().await.remove(&job);
            crate::monitor::end("cli", &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
            crate::outbox::end(msg);
        });
        return;
    }
    let saves = keeps || agent.as_ref().is_some_and(|a| !a.scratch);
    if saves { crate::cut::expect(st, &job, agent.as_ref(), memory_mib); }
    if keeps { crate::keep::want(&job, if agent.is_some() { "/work/scratch" } else { "" }, env["keep"]["back"].as_u64().unwrap_or(0) > 0); }
    if agent.is_some() { crate::show::want(&job); }
    tokio::spawn(async move {
        let keep_key = key.clone();
        // An agent job also reports its result lines, parsed (summary, branch, diff stat, pushed), beside the output.
        let r = match agent {
            Some(a) => crate::agent::run(a, &spec.image, &gate, &pavilion, key).await.map(|(o, r)| (o, Some(r.to_json()))),
            None => sandbox::run(spec, &gate, &pavilion, key).await.map(|o| (o, None)),
        };
        if let Some(s) = &slot { crate::accounts::release(s, &job); }
        // Its pictures, while the pavilion still calls it running (show.rs); never its failure.
        crate::show::deliver(&job, &gate, &pavilion, &keep_key).await;
        // Work that isn't saved isn't done: the files first, then the job's end.
        let unsaved = if keeps { crate::keep::deliver(&job, &gate, &pavilion, &keep_key).await.err() } else { None };
        let mut msg = match r {
            Ok((o, result)) => {
                let mut m = json!({ "t": "job", "job": job, "status": if o.exit_code == 0 { "done" } else { "failed" }, "exitCode": o.exit_code, "output": o.output, "note": o.note });
                if let Some(r) = result { m["result"] = r; }
                m
            }
            Err(e) => json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() }),
        };
        // The node is stopping: what isn't saved has no end yet, the next start gives it one (cut.rs).
        if saves && crate::cut::stopping() { msg = match crate::cut::at_stop(msg, keeps, unsaved.is_some()) { Ok(m) => m, Err(()) => return crate::cut::leave(&job) }; }
        running.lock().await.remove(&job);
        if let Some(why) = unsaved { msg["status"] = json!("failed"); msg["note"] = json!(why); }
        crate::monitor::end(&kind, &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
        crate::outbox::end(msg);
    });
}

/// An `ios-build` (a fresh macOS VM) or an `ios-release` (signing and the upload, on this Mac outside any VM).
#[allow(clippy::too_many_arguments)]
/// Whether a new job fits. When only memory is short, idle warm sandboxes (kept for another task's next step) give theirs
/// back first and it's asked again: 11 Dec 2026, an idle 4 GiB sandbox of a failed task turned a new job away, since only
/// memory pressure freed them. `keep` is the warm sandbox this job would carry on in. Err(None): it waits here for its
/// turn, since other pavilions work on this computer too (turns.rs); its caller says nothing.
async fn admit_job(running: &Arc<Mutex<HashMap<String, Running>>>, level: Level, need_mib: u64, disk_mib: u64, keep: Option<&str>) -> Result<(), Option<String>> {
    let mut freed = false;
    loop {
        let (s, warm) = (guard::sample(), sandbox::warm_idle_memory_mib().await);
        let limits = guard::Limits::defaults(&s);
        let measured = sandbox::running_memory_mib().await;
        let short = if crate::turns::shared() {
            let (mine, id) = (ledger(running, crate::roles::memory_mib() + crate::live_agent::memory_mib(), warm).await, crate::turns::me());
            let turn = crate::turns::with(|b| {
                let served_ms = b.get(&id).map_or(0, |e| e.served_ms);
                // This job waits too, until the answer: whoever asks after it sees that.
                b.insert(id.clone(), crate::turns::Entry { served_ms, waiting: mine.waiting + 1, need_mib, ..mine });
                crate::turns::ask(b, &id, need_mib, limits.vm_budget_mib(&s), measured, epoch_ms(), |used| guard::admit(&s, &limits, level, used, need_mib, disk_mib))
            });
            match turn {
                Ok(crate::turns::Turn::Go) => return Ok(()),
                Ok(crate::turns::Turn::No(why)) => return Err(Some(why)),
                Ok(crate::turns::Turn::Wait) => None,
                Err(e) => { eprintln!("{e}"); None }
            }
        } else {
            let used = (running.lock().await.values().map(|r| r.memory_mib).sum::<u64>() + warm + crate::roles::memory_mib()).max(measured);
            match guard::admit(&s, &limits, level, used, need_mib, disk_mib) { Err(why) if why.starts_with("no memory") => Some(why), r => return r.map_err(Some) }
        };
        if !freed {
            let n = sandbox::reap_warm_for(keep).await;
            if n > 0 { eprintln!("guard: removed {n} idle warm sandbox(es) to make room for a new job"); freed = true; continue; }
        }
        if short.is_some() && !WAITED.load(std::sync::atomic::Ordering::SeqCst) { return Err(short); }
        wait_here(need_mib);
        return Err(None);
    }
}

async fn handle_ios(st: &State, env: Value, job: &str, kind: &str, now: u64, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>, level: Level) {
    let report = |status: &str, extra: Value| {
        if status == "running" { crate::monitor::begin(kind, job, ""); } else { crate::monitor::end(kind, job, status, extra["note"].as_str().unwrap_or("")); }
        let mut m = json!({ "t": "job", "job": job, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        if status == "running" { let _ = out.send(m); } else { crate::outbox::end(m); } // an end, however it ended, through the outbox
    };
    #[cfg(not(unix))]
    { let _ = (st, env, now, running, level); report("refused", json!({ "note": "iOS jobs need a Mac with Apple silicon" })); }
    #[cfg(unix)]
    {
        use crate::sandbox::macos_vm as mvm;
        let key = match state::key() { Ok(k) => k, Err(e) => { report("failed", json!({ "note": e.to_string() })); return; } };
        let (gate, pavilion) = (st.gate.clone(), st.pavilion.clone());
        if env["kind"] == "ios-build" {
            let b = match crate::ios::validate_build(&env, now) { Ok(b) => b, Err(why) => { report("refused", json!({ "note": why })); return; } };
            if b.job != job { report("refused", json!({ "note": "the job id doesn't match" })); return; }
            let ms = mvm::settings();
            let imgs = mvm::images_in(&ms.store);
            if let Some(why) = mvm::why_not(&ms, mvm::helper().as_deref(), &imgs) { report("refused", json!({ "note": why })); return; }
            if let Some(why) = mvm::image_refusal(&ms, &imgs, &b.image) { report("refused", json!({ "note": why })); return; }
            if mvm::running() >= ms.max.min(mvm::LICENCE_MAX) {
                // Another pavilion's, maybe: it waits for the place, as for memory.
                if ms.max > 0 && crate::turns::shared() { return wait_here(ms.memory_mib); }
                report("refused", json!({ "note": if ms.max >= 2 { "both macOS VMs on this Mac are busy" } else { "this Mac's macOS VM is busy" } })); return;
            }
            if let Err(why) = admit_job(running, level, ms.memory_mib, 0, None).await { if let Some(why) = why { report("refused", json!({ "note": why })); } return; }
            begin(running, job.to_string(), Running { started_ms: now, memory_mib: ms.memory_mib }).await;
            report("running", json!({}));
            let (running, job, kind) = (running.clone(), job.to_string(), kind.to_string());
            tokio::spawn(async move {
                let r = crate::ios::run_build(b, &gate, &pavilion, key).await;
                running.lock().await.remove(&job);
                let msg = match r {
                    Ok((o, result)) => json!({ "t": "job", "job": job, "status": if o.exit_code == 0 { "done" } else { "failed" }, "exitCode": o.exit_code, "output": o.output, "note": o.note, "result": result }),
                    Err(e) => json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() }),
                };
                crate::monitor::end(&kind, &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
                crate::outbox::end(msg);
            });
        } else {
            let r = match crate::ios::validate_release(&env, now) { Ok(r) => r, Err(why) => { report("refused", json!({ "note": why })); return; } };
            if r.job != job { report("refused", json!({ "note": "the job id doesn't match" })); return; }
            if let Err(why) = crate::ios::release_ready(&r) { report("refused", json!({ "note": why })); return; }
            begin(running, job.to_string(), Running { started_ms: now, memory_mib: 0 }).await;
            report("running", json!({}));
            let (running, job, kind) = (running.clone(), job.to_string(), kind.to_string());
            tokio::spawn(async move {
                let r = crate::ios::run_release(r, &gate, &pavilion, key).await;
                running.lock().await.remove(&job);
                let msg = match r {
                    Ok(result) => json!({ "t": "job", "job": job, "status": "done", "exitCode": 0, "output": "", "note": "signed on this Mac outside any VM; sent to App Store Connect", "result": result }),
                    Err(e) => json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() }),
                };
                crate::monitor::end(&kind, &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
                crate::outbox::end(msg);
            });
        }
    }
}

/// Why this computer won't take a job's private destinations now, in words; None when it will: a Linux sandbox's job
/// (CLI jobs have no network; macOS VMs have no private route yet) and every destination listed in the ceiling.
fn private_refusal(private: &[crate::private_net::Dest], cli: bool, macos: bool) -> Option<String> {
    if cli { return Some("CLI connector jobs have no network, so they can't reach private destinations".into()); }
    if macos { return Some("private destinations are reached from Linux sandboxes only for now, not from macOS VMs".into()); }
    let (net, problem) = crate::ceiling::load_network();
    if let Some(p) = problem { return Some(p); }
    private.iter().find_map(|d| crate::private_net::refusal(&net.private, d))
}

/// A `command` or `agent` job for a macOS VM: refused with the reason when this Mac can't take it now, else run in a
/// fresh VM. An agent job runs Claude Code there with the same placeholders and broker as in the Linux sandbox
/// (agent.rs `macos_spec`); its account slot is taken for the job and given back however it ends.
#[allow(clippy::too_many_arguments)]
async fn handle_macos_command(st: &State, env: Value, agent: Option<crate::agent::AgentJob>, job: &str, kind: &str, image: String, signed: bool, running: &Arc<Mutex<HashMap<String, Running>>>,
    out: &mpsc::UnboundedSender<Value>, level: Level) {
    let report = |status: &str, extra: Value| {
        if status == "running" { crate::monitor::begin(kind, job, "macos-vm"); } else { crate::monitor::end(kind, job, status, extra["note"].as_str().unwrap_or("")); }
        let mut m = json!({ "t": "job", "job": job, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        if status == "running" { let _ = out.send(m); } else { crate::outbox::end(m); } // an end, however it ended, through the outbox
    };
    #[cfg(not(unix))]
    { let _ = (st, env, agent, image, signed, running, level); report("refused", json!({ "note": "macOS VMs need a Mac with Apple silicon" })); }
    #[cfg(unix)]
    {
        use crate::sandbox::macos_vm as mvm;
        let _ = signed; // a macOS VM is always fresh: nothing warm to cover; the signature covers the sandbox (orders.rs)
        let ms = mvm::settings();
        let imgs = mvm::images_in(&ms.store);
        if let Some(why) = mvm::why_not(&ms, mvm::helper().as_deref(), &imgs) { report("refused", json!({ "note": why })); return; }
        if !mvm::image_name_ok(&image) { report("refused", json!({ "note": format!("this Mac has no macOS image {image}") })); return; }
        if let Some(why) = mvm::image_refusal(&ms, &imgs, &image) { report("refused", json!({ "note": why })); return; }
        if let Some(a) = &agent {
            let agents = imgs.iter().find(|i| i.name == image).map(|i| i.agents.clone()).unwrap_or_default();
            if let Some(why) = crate::agent::macos_refusal(a, &agents) { report("refused", json!({ "note": why })); return; }
        }
        if mvm::running() >= ms.max.min(mvm::LICENCE_MAX) {
                // Another pavilion's, maybe: it waits for the place, as for memory.
                if ms.max > 0 && crate::turns::shared() { return wait_here(ms.memory_mib); }
                report("refused", json!({ "note": if ms.max >= 2 { "both macOS VMs on this Mac are busy" } else { "this Mac's macOS VM is busy" } })); return;
            }
        let login = crate::plan_box::memory_mib(agent.as_ref().and_then(|a| a.slot.as_deref()));
        // The guard's large slot: the VM's whole memory, fixed when it starts. Disk is checked on the store's own drive.
        if let Err(why) = admit_job(running, level, ms.memory_mib + login, 0, None).await { if let Some(why) = why { report("refused", json!({ "note": why })); } return; }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let spec = sandbox::JobSpec { job: job.to_string(), project: env["project"].as_str().unwrap_or("default").into(), image: image.clone(), cmd: env["cmd"].as_str().unwrap_or_default().into(),
            cpus: ms.cpus, memory_mib: ms.memory_mib, timeout_s: env["timeoutS"].as_u64().unwrap_or(1800).clamp(5, 4 * 3600), grants: crate::agent::grants_of(&env), env: vec![], warm: None, slot: None, packages: vec![], rosetta: false, private: vec![] };
        // An agent job on one of this machine's account slots takes the slot now, as in the Linux sandbox (accounts.rs).
        let slot = agent.as_ref().and_then(|a| a.slot.clone());
        if let (Some(sl), Some(a)) = (&slot, &agent) { if let Err(why) = crate::accounts::take(sl, job, a.harness, &crate::accounts::askers(&env), &st.owner_key_id) { report("refused", json!({ "note": why })); return; } }
        let key = match state::key() { Ok(k) => k, Err(e) => { if let Some(sl) = &slot { crate::accounts::release(sl, job); } report("failed", json!({ "note": e.to_string() })); return; } };
        begin(running, job.to_string(), Running { started_ms: now, memory_mib: ms.memory_mib + login }).await;
        report("running", json!({}));
        let (gate, pavilion, running, job, kind) = (st.gate.clone(), st.pavilion.clone(), running.clone(), job.to_string(), kind.to_string());
        let (memory, cpus) = (ms.memory_mib, ms.cpus);
        tokio::spawn(async move {
            let r = match agent {
                Some(a) => crate::agent::run_in_macos_vm(a, &image, memory, cpus, &gate, &pavilion, key).await.map(|(o, r)| (o, Some(r.to_json()))),
                None => mvm::run_command(spec, &gate, &pavilion, key).await.map(|o| (o, None)),
            };
            if let Some(sl) = &slot { crate::accounts::release(sl, &job); }
            running.lock().await.remove(&job);
            let msg = match r {
                Ok((o, result)) => {
                    let mut m = json!({ "t": "job", "job": job, "status": if o.exit_code == 0 { "done" } else { "failed" }, "exitCode": o.exit_code, "output": o.output, "note": o.note });
                    if let Some(r) = result { m["result"] = r; }
                    m
                }
                Err(e) => json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() }),
            };
            crate::monitor::end(&kind, &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
            crate::outbox::end(msg);
        });
    }
}

/// Work a member's own agent sent (remote.rs): the same refusals as every job (the ceiling's kinds and images, the
/// exposure probe, the guard), then its four steps in one fresh VM. Its result says what came back for each thing brought.
#[allow(clippy::too_many_arguments)]
async fn handle_remote(st: &State, r: crate::remote::RemoteJob, askers: Vec<String>, job: &str, kind: &str, running: &Arc<Mutex<HashMap<String, Running>>>, out: &mpsc::UnboundedSender<Value>,
    level: Level, exposure: &Exposure, limits: Result<crate::ceiling::Jobs, String>) {
    let report = |status: &str, extra: Value| {
        if status == "running" { crate::monitor::begin(kind, job, ""); } else { crate::monitor::end(kind, job, status, extra["note"].as_str().unwrap_or("")); }
        let mut m = json!({ "t": "job", "job": job, "status": status }); if let (Some(o), Some(e)) = (m.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        if status == "running" { let _ = out.send(m); } else { crate::outbox::end(m); } // an end, however it ended, through the outbox
    };
    if cfg!(windows) { report("refused", json!({ "note": "this node doesn't run members' agents' work on Windows yet" })); return; }
    let harness = match &r.what { crate::remote::What::Agent { harness, .. } => Some(*harness), _ => None };
    let image = match harness { Some(h) => crate::agent::image_for(h).await, None => crate::agent::resolved().await.map(|(i, _)| i) };
    let Some(image) = image else { report("refused", json!({ "note": format!("this machine has no worker image{} ({}); build it with node/images/dev/build.sh", harness.map(|h| format!(" with {h}")).unwrap_or_default(), crate::agent::image()) })); return; };
    if let Err(why) = limits.and_then(|j| j.allows_image(&image)) { report("refused", json!({ "note": why })); return; }
    if !exposure.open.is_empty() { report("refused", json!({ "note": format!("sandboxes on this machine can reach its own services ({}). Load the firewall rule: {}", exposure.open.join(", "), crate::platform::firewall_hint()) })); return; }
    if !exposure.checked { report("refused", json!({ "note": format!("couldn't check whether sandboxes can reach this machine's services: {}", exposure.error.clone().unwrap_or_else(|| "not checked yet".into())) })); return; }
    let login = crate::plan_box::memory_mib(r.slot.as_deref());
    if let Err(why) = admit_job(running, level, r.memory_mib + login, 3 * 1024, None).await { if let Some(why) = why { report("refused", json!({ "note": why })); } return; }
    let slot = r.slot.clone();
    if let (Some(sl), Some(h)) = (&slot, harness) { if let Err(why) = crate::accounts::take(sl, job, h, &askers, &st.owner_key_id) { report("refused", json!({ "note": why })); return; } }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    begin(running, job.to_string(), Running { started_ms: now, memory_mib: r.memory_mib + login }).await;
    report("running", json!({}));
    crate::monitor::begin(kind, job, &image);
    let (gate, pavilion, running, job, kind) = (st.gate.clone(), st.pavilion.clone(), running.clone(), job.to_string(), kind.to_string());
    let key = match state::key() { Ok(k) => k, Err(e) => { if let Some(sl) = &slot { crate::accounts::release(sl, &job); } running.lock().await.remove(&job); crate::outbox::end(json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() })); return; } };
    tokio::spawn(async move {
        let res = crate::remote::run(r, &image, &gate, &pavilion, key).await;
        if let Some(sl) = &slot { crate::accounts::release(sl, &job); }
        running.lock().await.remove(&job);
        let msg = match res {
            Ok((o, result)) => json!({ "t": "job", "job": job, "status": if o.exit_code == 0 { "done" } else { "failed" }, "exitCode": o.exit_code, "output": o.output, "note": o.note, "result": result }),
            Err(e) => json!({ "t": "job", "job": job, "status": "failed", "note": e.to_string() }),
        };
        crate::monitor::end(&kind, &job, msg["status"].as_str().unwrap_or("done"), msg["note"].as_str().unwrap_or(""));
        crate::outbox::end(msg);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_job_in_line_keeps_its_own_time() {
        let env = json!({ "timeoutS": 600, "expiresAt": 1_000_000u64 });
        assert!(too_late(&env, 0, 299_000).is_none() && too_late(&env, 0, 301_000).is_some(), "half its time at most");
        assert!(too_late(&env, 990_000, 1_000_001).is_some(), "never past the time it was signed for");
        assert!(too_late(&json!({ "timeoutS": 600 }), 0, 1).is_some(), "one that says no end isn't kept");
        let mut e = env.clone(); less_wait(&mut e, 120_000); assert_eq!(e["timeoutS"], 480);
        let mut e = env.clone(); less_wait(&mut e, 900); assert_eq!(e, env);
        let mut e = env; less_wait(&mut e, 5_000_000); assert_eq!(e["timeoutS"], 60);
    }
    #[test]
    fn a_gate_that_closes_at_once_is_asked_less_and_less_often() {
        let s = Duration::from_secs;
        let mut w = 0; let mut all = vec![];
        for _ in 0..8 { w = wait_after(w, s(2)); all.push(w); }
        assert_eq!(all, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(wait_after(60, s(3600)), 1, "a connection that lasted, however it ended");
    }


    #[test]
    fn a_job_whose_number_cant_be_saved_isnt_run() {
        let mut st = State { last_seq: 6, ..Default::default() };
        assert!(take_seq(&mut st, 6, |_| panic!("an old number isn't saved again")).is_none());
        let mut saved = 0;
        assert_eq!(take_seq(&mut st, 7, |s| { saved = s.last_seq; Ok(()) }), Some(Ok(())));
        assert_eq!(saved, 7, "the number is in what is saved");
        assert!(take_seq(&mut st, 8, |_| Err(anyhow!("No space left on device"))).unwrap().unwrap_err().contains("No space left on device"));
        assert!(take_seq(&mut st, 8, |_| Ok(())).is_none(), "and the same one sent again isn't taken either");
    }
    #[test]
    fn the_firewall_check_is_repeated_every_four_hours() {
        use std::time::SystemTime;
        let now = SystemTime::now();
        let at = |t: SystemTime| Exposure { at: Some(t), ..Default::default() };
        assert!(exposure_old(&Exposure::default(), now), "never checked");
        assert!(!exposure_old(&at(now - Duration::from_secs(3 * 3600)), now));
        assert!(exposure_old(&at(now - Duration::from_secs(4 * 3600)), now));
        assert!(exposure_old(&at(now + Duration::from_secs(60)), now), "the clock was set back");
    }
    #[test]
    fn three_unanswered_heartbeats_are_a_dead_link() {
        let mut s = Silence::default();
        assert!(!s.ping() && !s.ping());
        s.heard(); // a pong, or any message
        assert!(!s.ping() && !s.ping() && !s.ping(), "90 s of silence is still waited for");
        assert!(s.ping());
    }
    #[tokio::test]
    async fn a_send_into_a_dead_connection_gives_up() {
        // A peer that reads nothing: the pipe fills, and the next message can't go.
        let (near, _far) = tokio::io::duplex(64);
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(near, tokio_tungstenite::tungstenite::protocol::Role::Client, None).await;
        say_within(&mut ws, "x".into(), Duration::from_millis(200)).await.unwrap();
        assert!(say_within(&mut ws, "x".repeat(10_000), Duration::from_millis(200)).await.unwrap_err().to_string().contains("took no message"));
    }
    #[tokio::test]
    async fn a_hung_inventory_ends_by_itself_and_only_one_runs() {
        let mut c = Collect::default();
        c.ask_with(std::future::pending::<Value>, Duration::from_millis(50));
        c.ask_with(|| async { json!(1) }, Duration::from_millis(50));
        assert!(c.again, "asked meanwhile: once more after, not beside it");
        assert_eq!(c.task.as_mut().unwrap().await.unwrap(), None);
    }

    #[test]
    fn a_removed_machine_is_told_apart_from_a_dropped_link() {
        assert_eq!(close_removed(4001, "this machine was removed from the pavilion").as_deref(), Some("this machine was removed from the pavilion"));
        assert_eq!(close_removed(4001, "").as_deref(), Some("removed from the pavilion"));
        // The Gate's reason is shown, but never with control characters and never long.
        assert_eq!(close_removed(4001, &format!("a\u{1b}[2Jb{}", "x".repeat(500))).unwrap().chars().count(), 120);
        assert!(!close_removed(4001, "a\u{1b}b").unwrap().contains('\u{1b}'));
        assert_eq!(close_removed(4000, "replaced by a newer connection"), None);
        assert_eq!(close_removed(1000, "bye"), None);
        assert!(refused_removed(401, r#"{"error":"this machine was removed from the pavilion"}"#).is_some());
        assert_eq!(refused_removed(401, r#"{"error":"bad signature"}"#), None);
        assert_eq!(refused_removed(500, "this machine was removed from the pavilion"), None);
        assert!(removed_words("removed from the pavilion").contains("pavilion-node join"));
    }

    #[test]
    fn while_paused_only_what_ends_work_or_shows_the_pause_gets_in() {
        for t in ["ready", "pong", "job.stop", "turn.stop", "live.end", "model.cancel", "job.ack", "keys", "access"] { assert!(while_paused(t), "{t}"); }
        for t in ["model.call", "stream.open", "screen.sources", "live.start", "live.consent", "live.room", "still.lease", "still.sealed", "screen.sealed", "sim", "device", "h264", "remote.asked", "host", "media.wake", "update", ""] { assert!(!while_paused(t), "{t}"); }
    }
}
