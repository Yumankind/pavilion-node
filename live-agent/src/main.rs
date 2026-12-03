//! `pavilion-live-agent`: the program in the `pavilion-live:1` image, run by the node in a live session's sandbox
//! (node/src/live_agent.rs `spec_for`: `exec pavilion-live-agent`, docs/LIVE.md §11b #6).
//!
//! It reads three variables the node sets — `PAVILION_LIVE` (its broker's `/live` address), `PAVILION_LIVE_SESSION`
//! and `PAVILION_LIVE_MEDIA` — and then reaches **only** its broker's live doors:
//!   GET  /live/job                  its room token, its instructions, its model, its tools, whether it records
//!   GET  /live/rtc  (WebSocket)     LiveKit's signalling for its one room (the media goes to the gateway's 7882/UDP)
//!   GET  /live/realtime (WebSocket) the session's realtime model; the Gate adds the key
//!   POST /live/pipeline/{stt,chat,tts}  the machine's own speech and chat models, for a local pipeline
//!   POST /live/mcp                  the call's tools
//!   POST /live/frame                a still a person consents to show, for the model
//!   POST /live/turns · /live/status what was said; how it goes (the answer may warn or end it)
//!   POST /live/recording            only while the session records, with everyone's acknowledgement
//! It holds no key, writes no file, and stops at the session's end whatever happens.
mod audio;
mod brain;
mod http;
mod model;
mod pb;
mod room;
mod session;
mod signal;
mod still;

use std::time::Duration;

fn main() {
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() { Ok(r) => r, Err(e) => { eprintln!("live-agent: {e}"); std::process::exit(2) } };
    std::process::exit(rt.block_on(start()));
}

async fn start() -> i32 {
    let base = match std::env::var("PAVILION_LIVE").map_err(|_| "PAVILION_LIVE is not set".to_string()).and_then(|s| http::Base::parse(&s)) { Ok(b) => b, Err(e) => { eprintln!("live-agent: {e}"); return 2; } };
    let session = std::env::var("PAVILION_LIVE_SESSION").unwrap_or_default();
    if !(session.len() == 23 && session.starts_with("lv_")) { eprintln!("live-agent: PAVILION_LIVE_SESSION is not a session id"); return 2; }
    let Ok(gateway) = base.host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() else { eprintln!("live-agent: the broker's address is not an IP address (no DNS here)"); return 2; };

    // The job: asked a few times, as the broker may be a moment behind the sandbox.
    let mut job = None;
    for wait in [0u64, 1, 2, 4] {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        match http::call(&base, "GET", "/job", "", b"", Duration::from_secs(20), 512 * 1024).await {
            Ok(a) if a.ok() => match session::read_job(&a.json(), session::now_ms()) { Ok(j) => { job = Some(j); break; } Err(e) => { fail(&base, &e).await; return 1; } },
            Ok(a) if a.status == 410 || a.status == 403 || a.status == 404 => { eprintln!("live-agent: the job is gone ({})", a.status); return 1; }
            Ok(a) => eprintln!("live-agent: the job answered {}", a.status),
            Err(e) => eprintln!("live-agent: {e}"),
        }
    }
    let Some(job) = job else { fail(&base, "the job could not be read").await; return 1; };

    let (rcmd, rrx) = tokio::sync::mpsc::channel(256);
    let (rev, erx) = tokio::sync::mpsc::channel(512);
    let url = base.ws_url("/rtc", &format!("?access_token={}&auto_subscribe=1&sdk=rust&version=0.1.0&protocol=15&adaptive_stream=0", job.token));
    let room = tokio::spawn(room::run(url, gateway, rrx, rev));
    let (state, why) = session::run(base.clone(), job, rcmd, erx, session::Timing::default()).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), room).await;
    let body = serde_json::json!({ "state": state, "reason": why.chars().take(160).collect::<String>() });
    let _ = http::call(&base, "POST", "/status", "application/json", body.to_string().as_bytes(), Duration::from_secs(10), 64 * 1024).await;
    eprintln!("live-agent: {state}: {why}");
    if state == "ended" { 0 } else { 1 }
}

async fn fail(base: &http::Base, why: &str) {
    eprintln!("live-agent: {why}");
    let body = serde_json::json!({ "state": "failed", "reason": why.chars().take(160).collect::<String>() });
    let _ = http::call(base, "POST", "/status", "application/json", body.to_string().as_bytes(), Duration::from_secs(10), 64 * 1024).await;
}
