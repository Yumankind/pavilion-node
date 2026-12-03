//! What thinks and speaks for the agent, behind one interface: the session's **realtime model** through the broker's
//! `/live/realtime` (model.rs speaks each provider), or the machine's **local pipeline** through the broker's fast lane
//! `/live/pipeline/{stt,chat,tts}` (docs/LIVE.md §6): our voice detector cuts what was said, the machine's speech model
//! hears it, its chat model answers (with the call's tools, through `/live/mcp`), its speech model says it.
//! Each runs as its own task; the session sends it `Cmd`s and gets `model::In`s back.
use crate::audio;
use crate::http::{self, Base};
use crate::model::{In, Model, Provider, Tool};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone)]
pub enum Cmd {
    /// What the room says, mixed, at 8 kHz (100 ms at a time).
    Audio(Vec<i16>),
    /// Say this sentence (the disclosure, the closing sentence).
    Say(String),
    /// A tool's answer (realtime only: the pipeline calls its tools itself).
    ToolResult { id: String, name: String, output: String },
    /// A still the Gate let through for the machine's own model, with its ticket (pipeline only).
    Still(Value),
}

/* ------------------------------------------------------------------ the realtime model */

/// The most times the model's socket is opened again in a session (Gemini's ~10-minute connections, a dropped link).
const RECONNECTS: usize = 12;
/// The largest message read from the model.
const MAX_MSG: usize = 1024 * 1024;

pub async fn realtime(base: Base, provider: Provider, model: String, voice: Option<String>, instructions: String, tools: Vec<Tool>, mut cmd: mpsc::Receiver<Cmd>, ev: mpsc::Sender<In>) {
    let mut m = Model::new(provider, &model, voice.as_deref());
    let mut handle: Option<String> = None;
    for _ in 0..=RECONNECTS {
        let ws = match tokio::time::timeout(Duration::from_secs(20), tokio_tungstenite::connect_async(base.ws_url("/realtime", ""))).await {
            Ok(Ok((ws, _))) => ws,
            Ok(Err(e)) => { let _ = ev.send(In::Error(format!("the model can't be reached: {e}"))).await; tokio::time::sleep(Duration::from_secs(2)).await; continue; }
            Err(_) => { let _ = ev.send(In::Error("the model didn't answer in time".into())).await; continue; }
        };
        let (mut tx, mut rx) = ws.split();
        let mut ok = true;
        for s in m.setup(&instructions, &tools, handle.as_deref()) { ok &= tx.send(Message::Text(s)).await.is_ok(); }
        if !ok { continue; }
        // One connection, until it closes or the model says it will.
        let again = loop {
            tokio::select! {
                msg = rx.next() => {
                    let bytes = match msg {
                        Some(Ok(Message::Text(t))) if t.len() <= MAX_MSG => t.into_bytes(),
                        Some(Ok(Message::Binary(b))) if b.len() <= MAX_MSG => b,
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break true,
                        Some(Ok(_)) => continue,
                    };
                    let mut go = false;
                    for e in m.read(&bytes) {
                        match e { In::Resume(h) => handle = Some(h), In::GoAway => go = true, other => { if ev.send(other).await.is_err() { return; } } }
                    }
                    if go { break true; }
                }
                c = cmd.recv() => {
                    let out = match c {
                        None => { let _ = tx.close().await; return; }
                        Some(Cmd::Audio(pcm)) => vec![m.audio(&pcm)],
                        Some(Cmd::Say(t)) => vec![m.say(&t)],
                        Some(Cmd::ToolResult { id, name, output }) => m.tool_result(&id, &name, &output),
                        Some(Cmd::Still(_)) => vec![],
                    };
                    for s in out { if tx.send(Message::Text(s)).await.is_err() { break; } }
                }
            }
        };
        // The old socket is closed before a new one is opened: the Gate holds one socket a session.
        let _ = tx.close().await;
        // Only Gemini picks up where it was; the others start again with the same instructions.
        if !again || (provider == Provider::Gemini && handle.is_none()) { break; }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let _ = ev.send(In::Error("the model's connection is gone".into())).await;
}

/* ------------------------------------------------------------------ the local pipeline */

/// Turns kept in what the chat model is sent (with the instructions first).
const HISTORY: usize = 30;
/// Tool rounds in one answer.
const TOOL_ROUNDS: usize = 3;

pub async fn pipeline(base: Base, instructions: String, tools: Vec<Tool>, mcp: Option<String>, mut cmd: mpsc::Receiver<Cmd>, ev: mpsc::Sender<In>) {
    let mut vad = audio::Vad::default();
    let mut history: Vec<Value> = Vec::new();
    let mut stills: Vec<Value> = Vec::new();
    let chat_tools: Vec<Value> = tools.iter().map(|t| json!({ "type": "function", "function": { "name": t.name, "description": t.description, "parameters": t.schema } })).collect();
    let mut rpc_id = 0u64;
    while let Some(c) = cmd.recv().await {
        let heard = match c {
            Cmd::Audio(pcm) => {
                let mut clip = None;
                for f in pcm.chunks(audio::FRAME) {
                    match vad.push(f) { Some(audio::VadEvent::Started) => { let _ = ev.send(In::Interrupted).await; } Some(audio::VadEvent::Ended(c)) => clip = Some(c), None => {} }
                }
                let Some(clip) = clip else { continue };
                match stt(&base, &clip).await { Ok(t) if !t.trim().is_empty() => t, Ok(_) => continue, Err(e) => { let _ = ev.send(In::Error(e)).await; continue; } }
            }
            Cmd::Say(t) => { speak(&base, &t, &ev).await; continue; }
            Cmd::Still(s) => { stills.push(s); if stills.len() > 2 { stills.remove(0); } continue; }
            Cmd::ToolResult { .. } => continue,
        };
        let _ = ev.send(In::Heard(heard.clone())).await;
        history.push(json!({ "role": "user", "content": heard }));
        let mut answer = String::new();
        for round in 0..=TOOL_ROUNDS {
            let mut messages = vec![json!({ "role": "system", "content": instructions })];
            let start = history.len().saturating_sub(HISTORY);
            messages.extend(history[start..].iter().cloned());
            let mut body = json!({ "messages": messages, "max_tokens": 400 });
            if !chat_tools.is_empty() && round < TOOL_ROUNDS { body["tools"] = Value::Array(chat_tools.clone()); }
            if round == 0 && !stills.is_empty() { body["frames"] = Value::Array(std::mem::take(&mut stills)); }
            let a = match http::call(&base, "POST", "/pipeline/chat", "application/json", body.to_string().as_bytes(), Duration::from_secs(120), 1024 * 1024).await {
                Ok(a) if a.ok() => a.json(),
                Ok(a) => { let _ = ev.send(In::Error(format!("the chat model answered {}", a.status))).await; break; }
                Err(e) => { let _ = ev.send(In::Error(e)).await; break; }
            };
            let calls = a["tool_calls"].as_array().cloned().unwrap_or_default();
            if calls.is_empty() || mcp.is_none() { answer = a["content"].as_str().unwrap_or_default().to_string(); break; }
            history.push(json!({ "role": "assistant", "content": Value::Null, "tool_calls": calls.iter().take(16).cloned().collect::<Vec<_>>() }));
            for c in calls.iter().take(16) {
                let (id, name) = (c["id"].as_str().unwrap_or_default().to_string(), c["function"]["name"].as_str().unwrap_or_default().to_string());
                let args = c["function"]["arguments"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()).unwrap_or(json!({}));
                rpc_id += 1;
                let out = call_tool(&base, rpc_id, &name, &args).await;
                history.push(json!({ "role": "tool", "tool_call_id": if id.is_empty() { format!("call_{rpc_id}") } else { id }, "content": out }));
            }
        }
        if history.len() > HISTORY * 2 { history.drain(..history.len() - HISTORY); }
        let answer = answer.trim().to_string();
        if answer.is_empty() { continue; }
        history.push(json!({ "role": "assistant", "content": answer }));
        let _ = ev.send(In::Said(answer.clone())).await;
        speak(&base, &answer, &ev).await;
    }
}

async fn stt(base: &Base, clip: &[i16]) -> Result<String, String> {
    let a = http::call(base, "POST", "/pipeline/stt", "audio/wav", &audio::wav(clip, audio::RATE), Duration::from_secs(30), 64 * 1024).await?;
    if !a.ok() { return Err(format!("the speech model answered {}", a.status)); }
    Ok(a.json()["text"].as_str().unwrap_or_default().chars().take(2000).collect())
}

/// Says `text` through the machine's speech model, sentence by sentence (each at most 2,000 characters).
async fn speak(base: &Base, text: &str, ev: &mpsc::Sender<In>) {
    for part in sentences(text) {
        let a = match http::call(base, "POST", "/pipeline/tts", "application/json", json!({ "text": part }).to_string().as_bytes(), Duration::from_secs(30), 16 * 1024 * 1024).await {
            Ok(a) if a.ok() => a, Ok(a) => { let _ = ev.send(In::Error(format!("the speech model answered {}", a.status))).await; return; }
            Err(e) => { let _ = ev.send(In::Error(e)).await; return; }
        };
        match audio::read_wav(&a.body) {
            Ok((pcm, rate)) => { let _ = ev.send(In::Audio(audio::resample(&pcm, rate, audio::RATE))).await; }
            Err(e) => { let _ = ev.send(In::Error(format!("the speech didn't read: {e}"))).await; return; }
        }
    }
}

/// Text cut at sentence ends into parts of at most 400 characters, so speaking starts sooner.
pub fn sentences(t: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in t.chars() {
        cur.push(ch);
        if (matches!(ch, '.' | '!' | '?' | '\n') && cur.trim().len() >= 20) || cur.len() >= 400 { if !cur.trim().is_empty() { out.push(cur.trim().to_string()); } cur.clear(); }
    }
    if !cur.trim().is_empty() { out.push(cur.trim().to_string()); }
    out
}

/// One of the call's tools, through `/live/mcp` (JSON-RPC `tools/call`): the Gate runs it with the asker's role and
/// says why when it refuses. The answer is text for the model, at most 12,000 characters.
pub async fn call_tool(base: &Base, id: u64, name: &str, args: &Value) -> String {
    let body = json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } });
    match http::call(base, "POST", "/mcp", "application/json", body.to_string().as_bytes(), Duration::from_secs(60), 256 * 1024).await {
        Ok(a) if a.ok() => {
            let j = a.json();
            if let Some(e) = j["error"]["message"].as_str() { return format!("Refused: {e}"); }
            let text: String = j["result"]["content"].as_array().map(|c| c.iter().filter_map(|x| x["text"].as_str()).collect::<Vec<_>>().join("\n")).unwrap_or_default();
            text.chars().take(12_000).collect()
        }
        Ok(a) => format!("Refused: the tool door answered {}", a.status),
        Err(e) => format!("Refused: {e}"),
    }
}

/// The call's tools (`tools/list`), as the model is given them.
pub async fn list_tools(base: &Base) -> Vec<Tool> {
    let body = json!({ "jsonrpc": "2.0", "id": 0, "method": "tools/list" });
    let Ok(a) = http::call(base, "POST", "/mcp", "application/json", body.to_string().as_bytes(), Duration::from_secs(20), 256 * 1024).await else { return vec![] };
    a.json()["result"]["tools"].as_array().map(|t| t.iter().take(32).filter_map(|t| Some(Tool {
        name: t["name"].as_str().filter(|n| (1..=64).contains(&n.len()))?.to_string(),
        description: t["description"].as_str().unwrap_or_default().chars().take(1000).collect(),
        schema: t.get("inputSchema").cloned().filter(Value::is_object).unwrap_or(json!({ "type": "object" })),
    })).collect()).unwrap_or_default()
}

/// A still for the Gate's frame door; for a pipeline the answer's ticket goes with the next chat turn.
pub fn still_body(from: &str, source: &str, mime: &str, data: &[u8]) -> Value { json!({ "from": from, "source": source, "mime": mime, "data": B64.encode(data) }) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speech_is_cut_into_sentences() {
        assert_eq!(sentences("Hello there, nice to meet you. I made the task! Ok"), vec!["Hello there, nice to meet you.", "I made the task! Ok"]);
        assert!(sentences(&"word ".repeat(200)).iter().all(|s| s.len() <= 400));
        assert!(sentences("  ").is_empty());
    }

    async fn next_text(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Value {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() { Some(Ok(Message::Text(t))) => serde_json::from_str(&t).unwrap(), o => panic!("{o:?}") }
    }

    /// Gemini's connection says it will close; the agent opens the broker's realtime door again and resumes with the
    /// handle it was given, so the conversation carries on.
    #[tokio::test]
    async fn the_realtime_model_is_set_up_first_spoken_to_and_resumed() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Base::parse(&format!("http://127.0.0.1:{}/live", l.local_addr().unwrap().port())).unwrap();
        let (ctx, crx) = mpsc::channel(16);
        let (etx, mut erx) = mpsc::channel(64);
        tokio::spawn(realtime(base, Provider::Gemini, "gemini-live".into(), None, "Be kind.".into(), vec![], crx, etx));
        let mut ws = tokio_tungstenite::accept_async(l.accept().await.unwrap().0).await.unwrap();
        let setup = next_text(&mut ws).await;
        assert_eq!(setup["setup"]["systemInstruction"]["parts"][0]["text"], "Be kind.");
        assert_eq!(setup["setup"]["sessionResumption"], json!({}));
        ctx.send(Cmd::Say("Hello, I am an AI agent.".into())).await.unwrap();
        assert!(next_text(&mut ws).await["clientContent"]["turns"][0]["parts"][0]["text"].as_str().unwrap().ends_with("Hello, I am an AI agent."));
        // Gemini sends its messages as binary JSON.
        ws.send(Message::Binary(json!({ "serverContent": { "outputTranscription": { "text": "Hello" }, "turnComplete": true } }).to_string().into_bytes())).await.unwrap();
        assert_eq!(erx.recv().await, Some(In::Said("Hello".into())));
        ws.send(Message::Text(json!({ "sessionResumptionUpdate": { "newHandle": "h1", "resumable": true } }).to_string())).await.unwrap();
        ws.send(Message::Text(json!({ "goAway": { "timeLeft": "5s" } }).to_string())).await.unwrap();
        let mut ws2 = tokio_tungstenite::accept_async(l.accept().await.unwrap().0).await.unwrap();
        assert_eq!(next_text(&mut ws2).await["setup"]["sessionResumption"]["handle"], "h1");
        ctx.send(Cmd::Audio(vec![0; 800])).await.unwrap();
        assert_eq!(next_text(&mut ws2).await["realtimeInput"]["audio"]["mimeType"], "audio/pcm;rate=16000");
    }

    #[tokio::test]
    async fn a_tool_call_goes_through_the_brokers_mcp_door_and_its_refusal_is_the_answer() {
        let (port, seen) = crate::http::standin::serve(std::sync::Arc::new(|_m, _p, b| {
            let v: Value = serde_json::from_slice(b).unwrap();
            if v["method"] == "tools/list" { return (200, json!({ "jsonrpc": "2.0", "id": 0, "result": { "tools": [{ "name": "create_task", "description": "Make a task", "inputSchema": { "type": "object" } }, { "name": "" }] } }).to_string()); }
            if v["params"]["name"] == "create_task" { (200, json!({ "jsonrpc": "2.0", "id": v["id"], "result": { "content": [{ "type": "text", "text": "{\"id\":\"t_1\"}" }] } }).to_string()) }
            else { (200, json!({ "jsonrpc": "2.0", "id": v["id"], "result": { "content": [{ "type": "text", "text": "Refused: not this call's tool." }], "isError": true } }).to_string()) }
        })).await;
        let base = Base::parse(&format!("http://127.0.0.1:{port}/live")).unwrap();
        let tools = list_tools(&base).await;
        assert_eq!(tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), vec!["create_task"]);
        assert_eq!(call_tool(&base, 1, "create_task", &json!({ "title": "x" })).await, "{\"id\":\"t_1\"}");
        assert_eq!(call_tool(&base, 2, "delete_everything", &json!({})).await, "Refused: not this call's tool.");
        assert!(seen.lock().unwrap().iter().all(|(m, p, _)| m == "POST" && p == "/live/mcp"));
    }
}
