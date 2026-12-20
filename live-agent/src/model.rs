//! The session's realtime model, spoken through the broker's `/live/realtime`, which the Gate carries to the provider
//! with the key added there (docs/LIVE.md §5: no key is ever in this sandbox). Each provider has its own events; this
//! file turns ours into theirs and theirs into ours, and nothing else.
//!   - OpenAI Realtime (the current interface; the beta was shut off on 12 May 2026): G.711 µ-law both ways,
//!     `audio/pcmu`, so the room's own bytes go straight in and out. An agent from before said it in the beta's shape,
//!     which the Gate still translates (gate/src/realtime-providers.ts `openaiToday`).
//!   - xAI Grok Voice (docs.grok.com voice agent, read 2 Dec 2026): OpenAI-shaped, `audio/pcmu` both ways.
//!   - Gemini Live (`BidiGenerateContent`): 16-bit PCM in at 16 kHz, out at 24 kHz, resampled here; the first message is
//!     `setup` (the Gate fixes its model); a connection lasts about 10 minutes, so `goAway` and
//!     `sessionResumptionUpdate` let the agent reconnect where it was.
//!   - The stand-in (development): the Gate answers every frame with `standin.echo`.
//! What the model hears from the room and what it is shown is data; its instructions are the Gate's (`/live/job`).
use crate::audio;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider { OpenAi, Xai, Gemini, StandIn }

impl Provider {
    pub fn from_route(p: &str) -> Option<Provider> {
        // Azure OpenAI speaks OpenAI's events; the Gate translates Bedrock's Nova Sonic into them (gate/src/realtime-nova.ts).
        match p { "openai" | "azure-openai" | "bedrock" => Some(Provider::OpenAi), "xai" => Some(Provider::Xai), "gemini" | "google" => Some(Provider::Gemini), "stand-in" => Some(Provider::StandIn), _ => None }
    }
    fn default_voice(self) -> &'static str { match self { Provider::OpenAi | Provider::StandIn => "alloy", Provider::Xai => "eve", Provider::Gemini => "Puck" } }
}

/// A tool of the call (from `/live/mcp` `tools/list`).
#[derive(Debug, Clone, PartialEq)]
pub struct Tool { pub name: String, pub description: String, pub schema: Value }

/// What came from the model.
#[derive(Debug, Clone, PartialEq)]
pub enum In {
    /// Speech, 16-bit PCM at 8 kHz.
    Audio(Vec<i16>),
    /// What a person said, as the model heard it.
    Heard(String),
    /// What the model said, as words.
    Said(String),
    Tool { id: String, name: String, args: Value },
    /// Someone started speaking: stop playing what the model was saying.
    Interrupted,
    /// Gemini: reconnect with this handle when the connection goes.
    Resume(String),
    /// Gemini: this connection is about to close.
    GoAway,
    Error(String),
}

pub struct Model { pub provider: Provider, model: String, voice: String, heard: String, said: String }

const SAY: &str = "Say exactly this sentence, in the language of the conversation, and nothing else: ";

impl Model {
    pub fn new(provider: Provider, model: &str, voice: Option<&str>) -> Model {
        Model { provider, model: model.to_string(), voice: voice.filter(|v| !v.is_empty() && v.len() <= 64).unwrap_or(provider.default_voice()).to_string(), heard: String::new(), said: String::new() }
    }

    /// The first messages on a new connection: the instructions, the voice, the audio format and the tools.
    pub fn setup(&self, instructions: &str, tools: &[Tool], resume: Option<&str>) -> Vec<String> {
        match self.provider {
            Provider::OpenAi | Provider::StandIn => vec![json!({ "type": "session.update", "session": {
                "type": "realtime", "output_modalities": ["audio"], "instructions": instructions,
                // OpenAI ends whisper-1 on 26 Feb 2027 and names gpt-transcribe instead; try that with a key before then.
                "audio": { "input": { "format": { "type": "audio/pcmu" }, "transcription": { "model": "whisper-1" }, "turn_detection": { "type": "server_vad" } },
                    "output": { "format": { "type": "audio/pcmu" }, "voice": self.voice } },
                "tools": openai_tools(tools), "tool_choice": "auto" } }).to_string()],
            Provider::Xai => vec![json!({ "type": "session.update", "session": {
                "instructions": instructions, "voice": self.voice, "turn_detection": { "type": "server_vad" },
                "audio": { "input": { "format": { "type": "audio/pcmu" }, "transcription": { "model": "grok-transcribe" } }, "output": { "format": { "type": "audio/pcmu" } } },
                "tools": openai_tools(tools), "tool_choice": "auto" } }).to_string()],
            Provider::Gemini => {
                let mut setup = json!({
                    "model": format!("models/{}", self.model.trim_start_matches("models/")),
                    "generationConfig": { "responseModalities": ["AUDIO"], "speechConfig": { "voiceConfig": { "prebuiltVoiceConfig": { "voiceName": self.voice } } } },
                    "systemInstruction": { "parts": [{ "text": instructions }] },
                    "inputAudioTranscription": {}, "outputAudioTranscription": {},
                    "contextWindowCompression": { "slidingWindow": {} },
                    "sessionResumption": resume.map_or(json!({}), |h| json!({ "handle": h })),
                });
                if !tools.is_empty() {
                    setup["tools"] = json!([{ "functionDeclarations": tools.iter().map(|t| json!({ "name": t.name, "description": t.description, "parametersJsonSchema": t.schema })).collect::<Vec<_>>() }]);
                }
                vec![json!({ "setup": setup }).to_string()]
            }
        }
    }

    /// 20 ms (or more) of what the room says, mixed, at 8 kHz.
    pub fn audio(&self, pcm: &[i16]) -> String {
        match self.provider {
            Provider::Gemini => json!({ "realtimeInput": { "audio": { "data": B64.encode(audio::pcm_to_le(&audio::resample(pcm, audio::RATE, 16000))), "mimeType": "audio/pcm;rate=16000" } } }).to_string(),
            _ => json!({ "type": "input_audio_buffer.append", "audio": B64.encode(audio::encode(pcm)) }).to_string(),
        }
    }

    /// Have the model say one sentence the Gate wrote (the disclosure first, the closing sentence last).
    pub fn say(&self, text: &str) -> String {
        match self.provider {
            Provider::Gemini => json!({ "clientContent": { "turns": [{ "role": "user", "parts": [{ "text": format!("{SAY}{text}") }] }], "turnComplete": true } }).to_string(),
            _ => json!({ "type": "response.create", "response": { "instructions": format!("{SAY}{text}") } }).to_string(),
        }
    }

    /// A tool's answer, back to the model, which then carries on.
    pub fn tool_result(&self, id: &str, name: &str, output: &str) -> Vec<String> {
        match self.provider {
            Provider::Gemini => vec![json!({ "toolResponse": { "functionResponses": [{ "id": id, "name": name, "response": { "output": output } }] } }).to_string()],
            _ => vec![json!({ "type": "conversation.item.create", "item": { "type": "function_call_output", "call_id": id, "output": output } }).to_string(), json!({ "type": "response.create" }).to_string()],
        }
    }

    /// One message from the model (text or, as Gemini sends them, binary JSON).
    pub fn read(&mut self, msg: &[u8]) -> Vec<In> {
        let Ok(v) = serde_json::from_slice::<Value>(msg) else { return vec![] };
        match self.provider { Provider::Gemini => self.read_gemini(&v), _ => read_openai(&v) }
    }

    fn read_gemini(&mut self, v: &Value) -> Vec<In> {
        let mut out = Vec::new();
        if let Some(sc) = v.get("serverContent") {
            if let Some(t) = sc["inputTranscription"]["text"].as_str() { push_capped(&mut self.heard, t); }
            if let Some(t) = sc["outputTranscription"]["text"].as_str() { push_capped(&mut self.said, t); }
            if let Some(parts) = sc["modelTurn"]["parts"].as_array() {
                // The model answering means the person's turn is over.
                if !self.heard.trim().is_empty() { out.push(In::Heard(std::mem::take(&mut self.heard).trim().to_string())); }
                for p in parts {
                    let (Some(mime), Some(data)) = (p["inlineData"]["mimeType"].as_str(), p["inlineData"]["data"].as_str()) else { continue };
                    if !mime.starts_with("audio/pcm") { continue; }
                    let rate = mime.split("rate=").nth(1).and_then(|r| r.trim().parse::<u32>().ok()).filter(|r| (8000..=48000).contains(r)).unwrap_or(24000);
                    if let Ok(b) = B64.decode(data) { out.push(In::Audio(audio::resample(&audio::pcm_from_le(&b), rate, audio::RATE))); }
                }
            }
            if sc["interrupted"].as_bool() == Some(true) { out.push(In::Interrupted); }
            if sc["interrupted"].as_bool() == Some(true) || sc["turnComplete"].as_bool() == Some(true) {
                if !self.heard.trim().is_empty() { out.push(In::Heard(std::mem::take(&mut self.heard).trim().to_string())); }
                if !self.said.trim().is_empty() { out.push(In::Said(std::mem::take(&mut self.said).trim().to_string())); }
            }
        }
        if let Some(calls) = v["toolCall"]["functionCalls"].as_array() {
            for c in calls.iter().take(8) {
                if let (Some(id), Some(name)) = (c["id"].as_str(), c["name"].as_str()) { out.push(In::Tool { id: id.into(), name: name.into(), args: c["args"].clone() }); }
            }
        }
        if v.get("goAway").is_some() { out.push(In::GoAway); }
        if let Some(h) = v["sessionResumptionUpdate"]["newHandle"].as_str() {
            if v["sessionResumptionUpdate"]["resumable"].as_bool() != Some(false) && !h.is_empty() && h.len() <= 4096 { out.push(In::Resume(h.into())); }
        }
        if let Some(e) = v["error"]["message"].as_str() { out.push(In::Error(e.chars().take(300).collect())); }
        out
    }
}

fn push_capped(s: &mut String, t: &str) { if s.len() < 8000 { s.push_str(t); } }

fn openai_tools(tools: &[Tool]) -> Value {
    Value::Array(tools.iter().map(|t| json!({ "type": "function", "name": t.name, "description": t.description, "parameters": t.schema })).collect())
}

fn read_openai(v: &Value) -> Vec<In> {
    let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    match v["type"].as_str().unwrap_or_default() {
        "response.audio.delta" | "response.output_audio.delta" => B64.decode(s("delta")).map(|b| vec![In::Audio(audio::decode(&b))]).unwrap_or_default(),
        "response.audio_transcript.done" | "response.output_audio_transcript.done" => vec![In::Said(s("transcript"))],
        "conversation.item.input_audio_transcription.completed" => vec![In::Heard(s("transcript"))],
        "input_audio_buffer.speech_started" => vec![In::Interrupted],
        "response.function_call_arguments.done" => {
            let args = serde_json::from_str::<Value>(&s("arguments")).unwrap_or(json!({}));
            vec![In::Tool { id: s("call_id"), name: s("name"), args }]
        }
        "error" => vec![In::Error(v["error"]["message"].as_str().unwrap_or("the model said error").chars().take(300).collect())],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tools() -> Vec<Tool> { vec![Tool { name: "create_task".into(), description: "Make a task".into(), schema: json!({ "type": "object", "properties": { "title": { "type": "string" } } }) }] }

    #[test]
    fn openai_and_xai_take_the_rooms_g711_with_the_tools_as_functions() {
        let m = Model::new(Provider::OpenAi, "gpt-realtime-mini", None);
        let s: Value = serde_json::from_str(&m.setup("Be kind.", &tools(), None)[0]).unwrap();
        assert_eq!(s["type"], "session.update");
        assert_eq!((&s["session"]["type"], &s["session"]["output_modalities"]), (&json!("realtime"), &json!(["audio"])));
        assert_eq!(s["session"]["audio"], json!({ "input": { "format": { "type": "audio/pcmu" }, "transcription": { "model": "whisper-1" }, "turn_detection": { "type": "server_vad" } }, "output": { "format": { "type": "audio/pcmu" }, "voice": "alloy" } }));
        assert_eq!(s["session"]["tools"][0], json!({ "type": "function", "name": "create_task", "description": "Make a task", "parameters": { "type": "object", "properties": { "title": { "type": "string" } } } }));
        assert_eq!(s["session"]["instructions"], "Be kind.");
        let x: Value = serde_json::from_str(&Model::new(Provider::Xai, "grok-voice", Some("ara")).setup("i", &[], None)[0]).unwrap();
        assert_eq!(x["session"]["audio"]["input"]["format"]["type"], "audio/pcmu");
        assert_eq!(x["session"]["voice"], "ara");
        // Audio in is the room's µ-law bytes, base64.
        let a: Value = serde_json::from_str(&m.audio(&[0, 0])).unwrap();
        assert_eq!(a, json!({ "type": "input_audio_buffer.append", "audio": B64.encode([0xff, 0xff]) }));
        let r: Vec<Value> = m.tool_result("call_1", "create_task", "{\"ok\":true}").iter().map(|x| serde_json::from_str(x).unwrap()).collect();
        assert_eq!(r[0]["item"], json!({ "type": "function_call_output", "call_id": "call_1", "output": "{\"ok\":true}" }));
        assert_eq!(r[1]["type"], "response.create");
    }

    #[test]
    fn openai_events_become_ours() {
        let mut m = Model::new(Provider::OpenAi, "m", None);
        let ev = |j: Value| j.to_string().into_bytes();
        assert_eq!(m.read(&ev(json!({ "type": "response.audio.delta", "delta": B64.encode([0xff, 0x80]) }))), vec![In::Audio(vec![0, 32124])]);
        assert_eq!(m.read(&ev(json!({ "type": "response.output_audio.delta", "delta": B64.encode([0xff]) }))), vec![In::Audio(vec![0])]);
        assert_eq!(m.read(&ev(json!({ "type": "conversation.item.input_audio_transcription.completed", "transcript": "add a task" }))), vec![In::Heard("add a task".into())]);
        assert_eq!(m.read(&ev(json!({ "type": "response.audio_transcript.done", "transcript": "Done." }))), vec![In::Said("Done.".into())]);
        assert_eq!(m.read(&ev(json!({ "type": "input_audio_buffer.speech_started" }))), vec![In::Interrupted]);
        assert_eq!(m.read(&ev(json!({ "type": "response.function_call_arguments.done", "call_id": "c1", "name": "create_task", "arguments": "{\"title\":\"Fix the cover\"}" }))),
            vec![In::Tool { id: "c1".into(), name: "create_task".into(), args: json!({ "title": "Fix the cover" }) }]);
        assert_eq!(m.read(&ev(json!({ "type": "error", "error": { "message": "bad" } }))), vec![In::Error("bad".into())]);
        assert_eq!(m.read(&ev(json!({ "type": "standin.echo", "bytes": 3 }))), vec![]);
        assert_eq!(m.read(b"not json"), vec![]);
    }

    #[test]
    fn gemini_is_set_up_resumed_resampled_and_read_in_turns() {
        let mut m = Model::new(Provider::Gemini, "gemini-live-flash", None);
        let s: Value = serde_json::from_str(&m.setup("Be kind.", &tools(), Some("h1"))[0]).unwrap();
        assert_eq!(s["setup"]["model"], "models/gemini-live-flash");
        assert_eq!(s["setup"]["sessionResumption"]["handle"], "h1");
        assert_eq!(s["setup"]["tools"][0]["functionDeclarations"][0]["name"], "create_task");
        assert_eq!(s["setup"]["systemInstruction"]["parts"][0]["text"], "Be kind.");
        // 20 ms at 8 kHz goes in as 20 ms at 16 kHz.
        let a: Value = serde_json::from_str(&m.audio(&[100; 160])).unwrap();
        assert_eq!(a["realtimeInput"]["audio"]["mimeType"], "audio/pcm;rate=16000");
        assert_eq!(B64.decode(a["realtimeInput"]["audio"]["data"].as_str().unwrap()).unwrap().len(), 640);
        // What the person said comes in pieces; the model's answer closes it. 24 kHz audio comes out at 8 kHz.
        assert_eq!(m.read(json!({ "serverContent": { "inputTranscription": { "text": "add a " } } }).to_string().as_bytes()), vec![]);
        assert_eq!(m.read(json!({ "serverContent": { "inputTranscription": { "text": "task" } } }).to_string().as_bytes()), vec![]);
        let pcm24 = audio::pcm_to_le(&[500i16; 480]);
        let got = m.read(json!({ "serverContent": { "modelTurn": { "parts": [{ "inlineData": { "mimeType": "audio/pcm;rate=24000", "data": B64.encode(&pcm24) } }] }, "outputTranscription": { "text": "Done" } } }).to_string().as_bytes());
        assert_eq!(got[0], In::Heard("add a task".into()));
        assert!(matches!(&got[1], In::Audio(a) if a.len() == 160));
        assert_eq!(m.read(json!({ "serverContent": { "turnComplete": true } }).to_string().as_bytes()), vec![In::Said("Done".into())]);
        assert_eq!(m.read(json!({ "serverContent": { "interrupted": true } }).to_string().as_bytes()), vec![In::Interrupted]);
        assert_eq!(m.read(json!({ "toolCall": { "functionCalls": [{ "id": "f1", "name": "create_task", "args": { "title": "x" } }] } }).to_string().as_bytes()),
            vec![In::Tool { id: "f1".into(), name: "create_task".into(), args: json!({ "title": "x" }) }]);
        assert_eq!(m.read(json!({ "sessionResumptionUpdate": { "newHandle": "h2", "resumable": true } }).to_string().as_bytes()), vec![In::Resume("h2".into())]);
        assert_eq!(m.read(json!({ "sessionResumptionUpdate": { "newHandle": "h3", "resumable": false } }).to_string().as_bytes()), vec![]);
        assert_eq!(m.read(json!({ "goAway": { "timeLeft": "10s" } }).to_string().as_bytes()), vec![In::GoAway]);
        let r: Value = serde_json::from_str(&m.tool_result("f1", "create_task", "ok")[0]).unwrap();
        assert_eq!(r, json!({ "toolResponse": { "functionResponses": [{ "id": "f1", "name": "create_task", "response": { "output": "ok" } }] } }));
        let say: Value = serde_json::from_str(&m.say("Hello.")).unwrap();
        assert_eq!(say["clientContent"]["turnComplete"], true);
    }
}
