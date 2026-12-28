//! The Models page of Pavilion Monitor (2 Dec 2026): every model this machine can run, the engines that run them, and
//! the chat models Ollama keeps, in one list the page searches and filters. Choosing is always from a list: a media
//! model from the shipped catalogue (catalog.rs), an Ollama model from `OLLAMA_PICKS`. Nothing typed is ever fetched.
//!
//!   pavilion-node models catalog --json          the page's list
//!   pavilion-node models off|on <id>             keeps a media model from jobs, or lets it run again (config.json)
//!   pavilion-node models ollama pull|rm <name>   a chat model from the list, through Ollama's own command
use super::catalog;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

/// The engines a model here runs on: the catalogue's runtimes, Ollama, and uv (which installs a runner on Download).
/// `(id, name, what it runs, where to get it)`; the link is the engine's own page, opened only when the person asks.
pub const ENGINES: [(&str, &str, &str, &str); 7] = [
    ("mlx", "MLX", "Image, voice, music and transcription models on Apple silicon", "https://github.com/ml-explore/mlx"),
    ("ollama", "Ollama", "Chat and coding models: Llama, Qwen, Gemma, GPT-OSS and others", "https://ollama.com/download"),
    ("comfy", "ComfyUI", "Image and video workflows", "https://www.comfy.org/download"),
    ("python", "PyTorch", "Models that run from their own Python code", "https://pytorch.org/get-started/locally/"),
    ("cpp", "whisper.cpp", "Transcription in C++", "https://github.com/ggml-org/whisper.cpp"),
    ("ffmpeg", "FFmpeg", "Audio and video steps, and the test models", "https://ffmpeg.org/download.html"),
    ("uv", "uv", "Installs a model's runner when you download the model", "https://docs.astral.sh/uv/getting-started/installation/"),
];

/// Chat and coding models Ollama can download, for the page's picker: names as Ollama's library gives them, and their
/// size in billions of parameters. A 4-bit download is about 0.6 GB per billion; the page says "about".
pub const OLLAMA_PICKS: [(&str, &str, &str, f64); 12] = [
    ("llama3.2:3b", "Llama 3.2 3B", "chat", 3.0),
    ("gemma3:4b", "Gemma 3 4B", "chat, images", 4.0),
    ("qwen2.5-coder:7b", "Qwen 2.5 Coder 7B", "code", 7.0),
    ("mistral:7b", "Mistral 7B", "chat", 7.0),
    ("qwen3:8b", "Qwen 3 8B", "chat, reasoning", 8.0),
    ("deepseek-r1:8b", "DeepSeek R1 8B", "reasoning", 8.0),
    ("gemma3:12b", "Gemma 3 12B", "chat, images", 12.0),
    ("phi4:14b", "Phi-4 14B", "chat, reasoning", 14.0),
    ("qwen2.5-coder:14b", "Qwen 2.5 Coder 14B", "code", 14.0),
    ("gpt-oss:20b", "GPT-OSS 20B", "chat, reasoning", 20.0),
    ("gemma3:27b", "Gemma 3 27B", "chat, images", 27.0),
    ("qwen3:30b", "Qwen 3 30B", "chat, reasoning", 30.0),
];

/// The media models kept from jobs here (config.json `models_off`).
pub fn off_list() -> Vec<String> {
    crate::state::config()["models_off"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}
pub fn is_off(id: &str) -> bool { off_list().iter().any(|x| x == id) }
pub fn set_off(id: &str, off: bool) -> Result<()> {
    if !catalog::manifests().iter().any(|m| m.id == id) { bail!("no model {id} in the catalogue"); }
    let mut l = off_list();
    l.retain(|x| x != id && catalog::manifests().iter().any(|m| &m.id == x));
    if off { l.push(id.to_string()); }
    l.sort();
    crate::state::set_config("models_off", json!(l))
}

/// What a model is for, in a word the page filters on.
pub fn kind_of(tasks: &[String]) -> &'static str {
    let has = |p: &str| tasks.iter().any(|t| t.starts_with(p));
    if has("video") { "video" } else if has("image") || has("upscale") { "image" } else if tasks.iter().any(|t| t == "speech.transcribe") { "transcription" }
    else if has("speech") { "voice" } else if has("music") || has("audio") { "music" } else { "other" }
}

/// One media model's line: its state in words the page shows.
pub fn state_word(missing: Option<&str>, off: bool) -> &'static str {
    if off { return "off"; }
    match missing {
        None => "ready",
        Some("unverified") => "needs a test run",
        Some("weights") => "not downloaded",
        Some("runner") => "needs its engine",
        Some("memory") => "needs more memory",
        Some("storage") => "model drive not connected",
        Some("platform") => "not for this computer",
        Some(_) => "not ready",
    }
}

/// Ollama's own list of what it has (`/api/tags` on this computer), when it runs.
pub async fn ollama_models() -> Option<Vec<Value>> {
    let c = crate::tls::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_millis(1500)).build().ok()?;
    let v: Value = c.get("http://127.0.0.1:11434/api/tags").send().await.ok()?.json().await.ok()?;
    Some(v["models"].as_array().cloned().unwrap_or_default().iter().filter_map(|m| {
        let name = m["name"].as_str().filter(|n| ollama_name_ok(n))?;
        Some(json!({ "name": name, "size_gb": m["size"].as_f64().map(|b| (b / 1e9 * 10.0).round() / 10.0),
            "params": m["details"]["parameter_size"].as_str(), "family": m["details"]["family"].as_str(), "modified": m["modified_at"].as_str() }))
    }).collect())
}
pub fn ollama_name_ok(n: &str) -> bool { !n.is_empty() && n.len() <= 100 && !n.starts_with('-') && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)) }

/// The page's list.
pub async fn page() -> Value {
    let _ = super::store::ensure_attached();
    let entries = catalog::catalog();
    let off = off_list();
    let p = catalog::platform();
    let models: Vec<Value> = entries.iter().map(|e| {
        let is_off = off.contains(&e.m.id);
        json!({
            "id": e.m.id, "kind": kind_of(&e.m.tasks), "tasks": e.m.tasks, "engine": e.m.runtime, "size_gb": e.m.size_gb, "memory_gb": e.m.memory_gb,
            "min_ram_gb": e.m.min_ram_gb, "license": e.m.license, "commercial": e.m.commercial, "gated": e.m.gated, "missing": e.missing,
            "off": is_off, "state": state_word(e.missing, is_off), "verified_on": e.m.verified_on,
            // Download installs what it can by itself (uv tools, Hugging Face files); a step the person does by hand says so.
            "manual": e.m.install.iter().any(|s| s["kind"] == "manual"),
        })
    }).collect();
    let ollama_bin = catalog::program("ollama").is_some();
    let local = if ollama_bin { ollama_models().await } else { None };
    let engines: Vec<Value> = ENGINES.iter().filter_map(|(id, name, what, url)| {
        let mine: Vec<&catalog::Entry> = entries.iter().filter(|e| e.m.runtime == *id && e.missing != Some("platform")).collect();
        let installed = match *id {
            "ollama" => ollama_bin, "uv" => catalog::program("uv").is_some(), "ffmpeg" => catalog::program("ffmpeg").is_some(),
            _ => mine.iter().any(|e| e.missing != Some("runner")),
        };
        // An engine none of this computer's models use is left out, unless it is Ollama or uv.
        if mine.is_empty() && !["ollama", "uv"].contains(id) { return None; }
        let ready = if *id == "ollama" { local.as_ref().map_or(0, |l| l.len()) } else { mine.iter().filter(|e| e.missing.is_none()).count() };
        Some(json!({ "id": id, "name": name, "what": what, "url": url, "installed": installed, "running": if *id == "ollama" { json!(local.is_some()) } else { Value::Null },
            "models": if *id == "ollama" || *id == "uv" { Value::Null } else { json!(mine.len()) }, "ready": ready }))
    }).collect();
    let have: Vec<String> = local.as_ref().map(|l| l.iter().filter_map(|m| m["name"].as_str().map(String::from)).collect()).unwrap_or_default();
    let picks: Vec<Value> = OLLAMA_PICKS.iter().map(|(n, title, kind, b)| json!({ "name": n, "title": title, "kind": kind, "params_b": b,
        "about_gb": ((b * 0.6 + 0.4) * 10.0_f64).round() / 10.0, "fits": (b * 0.6 + 2.0) <= catalog::ram_gb() as f64, "here": have.iter().any(|h| h == n) })).collect();
    json!({
        "platform": { "os": p.os, "arch": p.arch, "accel": p.accel, "ram_gb": catalog::ram_gb() },
        "storage": catalog::storage_report(&catalog::storage()),
        "engines": engines, "models": models,
        "ollama": { "installed": ollama_bin, "running": local.is_some(), "models": local.unwrap_or_default(), "picks": picks },
    })
}

/// `models ollama pull|rm <name>`: Ollama's own command. A pull takes a name from the list only; a removal one Ollama has.
pub async fn ollama(args: &[String]) -> Result<()> {
    let bin = catalog::program("ollama").ok_or_else(|| anyhow!("Ollama isn't installed on this computer: get it from https://ollama.com/download"))?;
    let (op, name) = (args.first().map(String::as_str), args.get(1).map(String::as_str).unwrap_or(""));
    match op {
        Some("pull") => { if !OLLAMA_PICKS.iter().any(|(n, ..)| *n == name) { bail!("choose a model from the list"); } }
        Some("rm") => {
            let have = ollama_models().await.ok_or_else(|| anyhow!("Ollama isn't running: open it first"))?;
            if !ollama_name_ok(name) || !have.iter().any(|m| m["name"] == name) { bail!("Ollama has no model {name}"); }
        }
        _ => bail!("usage: pavilion-node models ollama pull|rm <name>"),
    }
    let ok = std::process::Command::new(bin).args([op.unwrap_or(""), name]).stdin(std::process::Stdio::null()).status()?.success();
    if !ok { bail!("ollama {} {name} failed", op.unwrap_or("")); }
    println!("{} {name}", if op == Some("pull") { "Downloaded" } else { "Removed" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_states_and_the_ollama_list() {
        let t = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(kind_of(&t(&["video.generate", "video.from_image"])), "video");
        assert_eq!(kind_of(&t(&["image.generate", "image.edit"])), "image");
        assert_eq!(kind_of(&t(&["upscale"])), "image");
        assert_eq!(kind_of(&t(&["speech.transcribe"])), "transcription");
        assert_eq!(kind_of(&t(&["speech", "audio.generate"])), "voice");
        assert_eq!(kind_of(&t(&["music.generate"])), "music");
        assert_eq!(state_word(None, true), "off", "off wins over ready");
        assert_eq!(state_word(Some("weights"), false), "not downloaded");
        for (n, ..) in OLLAMA_PICKS { assert!(ollama_name_ok(n), "{n}"); }
        for bad in ["", "-rm", "a b", "x;y", "q\n"] { assert!(!ollama_name_ok(bad), "{bad:?}"); }
        // Every shipped model has a kind the page filters on.
        for m in catalog::manifests() { assert_ne!(kind_of(&m.tasks), "", "{}", m.id); }
    }
}
