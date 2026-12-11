//! The providers a person's own API key on this computer reaches (accounts.rs, WORK-ROUTING §21b): the exact calls a job's
//! broker may carry for each, and what a 429 says. A subscription's login is never here: it lives in its own VM, where the
//! provider's own tool uses it (plan_box.rs, docs/SUBSCRIPTIONS.md).
use serde_json::Value;
use std::path::{Path, PathBuf};

/// One provider a slot reaches: the harness the pavilion routes on, the name in the broker's egress form.
#[derive(Debug, PartialEq)]
pub struct Provider { pub harness: &'static str, pub secret: &'static str, pub name: &'static str, pub cli: &'static str }
pub const CLAUDE: Provider = Provider { harness: "claude-code", secret: "CLAUDE_SLOT", name: "Claude", cli: "claude" };
pub const CODEX: Provider = Provider { harness: "codex", secret: "CODEX_SLOT", name: "Codex", cli: "codex" };
pub const GEMINI: Provider = Provider { harness: "gemini-cli", secret: "GEMINI_SLOT", name: "Gemini", cli: "gemini" };
/// A subscription only (plan_box.rs): no key slot, so no call ever carries this name.
pub const GROK: Provider = Provider { harness: "grok", secret: "GROK_SLOT", name: "Grok", cli: "grok" };
/// Pi (earendil-works/pi) has no plan login: it runs only on a general key (`General`), so it has no host of its own.
pub const PI: Provider = Provider { harness: "pi", secret: "PI_SLOT", name: "Pi", cli: "pi" };
pub const PROVIDERS: [&Provider; 5] = [&CLAUDE, &CODEX, &GEMINI, &GROK, &PI];
pub fn by_secret(s: &str) -> Option<&'static Provider> { PROVIDERS.into_iter().find(|p| p.secret == s) }
pub fn by_harness(h: &str) -> Option<&'static Provider> { PROVIDERS.into_iter().find(|p| p.harness == h) }

/* ---------------------------------------------------------------- a person's own API key as a slot */

/// The API host a slot holding the person's own API key reaches (WORK-ROUTING §9, "Your own API keys", 2 Dec 2026):
/// the provider's public API, not the plan's backend. Fixed here, so nothing in an envelope or a VM can point a key
/// anywhere else.
pub fn api_host(harness: &str) -> Option<&'static str> {
    match harness { "claude-code" => Some("api.anthropic.com"), "codex" => Some("api.openai.com"), "gemini-cli" => Some("generativelanguage.googleapis.com"), _ => None }
}
/// Who the person types for an API key (`accounts key anthropic <label>`) → the harness that uses it.
pub fn harness_of_vendor(v: &str) -> Option<&'static str> {
    match v { "anthropic" | "claude" | "claude-code" => Some("claude-code"), "openai" | "codex" => Some("codex"), "google" | "gemini" | "gemini-cli" => Some("gemini-cli"), _ => None }
}
/// The vendor whose key a harness takes, in words: "Anthropic", "OpenAI", "Google".
pub fn vendor_name(harness: &str) -> &'static str { match harness { "codex" => "OpenAI", "gemini-cli" => "Google", "grok" => "xAI", _ => "Anthropic" } }
/// The calls an API key may go on, on its API host: the model calls each CLI makes, and nothing else — never key
/// management, files, batches, fine-tuning, billing or another model family's endpoints. `path` has no query.
///   Claude Code with ANTHROPIC_API_KEY: POST /v1/messages (+ count_tokens).
///   Codex with an API key (`openai_base_url` = …/v1): POST /v1/responses, /v1/responses/compact, GET /v1/models.
///   Gemini CLI with GEMINI_API_KEY (GOOGLE_GEMINI_BASE_URL): POST /v1beta/models/<model>:{generateContent,
///   streamGenerateContent, countTokens}; GET /v1beta/models/<model>.
pub fn allowed_key(harness: &str, method: &str, path: &str) -> bool {
    match harness {
        "claude-code" => method == "POST" && ["/v1/messages", "/v1/messages/count_tokens"].contains(&path),
        "codex" => (method == "POST" && ["/v1/responses", "/v1/responses/compact"].contains(&path)) || (method == "GET" && path == "/v1/models"),
        "gemini-cli" => {
            let Some(rest) = path.strip_prefix("/v1beta/models/") else { return false };
            let (model, call) = match rest.split_once(':') { Some((m, c)) => (m, Some(c)), None => (rest, None) };
            let model_ok = !model.is_empty() && model.len() <= 64 && model.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
            model_ok && match call { Some(c) => method == "POST" && ["generateContent", "streamGenerateContent", "countTokens"].contains(&c), None => method == "GET" }
        }
        _ => false,
    }
}
/// What the refusal says an API key carries.
pub fn allowed_key_words(harness: &str) -> &'static str {
    match harness {
        "codex" => "the OpenAI Responses API only (POST /v1/responses, GET /v1/models)",
        "gemini-cli" => "the Gemini API's model calls only (POST /v1beta/models/<model>:generateContent and streamGenerateContent)",
        _ => "the Anthropic Messages API only (POST /v1/messages)",
    }
}
/// A key's shape for its provider, checked before it is kept (never sent anywhere to check it). A plan's token pasted
/// as a key is refused: plan logins are signed in with `accounts add`, in the provider's own flow.
pub fn key_shape(harness: &str, key: &str) -> std::result::Result<(), String> {
    let ok_chars = key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !(20..=256).contains(&key.len()) || !ok_chars { return Err(format!("that doesn't look like an {} API key", vendor_name(harness))); }
    match harness {
        "claude-code" if key.starts_with("sk-ant-oat") => Err("that is a Claude plan token, not an API key: sign the plan in with Add a plan instead".into()),
        "claude-code" if !key.starts_with("sk-ant-") => Err("an Anthropic API key starts with sk-ant-".into()),
        "codex" if !key.starts_with("sk-") => Err("an OpenAI API key starts with sk-".into()),
        "gemini-cli" if !key.starts_with("AIza") => Err("a Google AI Studio API key starts with AIza".into()),
        _ => Ok(()),
    }
}

/* ---------------------------------------------------------------- a general key: OpenRouter, Overblast, any compatible API */

/// A key for a service that serves many models (decided 2 Dec 2026): the person picks which harness runs on it — Pi by
/// default, or Claude Code or Codex where the service speaks their API — and the one model it uses. The broker sends it
/// to that service's host only, on the model calls of the one API the harness speaks, in `Authorization: Bearer` (and
/// `x-api-key` for the Messages API). Sponsored Tokens is never one: its answers carry a footer that must stay, so it is
/// for chat on the web only.
pub struct General { pub id: &'static str, pub name: &'static str, pub base: &'static str, pub prefixes: &'static [&'static str], pub apis: &'static [&'static str] }
pub const OPENROUTER: General = General { id: "openrouter", name: "OpenRouter", base: "https://openrouter.ai/api", prefixes: &["sk-or-"], apis: &["chat", "messages", "responses"] };
pub const OVERBLAST: General = General { id: "overblast", name: "Overblast", base: "https://ai.overblast.app", prefixes: &["ob_live_", "ob_test_"], apis: &["chat", "messages", "responses"] };
/// `custom`: any service with an OpenAI- or Anthropic-compatible API, at the https address the person gives.
pub const CUSTOM: General = General { id: "custom", name: "Custom", base: "", prefixes: &[], apis: &["chat", "messages", "responses"] };
pub const GENERALS: [&General; 3] = [&OPENROUTER, &OVERBLAST, &CUSTOM];
pub fn general(id: &str) -> Option<&'static General> { GENERALS.into_iter().find(|g| g.id == id) }
/// The harnesses a general key may run: Pi (any of the three APIs), Claude Code (Messages), Codex (Responses).
pub const GENERAL_HARNESSES: [&str; 3] = ["pi", "claude-code", "codex"];
/// The API a harness speaks on a general key; Pi speaks the one the person chose (Chat Completions by default).
pub fn api_for(harness: &str, chosen: Option<&str>) -> std::result::Result<&'static str, String> {
    match harness {
        "claude-code" => Ok("messages"),
        "codex" => Ok("responses"),
        "pi" => match chosen.unwrap_or("chat") { "chat" => Ok("chat"), "messages" => Ok("messages"), "responses" => Ok("responses"), a => Err(format!("the API is chat, messages or responses, not {a:?}")) },
        "gemini-cli" => Err("the Gemini CLI speaks Google's API only; use Pi, Claude Code or Codex with this key".into()),
        h => Err(format!("unknown harness {h:?}: pi, claude-code or codex")),
    }
}
/// Pi's name for an API in its models.json.
pub fn pi_api(api: &str) -> &'static str { match api { "messages" => "anthropic-messages", "responses" => "openai-responses", _ => "openai-completions" } }

/// A custom service's address: `https://<public host name>[/<path>]`, no port, user, query or fragment; a trailing `/v1`
/// is dropped (the harness adds it). Returns the host and the path before `/v1` ("" or "/api"). Never a local or private
/// name, never an IP address: this key leaves only for the service the person named.
pub fn base_parts(url: &str) -> std::result::Result<(String, String), String> {
    let rest = url.trim().strip_prefix("https://").ok_or("the address starts with https://")?;
    let (host, path) = match rest.find('/') { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "") };
    let host = host.to_ascii_lowercase();
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if host.len() > 253 || !host.contains('.') || !host.split('.').all(label_ok) { return Err("the address needs a host name like api.example.com, with no port or user".into()); }
    // A last part that starts with a digit (`127.1`, `10.0.0.0x1`) is read as an IP address; no public name ends so.
    if host.split('.').next_back().is_some_and(|t| t.starts_with(|c: char| c.is_ascii_digit())) { return Err("give the service's host name, not an IP address".into()); }
    if ["localhost", "local", "internal", "lan", "home", "arpa", "test", "invalid", "example"].iter().any(|t| host == *t || host.ends_with(&format!(".{t}"))) {
        return Err("the address must be a public service, not a local or private name".into());
    }
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix("/v1").unwrap_or(path);
    if path.len() > 100 || !path.split('/').skip(1).all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))) {
        return Err("the address's path can hold only letters, digits and - . _ ~".into());
    }
    Ok((host, path.to_string()))
}
/// A client for a custom service: its name is looked up here at every connection and refused when any answer is this
/// computer, its network or otherwise not a public address, and the connection goes to the addresses that were checked. No
/// redirect is followed. Straight out, never through a company proxy, which would look the name up itself
/// (`through_proxy`).
pub fn public_client() -> reqwest::Result<reqwest::Client> {
    struct Public;
    impl reqwest::dns::Resolve for Public {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            Box::pin(async move {
                let found: Vec<std::net::SocketAddr> = tokio::net::lookup_host((name.as_str(), 443)).await?.collect();
                let ips: Vec<std::net::IpAddr> = found.iter().map(|a| a.ip()).collect();
                if !all_public(&ips) { return Err("its address isn't a public one".into()); }
                Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
            })
        }
    }
    crate::tls::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(std::time::Duration::from_secs(20)).dns_resolver(std::sync::Arc::new(Public)).build()
}
/// Whether there is at least one address and every one is public: not local (sims.rs `answers_local`), not this computer's
/// own, not multicast, reserved or an IPv4 address wrapped in 6to4 or Teredo.
pub fn all_public(ips: &[std::net::IpAddr]) -> bool {
    use std::net::IpAddr;
    let odd = |ip: &IpAddr| match ip {
        IpAddr::V4(a) => { let o = a.octets(); a.is_multicast() || o[0] >= 240 || o[..3] == [192, 0, 0] }
        IpAddr::V6(a) => { let s = a.segments(); a.is_multicast() || s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0) || a.to_ipv4_mapped().is_some() }
    };
    let own = crate::sandbox::own_ips();
    !ips.is_empty() && !crate::sims::answers_local(ips) && !ips.iter().any(|ip| odd(ip) || own.contains(ip))
}
/// Whether this computer reaches `host` through a company proxy: a custom service's address can't be checked there, so its
/// key doesn't go.
pub fn through_proxy(host: &str) -> bool { crate::proxy::conf().for_target(true, host).is_some() }
pub const THROUGH_PROXY: &str = "a custom service can't be used through this network's web proxy: its address can't be checked from here";
/// The calls a general key may go on, below its base path: the model calls of its one API, nothing else.
pub fn general_allowed(api: &str, base_path: &str, method: &str, path: &str) -> bool {
    let Some(rest) = path.strip_prefix(base_path) else { return false };
    match api {
        "messages" => method == "POST" && ["/v1/messages", "/v1/messages/count_tokens"].contains(&rest),
        "responses" => (method == "POST" && ["/v1/responses", "/v1/responses/compact"].contains(&rest)) || (method == "GET" && rest == "/v1/models"),
        "chat" => (method == "POST" && rest == "/v1/chat/completions") || (method == "GET" && rest == "/v1/models"),
        _ => false,
    }
}
pub fn general_words(api: &str) -> &'static str {
    match api {
        "messages" => "the Messages API only (POST /v1/messages)",
        "responses" => "the Responses API only (POST /v1/responses, GET /v1/models)",
        _ => "the Chat Completions API only (POST /v1/chat/completions, GET /v1/models)",
    }
}
/// A general key's shape: printable, no spaces, and the service's own prefix where it has one.
pub fn general_key_shape(g: &General, key: &str) -> std::result::Result<(), String> {
    if !(8..=512).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) { return Err(format!("that doesn't look like an {} API key", g.name)); }
    if key.starts_with("sk-ant-oat") { return Err("that is a Claude plan token, not an API key".into()); }
    if !g.prefixes.is_empty() && !g.prefixes.iter().any(|p| key.starts_with(p)) { return Err(format!("an {} key starts with {}", g.name, g.prefixes.join(" or "))); }
    Ok(())
}
/// A model name for a general key: what the service calls it, like anthropic/claude-sonnet-4.5 or gpt-5.
pub fn general_model_ok(m: &str) -> bool { !m.is_empty() && m.len() <= 128 && !m.starts_with('-') && !m.split(':').skip(1).any(|x| x.eq_ignore_ascii_case("online")) && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:/@".contains(&b)) }

/* ---------------------------------------------------------------- a service key: Prson */

/// A key for a service a job's code calls (not a model): kept here, added by the broker on that service's host only, and
/// only for this person's own work on this machine (a job on one of its slots). Prson's org API keys (decided 2 Dec 2026).
pub struct Service { pub id: &'static str, pub name: &'static str, pub host: &'static str, pub secret: &'static str, pub prefixes: &'static [&'static str], pub env_url: &'static str, pub env_key: &'static str, pub placeholder: &'static str }
pub const PRSON: Service = Service { id: "prson", name: "Prson", host: "api.prson.net", secret: "PRSON_KEY", prefixes: &["prs_live_", "prs_test_", "prs_sandbox_"],
    env_url: "PRSON_API_URL", env_key: "PRSON_API_KEY", placeholder: "prs_live_pavilion_placeholder" };
pub const SERVICES: [&Service; 1] = [&PRSON];
pub fn service(id: &str) -> Option<&'static Service> { SERVICES.into_iter().find(|s| s.id == id) }
pub fn service_by_secret(secret: &str) -> Option<&'static Service> { SERVICES.into_iter().find(|s| s.secret == secret) }
/// Whether a Prson key may go on this path: a list of what a person's own work does there (tasks, verifications and what
/// they are made from), read from Prson's API on 8 Dec 2026. Never `/mcp`: its tools also manage webhooks and top-ups.
/// Only plain paths: an encoded, doubled or dotted part could be read otherwise at the service.
pub fn service_path_ok(path: &str) -> bool {
    const BELOW: [&str; 5] = ["/v1/tasks", "/v1/verifications", "/v1/coverage", "/v1/recipes", "/v1/places"];
    const ONLY: [&str; 4] = ["/v1/notify", "/v1/catalog", "/v1/config", "/v1/company/public-key"];
    if !path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-._~:@".contains(&b)) || path.split('/').skip(1).any(|x| x.is_empty() || x.chars().all(|c| c == '.')) { return false; }
    ONLY.contains(&path) || BELOW.iter().any(|b| path.strip_prefix(b).is_some_and(|r| r.is_empty() || r.starts_with('/')))
}
pub fn service_key_shape(s: &Service, key: &str) -> std::result::Result<(), String> {
    if !(16..=256).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') || !s.prefixes.iter().any(|p| key.starts_with(p)) {
        return Err(format!("a {} key starts with {}", s.name, s.prefixes.join(", ")));
    }
    Ok(())
}

/* ---------------------------------------------------------------- the slot's own folder */

/// Where 0.4.0 and before kept a plan's sign-in: only deleted now (accounts.rs `drop_old_logins`).
pub fn home(base: &Path, slot: &str) -> PathBuf { base.join("slots").join(slot) }
/// Removes a slot's folder, each file overwritten first. Links are removed, never followed (audit of 7 Dec 2026): a
/// vendor's CLI may keep links to its own program in there, and what they point at isn't the slot's. The same for a
/// file with a second name somewhere else (a hard link), and for anything that isn't a plain file (a pipe would hang).
pub fn scrub(d: &Path) {
    fn walk(p: &Path) {
        if !std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) { return; }
        let Ok(rd) = std::fs::read_dir(p) else { return };
        for e in rd.flatten() {
            let q = e.path();
            let Ok(m) = std::fs::symlink_metadata(&q) else { continue };
            #[cfg(unix)]
            let alone = { use std::os::unix::fs::MetadataExt; m.nlink() == 1 };
            #[cfg(not(unix))]
            let alone = true;
            if m.is_dir() { walk(&q); }
            else if m.is_file() && alone {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&q) { let _ = std::io::copy(&mut std::io::Read::take(std::io::repeat(0), m.len()), &mut f); let _ = f.sync_all(); }
            }
        }
    }
    walk(d);
    let _ = std::fs::remove_dir_all(d);
}

/// ISO 8601 / RFC 3339 in UTC to the second, as Codex writes `last_refresh`.
pub fn rfc3339(ms: u64) -> String { format!("{}:{:02}Z", crate::accounts::iso(ms), ms / 1000 % 60) }
pub(crate) fn rfc3339_ms(s: &str) -> Option<u64> {
    // 2026-11-21T10:00:00.123Z or …+00:00: enough to tell whether it is 8 days old.
    let b = s.as_bytes(); if b.len() < 19 { return None; }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400); let yoe = y2 - era * 400; let doy = (153 * m2 + 2) / 5 + d - 1; let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(((days * 86_400) + h * 3600 + mi * 60 + se) * 1000).ok()
}

/* ---------------------------------------------------------------- limits the provider stated in its answer */

/// When a 429's own body says the account comes back (ms since 1970): Codex's `usage_limit_reached` `resets_at`, or
/// Google's `RetryInfo` `retryDelay`. Only the error is read; a model's answer is never a 429.
pub fn limit_until(harness: &str, body: &[u8], now: u64) -> Option<u64> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let v = if v.is_array() { v[0].clone() } else { v };
    match harness {
        "codex" => {
            let e = &v["error"];
            e["resets_at"].as_u64().map(|s| s * 1000).or_else(|| e["resets_in_seconds"].as_u64().map(|s| now + s * 1000))
        }
        "gemini-cli" => v["error"]["details"].as_array()?.iter()
            .find(|d| d["@type"].as_str().is_some_and(|t| t.ends_with("google.rpc.RetryInfo")))
            .and_then(|d| d["retryDelay"].as_str()).and_then(|s| s.trim().trim_end_matches('s').parse::<f64>().ok())
            .map(|s| now + (s * 1000.0).ceil() as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn scrub_never_goes_through_a_link() {
        let t = std::env::temp_dir().join(format!("pav-scrub-{}-{:x}", std::process::id(), rand::random::<u32>()));
        let (slot, out) = (t.join("slot"), t.join("outside"));
        std::fs::create_dir_all(slot.join("tmp")).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        for f in ["tool", "hard", "in-dir"] { std::fs::write(out.join(f), b"the person's own").unwrap(); }
        std::fs::write(slot.join("auth.json"), b"secret").unwrap();
        std::os::unix::fs::symlink(out.join("tool"), slot.join("tmp/codex")).unwrap();
        std::os::unix::fs::symlink(&out, slot.join("tmp/dir")).unwrap();
        std::fs::hard_link(out.join("hard"), slot.join("hard")).unwrap();
        scrub(&slot);
        assert!(!slot.exists());
        for f in ["tool", "hard", "in-dir"] { assert_eq!(std::fs::read(out.join(f)).unwrap(), b"the person's own", "{f}"); }
        let _ = std::fs::remove_dir_all(&t);
    }
    use super::*;

    /// A person's own API key: its provider's model calls on its API host, never the plan's backend; shapes checked.
    #[test]
    fn an_api_key_reaches_its_providers_model_calls_only() {
        assert!(allowed_key("claude-code", "POST", "/v1/messages"));
        assert!(!allowed_key("claude-code", "POST", "/v1/organizations/api_keys"));
        assert!(!allowed_key("claude-code", "GET", "/v1/messages"));
        assert!(allowed_key("codex", "POST", "/v1/responses"));
        assert!(allowed_key("codex", "GET", "/v1/models"));
        assert!(!allowed_key("codex", "POST", "/v1/files"));
        assert!(!allowed_key("codex", "POST", "/backend-api/codex/responses"), "a key never reaches the plan's backend");
        assert!(allowed_key("gemini-cli", "POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent"));
        assert!(allowed_key("gemini-cli", "GET", "/v1beta/models/gemini-2.5-pro"));
        assert!(!allowed_key("gemini-cli", "POST", "/v1beta/models/../files:upload"));
        assert!(!allowed_key("gemini-cli", "POST", "/v1beta/models/gemini-2.5-pro:batchGenerateContent"));
        assert!(!allowed_key("gemini-cli", "POST", "/v1beta/tunedModels"));
        assert!(!allowed_key("gemini-cli", "POST", "/v1internal:generateContent"));
        assert_eq!(api_host("codex"), Some("api.openai.com"));
        // Shapes: the plan's own token is never taken as a key; each vendor's prefix.
        assert!(key_shape("claude-code", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz").is_ok());
        assert!(key_shape("claude-code", "sk-ant-oat01-abcdefghijklmnopqrstuvwxyz").is_err());
        assert!(key_shape("claude-code", "sk-proj-abcdefghijklmnopqrstuvwxyz").is_err());
        assert!(key_shape("codex", "sk-proj-abcdefghijklmnopqrstuvwxyz").is_ok());
        assert!(key_shape("gemini-cli", "AIzaSyabcdefghijklmnopqrstuvwxyz012345").is_ok());
        assert!(key_shape("gemini-cli", "AIza bad key with spaces in it").is_err());
        assert!(key_shape("codex", "sk-short").is_err());
    }

    #[test]
    fn limits_from_the_bodies_providers_send() {
        let now = 1_000_000;
        assert_eq!(limit_until("codex", br#"{"error":{"type":"usage_limit_reached","plan_type":"plus","resets_at":1763208000}}"#, now), Some(1_763_208_000_000));
        assert_eq!(limit_until("codex", br#"{"error":{"type":"usage_limit_reached","resets_in_seconds":60}}"#, now), Some(now + 60_000));
        let g = br#"[{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"34.2s"}]}}]"#;
        assert_eq!(limit_until("gemini-cli", g, now), Some(now + 34_200));
        assert_eq!(limit_until("gemini-cli", br#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#, now), None, "no stated reset: the back-off decides");
        assert_eq!(limit_until("codex", b"not json", now), None);
    }

    #[test]
    fn a_service_key_manages_nothing() {
        for ok in ["/v1/tasks", "/v1/tasks/tsk_aKeyOrgX/results", "/v1/verifications/ver_1", "/v1/recipes/website-owner", "/v1/company/public-key"] { assert!(service_path_ok(ok), "{ok}"); }
        for bad in ["/mcp", "/mcp/verify", "/mcp/agents", "/v1/org/webhooks", "/v1/org/topups", "/v1/org", "/v1/keys", "/v1/dev/apps/a/keys", "/v1/tasksx", "/V1/tasks", "/v1/tasks/../org", "/v1/tasks/./x", "/v1/tasks//x", "/v1/tasks/", "/v1/tasks/%2e%2e/org",
            "/v1/tasks\\x", "/v1/company/public-key/x", "/v1", "/", ""] { assert!(!service_path_ok(bad), "{bad}"); }
    }
    /// A custom service's address: a public name, and public addresses behind it at every connection.
    #[test]
    fn a_custom_service_is_a_public_one_behind_its_name_too() {
        for bad in ["https://127.1", "https://10.0.0.0x1", "https://0x7f.0x1/v1", "https://api.example.org.", "https://a.local", "https://router.lan/v1"] { assert!(base_parts(bad).is_err(), "{bad}"); }
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(all_public(&[ip("104.18.2.115"), ip("2606:4700::6812:273")]));
        for bad in ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "240.0.0.1", "::1", "fe80::1", "fd00::1", "ff02::1", "::ffff:10.0.0.1", "2002:a00:1::", "64:ff9b::a00:1"] {
            assert!(!all_public(&[ip(bad)]), "{bad}");
            assert!(!all_public(&[ip("104.18.2.115"), ip(bad)]), "one of two: {bad}");
        }
        assert!(!all_public(&[]));
        // Through the client itself: a name that leads to this computer gets no connection.
        let e = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async { public_client().unwrap().get("https://localhost/v1/models").send().await.unwrap_err() });
        let mut words = vec![]; let mut at: &dyn std::error::Error = &e; while let Some(s) = at.source() { words.push(s.to_string()); at = s; }
        assert!(words.iter().any(|w| w.contains("isn't a public one")), "{words:?}");
    }

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_ms("2025-11-15T12:00:00.5Z"), Some(1_763_208_000_000));
        assert_eq!(rfc3339_ms(&rfc3339(1_763_208_042_000)), Some(1_763_208_042_000));
    }
}
