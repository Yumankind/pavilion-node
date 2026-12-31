//! A plan's own usage, as the provider's answers say it (docs/WORK-ROUTING.md §12a): how much of each window of a
//! Claude, Codex or Gemini plan is used, and when it resets. Read by the broker from answers already passing it on a
//! slot (broker.rs `slot_call`); nothing is asked of the provider for it, and nothing from the credential is read.
//!
//!   Claude (a subscription token)  `anthropic-ratelimit-unified-5h-utilization` and `-7d-utilization` (a fraction,
//!                                  0–1), `-5h-reset` and `-7d-reset` (seconds since 1970), `-status` (allowed,
//!                                  allowed_warning, rejected): what Claude Code reads for its own limits (2.1.310).
//!   Codex (a ChatGPT sign-in)      `x-codex-primary-used-percent` and `-secondary-` (0–100), `-window-minutes`,
//!                                  `-reset-at` (seconds since 1970; older answers `-reset-after-seconds`): codex-rs
//!                                  `codex-api/src/rate_limits.rs`, checked at rust-v0.153.4.
//!   Gemini (a Google sign-in)      no headers; the Gemini CLI asks `v1internal:retrieveUserQuota` itself, and its
//!                                  answer's `buckets` (`modelId`, `remainingFraction`, `resetTime`) pass the broker.
//!
//! A reading is percentages, reset times and when it was read. No plan name, no email, no account id: the pavilion
//! still learns only the label, the provider, the state, today's tokens and these numbers.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// At most this many windows in one reading (Gemini has one per model).
pub const MAX_WINDOWS: usize = 8;
/// A reset further away than this is not believed (no plan window is longer than a month).
const MAX_AHEAD_MS: u64 = 40 * 86_400_000;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Window {
    /// How long the window is, ISO 8601: `PT5H`, `P7D`. Empty when the provider doesn't say (Gemini's per-model quota).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub window: String,
    /// The model a per-model quota counts (Gemini's `gemini-2.5-pro`); empty for a plan-wide window.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    /// 0–100, to one decimal.
    pub used_pct: f64,
    /// When it starts again, ms since 1970.
    #[serde(default)]
    pub resets_at: Option<u64>,
}
impl Window { fn key(&self) -> (String, String) { (self.window.clone(), self.model.clone()) } }

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Reading {
    /// When the answer was read, ms since 1970.
    pub read_at: u64,
    /// `allowed`, `warning` or `rejected` when the provider said; else empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    pub windows: Vec<Window>,
}
/// Limit resets a plan has saved up, which its person can spend, and when the first of them runs out (ms since 1970). For
/// the person at this computer: no reading or report to the pavilion has it.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Resets { pub left: u64, #[serde(default)] pub first_ends: Option<u64> }

/// Codex's `rateLimitResetCredits`, beside its windows in the same answer. None when it says nothing of them.
pub fn resets_in(c: &Value, now: u64) -> Option<Resets> {
    let left = c["availableCount"].as_u64()?.min(1000);
    let first_ends = c["credits"].as_array().into_iter().flatten().filter(|x| x["status"] == "available").filter_map(|x| x["expiresAt"].as_u64()).map(|s| s.saturating_mul(1000)).filter(|t| *t > now).min();
    Some(Resets { left, first_ends })
}

fn pct(f: f64) -> Option<f64> { f.is_finite().then(|| (f.clamp(0.0, 100.0) * 10.0).round() / 10.0) }
fn reset(ms: u64, now: u64) -> Option<u64> { (ms + 86_400_000 > now && ms < now + MAX_AHEAD_MS).then_some(ms) }
fn secs(v: &str) -> Option<u64> { v.trim().parse::<f64>().ok().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64) }
/// `PT5H`, `P7D`, `PT90M` from minutes.
pub fn duration(minutes: u64) -> String {
    if minutes == 0 { String::new() } else if minutes % 1440 == 0 { format!("P{}D", minutes / 1440) } else if minutes % 60 == 0 { format!("PT{}H", minutes / 60) } else { format!("PT{minutes}M") }
}

/// Claude Code's own `rate_limit_event` (`unifiedWindows`: a fraction used and a reset per window, 2.1.334) → a reading.
pub fn from_claude_event(i: &Value, now: u64) -> Option<Reading> {
    let windows: Vec<Window> = [("five_hour", "PT5H"), ("seven_day", "P7D")].iter().filter_map(|(k, w)| {
        let u = &i["unifiedWindows"][*k];
        Some(Window { window: (*w).into(), model: String::new(), used_pct: pct(u["utilization"].as_f64()? * 100.0)?, resets_at: u["resetsAt"].as_u64().and_then(|s| reset(s.saturating_mul(1000), now)) })
    }).collect();
    let status = match i["status"].as_str() { Some("allowed") => "allowed", Some("allowed_warning") => "warning", Some("rejected") => "rejected", _ => "" };
    (!windows.is_empty()).then(|| Reading { read_at: now, status: status.into(), windows })
}
/// Codex's own `account/rateLimits/read` (`primary` and `secondary`: percent, minutes, reset) → a reading.
pub fn from_codex_limits(l: &Value, now: u64) -> Option<Reading> {
    let windows: Vec<Window> = ["primary", "secondary"].iter().filter_map(|k| {
        let w = &l[*k];
        Some(Window { window: duration(w["windowDurationMins"].as_u64().unwrap_or(0)), model: String::new(), used_pct: pct(w["usedPercent"].as_f64()?)?, resets_at: w["resetsAt"].as_u64().and_then(|s| reset(s.saturating_mul(1000), now)) })
    }).collect();
    (!windows.is_empty()).then(|| Reading { read_at: now, status: String::new(), windows })
}

/// A Claude or Codex answer's headers → a reading, when they carry any window. Other headers are not looked at.
pub fn from_headers<'a>(harness: &str, headers: impl Iterator<Item = (&'a str, &'a str)>, now: u64) -> Option<Reading> {
    let mut h = std::collections::HashMap::new();
    let prefix = match harness { "claude-code" => "anthropic-ratelimit-unified-", "codex" => "x-codex-", _ => return None };
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        if let Some(rest) = k.strip_prefix(prefix) { if rest.len() <= 40 && v.len() <= 64 { h.insert(rest.to_string(), v.trim().to_string()); } }
    }
    let mut r = Reading { read_at: now, ..Default::default() };
    match harness {
        "claude-code" => {
            for (name, window) in [("5h", "PT5H"), ("7d", "P7D")] {
                let Some(used) = h.get(&format!("{name}-utilization")).and_then(|v| v.parse::<f64>().ok()).and_then(|f| pct(f * 100.0)) else { continue };
                let resets_at = h.get(&format!("{name}-reset")).and_then(|v| secs(v)).and_then(|s| reset(s.saturating_mul(1000), now));
                r.windows.push(Window { window: window.into(), model: String::new(), used_pct: used, resets_at });
            }
            r.status = match h.get("status").map(String::as_str) { Some("allowed") => "allowed", Some("allowed_warning") => "warning", Some("rejected") => "rejected", _ => "" }.into();
        }
        _ => {
            for which in ["primary", "secondary"] {
                let Some(used) = h.get(&format!("{which}-used-percent")).and_then(|v| v.parse::<f64>().ok()).and_then(pct) else { continue };
                let window = h.get(&format!("{which}-window-minutes")).and_then(|v| v.parse::<u64>().ok()).filter(|m| *m <= 60 * 24 * 40).map(duration).unwrap_or_default();
                let resets_at = h.get(&format!("{which}-reset-at")).and_then(|v| secs(v)).map(|s| s.saturating_mul(1000))
                    .or_else(|| h.get(&format!("{which}-reset-after-seconds")).and_then(|v| secs(v)).map(|s| now + s.saturating_mul(1000)))
                    .and_then(|ms| reset(ms, now));
                r.windows.push(Window { window, model: String::new(), used_pct: used, resets_at });
            }
        }
    }
    (!r.windows.is_empty()).then_some(r)
}

/// A new reading over the last one: its windows replace the same windows; others the last reading had are kept (a
/// Codex answer may name one window only). At most `MAX_WINDOWS`, the newest first.
pub fn merge(old: Option<&Reading>, new: Reading) -> Reading {
    let mut out = new;
    if let Some(o) = old {
        for w in &o.windows { if out.windows.len() < MAX_WINDOWS && !out.windows.iter().any(|x| x.key() == w.key()) { out.windows.push(w.clone()); } }
    }
    out
}

/// What the pavilion gets: percentages, ISO 8601 times and the window's length; nothing else.
pub fn report(r: &Reading) -> Value {
    json!({
        "read_at": crate::slot_auth::rfc3339(r.read_at),
        "status": if r.status.is_empty() { Value::Null } else { json!(r.status) },
        "windows": r.windows.iter().map(|w| json!({
            "window": if w.window.is_empty() { Value::Null } else { json!(w.window) },
            "model": if w.model.is_empty() { Value::Null } else { json!(w.model) },
            "used_pct": w.used_pct,
            "resets_at": w.resets_at.map(crate::slot_auth::rfc3339),
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_795_000_000_000; // 2026-11-18

    #[test]
    fn claude_reads_both_windows_as_percentages() {
        let h = [
            ("Anthropic-Ratelimit-Unified-Status", "allowed_warning"),
            ("anthropic-ratelimit-unified-5h-utilization", "0.42"),
            ("anthropic-ratelimit-unified-5h-reset", "1795003600"),
            ("anthropic-ratelimit-unified-7d-utilization", "0.913"),
            ("anthropic-ratelimit-unified-7d-reset", "1795300000"),
            ("anthropic-ratelimit-unified-representative-claim", "five_hour"),
            ("x-codex-primary-used-percent", "99"), // another provider's: not read for Claude
            ("request-id", "req_secret"),
        ];
        let r = from_headers("claude-code", h.iter().copied(), NOW).unwrap();
        assert_eq!(r.status, "warning");
        assert_eq!(r.windows, vec![
            Window { window: "PT5H".into(), model: String::new(), used_pct: 42.0, resets_at: Some(1_795_003_600_000) },
            Window { window: "P7D".into(), model: String::new(), used_pct: 91.3, resets_at: Some(1_795_300_000_000) },
        ]);
        let v = report(&r);
        assert_eq!(v["windows"][0]["resets_at"], "2026-11-18T12:06:40Z");
        assert_eq!(v["read_at"], "2026-11-18T11:06:40Z");
        assert!(!v.to_string().contains("req_secret") && !v.to_string().contains("five_hour"));
    }

    #[test]
    fn claude_without_windows_is_no_reading_and_bad_numbers_are_bounded() {
        assert!(from_headers("claude-code", [("anthropic-ratelimit-unified-status", "allowed"), ("anthropic-ratelimit-unified-reset", "1795003600")].into_iter(), NOW).is_none());
        let r = from_headers("claude-code", [("anthropic-ratelimit-unified-5h-utilization", "7"), ("anthropic-ratelimit-unified-5h-reset", "99999999999"),
            ("anthropic-ratelimit-unified-7d-utilization", "NaN")].into_iter(), NOW).unwrap();
        assert_eq!(r.windows.len(), 1);
        assert_eq!(r.windows[0].used_pct, 100.0); // 700% says "spent", no more
        assert_eq!(r.windows[0].resets_at, None); // year 5138: not believed
        assert!(from_headers("claude-code", [("anthropic-ratelimit-unified-5h-utilization", "-0.5")].into_iter(), NOW).unwrap().windows[0].used_pct == 0.0);
        assert!(from_headers("gemini-cli", [("anthropic-ratelimit-unified-5h-utilization", "0.5")].into_iter(), NOW).is_none());
    }

    #[test]
    fn codex_reads_primary_and_secondary_with_their_lengths() {
        let h = [
            ("x-codex-primary-used-percent", "12.5"), ("x-codex-primary-window-minutes", "300"), ("x-codex-primary-reset-at", "1795010000"),
            ("x-codex-secondary-used-percent", "60"), ("x-codex-secondary-window-minutes", "10080"), ("x-codex-secondary-reset-after-seconds", "3600"),
            ("x-codex-credits-balance", "12"),
        ];
        let r = from_headers("codex", h.iter().copied(), NOW).unwrap();
        assert_eq!(r.status, "");
        assert_eq!(r.windows[0], Window { window: "PT5H".into(), model: String::new(), used_pct: 12.5, resets_at: Some(1_795_010_000_000) });
        assert_eq!(r.windows[1], Window { window: "P7D".into(), model: String::new(), used_pct: 60.0, resets_at: Some(NOW + 3_600_000) });
        assert!(!report(&r).to_string().contains("credits"));
        assert_eq!((duration(90), duration(1440), duration(0)), ("PT90M".into(), "P1D".into(), String::new()));
    }

    #[test]
    fn a_new_reading_keeps_windows_it_did_not_name() {
        let old = Reading { read_at: 1, status: "allowed".into(), windows: vec![
            Window { window: "PT5H".into(), model: String::new(), used_pct: 10.0, resets_at: None },
            Window { window: "P7D".into(), model: String::new(), used_pct: 30.0, resets_at: None }] };
        let new = Reading { read_at: 2, status: String::new(), windows: vec![Window { window: "PT5H".into(), model: String::new(), used_pct: 20.0, resets_at: None }] };
        let m = merge(Some(&old), new);
        assert_eq!(m.read_at, 2);
        assert_eq!(m.windows.iter().map(|w| w.used_pct).collect::<Vec<_>>(), vec![20.0, 30.0]);
    }
}
