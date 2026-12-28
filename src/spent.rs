//! What one piece of work used of a person's own plan or key on this machine (docs/RUN-DETAILS.md): those calls never pass
//! the Gate, so it says "Not reported" unless this node tells it. Kept in memory while the work runs and sent once with
//! its end; a node that restarts in between says nothing rather than a part. Numbers and a model's name only.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Input, output, written to the cache, read from it. Input never holds what the cache already counts.
pub type Parts = [u64; 4];
#[derive(Default)]
struct Used { parts: Parts, models: BTreeMap<String, u64> }
static WORK: Mutex<BTreeMap<String, Used>> = Mutex::new(BTreeMap::new());
/// More work than one machine ever has open; past it the count of new work is left out, never another's.
const MOST: usize = 512;

/// A provider's own name for a model; anything else isn't passed on.
fn named(m: &str) -> Option<&str> { let m = m.strip_prefix("models/").unwrap_or(m); ((1..=80).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))).then_some(m) }

/// One call, or one turn, of this work.
pub fn add(job: &str, parts: Parts, model: &str) {
    if job.is_empty() || parts.iter().all(|n| *n == 0) { return; }
    let mut w = WORK.lock().unwrap_or_else(|p| p.into_inner());
    if !w.contains_key(job) && w.len() >= MOST { return; }
    let u = w.entry(job.to_string()).or_default();
    for (a, b) in u.parts.iter_mut().zip(parts) { *a = a.saturating_add(b); }
    if let Some(m) = named(model) { *u.models.entry(m.to_string()).or_default() += parts[1].max(1); }
}
/// What it came to, once: the model is the one that wrote the most.
pub fn take(job: &str) -> Option<Value> {
    let u = WORK.lock().unwrap_or_else(|p| p.into_inner()).remove(job)?;
    let mut v = json!({ "input": u.parts[0], "output": u.parts[1], "cache_write": u.parts[2], "cache_read": u.parts[3] });
    if let Some((m, _)) = u.models.iter().max_by_key(|(_, n)| **n) { v["model"] = json!(m); }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds_up_and_is_said_once() {
        add("job_spent_a", [10, 5, 0, 100], "claude-haiku-5-5");
        add("job_spent_a", [1, 50, 2, 0], "claude-opus-5-6");
        add("job_spent_a", [0; 4], "gpt-5.2"); // nothing used: not a call
        add("", [1; 4], "x");
        assert_eq!(take("job_spent_a"), Some(json!({ "input": 11, "output": 55, "cache_write": 2, "cache_read": 100, "model": "claude-opus-5-6" })));
        assert_eq!(take("job_spent_a"), None);
        assert_eq!(take(""), None);
    }
    #[test]
    fn a_models_name_only() {
        add("job_spent_b", [1, 1, 0, 0], "a model\nwith words");
        assert!(take("job_spent_b").unwrap().get("model").is_none());
        assert_eq!(named("models/gemini-3-pro"), Some("gemini-3-pro"));
    }
}
