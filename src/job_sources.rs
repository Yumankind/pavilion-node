//! The other code sources of an agent job (docs/CODE-SOURCES.md): a task that changes several repositories gets them side
//! by side in one sandbox. The envelope's `repo` is the first, at `/work/repo`; each of `sources` is cloned into
//! `/work/sources/<dir>`, on the task's branch, and saved the same way (agent.rs SCRIPT, `each_source`).
//!
//! `key` says which source a git command's SSH connection is for (`PAVILION_SSH_KEY`, broker.rs): the Gate picks that
//! source's deploy key and refuses every repository this job wasn't given, whatever the sandbox asks for.
//!
//! They reach the script as one line each, `dir|key|repo|branch|base|rescue|name`. Nothing but the name can hold a `|`,
//! and the name comes last; none holds a line break.
use crate::agent::{ref_ok, repo_ok};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// More sources than the first, at most (gate/src/machine-proto.ts `checkSources`).
pub const MAX: usize = 9;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Extra { pub name: String, pub dir: String, pub key: String, pub repo: String, pub branch: String, pub base: String, #[serde(default)] pub rescue: Option<String> }

/// `src.main` or `src.<12 letters and digits>`.
pub fn key_ok(k: &str) -> bool { k.strip_prefix("src.").is_some_and(|x| x == "main" || (x.len() == 12 && x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))) }
/// One folder name: lower-case words with dashes, with one dot at most (`owner.name`). Never `..`, never a path.
pub fn dir_ok(d: &str) -> bool {
    let part = |p: &str| !p.is_empty() && p.len() <= 63 && !p.starts_with('-') && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    d.split('.').count() <= 2 && d.split('.').all(part)
}
/// `<branch>-rescue-job_…`.
pub fn rescue_ok(r: &str, branch: &str) -> bool { ref_ok(r) && r.strip_prefix(branch).is_some_and(|x| x.starts_with("-rescue-job_") && !x.contains('/')) }

/// The first source's key, when the pavilion names it.
pub fn key_of(env: &Value) -> Result<Option<String>, String> {
    match &env["key"] { Value::Null => Ok(None), v => v.as_str().filter(|k| key_ok(k)).map(|k| Some(k.to_string())).ok_or("key names a code source".into()) }
}
/// The sources beside the first one. `repo` is the first: no repository comes twice, or two checkouts would push over each other.
pub fn extras_of(env: &Value, repo: &str) -> Result<Vec<Extra>, String> {
    if env["sources"].is_null() { return Ok(vec![]); }
    if repo.is_empty() || !env["sandbox"].is_null() { return Err("several code sources run in the Linux sandbox, beside a repository".into()); }
    if key_of(env)?.is_none() { return Err("with several code sources, the first one has a key".into()); }
    let list = env["sources"].as_array().filter(|a| (1..=MAX).contains(&a.len())).ok_or(format!("sources is 1 to {MAX} more code sources"))?;
    let mut out: Vec<Extra> = vec![];
    for v in list {
        let s: Extra = serde_json::from_value(v.clone()).map_err(|_| "a source has a name, a dir, a key, a repo, a branch and a base")?;
        if s.name.trim().is_empty() || s.name.chars().count() > 40 || s.name.chars().any(char::is_control) { return Err("a source has a name".into()); }
        if !repo_ok(&s.repo) { return Err(format!("a source's repo must be an SSH address, not {:?}", s.repo)); }
        if !ref_ok(&s.base) { return Err(format!("bad base branch {:?}", s.base)); }
        if !s.branch.starts_with("task/") || s.branch.len() <= 5 || !ref_ok(&s.branch) || s.branch == s.base { return Err(format!("a source's branch must be a plain task/… name, not {:?}", s.branch)); }
        if s.rescue.as_deref().is_some_and(|r| !rescue_ok(r, &s.branch)) { return Err("bad rescue branch".into()); }
        if !key_ok(&s.key) || env["key"] == s.key.as_str() || !dir_ok(&s.dir) || s.repo == repo || out.iter().any(|o| o.dir == s.dir || o.key == s.key || o.repo == s.repo) { return Err("each source has a key, a repository and a folder of its own".into()); }
        out.push(s);
    }
    Ok(out)
}
/// What the script needs of them, as its environment. None: nothing, as before there were several.
pub fn env(key: Option<&str>, extras: &[Extra]) -> Vec<(String, String)> {
    let mut e = vec![];
    if let Some(k) = key { e.push(("PAVILION_SSH_KEY".to_string(), k.to_string())); }
    if !extras.is_empty() {
        let line = |s: &Extra| [&s.dir, &s.key, &s.repo, &s.branch, &s.base, s.rescue.as_ref().unwrap_or(&String::new()), &s.name].map(|x| x.as_str()).join("|");
        e.push(("PAVILION_SOURCES".into(), extras.iter().map(line).collect::<Vec<_>>().join("\n")));
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn web() -> Value { json!({ "name": "Web shop", "dir": "web-shop", "key": "src.abcdefabcdef", "repo": "git@github.com:acme/web.git", "branch": "task/tsk_1", "base": "main", "rescue": "task/tsk_1-rescue-job_a" }) }
    fn job(sources: Value) -> Value { json!({ "key": "src.main", "sources": sources }) }
    const API: &str = "git@github.com:acme/api.git";

    #[test]
    fn none_is_as_before() {
        assert_eq!(extras_of(&json!({}), API).unwrap(), vec![]);
        assert!(env(None, &[]).is_empty());
    }
    #[test]
    fn each_has_its_own_folder_key_and_repository() {
        let ok = extras_of(&job(json!([web()])), API).unwrap();
        assert_eq!(env(Some("src.main"), &ok), vec![("PAVILION_SSH_KEY".to_string(), "src.main".to_string()),
            ("PAVILION_SOURCES".into(), "web-shop|src.abcdefabcdef|git@github.com:acme/web.git|task/tsk_1|main|task/tsk_1-rescue-job_a|Web shop".into())]);
        assert!(extras_of(&job(json!([web(), web()])), API).is_err(), "the same one twice");
        assert!(extras_of(&job(json!([web()])), "git@github.com:acme/web.git").is_err(), "the first one again");
        assert!(extras_of(&job(json!([])), API).is_err() && extras_of(&job(json!(vec![web(); 10])), API).is_err());
        assert!(extras_of(&json!({ "sources": [web()] }), API).is_err(), "the first has no key");
        let mut mac = job(json!([web()])); mac["sandbox"] = json!("macos-vm");
        assert!(extras_of(&mac, API).is_err() && extras_of(&job(json!([web()])), "").is_err());
    }
    #[test]
    fn nothing_odd_reaches_the_script() {
        for (k, v) in [("dir", "../x"), ("dir", ".."), ("dir", "a/b"), ("dir", "-x"), ("dir", "A"), ("dir", ""), ("dir", "a|b"), ("key", "main"), ("key", "src.main"), ("key", "src.ABCDEFABCDEF"), ("repo", "https://github.com/a/b.git"),
            ("repo", "/etc"), ("branch", "release"), ("branch", "main"), ("branch", "task/a|b"), ("base", "--upload-pack=x"), ("rescue", "main"), ("rescue", "task/other-rescue-job_a"), ("name", ""), ("name", "a\nb|src.main")] {
            let mut s = web(); s[k] = json!(v);
            assert!(extras_of(&job(json!([s])), API).is_err(), "{k} {v:?}");
        }
        assert!(dir_ok("acme.web") && dir_ok("web-2") && !dir_ok("a.b.c"));
        assert!(key_of(&json!({ "key": "stripe" })).is_err() && key_of(&json!({})).unwrap().is_none());
    }
}
