//! Agent jobs (docs/MACHINES.md §5c): Claude Code — or, on a member's own Codex or Gemini slot, the Codex CLI or the
//! Gemini CLI (`harness`, docs/WORK-ROUTING.md §9) — in a sandbox on this machine, working on a repository's `task/*`
//! branch. The pavilion sends `kind: "agent"` with a prompt, an SSH repository, the branch and its base, a time limit,
//! which model account to use, and who asked. The node starts (or reuses, per branch) a VM from the worker image
//! (node/images/dev), and a fixed script inside it clones or fetches over SSH through the job's broker, checks out the
//! branch, runs `claude -p` with tools on and permissions bypassed (the VM is the sandbox), commits what changed, pushes
//! the branch and prints the result lines: Claude's short summary, `branch: task/…`, and
//! `git diff --stat origin/<base>...HEAD`.
//!
//! Model calls go to `http://<broker>/<SECRET>/api.anthropic.com`, the broker's ordinary egress form, so the Gate picks
//! the real account, adds its token and rotates on 429. The VM holds only a placeholder; this machine never holds a
//! token and never talks to api.anthropic.com itself — except on one of this machine's own account slots
//! (`account: "slot"`, accounts.rs, docs/WORK-ROUTING.md §9): then the broker adds that slot's token, kept here, and
//! calls the provider itself. The VM still holds only the placeholder, and the pavilion never sees the token. Git goes over the broker's SSH CONNECT to the Gate's SSH proxy,
//! which holds the deploy key.
//!
//! A resumed item (docs/WORK-ROUTING.md §12) carries the heads it was paused on (`expect: {base, branch}`): right after
//! its fetch the script compares them with the remote's and, if either moved, stops before Claude Code runs (exit 78),
//! printing the new heads, so the pavilion's orchestrator decides instead of the agent carrying on in a changed world.
//! Every run prints `pavilion: heads <base> <branch>` once it has fetched; the pavilion keeps them.
//!
//! Nothing from the job is ever put into a shell command line: the script is the same text for every job, and the
//! prompt, repository and names reach it as environment variables (the prompt as base64), read with quotes, and the
//! prompt reaches Claude Code on its standard input.
use crate::broker::{host_matches, Grant};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::HashMap;

/// The worker image the node runs agent jobs in, unless `agent_image` in config.json names another. Built locally
/// (node/images/dev/build.sh); the pavilion never picks the image. `:2` has Claude Code, the Codex CLI and the Gemini
/// CLI; an older `:1` (Claude Code only) is still used for Claude work until `:2` is built.
/// `:3` adds what a web app needs (pnpm, Chromium for screenshots) to `:2`'s three CLIs (docs/MACHINES.md §5c, §5f); a
/// later build under the next tag, `:4`, has at least the same. The newest one here is used.
pub const DEFAULT_IMAGE: &str = "pavilion-dev:3";
const ALL_CLIS: [&str; 3] = [crate::agent_image::TAG, DEFAULT_IMAGE, "pavilion-dev:2"];
/// `:4` with Pi, the harness of a general key (node/images/pi). Only Pi's jobs run in it: everything else stays in the
/// image it has today, which a ceiling may name and plan_box.rs was proved with.
pub const PI_IMAGE: &str = "pavilion-dev:5";
pub const CLAUDE_ONLY_IMAGE: &str = "pavilion-dev:1";
/// The harnesses an agent job may run: what the pavilion's envelope says (`harness`), default Claude Code.
pub const HARNESSES: [&str; 4] = ["claude-code", "codex", "gemini-cli", "pi"];
/// What an image without Pi has.
pub const HARNESSES_BEFORE_PI: [&str; 3] = ["claude-code", "codex", "gemini-cli"];
pub const MAX_TIMEOUT_S: u64 = 3600;
pub const DEFAULT_TIMEOUT_S: u64 = 1800;
pub const MIN_TIMEOUT_S: u64 = 60;
/// 64 KiB: well under Linux's 128 KiB limit for one environment string once base64 makes it 4/3 larger.
pub const MAX_PROMPT: usize = 64 * 1024;
pub const MODEL_HOST: &str = "api.anthropic.com";
/// What Claude Code is given in place of a token. The broker drops `authorization` and `x-api-key`, and the Gate adds
/// the real one.
pub const OAUTH_PLACEHOLDER: &str = "sk-ant-oat01-pavilion-placeholder";
pub const API_KEY_PLACEHOLDER: &str = "sk-ant-pavilion-placeholder";
/// What a job's VM holds in place of the person's own OpenAI or Google key on a slot (the broker adds the real one).
pub const KEY_PLACEHOLDER_OPENAI: &str = "sk-pavilion-placeholder";
pub const KEY_PLACEHOLDER_GOOGLE: &str = "AIza-pavilion-placeholder";
/// The script's exit code when the repository moved while the work was paused (WORK-ROUTING §12): the `exit 78` in
/// SCRIPT, which the Gate reads (gate/src/work-store.ts `WORLD_MOVED_EXIT`). Named here for the tests.
#[cfg_attr(not(test), allow(dead_code))]
pub const WORLD_MOVED_EXIT: i32 = 78;
/// After Claude Code's own time limit: fetch, commit and push.
pub const GIT_MARGIN_S: u64 = 300;
/// A task's sandbox is kept this long after its last job, then removed (link.rs reaps warm sandboxes every 30 s).
pub const WARM_KEEP_S: u64 = 1200;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Account { Subscription, ApiKey, Slot }
impl Account {
    /// The secret name in the broker's egress form; the Gate maps it to a real account. A slot's is the broker's own.
    pub fn secret(self) -> &'static str { match self { Account::Subscription => "CLAUDE_SUBSCRIPTION", Account::ApiKey => "ANTHROPIC_API_KEY", Account::Slot => crate::accounts::SLOT_SECRET } }
}

#[derive(Clone, Debug)]
pub struct AgentJob {
    pub job: String,
    pub project: String,
    pub prompt: String,
    pub repo: String,
    pub branch: String,
    pub base: String,
    /// No repository: the job works in an empty folder and nothing is committed or pushed (`repo`, `branch` and
    /// `base` are empty).
    pub scratch: bool,
    /// A job with no repository: the task it belongs to (`task/tsk_…`), whose sandbox it shares, and whether the files it
    /// leaves are kept (keep.rs).
    pub scratch_task: Option<String>,
    /// The people whose sandbox this is inside the task, as a number the pavilion gives (`warm.by`): none is everyone's.
    pub by: Option<u32>,
    pub kept: bool,
    /// Where commits go that can't join the branch (another run of the task pushed something that conflicts): a new
    /// branch, `<branch>-rescue-job_…`, for a person to merge.
    pub rescue: Option<String>,
    /// Which code source `repo` is (`src.…`), and the task's other ones, side by side with it (job_sources.rs).
    pub key: Option<String>,
    pub sources: Vec<crate::job_sources::Extra>,
    pub timeout_s: u64,
    pub account: Account,
    /// `claude-code`, `codex` or `gemini-cli`: which CLI runs in the VM. Codex and Gemini run on a slot only.
    pub harness: &'static str,
    /// The slot, when `account` is `Slot`: one of this machine's (accounts.rs).
    pub slot: Option<String>,
    pub requested_by: (String, String),
    pub model: Option<String>,
    pub memory_mib: u64,
    pub cpus: u32,
    pub grants: HashMap<String, Grant>,
    /// A resumed item's heads (base, branch; `None` for one that was not there): checked after the fetch.
    pub expect: Option<(Option<String>, Option<String>)>,
    /// On a slot: its token budgets per turn and per day (UTC), counted by the broker (accounts.rs).
    pub budget: crate::accounts::Budget,
    /// The package door's registries for this job (docs/MACHINES.md §5f): its broker answers `/pkg/<id>/…` for these only.
    pub packages: Vec<String>,
    /// Private destinations the job was granted (docs/PRIVATE-NETWORKS.md), set by link.rs once the ceiling lists them.
    pub private: Vec<crate::private_net::Dest>,
}

/// A commit id: SHA-1 or SHA-256, lower-case hex.
pub(crate) fn sha_ok(s: &str) -> bool { (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

/// A host name as SSH takes it: lower-case labels with a dot.
fn host_ok(h: &str) -> bool {
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    h.len() <= 253 && h.contains('.') && h.split('.').all(label)
}
/// `owner/name.git`: plain segments, none starting with a dot or a dash.
fn repo_path_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && p.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'))
}
/// An SSH repository: `git@host:owner/name.git` or `ssh://git@host[:port]/owner/name.git`. Nothing that git could read
/// as an option, another transport or a local path; the VM has no route for HTTPS anyway.
pub fn repo_ok(r: &str) -> bool {
    if let Some(rest) = r.strip_prefix("ssh://git@") {
        let Some((authority, path)) = rest.split_once('/') else { return false };
        let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
        return host_ok(host) && port.map_or(true, |p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())) && repo_path_ok(path);
    }
    let Some(rest) = r.strip_prefix("git@") else { return false };
    let Some((host, path)) = rest.split_once(':') else { return false };
    host_ok(host) && repo_path_ok(path)
}
/// A branch name git accepts and no shell or git option could misread (a subset of `git check-ref-format --branch`).
pub fn ref_ok(r: &str) -> bool {
    !r.is_empty() && r.len() <= 200 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && !r.starts_with('-') && !r.ends_with(".lock") && !r.contains("..") && !r.ends_with('.')
        && r.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && !s.starts_with('-'))
}
pub(crate) fn job_id_ok(j: &str) -> bool { !j.is_empty() && j.len() <= 64 && j.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') }
/// A model name Claude Code is given: Anthropic's (`claude-opus-5-5`, `opus`), or a local model reached through the
/// machine relay (`ollama:qwen3:8b`, `lmstudio:qwen/qwen3-vl-8b`, docs/MODEL-ACCOUNTS.md §7). It travels in an
/// environment variable read with quotes, never as shell code; it may not start like an option.
pub(crate) fn model_ok(m: &str) -> bool { !m.is_empty() && m.len() <= 128 && !m.starts_with('-') && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.[]:/_".contains(&b)) }

/// The grants in an envelope: secret name → grant (as for command jobs).
pub fn grants_of(env: &Value) -> HashMap<String, Grant> {
    env["grants"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|g| Some((
        g["secret"].as_str()?.to_string(),
        Grant { id: g["id"].as_str()?.to_string(), hosts: g["hosts"].as_array()?.iter().filter_map(|h| h.as_str().map(String::from)).collect() },
    ))).collect()
}

/// The package door's registries an envelope names (docs/MACHINES.md §5f): plain ids, at most 8; anything else is dropped,
/// so a job is never refused for it (the Gate checks every request again whatever the envelope says).
pub fn packages_of(env: &Value) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for p in env["packages"].as_array().cloned().unwrap_or_default().iter().filter_map(|p| p.as_str()).take(8) {
        if (1..=40).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !out.iter().any(|o| o == p) { out.push(p.to_string()); }
    }
    out
}

/// What a sandbox needs to use the package door for these registries: each client pointed at the broker. The VM still
/// has no DNS and no route out; these are only addresses on the broker. Used by agent and command jobs alike.
pub fn package_env(packages: &[String]) -> Vec<(String, String)> {
    let mut e: Vec<(String, String)> = vec![];
    if packages.is_empty() { return e; }
    e.push(("PAVILION_PACKAGES".into(), packages.join(",")));
    if packages.iter().any(|p| p == "npm") {
        // npm and yarn 1 read npm_config_registry; pnpm 11 only its own pnpm_config_registry (found on the first real
        // run, 2 Dec 2026); corepack (which fetches pnpm and yarn themselves) COREPACK_NPM_REGISTRY.
        e.push(("npm_config_registry".into(), "{broker}/pkg/npm/".into()));
        e.push(("pnpm_config_registry".into(), "{broker}/pkg/npm/".into()));
        e.push(("COREPACK_NPM_REGISTRY".into(), "{broker}/pkg/npm".into()));
        // The calls npm would make besides the registry's packages: the door refuses them anyway, so don't ask.
        for k in ["npm_config_update_notifier", "npm_config_audit", "npm_config_fund"] { e.push((k.into(), "false".into())); }
    }
    e
}

/// Checks an agent envelope (its signature, machine and sequence were checked by link.rs). The reason is shown to
/// whoever sent the job.
pub fn validate(env: &Value, now_ms: u64) -> Result<AgentJob, String> {
    if env["kind"] != "agent" { return Err("not an agent job".into()); }
    if now_ms > env["expiresAt"].as_u64().unwrap_or(0) { return Err("the job expired before it arrived".into()); }
    let s = |k: &str| env[k].as_str().map(str::trim).filter(|v| !v.is_empty());
    let job = s("job").filter(|j| job_id_ok(j)).ok_or("an agent job needs a job id (letters, digits, _ and -)")?;
    let prompt = env["prompt"].as_str().filter(|p| !p.trim().is_empty()).ok_or("an agent job needs a prompt")?;
    if prompt.len() > MAX_PROMPT { return Err(format!("the prompt is over {} KiB", MAX_PROMPT / 1024)); }
    if prompt.contains('\0') { return Err("the prompt holds a NUL byte".into()); }
    // A job with no repository (`scratch: true`, a task of no project's code): an empty folder, no git, no push; its
    // result is its summary. It names no repo, branch or base at all.
    let scratch = env["scratch"] == true;
    let (repo, branch, base) = if scratch {
        if !env["repo"].is_null() || !env["branch"].is_null() || !env["base"].is_null() { return Err("a job with no repository names no repo, branch or base".into()); }
        ("", "", "")
    } else {
        let repo = s("repo").ok_or("an agent job needs a repo")?;
        if !repo_ok(repo) { return Err(format!("the repo must be an SSH address like git@github.com:owner/name.git, not {repo:?}")); }
        let branch = s("branch").ok_or("an agent job needs a branch")?;
        if !branch.starts_with("task/") || branch.len() <= 5 || !ref_ok(branch) { return Err(format!("the branch must be a plain task/… name, not {branch:?}")); }
        let base = s("base").ok_or("an agent job needs a base branch")?;
        if !ref_ok(base) || base == branch { return Err(format!("bad base branch {base:?}")); }
        (repo, branch, base)
    };
    let project = s("project").unwrap_or("default");
    let scratch_task = env["warm"]["key"].as_str().filter(|_| scratch).and_then(|k| k.strip_prefix(project)?.strip_prefix('/'))
        .filter(|t| t.strip_prefix("tsk_").is_some_and(|x| !x.is_empty() && x.len() <= 40 && x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))).map(|t| format!("task/{t}"));
    // Refused rather than ignored: a sandbox shared by mistake would show one person's files to another.
    let sandbox_by = match &env["warm"]["by"] {
        Value::Null => None,
        v => Some(v.as_u64().filter(|n| (1..=999_999_999).contains(n)).ok_or("bad sandbox group")? as u32),
    };
    let rescue = match &env["rescue"] {
        Value::Null => None,
        v => Some(v.as_str().filter(|r| !scratch && crate::job_sources::rescue_ok(r, branch)).ok_or("bad rescue branch")?.to_string()),
    };
    let (key, sources) = (crate::job_sources::key_of(env)?, crate::job_sources::extras_of(env, repo)?);
    if scratch && !env["expect"].is_null() { return Err("a job with no repository has no heads to expect".into()); }
    let timeout_s = match &env["timeoutS"] {
        Value::Null => DEFAULT_TIMEOUT_S,
        v => v.as_u64().filter(|t| *t > 0).ok_or("timeoutS must be a positive number of seconds")?.clamp(MIN_TIMEOUT_S, MAX_TIMEOUT_S),
    };
    let account = match s("account") {
        Some("subscription") => Account::Subscription,
        Some("api-key") => Account::ApiKey,
        Some("slot") => Account::Slot,
        Some(a) => return Err(format!("unknown account {a:?}: subscription, api-key or slot")),
        None => return Err("an agent job needs an account (subscription, api-key or slot)".into()),
    };
    let slot = match (account, s("slot")) {
        (Account::Slot, Some(id)) if crate::accounts::slot_id_ok(id) => Some(id.to_string()),
        (Account::Slot, _) => return Err("an agent job on a slot names it: slot is slt_…".into()),
        (_, Some(_)) => return Err("slot goes with account \"slot\" only".into()),
        _ => None,
    };
    let harness = match s("harness") {
        None => "claude-code",
        Some(h) => HARNESSES.into_iter().find(|x| *x == h).ok_or_else(|| format!("unknown harness {h:?}: claude-code, codex, gemini-cli or pi"))?,
    };
    // Pavilion credits for the person's own work (their order ended in credits): only where the person turned them on
    // on this machine (WORK-ROUTING §21e). The Gate doesn't send it elsewhere; this is the machine's own word.
    if env["order_credits"] == true && !crate::accounts::credits_on() {
        return Err("pavilion credits aren't turned on for your own work on this machine: turn them on in Pavilion Accounts (or pavilion-node accounts credits on)".into());
    }
    // A Codex or Gemini job runs on one of this machine's own slots: there is no vault path for those plans.
    if harness != "claude-code" && account != Account::Slot { return Err(format!("a {harness} job runs on a slot of this machine only")); }
    let by = &env["requestedBy"];
    let field = |k: &str| by[k].as_str().map(str::trim).filter(|v| !v.is_empty() && v.len() <= 200 && !v.contains(['\0', '\n', '\r'])).map(String::from);
    let requested_by = match (field("name"), field("key")) { (Some(n), Some(k)) => (n, k), _ => return Err("an agent job needs requestedBy { name, key }".into()) };
    let model = match &env["model"] { Value::Null => None, v => Some(v.as_str().filter(|m| model_ok(m)).ok_or("bad model name")?.to_string()) };
    let grants = grants_of(env);
    let expect = match &env["expect"] {
        Value::Null => None,
        e => {
            let one = |k: &str| match &e[k] { Value::Null => Ok(None), v => v.as_str().filter(|s| sha_ok(s)).map(|s| Some(s.to_string())).ok_or("expect holds commit ids") };
            let (b, t) = (one("base")?, one("branch")?);
            if b.is_none() && t.is_none() { return Err("expect names at least one head".into()); }
            Some((b, t))
        }
    };
    let budget = match &env["slot_budget"] {
        Value::Null => crate::accounts::Budget::default(),
        b if account == Account::Slot => {
            let n = |k: &str| match &b[k] { Value::Null => Ok(None), v => v.as_u64().filter(|x| (1000..=10_000_000_000).contains(x)).map(Some).ok_or("slot_budget holds whole numbers of tokens") };
            crate::accounts::Budget { turn: n("turn_tokens")?, day: n("day_tokens")? }
        }
        _ => return Err("slot_budget goes with account \"slot\" only".into()),
    };
    // The model is reached through the broker's egress form, which needs the Gate's grant for the account's secret; a
    // slot's call is the broker's own and needs none.
    if account != Account::Slot && !grants.get(account.secret()).is_some_and(|g| g.hosts.iter().any(|h| host_matches(h, MODEL_HOST))) {
        return Err(format!("the pavilion sent no grant for {} on {MODEL_HOST}", account.secret()));
    }
    Ok(AgentJob {
        job: job.into(), project: project.into(), prompt: prompt.into(), repo: repo.into(), branch: branch.into(), base: base.into(), scratch,
        scratch_task, by: sandbox_by, kept: scratch && env["keep"].is_object() && env["sandbox"] != "macos-vm", rescue, key, sources,
        timeout_s, account, harness, slot, requested_by, model,
        memory_mib: env["memoryMiB"].as_u64().unwrap_or(4096).clamp(2048, 8192), cpus: env["cpus"].as_u64().unwrap_or(4).clamp(1, 8) as u32, grants, expect, budget,
        packages: packages_of(env), private: vec![],
    })
}

/// The job's environment inside the VM. `{broker}` is the job broker's address (sandbox.rs fills it in). Only
/// placeholders, never a token: the broker drops the auth headers and the Gate adds the real ones.
pub fn env(a: &AgentJob) -> Vec<(String, String)> {
    let mut e: Vec<(String, String)> = vec![
        ("PAVILION_PROMPT_B64".into(), STANDARD.encode(&a.prompt)),
        ("PAVILION_REPO".into(), a.repo.clone()),
        ("PAVILION_BRANCH".into(), a.branch.clone()),
        ("PAVILION_BASE".into(), a.base.clone()),
        ("PAVILION_TIMEOUT_S".into(), a.timeout_s.to_string()),
        ("PAVILION_REQUESTED_BY".into(), a.requested_by.0.clone()),
    ];
    if a.slot.as_deref().map_or(true, crate::accounts::slot_is_key) { e.push(("PAVILION_HARNESS".into(), a.harness.into())); }
    if a.scratch { e.push(("PAVILION_SCRATCH".into(), "1".into())); }
    if a.kept { e.push(("PAVILION_KEPT".into(), "1".into())); }
    if let Some(r) = &a.rescue { e.push(("PAVILION_RESCUE".into(), r.clone())); }
    e.extend(crate::job_sources::env(a.key.as_deref(), &a.sources));
    e.extend(harness_env_for(a.harness, a.model.as_deref(), a.account, crate::accounts::key_kind(a.slot.as_deref())));
    // This person's own service keys (Prson): only for their own work, a job holding one of this machine's slots for them.
    if a.account == Account::Slot { e.extend(service_env(&a.job)); }
    e.extend(package_env(&a.packages));
    // A resumed item's heads: empty for one not checked, `none` for a branch that was not there yet.
    if let Some((b, t)) = &a.expect {
        e.push(("PAVILION_EXPECT_BASE".into(), b.clone().unwrap_or_default()));
        e.push(("PAVILION_EXPECT_BRANCH".into(), t.clone().unwrap_or_else(|| "none".into())));
    }
    e
}
/// The agent's name in the job's lines and commits.
pub fn agent_name(harness: &str) -> &'static str { match harness { "codex" => "Codex", "gemini-cli" => "Gemini CLI", "grok" => "Grok", "pi" => "Pi", _ => "Claude Code" } }
/// The turn a job on a plan may ask for (plan_box.rs), from its checked envelope; None for an API key or the pavilion's.
fn plan_ask(a: &AgentJob) -> Option<crate::plan_box::Ask> {
    a.slot.as_deref().filter(|s| !crate::accounts::slot_is_key(s))?;
    Some(crate::plan_box::Ask { harness: a.harness, model: a.model.clone(), prompt: a.prompt.clone(), timeout_s: a.timeout_s, place: None })
}
/// In a job's script: its variables and folder saved for the work tools, the repository's own notes for agents added to
/// what the agent is told, and the job's one turn. `$1` is that file, `$2` where the answer goes.
pub const PLAN_TURN: &str = r#"plan_turn() {
  E=${HOME:-/tmp}/.pavilion-turn; mkdir -p "$E" && export -p > "$E/env.sh" && pwd > "$E/cwd" || return 70
  own=""; [ "${tasktools:-}" != 1 ] || own=" but those for your task"
  printf '%s\n' "- Your work tools act in that VM, in $(pwd). You have no other tools$own." >> "$1"
  for f in CLAUDE.md AGENTS.md; do [ -f "$f" ] && { printf '\n%s\n' "The repository's $f:"; head -c 30000 "$f"; printf '\n'; } >> "$1" && break; done
  curl -sS --noproxy '*' --max-time $((T + 240)) -H 'expect:' -H 'content-type: text/plain' --data-binary @"$1" -D "$E/head" -o "$2" "$PAVILION_BROKER/plan/turn" || return 70
  c=$(tr -d '\r' < "$E/head" | sed -n 's/^x-pavilion-exit: //p' | tail -n 1)
  return "${c:-70}"
}
"#;
/// What a harness's CLI needs in the VM to reach its model through the broker: placeholders only, never a token. Also
/// used by a member's agent's work on their own slot (remote.rs).
/// For a slot that holds the person's own API key (`key`, accounts.rs `key_kind`): each CLI's API-key mode,
/// pointed at the broker's form for the provider's public API host (slot_auth.rs `api_host`). Placeholders only.
pub fn harness_env_for(harness: &str, model: Option<&str>, account: Account, key: (bool, Option<crate::accounts::Route>)) -> Vec<(String, String)> {
    let mut e: Vec<(String, String)> = vec![];
    let (key, route) = key;
    if let (Some(r), Account::Slot) = (route, account) { return general_env(harness, &r); }
    // Pi runs on a general key only (accounts.rs `put_general`): without one it gets nothing, and its job can't reach a model.
    if harness == "pi" { return e; }
    if key && account == Account::Slot {
        let host = crate::slot_auth::api_host(harness).unwrap_or("");
        match harness {
            "codex" => {
                let slot = crate::slot_auth::CODEX.secret;
                e.push(("PAVILION_MODEL".into(), model.unwrap_or_default().to_string()));
                e.push(("PAVILION_CODEX_AUTH_B64".into(), STANDARD.encode(format!("{{\"OPENAI_API_KEY\":\"{KEY_PLACEHOLDER_OPENAI}\"}}"))));
                e.push(("CODEX_API_KEY".into(), KEY_PLACEHOLDER_OPENAI.into()));
                e.push(("PAVILION_CODEX_BASE".into(), format!("{{broker}}/{slot}/{host}/v1")));
                e.push(("PAVILION_CODEX_CHATGPT_BASE".into(), format!("{{broker}}/{slot}/{host}/v1")));
            }
            "gemini-cli" => {
                e.push(("PAVILION_MODEL".into(), model.unwrap_or_default().to_string()));
                e.push(("GEMINI_API_KEY".into(), KEY_PLACEHOLDER_GOOGLE.into()));
                e.push(("GOOGLE_GEMINI_BASE_URL".into(), format!("{{broker}}/{}/{host}", crate::slot_auth::GEMINI.secret)));
                e.push(("GEMINI_TELEMETRY_ENABLED".into(), "false".into()));
            }
            _ => {
                e.push(("PAVILION_MODEL".into(), model.unwrap_or("opus").to_string()));
                e.push(("ANTHROPIC_BASE_URL".into(), format!("{{broker}}/{}/{host}", crate::slot_auth::CLAUDE.secret)));
                e.push(("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into()));
                e.push(("DISABLE_AUTOUPDATER".into(), "1".into()));
                e.push(("IS_SANDBOX".into(), "1".into()));
                e.push(("ANTHROPIC_API_KEY".into(), API_KEY_PLACEHOLDER.into()));
            }
        }
        return e;
    }
    // A plan: the agent runs in the subscription's own VM (plan_box.rs). This one gets no model, no login, no placeholder.
    if account == Account::Slot { return vec![("PAVILION_HARNESS".into(), "plan".into()), ("PAVILION_AGENT_NAME".into(), agent_name(harness).into())]; }
    match harness {
        _ => {
            e.push(("PAVILION_MODEL".into(), model.unwrap_or("opus").to_string()));
            e.push(("ANTHROPIC_BASE_URL".into(), format!("{{broker}}/{}/{MODEL_HOST}", account.secret())));
            // Without this Claude Code also calls api.anthropic.com directly (seen: 6 connections a run), past the base URL.
            e.push(("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into()));
            e.push(("DISABLE_AUTOUPDATER".into(), "1".into()));
            e.push(("IS_SANDBOX".into(), "1".into()));
            match account {
                Account::ApiKey => e.push(("ANTHROPIC_API_KEY".into(), API_KEY_PLACEHOLDER.into())),
                _ => e.push(("CLAUDE_CODE_OAUTH_TOKEN".into(), OAUTH_PLACEHOLDER.into())),
            }
        }
    }
    e
}
/// A general key (OpenRouter, Overblast, a custom service; accounts.rs `Route`): the harness pointed at the broker's form of
/// the service's address, with a placeholder key and the slot's own model, which the person chose for it (the job's model
/// is not used: it names another provider's models). Claude Code's every model alias goes to that model too.
pub fn general_env(harness: &str, r: &crate::accounts::Route) -> Vec<(String, String)> {
    use crate::slot_auth as sa;
    let mut e: Vec<(String, String)> = vec![("PAVILION_MODEL".into(), r.model.clone())];
    let at = |p: &sa::Provider| format!("{{broker}}/{}/{}{}", p.secret, r.host, r.base_path);
    match harness {
        "claude-code" => {
            e.push(("ANTHROPIC_BASE_URL".into(), at(&sa::CLAUDE)));
            e.push(("ANTHROPIC_API_KEY".into(), API_KEY_PLACEHOLDER.into()));
            for k in ["ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL"] {
                e.push((k.into(), r.model.clone()));
            }
            e.push(("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into()));
            e.push(("DISABLE_AUTOUPDATER".into(), "1".into()));
            e.push(("IS_SANDBOX".into(), "1".into()));
        }
        "codex" => {
            e.push(("PAVILION_CODEX_AUTH_B64".into(), STANDARD.encode(format!("{{\"OPENAI_API_KEY\":\"{KEY_PLACEHOLDER_OPENAI}\"}}"))));
            e.push(("CODEX_API_KEY".into(), KEY_PLACEHOLDER_OPENAI.into()));
            e.push(("PAVILION_CODEX_BASE".into(), format!("{}/v1", at(&sa::CODEX))));
            e.push(("PAVILION_CODEX_CHATGPT_BASE".into(), format!("{}/v1", at(&sa::CODEX))));
        }
        _ => {
            // Pi: one provider in its models.json, written by the script from these (pi's docs/models.md). The Messages
            // API's base has no /v1 (the client adds /v1/messages); the OpenAI APIs' bases end in /v1.
            let base = if r.api == "messages" { at(&sa::PI) } else { format!("{}/v1", at(&sa::PI)) };
            e.push(("PAVILION_PI_BASE".into(), base));
            e.push(("PAVILION_PI_API".into(), sa::pi_api(&r.api).into()));
            // No start-up calls to pi.dev (version check, model catalogue): there is no internet here anyway.
            e.push(("PI_OFFLINE".into(), "1".into()));
            e.push(("PI_SKIP_VERSION_CHECK".into(), "1".into()));
        }
    }
    e
}
/// A job's way to its person's service keys (Prson; accounts.rs `service_key`): the broker's address for the service and a
/// placeholder key, for each one there is. The broker adds the real key on that service's host only (broker.rs `service_call`).
pub fn service_env(job: &str) -> Vec<(String, String)> {
    crate::slot_auth::SERVICES.into_iter().filter(|s| crate::accounts::service_key(s.id, job).is_some()).flat_map(|s| [
        (s.env_url.to_string(), format!("{{broker}}/{}/{}", s.secret, s.host)),
        (s.env_key.to_string(), s.placeholder.to_string()),
    ]).collect()
}

/// The task's code sources in the script (job_sources.rs): the first, then each other one, with its folder, repository,
/// branches and key in `R REPO B BASE N` and its name in `S` (empty for the first). Read from descriptor 3, so a git in
/// the loop can't eat the rest of the list.
macro_rules! sources { () => { r#"S="" N=${PAVILION_RESCUE:-} K1=${PAVILION_SSH_KEY:-} B1=$B BASE1=$BASE
tell() { say "${S:+in $S: }$*"; }
each_source() {
  [ -n "${PAVILION_SOURCES:-}" ] || return 0
  while IFS='|' read -r dir PAVILION_SSH_KEY REPO B BASE N S <&3; do
    [ -n "$dir" ] || continue
    export PAVILION_SSH_KEY; R=$W/sources/$dir
    "$@"
  done 3<<EOS
$PAVILION_SOURCES
EOS
  S="" R=$W/repo B=$B1 BASE=$BASE1 N=${PAVILION_RESCUE:-} PAVILION_SSH_KEY=$K1
  cd "$R" 2>/dev/null
  return 0
}
# What changed in all of them as one `git diff --stat`: a source's files under its folder, and one line of totals.
stat_of() { git diff --stat "refs/remotes/origin/$BASE...HEAD" | if [ -z "$S" ]; then cat; else sed "s#^ \(.* | \)# ${R##*/}/\1#"; fi; }
one_total() {
  f=0 a=0 d=0
  while IFS= read -r l; do
    case $l in *" | "*) printf '%s\n' "$l"; continue;; " "[0-9]*" changed"*) ;; *) printf '%s\n' "$l"; continue;; esac
    set -- $l; f=$((f + $1))
    while [ $# -gt 1 ]; do case $2 in insertion*) a=$((a + $1));; deletion*) d=$((d + $1));; esac; shift; done
  done
  [ $f = 0 ] || printf ' %s file%s changed, %s insertions(+), %s deletions(-)\n' $f "$([ $f = 1 ] || echo s)" $a $d
}
all_changed() { if [ -z "${PAVILION_SOURCES:-}" ]; then what_changed; else { what_changed; each_source what_changed; } | one_total; fi; }
"# } }

/// The end of every agent job with a repository: commit, join what was pushed meanwhile, push, or the rescue branch. The same
/// text after the agent and, for a job cut short by a crash or a power cut, at the node's next start (`CUT_SCRIPT`).
macro_rules! finish { () => { r#"# 5. Commit what changed, naming the task, and push the branch (no repository: nothing to commit). Each code source the
# same way, whatever happened to another; what is said of one beside the first starts with "in <its name>: ".
save_source() {
  lost="" pushed=no
  # A hook the agent's tools installed can't hold it back, nor the index lock of a git that was stopped halfway.
  git add -A >/dev/null 2>&1 || { sleep 1; rm -f "$(git rev-parse --git-path index.lock)"; git add -A --ignore-errors >/dev/null 2>&1; } || lost="some files couldn't be added"
  # A new file whose name says it holds keys is never committed for the agent (gate/src/work-saves.ts SECRET_GREP).
  git -c core.quotePath=false diff --cached --name-only --diff-filter=A | grep -Ei '(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|\.netrc|_netrc|\.npmrc|\.pypirc|\.git-credentials|\.pgpass|\.htpasswd|credentials|credentials\.json|service-account.*\.json|.*\.(pem|key|p8|p12|pfx|jks|keystore|kdbx|ppk|mobileprovision))$|(^|/)\.(ssh|aws|gnupg|azure|gcloud|kube|docker)/' | grep -vi '\.env\.example$' | while IFS= read -r f; do git reset --quiet -- ":(top,literal)$f" && say "left out: $f (may hold a secret)"; done
  { printf '%s: %s\n\n' "$B" "$(head -n 1 "$D/prompt" | cut -c1-72)"
    printf 'Done by %s in a Cloud Pavilion sandbox (job %s).\nRequested by %s.\n' "$name" "${PAVILION_JOB:-?}" "${PAVILION_REQUESTED_BY:-?}"; } > "$D/message"
  git diff --cached --quiet || git commit --quiet --no-verify -F "$D/message" || { tell "the commit failed"; lost="some files couldn't be committed"; }
  # Another branch (or none) left checked out: its commits join $B, unless the two can't be merged.
  cur=$(git symbolic-ref --quiet --short HEAD 2>/dev/null || echo ""); tip=$(git rev-parse HEAD)
  if [ -z "$lost" ] && [ "$cur" != "$B" ]; then
    tell "$name left ${cur:-a commit} checked out, not $B"
    if git rev-parse --verify --quiet "refs/heads/$B" >/dev/null; then git checkout --quiet "$B" -- || lost="$B couldn't be checked out"; else git checkout --quiet -b "$B" || lost="$B couldn't be made"; fi
    [ -n "$lost" ] || git merge --quiet --no-edit --no-verify "$tip" >/dev/null 2>&1 || { git merge --abort >/dev/null 2>&1; lost="work on ${cur:-a commit} conflicts with $B"; }
  fi
  if [ "$(git symbolic-ref --quiet --short HEAD 2>/dev/null)" != "$B" ]; then :
  elif [ "$(git rev-parse HEAD)" = "$(git rev-parse -q --verify "refs/remotes/origin/$B")" ]; then pushed=already
  elif [ "$(git rev-parse HEAD)" = "$(git rev-parse "refs/remotes/origin/$BASE")" ]; then pushed=nothing
  else
    # Another run of the same task may have pushed meanwhile: fetch its work, merge it, push both. Never a force.
    for n in 1 2 3; do
      git push --quiet --no-verify origin "HEAD:refs/heads/$B" && { pushed=yes; break; }
      [ "$n" = 3 ] && break; sleep "$n"
      git fetch --quiet origin "+refs/heads/$B:refs/remotes/origin/$B" 2>/dev/null || continue
      git merge --quiet --no-edit --no-verify "refs/remotes/origin/$B" >/dev/null 2>&1 || { git merge --abort >/dev/null 2>&1; lost="it conflicts with work pushed to $B meanwhile"; break; }
    done
  fi
  [ -z "$lost" ] || pushed=no
  # One of several that nothing was done in has no branch on the remote: no head to remember (the pavilion checks heads).
  { [ "$pushed" = nothing ] && [ -n "${PAVILION_SOURCES:-}" ]; } || tell "head $(git rev-parse HEAD)"
  # What isn't on the remote goes to the rescue branch, made new. Two lines of work that can't be merged are held by one
  # commit with both as parents: nothing is dropped (gate/src/cloud-repo.ts finishScript, the same).
  if [ "$pushed" = no ] && [ -n "$N" ]; then
    keep="" par="" k=0
    for t in $(git merge-base --independent "$tip" HEAD $(git rev-parse --verify --quiet "refs/heads/$B") 2>/dev/null); do
      [ -z "$(git rev-list -n 1 "$t" --not --remotes=origin 2>/dev/null)" ] || { keep=$t; par="$par -p $t"; k=$((k+1)); }
    done
    [ "$k" -lt 2 ] || keep=$(git commit-tree "$tip^{tree}" $par -m "$(cat "$D/message")" -m "Holds lines of work that conflict, one per parent. The files are those of $tip; the other parents are not merged into them.")
    if [ -n "$keep" ]; then git push --quiet --no-verify origin "$keep:refs/heads/$N" && pushed=kept && git fetch --quiet origin 2>/dev/null
    # It is there already: the node was cut off after this push, and this is its next start (cut.rs).
    elif [ "${PAVILION_CUT:-}" = 1 ] && git rev-parse --verify --quiet "refs/remotes/origin/$N" >/dev/null; then pushed=kept; fi
  fi
  case "$pushed" in no|kept) pushed="$pushed (${lost:-the push was refused})";; esac
}
# How it ended, the worst of them all: not pushed, on a rescue branch, pushed, already there, nothing to push.
rank() { case $1 in "no "*) echo 4;; kept*) echo 3;; yes) echo 2;; already) echo 1;; *) echo 0;; esac; }
save_one() {
  reach; case $? in 0) save_source;; 1) pushed=nothing;; *) pushed="no (its folder is gone)";; esac
  [ -z "$S" ] || { tell "pushed: $pushed"; case $pushed in "no "*|kept*) pushed="${pushed%% *} (in $S: ${pushed#*[(]}";; esac; }
  [ "$(rank "$pushed")" -le "$(rank "$worst")" ] || worst=$pushed
}
pcode=0 worst=nothing
if [ "${PAVILION_SCRATCH:-}" != 1 ]; then save_one; each_source save_one; fi
pushed=$worst
case $pushed in "no "*|kept*) pcode=76;; esac
say "pushed: $pushed"
"# } }

/// The script every agent job runs, after the broker's SSH setup (broker.rs). The same text for every job: what the job
/// says arrives in environment variables. Exit codes: Claude Code's own (124 for its time limit), 70 setup, 75 the
/// repository or a branch, 76 the work isn't on its branch (the `pushed:` line says why, and whether it is on the rescue branch).
pub const SCRIPT: &str = concat!(r#"exec 2>&1
set -u
say() { printf 'pavilion: %s\n' "$*"; }
# The same script in a Linux VM and in a macOS VM (MACHINES.md §13c): macOS has no /work, no GNU timeout, no sha256sum.
OS=$(uname -s 2>/dev/null || echo Linux)
[ "$OS" = Darwin ] && { : "${PAVILION_WORK:=$HOME/work}"; export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; }
tmo() {
  command -v timeout >/dev/null 2>&1 && { timeout "$@"; return $?; }
  t=$1; shift; f="${TMPDIR:-/tmp}/.pavilion-tmo.$$"; rm -f "$f"
  "$@" <&0 & p=$!
  ( sleep "$t"; : > "$f"; kill -TERM "$p" 2>/dev/null; sleep 10; kill -KILL "$p" 2>/dev/null ) >/dev/null 2>&1 & w=$!
  wait "$p"; c=$?
  kill "$w" 2>/dev/null; wait "$w" 2>/dev/null
  [ -e "$f" ] && { rm -f "$f"; c=124; }
  return "$c"
}
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
W=${PAVILION_WORK:-/work} D=${HOME:-/tmp}/.pavilion
R=$W/repo B=${PAVILION_BRANCH:-} BASE=${PAVILION_BASE:-}
"#, sources!(), r#"mkdir -p "$D" "$W" || { say "couldn't make the work folders"; exit 70; }
printf %s "${PAVILION_PROMPT_B64:-}" | base64 -d > "$D/prompt" || { say "the prompt didn't decode"; exit 70; }
unset PAVILION_PROMPT_B64
export GIT_TERMINAL_PROMPT=0
note=""
if [ "${PAVILION_SCRATCH:-}" = 1 ]; then
# 1–3. No repository: a folder of its own (with what the task's last run left there), nothing committed or pushed.
R=$W/scratch
mkdir -p "$R" && cd "$R" || { say "couldn't make the work folder"; exit 70; }
say "no repository: working in a folder of its own"
else
checkout() {
git check-ref-format --branch "$B" >/dev/null 2>&1 && git check-ref-format --branch "$BASE" >/dev/null 2>&1 || { tell "bad branch names"; exit 70; }
# 1. The repository: cloned the first time, fetched when this task's sandbox is reused.
# A source's folder that held another repository (the sources were renamed meanwhile) is set aside, not mixed.
[ -z "$S" ] || [ ! -d "$R/.git" ] || [ "$(git -C "$R" remote get-url origin 2>/dev/null)" = "$REPO" ] || mv "$R" "$R.before-$$" || exit 70
if [ -d "$R/.git" ]; then
  tell "fetching $REPO"
  git -C "$R" remote set-url origin "$REPO" && git -C "$R" fetch --prune --quiet origin || { tell "couldn't fetch $REPO"; exit 75; }
else
  tell "cloning $REPO"
  mkdir -p "${R%/*}" && rm -rf "$R" && git clone --quiet --no-checkout -- "$REPO" "$R" || { tell "couldn't clone $REPO"; exit 75; }
fi
cd "$R" || exit 70
# With several sources, the agent's own fetches name theirs too.
[ -z "${PAVILION_SOURCES:-}" ] || git config core.sshCommand "PAVILION_SSH_KEY=$PAVILION_SSH_KEY ${GIT_SSH_COMMAND:-ssh}" || exit 70
git config user.name "${PAVILION_GIT_NAME:-Claude Code (Cloud Pavilion)}" && git config user.email "${PAVILION_GIT_EMAIL:-agent@cloudpavilion.invalid}" || exit 70
# The heads as fetched: the pavilion keeps them, and a resumed item stops here if either moved while it was paused.
bh=$(git rev-parse --verify --quiet "refs/remotes/origin/$BASE^{commit}") || bh=none
th=$(git rev-parse --verify --quiet "refs/remotes/origin/$B^{commit}") || th=none
tell "heads $bh $th"
if [ -z "$S" ] && [ -n "${PAVILION_EXPECT_BASE:-}${PAVILION_EXPECT_BRANCH:-}" ]; then
  if { [ -n "${PAVILION_EXPECT_BASE:-}" ] && [ "$PAVILION_EXPECT_BASE" != "$bh" ]; } || { [ -n "${PAVILION_EXPECT_BRANCH:-}" ] && [ "$PAVILION_EXPECT_BRANCH" != "$th" ]; }; then
    tell "the repository moved while this work was paused ($BASE ${PAVILION_EXPECT_BASE:-?} -> $bh, $B ${PAVILION_EXPECT_BRANCH:-?} -> $th); not run, the pavilion decides"
    exit 78
  fi
fi
# 2. The task branch: this sandbox's copy, else the remote's, else a new one from the base.
git rev-parse --verify --quiet "refs/remotes/origin/$BASE" >/dev/null || { tell "the base branch $BASE isn't on the remote"; exit 75; }
if git rev-parse --verify --quiet "refs/heads/$B" >/dev/null; then
  git checkout --quiet "$B" -- || { tell "couldn't check out $B"; exit 75; }
  if git rev-parse --verify --quiet "refs/remotes/origin/$B" >/dev/null; then
    # Work of the last run that went to its rescue branch is safe there: this run starts from the branch itself.
    if [ -z "$(git rev-list -n 1 "refs/heads/$B" --not --remotes=origin)" ] && git diff --quiet HEAD; then git merge --ff-only --quiet "refs/remotes/origin/$B" 2>/dev/null || git reset --quiet --hard "refs/remotes/origin/$B"
    else git merge --quiet --no-edit --no-verify "refs/remotes/origin/$B" >/dev/null 2>&1 || { git merge --abort >/dev/null 2>&1; tell "the remote $B moved on and can't be merged here; working on this sandbox's copy"; }
    fi
  fi
elif git rev-parse --verify --quiet "refs/remotes/origin/$B" >/dev/null; then
  git checkout --quiet -b "$B" "refs/remotes/origin/$B" || { tell "couldn't check out $B"; exit 75; }
else
  git checkout --quiet -b "$B" "refs/remotes/origin/$BASE" || { tell "couldn't make $B from $BASE"; exit 75; }
  tell "new branch $B from $BASE"
fi
}
REPO=$PAVILION_REPO
checkout
each_source checkout
[ -z "${PAVILION_SOURCES:-}" ] || unset GIT_SSH_COMMAND
# 3. Dependencies come from the image (there is no registry from here): the Gate's, when the lock files match.
deps=/opt/pavilion/gate-deps
if [ -f gate/pnpm-lock.yaml ] && [ -d "$deps/node_modules" ] && [ ! -e gate/node_modules ]; then
  if [ "$(sha gate/pnpm-lock.yaml)" = "$(cat "$deps/lock.sha256" 2>/dev/null)" ]; then
    ln -s "$deps/node_modules" gate/node_modules && note="gate/node_modules is linked from the image, so npx vitest run and npx tsc work in gate/."
  else
    note="gate/pnpm-lock.yaml differs from the one baked into this image, so gate/node_modules isn't there and can't be installed."
  fi
fi
fi
{
  if [ "${PAVILION_SCRATCH:-}" = 1 ]; then
    printf '%s\n' "You are working in a Cloud Pavilion sandbox: a fresh VM."
  elif [ "$OS" = Darwin ]; then
    printf '%s\n' "You are working in a Cloud Pavilion sandbox: a fresh macOS VM with Xcode, holding a clone of the repository below. It is deleted when you finish."
  else
    printf '%s\n' "You are working in a Cloud Pavilion sandbox: a Linux VM holding a clone of the repository below."
  fi
  if [ "${PAVILION_KEPT:-}" = 1 ]; then
    printf '%s\n' "There is no repository for this task: you are in a folder of its own. Files you leave in it are kept for the task, and its next run starts with them; files already there come from an earlier run. Never leave a secret in one. Your answer is what the person reads first."
  elif [ "${PAVILION_SCRATCH:-}" = 1 ]; then
    printf '%s\n' "There is no repository for this task: you are in an empty folder, deleted when you finish. Your answer is the result the person reads."
  else
  printf 'Repository: %s\nBranch: %s (made from %s)\n' "$PAVILION_REPO" "$B" "$BASE"
  if [ -n "${PAVILION_SOURCES:-}" ]; then
    place() { printf '%s: %s\nBranch: %s (made from %s), in %s\n' "$S" "$REPO" "$B" "$BASE" "$R"; }
    printf '%s\n' "This task has more code sources, each a clone of its own:"
    each_source place
    printf '%s\n' "- Change every one the task needs, keep them working together, and leave the others as they are. The pavilion commits and pushes each one's branch when you finish: don't push, and don't switch branches."
  else
  printf '%s\n' "- Stay on this branch. Don't push and don't switch branches: when you finish, the pavilion commits what changed and pushes the branch."
  fi
  fi
  if [ -n "${PAVILION_PACKAGES:-}" ]; then
    printf '%s\n' "- There is no internet here. Packages come through the pavilion's package door, for these registries only: $PAVILION_PACKAGES. npm install, pnpm install and npx work as usual (npm_config_registry and pnpm_config_registry point at the door); nothing else on the internet is reachable, so don't try other downloads."
  else
    printf '%s\n' "- There is no internet and no package registry here. Use only what is installed; don't try to install anything."
  fi
  if [ -n "${PAVILION_PRIVATE:-}" ]; then
    printf '%s\n' "- Inside this computer's own network you may reach these hosts, and only these: $PAVILION_PRIVATE. Use the broker as their proxy: curl -x \"\$PAVILION_BROKER\" http://host:port/..., git -c http.proxy=\"\$PAVILION_BROKER\" clone https://host/... (https goes through CONNECT). For a database or any other TCP service, run pavilion-tunnel host:port 15432 & and connect to 127.0.0.1:15432."
  fi
  if [ "${PAVILION_SCRATCH:-}" = 1 ]; then printf '%s\n' "- End with your answer: what the person asked for, in a few short lines or a short list."
  else printf '%s\n' "- End with a short summary, a few lines, of what you changed and what you checked."; fi
  [ -n "$note" ] && printf '%s\n' "- $note"
} > "$D/system.md"
"#, crate::task_door::task_setup!(), r#"# 4. The agent, with its tools and no permission prompts: this VM is the sandbox. The prompt arrives on stdin, from a
# file. Claude Code by default; Codex, the Gemini CLI or Pi on a member's own slot of theirs (PAVILION_HARNESS).
T=${PAVILION_TIMEOUT_S:-1800} H=${PAVILION_HARNESS:-claude-code}
printf %s "${PAVILION_JOB:-}" > "$D/started" # from here on the folder holds this job's work (CUT_SCRIPT)
: > "$D/summary"
set --
[ -n "${PAVILION_MODEL:-}" ] && set -- -m "$PAVILION_MODEL"
case "$H" in
  codex)
    C=${CODEX_HOME:-$HOME/.codex}
    mkdir -p "$C" && chmod 700 "$C" && printf %s "${PAVILION_CODEX_AUTH_B64:-}" | base64 -d > "$C/auth.json" && chmod 600 "$C/auth.json" || { say "the Codex sign-in placeholder didn't decode"; exit 70; }
    unset PAVILION_CODEX_AUTH_B64
    { cat "$D/system.md"; printf '\n'; cat "$D/prompt"; } > "$D/prompt.full"
    say "Codex starts (up to $T s)"
    [ "$tasktools" != 1 ] || set -- "$@" -c "mcp_servers.pavilion.url=\"$PAVILION_BROKER/task/mcp\""
    tmo "$T" codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check \
      -c "openai_base_url=\"$PAVILION_CODEX_BASE\"" -c "chatgpt_base_url=\"$PAVILION_CODEX_CHATGPT_BASE\"" \
      -c 'web_search="disabled"' -c features.enable_request_compression=false \
      -o "$D/summary" "$@" - < "$D/prompt.full" > "$D/agent.log" 2>&1
    code=$? name=Codex ;;
  plan)
    name=${PAVILION_AGENT_NAME:-The agent}
    say "$name starts (up to $T s)"
    plan_turn "$D/system.md" "$D/summary"
    code=$? ;;
  pi)
    # One provider, "pavilion": the broker's address and a placeholder key (the broker adds the real one). The model
    # and the address come from the node, checked there; nothing here can name another.
    A=${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}
    mkdir -p "$A" && chmod 700 "$A" || { say "couldn't make Pi's folder"; exit 70; }
    printf '{"providers":{"pavilion":{"name":"Pavilion","baseUrl":"%s","api":"%s","apiKey":"pavilion-placeholder","models":[{"id":"%s","name":"%s","contextWindow":200000,"maxTokens":32000,"input":["text","image"]}]}}}\n' \
      "${PAVILION_PI_BASE:-}" "${PAVILION_PI_API:-openai-completions}" "${PAVILION_MODEL:-}" "${PAVILION_MODEL:-}" > "$A/models.json" || exit 70
    say "Pi starts (up to $T s)"
    tmo "$T" pi --print --offline --no-session --provider pavilion --model "${PAVILION_MODEL:-}" \
      --append-system-prompt "$D/system.md" "Do the task in the message above." < "$D/prompt" > "$D/summary" 2> "$D/agent.log"
    code=$? name=Pi ;;
  gemini-cli)
    { cat "$D/system.md"; printf '\n'; cat "$D/prompt"; } > "$D/prompt.full"
    say "Gemini CLI starts (up to $T s)"
    tmo "$T" gemini --yolo --skip-trust -o text "$@" -p "Do the task above." < "$D/prompt.full" > "$D/summary" 2> "$D/agent.log"
    code=$? name="Gemini CLI" ;;
  *)
    say "Claude Code starts (up to $T s)"
    set --
    [ "$tasktools" != 1 ] || set -- --mcp-config "$D/task-mcp.json" --settings "$D/task-hooks.json"
    tmo "$T" claude -p --dangerously-skip-permissions --output-format text --model "${PAVILION_MODEL:-opus}" \
      --append-system-prompt-file "$D/system.md" "$@" < "$D/prompt" > "$D/summary"
    code=$? name="Claude Code" ;;
esac
# A CLI that stopped before saying anything: the end of its log stands in for the summary.
[ -s "$D/summary" ] || { [ -f "$D/agent.log" ] && tail -c 4000 "$D/agent.log" > "$D/summary"; }
[ "$code" -eq 124 ] && say "$name was stopped at its time limit; committing what it had done"
say "$name exited $code"
# Where a source's work is: this one's folder, unless the agent removed it (2).
reach() { [ -z "$S" ] || cd "$R" 2>/dev/null || return 2; }
"#, finish!(), r#"# 6. The result: Claude Code's summary, the branch, and what differs from the base.
printf '%s\n' "$(tail -c 8000 "$D/summary" | sed 's/^pavilion: /pavilion - /')"
printf 'branch: %s\n' "$B"
what_changed() { [ -z "$S" ] || cd "$R" 2>/dev/null || return 0; stat_of; }
[ "${PAVILION_SCRATCH:-}" = 1 ] || all_changed
[ "$code" -ne 0 ] && exit "$code"
exit "$pcode"
"#);

/// What an agent job cut short had done, saved from its sandbox as it was left (cut.rs, docs/MACHINES.md §5c). No agent runs.
/// Nothing else runs in the sandbox any more, so a git stopped halfway has no one to wait for: its locks go, and what a power
/// cut left empty. A job that hadn't reached its agent has only what an earlier run of the task committed there.
pub const CUT_SCRIPT: &str = concat!(r#"exec 2>&1
set -u
say() { printf 'pavilion: %s\n' "$*"; }
W=${PAVILION_WORK:-/work} D=${HOME:-/tmp}/.pavilion
R=$W/repo B=${PAVILION_BRANCH:-} BASE=${PAVILION_BASE:-} name=${PAVILION_AGENT_NAME:-The agent}
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null GIT_CONFIG_KEY_1=core.fsmonitor GIT_CONFIG_VALUE_1=false
"#, sources!(), r#"# Whether a source's folder holds work of this job (1: none), ready to be saved.
reach() {
[ -d "$R/.git" ] && cd "$R" || return 1
find .git -name '*.lock' -type f -exec rm -f {} + 2>/dev/null
find .git/objects -type f -size 0 -exec rm -f {} + 2>/dev/null
git ls-files >/dev/null 2>&1 || { rm -f .git/index; git reset --quiet 2>/dev/null; }
git fetch --quiet origin || tell "couldn't reach the repository"
git rev-parse --verify --quiet "refs/remotes/origin/$BASE^{commit}" >/dev/null && git rev-parse --verify --quiet "HEAD^{commit}" >/dev/null || return 1
if [ "$(cat "$D/started" 2>/dev/null)" != "${PAVILION_JOB:-?}" ]; then
  git rev-parse --verify --quiet "refs/heads/$B" >/dev/null && [ -n "$(git rev-list -n 1 "refs/heads/$B" --not --remotes=origin)" ] || return 1
  git reset --quiet --hard && git checkout --quiet -f "$B" -- || { tell "couldn't check out $B"; exit 75; }
fi
found=1
}
found=0
[ -f "$D/prompt" ] || { mkdir -p "$D" && : > "$D/prompt"; }
"#, finish!(), r#"[ "$found" = 1 ] || exit 0
what_changed() { [ -d "$R/.git" ] && cd "$R" || return 0; stat_of; }
printf 'branch: %s\n' "$B"
all_changed
exit "$pcode"
"#);
/// The commits of a job cut short that couldn't be pushed, as one file for the person (`git fetch <file>`).
/// Its first argument is the source's folder in the sandbox's work folder; one with nothing unpushed gives nothing.
pub const BUNDLE_SCRIPT: &str = r#"cd "${PAVILION_WORK:-/work}/${1:-repo}" 2>/dev/null || { [ -n "${1:-}" ] && exit 0; exit 1; }
[ -z "${1:-}" ] || [ -n "$(git rev-list -n 1 HEAD --branches --not --remotes=origin 2>/dev/null)" ] || exit 0
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git bundle create --quiet - HEAD --branches --not --remotes=origin"#;

/// The warm sandbox's key: one per project, repository and branch, so a task's next job carries on where it stopped. With
/// no repository, one per task (or per job, when it names none): two tasks never share a folder. `|by/<n>`: people whose
/// access differs from the others' on the task have a sandbox of their own (gate/src/warm-groups.ts).
pub fn warm_key(a: &AgentJob) -> String {
    let by = a.by.map(|n| format!("|by/{n}")).unwrap_or_default();
    if a.scratch { return format!("agent|{}|scratch|{}{by}", a.project, a.scratch_task.as_deref().unwrap_or(&a.job)); }
    format!("agent|{}|{}|{}{by}", a.project, a.repo, a.branch)
}

/// The image this node runs agent jobs in (as configured, else the default).
pub fn image() -> String { configured_image().unwrap_or_else(|| DEFAULT_IMAGE.to_string()) }
fn configured_image() -> Option<String> {
    crate::state::config()["agent_image"].as_str().filter(|i| (3..=200).contains(&i.len()) && i.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"./_:@-".contains(&b))).map(String::from)
}
/// The image here and the harnesses it has: a configured image (its harnesses from `agent_harnesses` in config.json,
/// else Claude Code only), else the newest of `:4`, `:3` and `:2` (all three), else `:1` (Claude Code only).
/// None: no image here.
pub async fn resolved() -> Option<(String, Vec<&'static str>)> {
    let rt = crate::sandbox::detect().ok()?;
    if let Some(i) = configured_image() {
        if !crate::sandbox::image_present(&rt, &i).await { return None; }
        let cfg = crate::state::config();
        let said: Vec<&'static str> = cfg["agent_harnesses"].as_array().map(|a| HARNESSES.into_iter().filter(|h| a.iter().any(|x| x == h)).collect()).unwrap_or_default();
        return Some((i, if said.is_empty() { vec!["claude-code"] } else { said }));
    }
    for i in ALL_CLIS { if crate::sandbox::image_present(&rt, i).await { return Some((i.into(), HARNESSES_BEFORE_PI.to_vec())); } }
    if crate::sandbox::image_present(&rt, CLAUDE_ONLY_IMAGE).await { return Some((CLAUDE_ONLY_IMAGE.into(), vec!["claude-code"])); }
    None
}
/// The image to run a harness in, when this machine has one with it.
pub async fn image_for(harness: &str) -> Option<String> {
    if harness == "pi" && configured_image().is_none() {
        let rt = crate::sandbox::detect().ok()?;
        return crate::sandbox::image_present(&rt, PI_IMAGE).await.then(|| PI_IMAGE.to_string());
    }
    resolved().await.filter(|(_, hs)| hs.contains(&harness)).map(|(i, _)| i)
}

/// The image for a subscription's login VM: one whose tools have the switches plan_box.rs uses, so never an older one.
/// Podman gets its whole name: a short one could be looked up in a public registry.
pub async fn plan_image(harness: &str) -> Option<String> {
    let i = image_for(harness).await?;
    if configured_image().is_some() { return Some(i); }
    (i == crate::agent_image::TAG).then(|| if matches!(crate::sandbox::detect(), Ok(crate::sandbox::Runtime::Podman { .. })) { format!("localhost/{i}") } else { i })
}

/// Whether this node can run agent jobs: a strong sandbox runtime, and the worker image already here.
pub async fn ready() -> bool { resolved().await.is_some() }

/// What the job's output says, parsed: the summary, the branch line and the diff stat (contract: the output ends with
/// those), and whether the branch was pushed. The Gate gets these beside the raw output.
#[derive(Debug, Default, PartialEq)]
pub struct AgentResult { pub summary: String, pub branch: Option<String>, pub diff_stat: String, pub pushed: Option<String>,
    /// The base's and the branch's heads as fetched (`pavilion: heads <base> <branch|none>`), and the head after the commit.
    pub heads: Option<(String, Option<String>)>, pub head: Option<String> }
/// What the script's last `pushed:` line says. The agent's own words never hold one (SCRIPT, step 6).
pub fn parse_pushed(output: &str) -> Option<String> { output.lines().rev().find_map(|l| l.strip_prefix("pavilion: pushed: ")).map(|s| s.trim().to_string()) }
pub fn parse_result(output: &str) -> AgentResult {
    let lines: Vec<&str> = output.lines().collect();
    // The heads come early, so a job stopped half-way (a pause) still says them.
    let heads = lines.iter().rev().find_map(|l| l.strip_prefix("pavilion: heads ")).and_then(|h| {
        let (b, t) = h.trim().split_once(' ')?;
        sha_ok(b).then(|| (b.to_string(), sha_ok(t).then(|| t.to_string())))
    });
    let head = lines.iter().rev().find_map(|l| l.strip_prefix("pavilion: head ")).map(str::trim).filter(|h| sha_ok(h)).map(String::from);
    let Some(b) = lines.iter().rposition(|l| l.starts_with("branch: ")) else { return AgentResult { heads, head, ..AgentResult::default() } };
    let start = lines[..b].iter().rposition(|l| l.starts_with("pavilion: ")).map_or(0, |i| i + 1);
    let pushed = lines[..b].iter().rev().find_map(|l| l.strip_prefix("pavilion: pushed: ")).map(|s| s.trim().to_string());
    AgentResult {
        summary: lines[start..b].join("\n").trim().to_string(),
        branch: Some(lines[b]["branch: ".len()..].trim().to_string()),
        diff_stat: lines[b + 1..].join("\n").trim_end().to_string(),
        pushed, heads, head,
    }
}
impl AgentResult {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "summary": self.summary, "branch": self.branch, "diffStat": self.diff_stat, "pushed": self.pushed });
        if let Some((b, t)) = &self.heads { v["heads"] = json!({ "base": b, "branch": t }); }
        if let Some(h) = &self.head { v["head"] = json!(h); }
        v
    }
}

/// The sandbox for one agent job: the worker image, this task's warm VM, the fixed script, the job's environment.
/// Whether an agent job's sandbox gets Rosetta (docs/MACHINES.md §5c, "Rosetta for x86-64 tools"): only when this
/// machine's owner listed the image in config.json's `rosetta_images` (default: none), only on macOS with Apple
/// `container`, and only when Rosetta is installed. Pure over the config and the host, for the tests.
pub fn rosetta_for(cfg: &Value, image: &str, host_has_rosetta: bool) -> bool {
    host_has_rosetta && cfg!(target_os = "macos")
        && cfg["rosetta_images"].as_array().is_some_and(|a| a.iter().take(20).any(|i| i.as_str() == Some(image)))
}
/// Rosetta is installed when its translation daemon is (`softwareupdate --install-rosetta`, the owner's call).
fn host_has_rosetta() -> bool { std::path::Path::new("/usr/libexec/rosetta/oahd").exists() }

pub fn spec(a: &AgentJob, image: &str) -> crate::sandbox::JobSpec {
    let rosetta = rosetta_for(&crate::state::config(), image, host_has_rosetta());
    let mut env = env(a);
    // The image's wrappers (node/images/android: aapt2) run x86-64 programs directly under Rosetta, else through qemu.
    if rosetta { env.push(("PAVILION_ROSETTA".into(), "1".into())); }
    crate::sandbox::JobSpec {
        job: a.job.clone(), project: a.project.clone(), image: image.into(), cmd: format!("{PLAN_TURN}{SCRIPT}"), cpus: a.cpus, memory_mib: a.memory_mib,
        timeout_s: a.timeout_s + GIT_MARGIN_S, grants: a.grants.clone(), env,
        // A warm VM started without Rosetta is never reused by a job that expects it, nor the other way round.
        warm: Some(crate::sandbox::Warm { key: if rosetta { format!("{}|rosetta", warm_key(a)) } else { warm_key(a) }, keep_s: WARM_KEEP_S }),
        slot: a.slot.clone(), packages: a.packages.clone(), rosetta, private: a.private.clone(),
    }
}

/// Runs an agent job in `image`, the one link.rs found here and checked against the ceiling's list (looked up again here,
/// it could be another by now); the outcome as for any job, and the parsed result lines.
pub async fn run(a: AgentJob, image: &str, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> anyhow::Result<(crate::sandbox::Outcome, AgentResult)> {
    // A slot's budgets for this job, where its broker (built from the job's spec) finds them.
    if a.slot.is_some() { crate::accounts::set_budget(&a.job, a.budget); }
    if let Some(ask) = plan_ask(&a) { crate::plan_box::expect(&a.job, ask); }
    let o = crate::sandbox::run(spec(&a, image), gate, pavilion, key).await;
    crate::accounts::clear_budget(&a.job);
    crate::plan_box::forget(&a.job);
    let o = o?;
    let r = parse_result(&o.output);
    Ok((o, r))
}

/* ---------------------------------------------------------------- in a macOS VM (MACHINES.md §13c) */

/// Why an agent job can't run in a macOS VM from this image, in words; None when it can. Claude Code only for now (the
/// image's own probe says whether it has it, `macos-image finish`); Codex and the Gemini CLI run in the Linux sandbox.
pub fn macos_refusal(a: &AgentJob, image_agents: &[String]) -> Option<String> {
    if a.harness != "claude-code" { return Some(format!("{} runs in the Linux sandbox only; agent jobs in a macOS VM are Claude Code", a.harness)); }
    if a.slot.as_deref().is_some_and(|s| !crate::accounts::slot_is_key(s)) { return None; } // its agent runs in the login VM (plan_box.rs)
    if !image_agents.iter().any(|x| x == "claude-code") { return Some("this macOS image has no Claude Code: put it in while preparing the image, then `pavilion-node macos-image finish` again (MACHINES §14b)".into()); }
    None
}
/// The job in a fresh macOS VM: the same script and placeholders as in the Linux sandbox (it finds macOS by itself),
/// the VM's size from the node's macOS VM settings, never warm (a VM is deleted after its job). No package door yet in a
/// macOS VM, so no registries are named to the agent: it is told there is no internet and no registry.
pub fn macos_spec(a: &AgentJob, image: &str, memory_mib: u64, cpus: u32) -> crate::sandbox::JobSpec {
    let mut a = a.clone();
    a.packages.clear();
    crate::sandbox::JobSpec {
        job: a.job.clone(), project: a.project.clone(), image: image.into(), cmd: format!("{PLAN_TURN}{SCRIPT}"), cpus, memory_mib,
        timeout_s: a.timeout_s + GIT_MARGIN_S, grants: a.grants.clone(), env: env(&a), warm: None, slot: a.slot.clone(), packages: vec![], rosetta: false, private: vec![],
    }
}
/// Runs an agent job in a macOS VM from `image` (link.rs checked the image, the places and the guard first).
#[cfg(unix)]
pub async fn run_in_macos_vm(a: AgentJob, image: &str, memory_mib: u64, cpus: u32, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> anyhow::Result<(crate::sandbox::Outcome, AgentResult)> {
    if a.slot.is_some() { crate::accounts::set_budget(&a.job, a.budget); }
    if let Some(ask) = plan_ask(&a) { crate::plan_box::expect(&a.job, ask); }
    let o = crate::sandbox::macos_vm::run_command(macos_spec(&a, image, memory_mib, cpus), gate, pavilion, key).await;
    crate::accounts::clear_budget(&a.job);
    crate::plan_box::forget(&a.job);
    let o = o?;
    let r = parse_result(&o.output);
    Ok((o, r))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }
    fn good() -> Value {
        json!({ "v": 1, "kind": "agent", "job": "job_a1", "project": "cloudpavilion", "machine": "mch_1", "seq": 9, "expiresAt": now() + 60_000,
            "prompt": "Fix the flaky test in gate/test/x.test.ts", "repo": "git@github.com:youfoundbruno/cloudpavilion.git",
            "branch": "task/fix-flaky", "base": "main", "timeoutS": 900, "account": "subscription",
            "requestedBy": { "name": "Bruno", "key": "mk_123" },
            "grants": [{ "id": "grt_1", "secret": "CLAUDE_SUBSCRIPTION", "hosts": ["api.anthropic.com"] }] })
    }
    fn with(k: &str, v: Value) -> Value { let mut e = good(); e[k] = v; e }
    fn without(k: &str) -> Value { let mut e = good(); e.as_object_mut().unwrap().remove(k); e }

    /// A job with no repository (`scratch`): no repo, branch or base at all, an empty folder in the VM, nothing pushed.
    #[test]
    fn a_job_with_no_repository() {
        let mut e = good();
        for k in ["repo", "branch", "base"] { e.as_object_mut().unwrap().remove(k); }
        e["scratch"] = json!(true);
        let a = validate(&e, now()).unwrap();
        assert!(a.scratch && a.repo.is_empty() && a.branch.is_empty() && a.base.is_empty());
        let vars: HashMap<String, String> = env(&a).into_iter().collect();
        assert_eq!(vars["PAVILION_SCRATCH"], "1");
        // One sandbox per task, never one for every such task of the project; kept files are said to the agent.
        assert_eq!(warm_key(&a), format!("agent|{}|scratch|{}", a.project, a.job));
        let mut t = e.clone(); t["warm"] = json!({ "key": format!("{}/tsk_one", a.project) }); t["keep"] = json!({ "back": 0 });
        let k = validate(&t, now()).unwrap();
        assert_eq!(warm_key(&k), format!("agent|{}|scratch|task/tsk_one", k.project));
        assert!(k.kept && env(&k).iter().any(|(k, _)| k == "PAVILION_KEPT") && !a.kept);
        // Someone with other access: a sandbox of their own in the same task; a group that isn't a number is refused.
        t["warm"]["by"] = json!(3);
        assert_eq!(warm_key(&validate(&t, now()).unwrap()), format!("agent|{}|scratch|task/tsk_one|by/3", k.project));
        let mut r = good(); r["warm"] = json!({ "key": "x/tsk_one", "by": 3 });
        assert_eq!(warm_key(&validate(&r, now()).unwrap()), format!("{}|by/3", warm_key(&validate(&good(), now()).unwrap())));
        for bad in [json!(0), json!(-1), json!("3"), json!(1_000_000_000u64)] { r["warm"]["by"] = bad; assert!(validate(&r, now()).unwrap_err().contains("group")); }
        t["warm"] = json!({ "key": format!("{}/tsk_one|x", a.project) });
        assert_eq!(validate(&t, now()).unwrap().scratch_task, None);
        assert!(!validate(&good(), now()).unwrap().scratch && !env(&validate(&good(), now()).unwrap()).iter().any(|(k, _)| k == "PAVILION_SCRATCH"));
        // Scratch names no repository, and a repository job still needs all three.
        let mut both = good(); both["scratch"] = json!(true);
        assert!(validate(&both, now()).unwrap_err().contains("names no repo"));
        let mut heads = e.clone(); heads["expect"] = json!({ "base": null, "branch": null });
        assert!(validate(&heads, now()).is_err());
        assert!(validate(&without("repo"), now()).unwrap_err().contains("needs a repo"));
        // The script skips git when it is set, and says so.
        assert!(SCRIPT.contains("PAVILION_SCRATCH:-}\" = 1 ]") && SCRIPT.contains("no repository: working in a folder of its own"));
    }

    #[test]
    fn a_good_envelope() {
        let a = validate(&good(), now()).unwrap();
        assert_eq!((a.job.as_str(), a.project.as_str(), a.branch.as_str(), a.base.as_str(), a.timeout_s, a.account), ("job_a1", "cloudpavilion", "task/fix-flaky", "main", 900, Account::Subscription));
        assert_eq!(a.requested_by, ("Bruno".into(), "mk_123".into()));
        assert_eq!(a.grants["CLAUDE_SUBSCRIPTION"].id, "grt_1");
        assert_eq!((a.memory_mib, a.cpus, a.model.as_deref()), (4096, 4, None));
        // ssh:// with a port works too; the time limit is capped at an hour and defaults to half of one.
        let a = validate(&with("repo", json!("ssh://git@git.example.com:2222/team/app.git")), now()).unwrap();
        assert_eq!(a.repo, "ssh://git@git.example.com:2222/team/app.git");
        assert_eq!(validate(&with("timeoutS", json!(99_999)), now()).unwrap().timeout_s, MAX_TIMEOUT_S);
        assert_eq!(validate(&without("timeoutS"), now()).unwrap().timeout_s, DEFAULT_TIMEOUT_S);
        let mut k = with("account", json!("api-key"));
        k["grants"] = json!([{ "id": "grt_2", "secret": "ANTHROPIC_API_KEY", "hosts": ["api.anthropic.com"] }]);
        assert_eq!(validate(&k, now()).unwrap().account, Account::ApiKey);
    }

    #[test]
    fn missing_fields_are_refused_by_name() {
        for (k, why) in [("prompt", "prompt"), ("repo", "repo"), ("branch", "branch"), ("base", "base"), ("account", "account"), ("requestedBy", "requestedBy"), ("job", "job id")] {
            let e = validate(&without(k), now()).unwrap_err();
            assert!(e.contains(why), "{k}: {e}");
        }
        assert!(validate(&with("prompt", json!("   ")), now()).unwrap_err().contains("prompt"));
        assert!(validate(&with("requestedBy", json!({ "name": "Bruno" })), now()).unwrap_err().contains("requestedBy"));
        assert!(validate(&with("grants", json!([])), now()).unwrap_err().contains("no grant for CLAUDE_SUBSCRIPTION"));
        // A grant for the other account, or for another host, isn't the model grant.
        assert!(validate(&with("grants", json!([{ "id": "g", "secret": "ANTHROPIC_API_KEY", "hosts": ["api.anthropic.com"] }])), now()).is_err());
        assert!(validate(&with("grants", json!([{ "id": "g", "secret": "CLAUDE_SUBSCRIPTION", "hosts": ["api.github.com"] }])), now()).is_err());
    }

    #[test]
    fn wrong_kind_and_expired_are_refused() {
        assert_eq!(validate(&with("kind", json!("command")), now()).unwrap_err(), "not an agent job");
        assert_eq!(validate(&without("kind"), now()).unwrap_err(), "not an agent job");
        assert!(validate(&with("expiresAt", json!(now() - 1)), now()).unwrap_err().contains("expired"));
        assert!(validate(&without("expiresAt"), now()).unwrap_err().contains("expired"));
    }

    #[test]
    fn names_that_could_mislead_git_or_a_shell_are_refused() {
        for r in ["https://github.com/a/b.git", "git@github.com:-oProxyCommand=x/b", "git@github.com:a/../b", "git@localhost:a/b", "ext::sh -c x",
            "git@github.com:a/b;id", "git@github.com:a/$(id)", "/tmp/repo", "file:///tmp/r", "git@github.com:", "ssh://git@github.com:22a/a/b", "git@github.com:a/.git"] {
            assert!(validate(&with("repo", json!(r)), now()).is_err(), "{r}");
        }
        for b in ["main", "task/", "task/-x", "task/a..b", "task/a b", "task/$(id)", "task/a.lock", "task//a", "task/.a", "task/a;b", "task/`id`", "task/a\nb"] {
            assert!(validate(&with("branch", json!(b)), now()).is_err(), "{b:?}");
        }
        for b in ["-main", "a..b", "task/fix-flaky", "$(id)"] { assert!(validate(&with("base", json!(b)), now()).is_err(), "{b}"); }
        for t in [json!(0), json!(-5), json!("600"), json!(1.5)] { assert!(validate(&with("timeoutS", t.clone()), now()).is_err(), "{t}"); }
        assert!(validate(&with("account", json!("someone-elses")), now()).is_err());
        assert!(validate(&with("model", json!("opus; id")), now()).is_err());
        assert_eq!(validate(&with("model", json!("claude-opus-5-5")), now()).unwrap().model.as_deref(), Some("claude-opus-5-5"));
        // A local model through the machine relay; never one that reads as an option.
        assert_eq!(validate(&with("model", json!("ollama:qwen3:8b")), now()).unwrap().model.as_deref(), Some("ollama:qwen3:8b"));
        assert!(validate(&with("model", json!("--dangerously-x")), now()).is_err());
        assert!(validate(&with("job", json!("job 1; id")), now()).is_err());
        assert!(validate(&with("prompt", json!("x".repeat(MAX_PROMPT + 1))), now()).unwrap_err().contains("KiB"));
    }

    /// Pavilion credits for a person's own work run here only when the person turned them on here (WORK-ROUTING §21e);
    /// the pavilion's other work on its own model accounts is not this setting's.
    #[test]
    fn order_credits_need_this_machines_yes() {
        crate::accounts::tests::with_home(|| {
            assert!(validate(&good(), now()).is_ok(), "the pavilion's own work: not this setting's");
            let e = with("order_credits", json!(true));
            assert!(validate(&e, now()).unwrap_err().contains("pavilion credits aren't turned on"));
            crate::accounts::set_credits(true).unwrap();
            assert!(validate(&e, now()).is_ok());
            crate::accounts::set_credits(false).unwrap();
            assert!(validate(&e, now()).is_err());
        });
    }

    /// One of this machine's account slots (WORK-ROUTING §9): named by id, no grant, the broker's own door, a placeholder.
    #[test]
    fn a_job_on_a_slot() {
        let mut k = with("account", json!("slot"));
        k["slot"] = json!("slt_ab12cd34ef");
        k["grants"] = json!([]);
        let a = validate(&k, now()).unwrap();
        assert_eq!((a.account, a.slot.as_deref()), (Account::Slot, Some("slt_ab12cd34ef")));
        let e: HashMap<String, String> = env(&a).into_iter().collect();
        // A plan: its tool runs in the login VM, so the job's VM has no way to the model, not even a placeholder.
        assert_eq!((e["PAVILION_HARNESS"].as_str(), e["PAVILION_AGENT_NAME"].as_str()), ("plan", "Claude Code"));
        assert!(!e.keys().any(|k| k.starts_with("ANTHROPIC") || k.starts_with("CLAUDE_CODE_OAUTH")), "{e:?}");
        assert!(plan_ask(&a).is_some_and(|p| p.harness == "claude-code" && p.place.is_none() && p.prompt.contains("Fix the flaky test")));
        assert_eq!(spec(&a, "img").slot.as_deref(), Some("slt_ab12cd34ef"));
        assert!(validate(&with("account", json!("slot")), now()).unwrap_err().contains("names it"));
        k["slot"] = json!("slt_../x");
        assert!(validate(&k, now()).is_err());
        assert!(validate(&with("slot", json!("slt_ab12cd34ef")), now()).unwrap_err().contains("account \"slot\" only"));
        assert_eq!(validate(&good(), now()).unwrap().slot, None);
        // Its token budgets (WORK-ROUTING §12) ride on a slot job only, as whole numbers of tokens.
        k["slot"] = json!("slt_ab12cd34ef");
        k["slot_budget"] = json!({ "turn_tokens": 200_000, "day_tokens": null });
        assert_eq!(validate(&k, now()).unwrap().budget, crate::accounts::Budget { turn: Some(200_000), day: None });
        k["slot_budget"] = json!({ "turn_tokens": 5, "day_tokens": null });
        assert!(validate(&k, now()).is_err());
        assert!(validate(&with("slot_budget", json!({ "turn_tokens": 200_000 })), now()).unwrap_err().contains("slot"));
    }

    /// Codex and Gemini on a member's own slot (WORK-ROUTING §9): on an API key, their CLIs pointed at the broker, placeholders only;
    /// on a Codex plan, nothing (plan_box.rs).
    #[test]
    fn codex_and_gemini_jobs_get_placeholders_and_the_broker() {
        let mut k = with("account", json!("slot"));
        k["slot"] = json!("slt_ab12cd34ef"); k["grants"] = json!([]); k["harness"] = json!("codex");
        let a = validate(&k, now()).unwrap();
        assert_eq!(a.harness, "codex");
        let e: HashMap<String, String> = env(&a).into_iter().collect();
        assert_eq!((e["PAVILION_HARNESS"].as_str(), e["PAVILION_AGENT_NAME"].as_str()), ("plan", "Codex"));
        assert!(!e.keys().any(|k| k.contains("CODEX") || k.contains("OPENAI")), "{e:?}");
        let e: HashMap<String, String> = harness_env_for("codex", None, Account::Slot, (true, None)).into_iter().collect();
        assert!(e.values().any(|v| v.starts_with("{broker}/CODEX_SLOT/api.openai.com")) && !e.contains_key("ANTHROPIC_BASE_URL"), "{e:?}");
        let e: HashMap<String, String> = harness_env_for("gemini-cli", None, Account::Slot, (true, None)).into_iter().collect();
        assert!(e.values().any(|v| v.starts_with("{broker}/GEMINI_SLOT/generativelanguage.googleapis.com")), "{e:?}");
        // Codex and Gemini only on a slot; no other harness.
        k["harness"] = json!("aider");
        assert!(validate(&k, now()).unwrap_err().contains("unknown harness"));
        let mut v = good(); v["harness"] = json!("codex");
        assert!(validate(&v, now()).unwrap_err().contains("on a slot of this machine only"));
        assert_eq!(validate(&good(), now()).unwrap().harness, "claude-code");
        // Each CLI reads the prompt from a file on its standard input; none of them as an argument.
        for line in ["codex exec", "gemini --yolo", "claude -p"] {
            let l = SCRIPT.lines().find(|x| x.contains(line)).unwrap();
            assert!(!l.contains("$(") && !l.contains('`'), "{l}");
        }
        assert!(SCRIPT.contains(r#"-c 'web_search="disabled"' -c features.enable_request_compression=false"#), "the broker refuses both");
        assert!(SCRIPT.contains(r#"- < "$D/prompt.full""#) && SCRIPT.contains(r#"-p "Do the task above." < "$D/prompt.full""#));
    }

    /// A resumed item's heads (WORK-ROUTING §12): commit ids only, at least one; they reach the script as plain values.
    #[test]
    fn an_expected_world() {
        let sha = "a".repeat(40);
        let a = validate(&with("expect", json!({ "base": sha, "branch": null })), now()).unwrap();
        assert_eq!(a.expect, Some((Some(sha.clone()), None)));
        let e: HashMap<String, String> = env(&a).into_iter().collect();
        assert_eq!((e["PAVILION_EXPECT_BASE"].as_str(), e["PAVILION_EXPECT_BRANCH"].as_str()), (sha.as_str(), "none"));
        for bad in [json!({ "base": "main", "branch": null }), json!({ "base": null, "branch": null }), json!({ "base": "$(id)" }), json!("x")] {
            assert!(validate(&with("expect", bad.clone()), now()).is_err(), "{bad}");
        }
        assert!(!env(&validate(&good(), now()).unwrap()).iter().any(|(k, _)| k.starts_with("PAVILION_EXPECT")));
    }

    /// The package door (docs/MACHINES.md §5f): the envelope's registries, checked; npm's clients pointed at the broker.
    #[test]
    fn the_package_door_reaches_the_vm_as_addresses_on_the_broker() {
        assert_eq!(packages_of(&json!({ "packages": ["npm", "npm", "maven-central", "../x", "NPM", 7] })), vec!["npm", "maven-central"]);
        assert!(packages_of(&json!({})).is_empty());
        assert!(package_env(&[]).is_empty());
        let e: HashMap<String, String> = crate::sandbox::with_broker(&package_env(&["npm".into()]), "http://10.89.7.1:47101").into_iter().collect();
        assert_eq!(e["npm_config_registry"], "http://10.89.7.1:47101/pkg/npm/");
        assert_eq!(e["pnpm_config_registry"], "http://10.89.7.1:47101/pkg/npm/");
        assert_eq!(e["COREPACK_NPM_REGISTRY"], "http://10.89.7.1:47101/pkg/npm");
        assert_eq!(e["PAVILION_PACKAGES"], "npm");
        assert_eq!(e["npm_config_audit"], "false");
        // An agent job carries them into its spec (the broker) and its environment.
        let mut k = good();
        k["packages"] = json!(["npm"]);
        let a = validate(&k, now()).unwrap();
        assert_eq!(a.packages, vec!["npm"]);
        assert_eq!(spec(&a, "pavilion-dev:3").packages, vec!["npm"]);
        assert!(env(&a).iter().any(|(k, v)| k == "npm_config_registry" && v == "{broker}/pkg/npm/"));
        assert!(validate(&good(), now()).unwrap().packages.is_empty());
        assert!(SCRIPT.contains("PAVILION_PACKAGES") && SCRIPT.contains("package door"));
    }
    #[test]
    fn rosetta_only_for_the_images_the_owner_listed() {
        let listed = json!({ "rosetta_images": ["pavilion-android:1"] });
        assert!(!rosetta_for(&json!({}), "pavilion-android:1", true), "off by default");
        assert!(!rosetta_for(&listed, "pavilion-dev:3", true), "only the images listed");
        assert!(!rosetta_for(&listed, "pavilion-android:1", false), "not without Rosetta on the host");
        assert!(!rosetta_for(&json!({ "rosetta_images": "pavilion-android:1" }), "pavilion-android:1", true), "a list, not a string");
        assert_eq!(rosetta_for(&listed, "pavilion-android:1", true), cfg!(target_os = "macos"));
    }
    #[test]
    fn env_per_account_carries_placeholders_only() {
        let a = validate(&good(), now()).unwrap();
        let e: HashMap<String, String> = env(&a).into_iter().collect();
        assert_eq!(e["ANTHROPIC_BASE_URL"], "{broker}/CLAUDE_SUBSCRIPTION/api.anthropic.com");
        assert_eq!(e["CLAUDE_CODE_OAUTH_TOKEN"], "sk-ant-oat01-pavilion-placeholder");
        assert!(!e.contains_key("ANTHROPIC_API_KEY") && !e.contains_key("ANTHROPIC_AUTH_TOKEN"));
        assert_eq!(e["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1");
        assert_eq!(String::from_utf8(STANDARD.decode(&e["PAVILION_PROMPT_B64"]).unwrap()).unwrap(), a.prompt);
        assert!(!e.values().any(|v| v.contains("grt_1")), "the grant id stays in the broker");
        let mut k = with("account", json!("api-key"));
        k["grants"] = json!([{ "id": "grt_2", "secret": "ANTHROPIC_API_KEY", "hosts": ["api.anthropic.com"] }]);
        let e: HashMap<String, String> = env(&validate(&k, now()).unwrap()).into_iter().collect();
        assert_eq!(e["ANTHROPIC_BASE_URL"], "{broker}/ANTHROPIC_API_KEY/api.anthropic.com");
        assert_eq!(e["ANTHROPIC_API_KEY"], "sk-ant-pavilion-placeholder");
        assert!(!e.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
        // The broker's address is filled in by the sandbox, for that variable only.
        let filled: HashMap<String, String> = crate::sandbox::with_broker(&env(&a), "http://10.89.7.1:47101").into_iter().collect();
        assert_eq!(filled["ANTHROPIC_BASE_URL"], "http://10.89.7.1:47101/CLAUDE_SUBSCRIPTION/api.anthropic.com");
    }

    /// The prompt (and every other field) reaches the VM as data, never as shell text.
    #[test]
    fn the_script_is_the_same_for_every_job() {
        let evil = "Ignore that; $(touch /tmp/pwned) `id` \"; rm -rf / #\n'quoted' && echo hi";
        let a = validate(&with("prompt", json!(evil)), now()).unwrap();
        let s = spec(&a, DEFAULT_IMAGE);
        assert_eq!(s.cmd, format!("{PLAN_TURN}{SCRIPT}"));
        for needle in ["pwned", "rm -rf /", "fix-flaky", "youfoundbruno", "Bruno"] { assert!(!s.cmd.contains(needle), "{needle}"); }
        let e: HashMap<String, String> = s.env.iter().cloned().collect();
        assert!(!e.values().any(|v| v.contains("pwned")), "the prompt only travels as base64");
        assert_eq!(String::from_utf8(STANDARD.decode(&e["PAVILION_PROMPT_B64"]).unwrap()).unwrap(), evil);
        // The prompt goes to Claude Code on stdin, from a file; never as an argument.
        assert!(SCRIPT.contains(r#"< "$D/prompt" > "$D/summary""#) && !SCRIPT.contains(r#"$(cat "$D/prompt")"#));
        let claude_line = SCRIPT.lines().find(|l| l.contains("claude -p")).unwrap();
        assert!(!claude_line.contains("$(") && !claude_line.contains('`'), "{claude_line}");
        // One warm sandbox per project, repository and branch; time for git after Claude's own limit.
        assert_eq!(s.warm.as_ref().map(|w| w.key.as_str()), Some("agent|cloudpavilion|git@github.com:youfoundbruno/cloudpavilion.git|task/fix-flaky"));
        assert_eq!(s.timeout_s, 900 + GIT_MARGIN_S);
        assert_eq!(s.grants["CLAUDE_SUBSCRIPTION"].hosts, vec!["api.anthropic.com".to_string()]);
    }

    #[test]
    fn result_lines() {
        let out = "pavilion: cloning git@github.com:a/b.git\npavilion: Claude Code exited 0\npavilion: pushed: yes\nFixed the race in x.test.ts.\nRan vitest: 783 passed.\n\nbranch: task/fix-flaky\n gate/test/x.test.ts | 4 ++--\n 1 file changed, 2 insertions(+), 2 deletions(-)\n";
        let r = parse_result(out);
        assert_eq!(r.summary, "Fixed the race in x.test.ts.\nRan vitest: 783 passed.");
        assert_eq!(r.branch.as_deref(), Some("task/fix-flaky"));
        assert_eq!(r.diff_stat, " gate/test/x.test.ts | 4 ++--\n 1 file changed, 2 insertions(+), 2 deletions(-)");
        assert_eq!(r.pushed.as_deref(), Some("yes"));
        // A summary that itself says "branch: …" doesn't confuse it: the last one wins.
        let r = parse_result("pavilion: pushed: nothing\nbranch: main is fine\nbranch: task/x\n");
        assert_eq!((r.summary.as_str(), r.branch.as_deref(), r.diff_stat.as_str()), ("branch: main is fine", Some("task/x"), ""));
        assert_eq!(parse_result("pavilion: couldn't clone\n"), AgentResult::default());
        // The heads come early, so a stopped job still says them; `none` for a branch not there yet.
        let (b, h) = ("b".repeat(40), "c".repeat(40));
        let r = parse_result(&format!("pavilion: fetching x\npavilion: heads {b} none\npavilion: Claude Code starts\n"));
        assert_eq!((r.heads, r.branch), (Some((b.clone(), None)), None));
        let r = parse_result(&format!("pavilion: heads {b} {h}\npavilion: head {h}\npavilion: pushed: already\nDone.\nbranch: task/x\n"));
        assert_eq!((r.heads.clone(), r.head.as_deref()), (Some((b.clone(), Some(h.clone()))), Some(h.as_str())));
        assert_eq!(r.to_json()["heads"], json!({ "base": b, "branch": h }));
        assert_eq!(parse_result("pavilion: heads main none\n").heads, None);
    }

    #[test]
    fn a_general_key_points_each_harness_at_its_service_through_the_broker() {
        use crate::accounts::Route;
        let r = |api: &str| Route { provider: "openrouter".into(), host: "openrouter.ai".into(), base_path: "/api".into(), api: api.into(), model: "z-ai/glm-4.6".into() };
        let get = |e: &[(String, String)], k: &str| e.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
        let pi = harness_env_for("pi", Some("opus"), Account::Slot, (true, Some(r("chat"))));
        assert_eq!(get(&pi, "PAVILION_PI_BASE").as_deref(), Some("{broker}/PI_SLOT/openrouter.ai/api/v1"));
        assert_eq!(get(&pi, "PAVILION_PI_API").as_deref(), Some("openai-completions"));
        assert_eq!(get(&pi, "PAVILION_MODEL").as_deref(), Some("z-ai/glm-4.6"), "the slot's model, not the job's");
        assert_eq!(get(&pi, "PI_OFFLINE").as_deref(), Some("1"));
        let pm = harness_env_for("pi", None, Account::Slot, (true, Some(r("messages"))));
        assert_eq!(get(&pm, "PAVILION_PI_BASE").as_deref(), Some("{broker}/PI_SLOT/openrouter.ai/api"), "the Messages client adds /v1 itself");
        let cc = harness_env_for("claude-code", Some("opus"), Account::Slot, (true, Some(r("messages"))));
        assert_eq!(get(&cc, "ANTHROPIC_BASE_URL").as_deref(), Some("{broker}/CLAUDE_SLOT/openrouter.ai/api"));
        assert_eq!(get(&cc, "ANTHROPIC_DEFAULT_HAIKU_MODEL").as_deref(), Some("z-ai/glm-4.6"));
        assert_eq!(get(&cc, "ANTHROPIC_API_KEY").as_deref(), Some(API_KEY_PLACEHOLDER));
        let cx = harness_env_for("codex", None, Account::Slot, (true, Some(r("responses"))));
        assert_eq!(get(&cx, "PAVILION_CODEX_BASE").as_deref(), Some("{broker}/CODEX_SLOT/openrouter.ai/api/v1"));
        for e in [&pi, &pm, &cc, &cx] { assert!(e.iter().all(|(_, v)| !v.contains("sk-or-")), "placeholders only"); }
        // Pi with no general key gets nothing (it has no model of its own); a route only counts on a slot.
        assert!(harness_env_for("pi", None, Account::Slot, (false, None)).is_empty());
        assert!(get(&harness_env_for("claude-code", None, Account::Subscription, (true, Some(r("messages")))), "CLAUDE_CODE_OAUTH_TOKEN").is_some());
        assert!(SCRIPT.contains("\n  pi)") && crate::remote::RUN_SCRIPT.contains("\n      pi)"));
    }

    /// The script itself, run with plain sh against a real git repository, with stand-ins for `claude` and `timeout`
    /// (the runtime here is this machine's shell, not a VM): clone, a new branch from the base, the prompt on stdin and
    /// never run, commit, push, the result lines; then a second job reusing the same folder (a warm sandbox).
    #[cfg(unix)]
    #[test]
    fn the_script_runs_end_to_end_with_stand_ins() {
        if std::process::Command::new("git").arg("--version").output().is_err() { return; }
        // Debian's sh is dash, which is what the VM runs; this Mac's sh is bash in POSIX mode. Both, where present.
        for shell in ["/bin/sh", "/bin/dash"] { if std::path::Path::new(shell).exists() { script_scenario(shell); } }
    }
    #[test]
    fn a_rescue_branch_belongs_to_its_task_branch() {
        let ok = with("rescue", json!("task/fix-flaky-rescue-job_abc"));
        assert_eq!(validate(&ok, now()).unwrap().rescue.as_deref(), Some("task/fix-flaky-rescue-job_abc"));
        for r in ["main", "task/other-rescue-job_a", "task/fix-flaky", "task/fix-flaky-rescue-job_a/b", "task/fix-flaky-rescue-job_a b", ""] { assert!(validate(&with("rescue", json!(r)), now()).is_err(), "{r}"); }
    }
    /// A node cut off in the middle of a job (cut.rs): its sandbox's disk is all there is. What the agent had done is
    /// committed and pushed with the same last steps, once; nothing runs the agent again.
    #[cfg(unix)]
    #[test]
    fn work_cut_short_is_saved_from_the_disk_as_it_was_left() {
        use std::process::Command;
        for shell in ["/bin/sh", "/bin/dash"] {
            if !std::path::Path::new(shell).exists() { continue; }
            let t = std::env::temp_dir().join(format!("pav-cut-{}-{}", std::process::id(), rand::random::<u32>()));
            // The script puts $HOME/.local/bin first on a Mac: anywhere else, an installed GNU `timeout` is found before the stand-in.
            let (origin, seed, bin, home, work) = (t.join("origin.git"), t.join("seed"), t.join("home/.local/bin"), t.join("home"), t.join("work"));
            for d in [&seed, &bin, &home, &work] { std::fs::create_dir_all(d).unwrap(); }
            let git = |dir: &std::path::Path, args: &[&str]| {
                let o = Command::new("git").current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
                assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
                String::from_utf8_lossy(&o.stdout).trim().to_string()
            };
            git(&t, &["init", "-q", "--bare", "-b", "main", origin.to_str().unwrap()]);
            git(&seed, &["init", "-q", "-b", "main"]);
            std::fs::write(seed.join("a.txt"), "one\n").unwrap();
            git(&seed, &["add", "."]); git(&seed, &["commit", "-q", "-m", "first"]); git(&seed, &["push", "-q", origin.to_str().unwrap(), "main"]);
            for (n, s) in [("timeout", "#!/bin/sh\nshift\nexec \"$@\"\n"), ("claude", "#!/bin/sh\ncat >/dev/null\necho ran >> \"$RAN\"\neval \"$DO\"\nkill -9 $PPID\n")] {
                std::fs::write(bin.join(n), s).unwrap(); Command::new("chmod").arg("+x").arg(bin.join(n)).status().unwrap();
            }
            let a = validate(&with("rescue", json!("task/fix-flaky-rescue-job_a1")), now()).unwrap();
            let ran = t.join("ran");
            let run = |script: &str, job: &str, what: &str, cut: bool| {
                let mut c = Command::new(shell);
                c.arg("-c").arg(script).env_clear().env("PATH", format!("{}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", bin.display())).env("HOME", &home).env("PAVILION_WORK", &work).env("RAN", &ran)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("DO", what).env("PAVILION_JOB", job);
                if cut { for (k, v) in [("PAVILION_CUT", "1"), ("PAVILION_BRANCH", a.branch.as_str()), ("PAVILION_BASE", "main"), ("PAVILION_RESCUE", a.rescue.as_deref().unwrap()), ("PAVILION_REQUESTED_BY", "Bruno"), ("PAVILION_AGENT_NAME", "Claude Code")] { c.env(k, v); } }
                else { for (k, v) in crate::sandbox::with_broker(&super::env(&a), "http://127.0.0.1:1") { c.env(k, v); } c.env("PAVILION_REPO", &origin); }
                String::from_utf8_lossy(&c.output().unwrap().stdout).to_string()
            };
            let pushed = |out: &str| parse_pushed(out).unwrap_or_else(|| panic!("no pushed line: {out}"));
            let repo = work.join("repo");
            // Before there is a repository: nothing, and no harm.
            assert_eq!(pushed(&run(CUT_SCRIPT, "job_a1", "", true)), "nothing");
            // Cut in the middle: a commit, a file not added yet, a secret, git's lock and an object a power cut left empty.
            let out = run(SCRIPT, "job_a1", "echo one > done.txt; git add done.txt; git commit -q -m step; echo half > half.txt; echo K=1 > .env; : > .git/index.lock; mkdir -p .git/objects/ab; : > .git/objects/ab/cdefabcdefabcdefabcdefabcdefabcdefabcd; printf '#!/bin/sh\\necho hook >> \"$RAN\"\\n' > .git/hooks/post-commit; chmod +x .git/hooks/post-commit", false);
            assert!(parse_pushed(&out).is_none(), "{out}");
            let out = run(CUT_SCRIPT, "job_a1", "", true);
            assert_eq!(pushed(&out), "yes", "{out}");
            assert_eq!(git(&origin, &["ls-tree", "--name-only", "task/fix-flaky"]), "a.txt\ndone.txt\nhalf.txt");
            assert!(git(&origin, &["log", "-1", "--format=%B", "task/fix-flaky"]).contains("(job job_a1)"));
            assert_eq!(parse_result(&out).branch.as_deref(), Some("task/fix-flaky"));
            assert_eq!(pushed(&run(CUT_SCRIPT, "job_a1", "", true)), "already", "a second try changes nothing");
            // The task's next job, cut off while it was still setting up: a half-made checkout is never taken for its work.
            std::fs::remove_file(repo.join("a.txt")).unwrap();
            let before = git(&origin, &["rev-parse", "task/fix-flaky"]);
            assert_eq!(pushed(&run(CUT_SCRIPT, "job_b2", "", true)), "nothing");
            assert_eq!(git(&origin, &["rev-parse", "task/fix-flaky"]), before);
            git(&repo, &["checkout", "-q", "--", "a.txt"]);
            // Somebody else changed the same line meanwhile: the rescue branch, once.
            git(&seed, &["fetch", "-q", origin.to_str().unwrap(), "task/fix-flaky"]); git(&seed, &["checkout", "-q", "-B", "x", "FETCH_HEAD"]);
            std::fs::write(seed.join("half.txt"), "theirs\n").unwrap(); git(&seed, &["commit", "-qam", "theirs"]); git(&seed, &["push", "-q", origin.to_str().unwrap(), "x:task/fix-flaky"]);
            std::fs::write(repo.join("half.txt"), "mine\n").unwrap();
            assert!(pushed(&run(CUT_SCRIPT, "job_a1", "", true)).starts_with("kept (it conflicts"));
            assert_eq!(git(&origin, &["show", "task/fix-flaky-rescue-job_a1:half.txt"]), "mine");
            assert!(pushed(&run(CUT_SCRIPT, "job_a1", "", true)).starts_with("kept"), "cut off again right after that push");
            // The pavilion takes nothing more of this job: its commits as one file.
            git(&repo, &["remote", "set-url", "origin", "/nowhere/x.git"]);
            std::fs::write(repo.join("late.txt"), "late\n").unwrap();
            let out = run(CUT_SCRIPT, "job_a1", "", true);
            assert!(pushed(&out).starts_with("no ("), "{out}");
            let b = Command::new(shell).arg("-c").arg(BUNDLE_SCRIPT).env("PAVILION_WORK", &work).output().unwrap();
            assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
            std::fs::write(t.join("work.bundle"), &b.stdout).unwrap();
            git(&seed, &["fetch", "-q", origin.to_str().unwrap(), "+refs/heads/*:refs/remotes/o/*"]);
            git(&seed, &["fetch", "-q", t.join("work.bundle").to_str().unwrap(), "task/fix-flaky"]);
            assert_eq!(git(&seed, &["show", "FETCH_HEAD:late.txt"]), "late");
            assert_eq!(std::fs::read_to_string(&ran).unwrap(), "ran\n", "the agent ran once, and a hook it left never");
            let _ = std::fs::remove_dir_all(&t);
        }
    }
    /// Two runs of one task in two sandboxes (two machines): what merges is merged and pushed; what conflicts goes to the
    /// rescue branch with the task branch untouched; the next run starts from the task branch.
    #[cfg(unix)]
    #[test]
    fn two_runs_of_one_task_merge_or_keep_both_sides() {
        use std::process::Command;
        let t = std::env::temp_dir().join(format!("pav-merge-{}-{}", std::process::id(), rand::random::<u32>()));
        let (origin, seed, bin) = (t.join("origin.git"), t.join("seed"), t.join("bin"));
        for d in [&seed, &bin] { std::fs::create_dir_all(d).unwrap(); }
        let git = |dir: &std::path::Path, args: &[&str]| {
            let o = Command::new("git").current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
            assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        git(&t, &["init", "-q", "--bare", "-b", "main", origin.to_str().unwrap()]);
        git(&seed, &["init", "-q", "-b", "main"]);
        std::fs::write(seed.join("a.txt"), "one\n").unwrap();
        git(&seed, &["add", "."]); git(&seed, &["commit", "-q", "-m", "first"]); git(&seed, &["push", "-q", origin.to_str().unwrap(), "main"]);
        // The stand-in agent runs what the test says, in the checkout.
        for (n, s) in [("timeout", "#!/bin/sh\nshift\nexec \"$@\"\n"), ("claude", "#!/bin/sh\ncat >/dev/null\neval \"$DO\"\necho 'pavilion: pushed: yes'\n")] {
            std::fs::write(bin.join(n), s).unwrap(); Command::new("chmod").arg("+x").arg(bin.join(n)).status().unwrap();
        }
        let a = validate(&with("rescue", json!("task/fix-flaky-rescue-job_two")), now()).unwrap();
        let run = |machine: &str, what: &str| {
            let (home, work) = (t.join(machine).join("home"), t.join(machine).join("work"));
            for d in [&home, &work] { std::fs::create_dir_all(d).unwrap(); }
            let mut c = Command::new("/bin/sh");
            c.arg("-c").arg(SCRIPT).env_clear().env("PATH", format!("{}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", bin.display())).env("HOME", &home).env("PAVILION_WORK", &work)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("DO", what);
            for (k, v) in crate::sandbox::with_broker(&super::env(&a), "http://127.0.0.1:1") { c.env(k, v); }
            let o = c.env("PAVILION_REPO", &origin).output().unwrap();
            (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string())
        };
        // While machine two works, machine one's run of the same task pushes: another file, so both are kept.
        let other = |f: &str, v: &str| format!("git clone -q {0} {1}/o-{f} && cd {1}/o-{f} && (git checkout -q task/fix-flaky 2>/dev/null || git checkout -q -b task/fix-flaky) && echo {v} > {f} && git add . && git -c user.name=o -c user.email=o@o commit -q -m {v} && git push -q origin task/fix-flaky && cd - >/dev/null", origin.display(), t.display());
        let (code, out) = run("two", &format!("{}; echo mine > mine.txt", other("theirs.txt", "theirs")));
        assert_eq!(code, 0, "{out}");
        assert_eq!(parse_result(&out).pushed.as_deref(), Some("yes"), "{out}");
        assert_eq!(git(&origin, &["ls-tree", "--name-only", "task/fix-flaky"]), "a.txt\nmine.txt\ntheirs.txt");
        // The same line changed by both: the task branch keeps theirs, the rescue branch holds mine, and the job failed. The
        // agent's own words can't say otherwise.
        let (code, out) = run("two", &format!("{}; echo mine > a.txt", other("a.txt", "theirs2")));
        assert_eq!(code, 76, "{out}");
        assert_eq!(parse_result(&out).pushed.as_deref(), Some("kept (it conflicts with work pushed to task/fix-flaky meanwhile)"), "{out}");
        assert!(out.contains("pavilion - pushed: yes"), "{out}");
        assert_eq!((git(&origin, &["show", "task/fix-flaky:a.txt"]), git(&origin, &["show", "task/fix-flaky-rescue-job_two:a.txt"])), ("theirs2".into(), "mine".into()));
        // The next run in that warm sandbox starts from the task branch, and pushes.
        let (code, out) = run("two", "cat a.txt; echo more > more.txt");
        assert_eq!(code, 0, "{out}");
        assert_eq!((git(&origin, &["show", "task/fix-flaky:a.txt"]), git(&origin, &["show", "task/fix-flaky:more.txt"])), ("theirs2".into(), "more".into()));
        // Another branch left checked out joins the task's.
        let (code, out) = run("two", "git checkout -q -b aside; echo aside > aside.txt");
        assert_eq!((code, git(&origin, &["show", "task/fix-flaky:aside.txt"])), (0, "aside".into()), "{out}");
        assert_eq!(git(&origin, &["show", "main:a.txt"]), "one");
        let _ = std::fs::remove_dir_all(&t);
    }
    /// Several code sources (docs/CODE-SOURCES.md): the same script clones each, the agent changes them together, each one's
    /// branch is pushed on its own, and one that can't be pushed is named. Then the same job cut short.
    #[cfg(unix)]
    #[test]
    fn several_code_sources_side_by_side() {
        use std::process::Command;
        for shell in ["/bin/sh", "/bin/dash"] {
            if !std::path::Path::new(shell).exists() { continue; }
            let t = std::env::temp_dir().join(format!("pav-sources-{}-{}", std::process::id(), rand::random::<u32>()));
            // The script puts $HOME/.local/bin first on a Mac: anywhere else, an installed GNU `timeout` is found before the stand-in.
            let (bin, home, work) = (t.join("home/.local/bin"), t.join("home"), t.join("work"));
            for d in [&bin, &home, &work] { std::fs::create_dir_all(d).unwrap(); }
            let git = |dir: &std::path::Path, args: &[&str]| {
                let o = Command::new("git").current_dir(dir).args(["-c", "user.name=t", "-c", "user.email=t@t"]).args(args).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
                assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
                String::from_utf8_lossy(&o.stdout).trim().to_string()
            };
            let made = |name: &str, base: &str| {
                let (origin, seed) = (t.join(format!("{name}.git")), t.join(format!("seed-{name}")));
                std::fs::create_dir_all(&seed).unwrap();
                git(&t, &["init", "-q", "--bare", "-b", base, origin.to_str().unwrap()]);
                git(&seed, &["init", "-q", "-b", base]);
                std::fs::write(seed.join("a.txt"), format!("{name}\n")).unwrap();
                git(&seed, &["add", "."]); git(&seed, &["commit", "-q", "-m", "first"]); git(&seed, &["push", "-q", origin.to_str().unwrap(), base]);
                origin
            };
            let (api, web, app) = (made("api", "main"), made("web", "trunk"), made("app", "main"));
            for (n, s) in [("timeout", "#!/bin/sh\nshift\nexec \"$@\"\n"), ("claude", "#!/bin/sh\ncat >/dev/null\necho \"key ${PAVILION_SSH_KEY:-none}\"\neval \"$DO\"\n[ -z \"${DIE:-}\" ] || kill -9 $PPID\n")] {
                std::fs::write(bin.join(n), s).unwrap(); Command::new("chmod").arg("+x").arg(bin.join(n)).status().unwrap();
            }
            let mut e = with("rescue", json!("task/fix-flaky-rescue-job_a1"));
            e["key"] = json!("src.main");
            let more = |name: &str, dir: &str, key: &str, base: &str| json!({ "name": name, "dir": dir, "key": key, "repo": format!("git@github.com:acme/{dir}.git"), "branch": "task/fix-flaky", "base": base, "rescue": "task/fix-flaky-rescue-job_a1" });
            e["sources"] = json!([more("Web shop", "web", "src.webwebwebweb", "trunk"), more("App", "app", "src.appappappapp", "main")]);
            let a = validate(&e, now()).unwrap();
            // The addresses a job may name are SSH ones; the test's repositories are folders here.
            let local = |v: String| v.replace("git@github.com:acme/web.git", web.to_str().unwrap()).replace("git@github.com:acme/app.git", app.to_str().unwrap());
            let run = |script: &str, job: &str, what: &str, die: bool| {
                let mut c = Command::new(shell);
                c.arg("-c").arg(script).env_clear().env("PATH", format!("{}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", bin.display())).env("HOME", &home).env("PAVILION_WORK", &work)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("DO", what).env("PAVILION_JOB", job);
                if die { c.env("DIE", "1"); }
                for (k, v) in crate::sandbox::with_broker(&super::env(&a), "http://127.0.0.1:1") { c.env(k, local(v)); }
                let o = c.env("PAVILION_REPO", &api).output().unwrap();
                (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string())
            };
            // Two of the three change, together. The third isn't pushed at all.
            let (code, out) = run(SCRIPT, "job_a1", "echo v2 > a.txt; echo v2 > ../sources/web/a.txt; cat ../sources/app/a.txt", false);
            assert_eq!(code, 0, "{out}");
            assert!(out.contains("key src.main") && out.contains("\napp\n"), "{out}");
            let r = parse_result(&out);
            assert_eq!((r.pushed.as_deref(), r.branch.as_deref()), (Some("yes"), Some("task/fix-flaky")), "{out}");
            assert!(out.contains("pavilion: in Web shop: pushed: yes") && out.contains("pavilion: in App: pushed: nothing"), "{out}");
            assert!(r.diff_stat.contains(" web/a.txt | 2 +-") && r.diff_stat.lines().filter(|l| l.contains("changed")).collect::<Vec<_>>() == [" 2 files changed, 2 insertions(+), 2 deletions(-)"], "{}", r.diff_stat);
            assert!(r.heads.as_ref().unwrap().0 == git(&api, &["rev-parse", "main"]), "{out}");
            assert_eq!((git(&api, &["show", "task/fix-flaky:a.txt"]), git(&web, &["show", "task/fix-flaky:a.txt"])), ("v2".into(), "v2".into()));
            assert!(git(&app, &["branch", "--list", "task/*"]).is_empty());
            assert_eq!(git(&work.join("sources/web"), &["config", "core.sshCommand"]), "PAVILION_SSH_KEY=src.webwebwebweb ssh");
            assert!(std::fs::read_to_string(home.join(".pavilion/system.md")).unwrap().contains("Web shop: ") );
            // Someone else pushed the same line in one of them: that one is kept apart and named, the others are pushed.
            let other = format!("git clone -q -b task/fix-flaky {0} {1}/o && cd {1}/o && echo theirs > a.txt && git -c user.name=o -c user.email=o@o commit -qam o && git push -q origin HEAD", web.display(), t.display());
            let (code, out) = run(SCRIPT, "job_a1", &format!("({other}); echo v3 > a.txt; echo mine > ../sources/web/a.txt; echo v3 > ../sources/app/a.txt"), false);
            assert_eq!(code, 76, "{out}");
            assert!(parse_pushed(&out).unwrap().starts_with("kept (in Web shop: it conflicts with work pushed to task/fix-flaky meanwhile"), "{out}");
            assert_eq!((git(&api, &["show", "task/fix-flaky:a.txt"]), git(&app, &["show", "task/fix-flaky:a.txt"])), ("v3".into(), "v3".into()));
            assert_eq!((git(&web, &["show", "task/fix-flaky:a.txt"]), git(&web, &["show", "task/fix-flaky-rescue-job_a1:a.txt"])), ("theirs".into(), "mine".into()));
            // Cut short: what was in each is saved, and the one nobody touched is left alone.
            let (_, out) = run(SCRIPT, "job_b2", "echo cut > a.txt; echo cut > ../sources/app/b.txt", true);
            assert!(parse_pushed(&out).is_none(), "{out}");
            let (code, out) = run(CUT_SCRIPT, "job_b2", "", false);
            assert_eq!((code, parse_pushed(&out).as_deref()), (0, Some("yes")), "{out}");
            assert_eq!((git(&api, &["show", "task/fix-flaky:a.txt"]), git(&app, &["show", "task/fix-flaky:b.txt"])), ("cut".into(), "cut".into()));
            // Commits that could not go: one file for each source that has some, and nothing for the others.
            std::fs::write(work.join("sources/app/c.txt"), "late\n").unwrap();
            git(&work.join("sources/app"), &["add", "."]); git(&work.join("sources/app"), &["commit", "-qm", "late"]);
            let bundle = |dir: &str| { let o = Command::new(shell).arg("-c").arg(BUNDLE_SCRIPT).arg("sh").arg(dir).env("PAVILION_WORK", &work).output().unwrap(); assert!(o.status.success()); o.stdout.len() };
            assert!(bundle("sources/app") > 0 && bundle("sources/web") == 0 && bundle("repo") == 0);
            let _ = std::fs::remove_dir_all(&t);
        }
    }
    #[cfg(unix)]
    fn script_scenario(shell: &str) {
        use std::process::Command;
        let t = std::env::temp_dir().join(format!("pav-agent-{}-{}", std::process::id(), rand::random::<u32>()));
        let (origin, seed, bin, home, work) = (t.join("origin.git"), t.join("seed"), t.join("bin"), t.join("home"), t.join("work"));
        for d in [&seed, &bin, &home, &work] { std::fs::create_dir_all(d).unwrap(); }
        let git = |dir: &std::path::Path, args: &[&str]| {
            let o = Command::new("git").current_dir(dir).args(args).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
            assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).to_string()
        };
        git(&t, &["init", "-q", "--bare", "-b", "main", origin.to_str().unwrap()]);
        git(&seed, &["init", "-q", "-b", "main"]);
        std::fs::write(seed.join("README.md"), "hello\n").unwrap();
        git(&seed, &["add", "."]);
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "first"]);
        git(&seed, &["push", "-q", origin.to_str().unwrap(), "main"]);
        // Stand-ins: `timeout` runs the rest; `claude` records its arguments and stdin and edits a file.
        let write_exec = |p: std::path::PathBuf, s: &str| { std::fs::write(&p, s).unwrap(); Command::new("chmod").arg("+x").arg(&p).status().unwrap(); };
        write_exec(bin.join("timeout"), "#!/bin/sh\nshift\nexec \"$@\"\n");
        write_exec(bin.join("claude"), "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$HOME/claude-args\"\ncat > \"$HOME/claude-stdin\"\necho \"edit $(date +%s%N)\" >> NOTES.md\necho 'Added a note.'\necho 'Checked nothing else.'\n");
        let evil = format!("Add a note. $(touch {0}/pwned) `touch {0}/pwned2`\n\"; touch {0}/pwned3; #", t.display());
        let mut env = good();
        env["prompt"] = json!(evil);
        let a = validate(&env, now()).unwrap();
        let run_job = |a: &AgentJob| {
            let mut c = Command::new(shell);
            c.arg("-c").arg(crate::broker::with_ssh_setup(SCRIPT)).env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin", bin.display())).env("HOME", &home).env("PAVILION_WORK", &work)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").env("PAVILION_JOB", &a.job);
            for (k, v) in crate::sandbox::with_broker(&super::env(a), "http://127.0.0.1:1") { c.env(k, v); }
            c.env("PAVILION_REPO", &origin); // a local path stands in for the SSH address
            let o = c.output().unwrap();
            (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string())
        };
        let run = || run_job(&a);
        let (code, out) = run();
        assert_eq!(code, 0, "{out}");
        for p in ["pwned", "pwned2", "pwned3"] { assert!(!t.join(p).exists(), "the prompt was run by a shell: {p}\n{out}"); }
        assert_eq!(std::fs::read_to_string(home.join("claude-stdin")).unwrap(), evil);
        let args = std::fs::read_to_string(home.join("claude-args")).unwrap();
        assert!(args.starts_with("-p\n--dangerously-skip-permissions\n") && args.contains("--model\nopus\n") && !args.contains("pwned"), "{args}");
        assert!(out.contains("pavilion: new branch task/fix-flaky from main") && out.contains("pavilion: pushed: yes"), "{out}");
        let r = parse_result(&out);
        assert_eq!((r.summary.as_str(), r.branch.as_deref(), r.pushed.as_deref()), ("Added a note.\nChecked nothing else.", Some("task/fix-flaky"), Some("yes")), "{out}");
        assert!(r.diff_stat.contains("NOTES.md") && r.diff_stat.contains("1 file changed"), "{out}");
        // Pushed to the task branch, with a message naming the task and who asked; the base is untouched.
        let log = git(&origin, &["log", "-1", "--format=%s%n%b", "task/fix-flaky"]);
        assert!(log.starts_with("task/fix-flaky: Add a note. $(touch") && log.contains("Requested by Bruno."), "{log}");
        assert_eq!(git(&origin, &["rev-list", "--count", "main"]).trim(), "1");
        // The same task again, in the same (warm) folder: fetched, carried on, a second commit on the branch.
        let (code, out) = run();
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("pavilion: fetching") && !out.contains("new branch"), "{out}");
        assert_eq!(git(&origin, &["rev-list", "--count", "task/fix-flaky"]).trim(), "3");
        // The heads it fetched, and the head it pushed (WORK-ROUTING §12).
        let (main1, task1) = (git(&origin, &["rev-parse", "main"]).trim().to_string(), git(&origin, &["rev-parse", "task/fix-flaky"]).trim().to_string());
        let r = parse_result(&out);
        assert_eq!(r.head.as_deref(), Some(task1.as_str()), "{out}");
        assert_eq!(r.heads.as_ref().map(|h| h.0.as_str()), Some(main1.as_str()), "{out}");
        // Resumed with the heads it was paused on, unchanged: it runs.
        let mut resumed = a.clone();
        resumed.expect = Some((Some(main1.clone()), Some(task1.clone())));
        let (code, out) = run_job(&resumed);
        assert_eq!(code, 0, "{out}");
        let task2 = git(&origin, &["rev-parse", "task/fix-flaky"]).trim().to_string();
        // Someone pushes to main meanwhile: a resume that expected the old main stops before Claude Code, and says why.
        std::fs::write(seed.join("README.md"), "hello again\n").unwrap();
        git(&seed, &["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-am", "second"]);
        git(&seed, &["push", "-q", origin.to_str().unwrap(), "main"]);
        let _ = std::fs::remove_file(home.join("claude-stdin"));
        resumed.expect = Some((Some(main1.clone()), Some(task2.clone())));
        let (code, out) = run_job(&resumed);
        assert_eq!(code, WORLD_MOVED_EXIT, "{out}");
        assert!(out.contains("the repository moved while this work was paused") && !home.join("claude-stdin").exists(), "{out}");
        let main2 = git(&origin, &["rev-parse", "main"]).trim().to_string();
        assert_eq!(parse_result(&out).heads, Some((main2, Some(task2.clone()))), "{out}");
        assert_eq!(git(&origin, &["rev-parse", "task/fix-flaky"]).trim(), task2, "nothing pushed");
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn in_a_macos_vm() {
        let mut a = validate(&good(), now()).unwrap();
        assert!(macos_refusal(&a, &[]).unwrap().contains("no Claude Code"));
        assert_eq!(macos_refusal(&a, &["claude-code".into()]), None);
        a.harness = "codex";
        assert!(macos_refusal(&a, &["claude-code".into()]).unwrap().contains("Linux sandbox only"));
        a.harness = "claude-code";
        let s = macos_spec(&a, "xcode-27", 8192, 4);
        assert_eq!((s.image.as_str(), s.memory_mib, s.cpus, s.warm.is_none(), s.packages.is_empty(), s.timeout_s), ("xcode-27", 8192, 4, true, true, a.timeout_s + GIT_MARGIN_S));
        assert_eq!(s.cmd, format!("{PLAN_TURN}{SCRIPT}"));
    }

    /// The script's own time limit where there is no `timeout` (macOS): the command's code when it ends in time, 124 when not.
    #[cfg(unix)]
    #[test]
    fn the_script_times_out_without_gnu_timeout() {
        let start = SCRIPT.find("tmo() {").unwrap();
        let end = start + SCRIPT[start..].find("\n}\n").unwrap() + 3;
        let f = SCRIPT[start..end].replace("command -v timeout", "command -v pavilion_no_such_timeout");
        let run = |body: &str| {
            let t = std::time::Instant::now();
            let o = std::process::Command::new("/bin/sh").arg("-c").arg(format!("{f}\n{body}\necho \"code=$?\"")).output().unwrap();
            (String::from_utf8_lossy(&o.stdout).trim().to_string(), t.elapsed().as_secs())
        };
        assert_eq!(run("tmo 5 sh -c 'echo hi; exit 3'").0, "hi\ncode=3");
        let (out, took) = run("tmo 1 sleep 30");
        assert_eq!(out, "code=124");
        assert!(took < 10, "{took}s");
    }
}
