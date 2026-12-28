//! Work a member's own agent sent to this machine (docs/MACHINES.md §5e, docs/COMPANY-MCP.md §7a): a command or an agent
//! turn, run in a fresh VM sandbox in this node's own worker image, over folders, repositories and the project's files
//! it brings — never on this computer. The owner's rule, verbatim: "always sandboxed … they can never access the host
//! files, apps, and so on."
//!
//! How that holds here:
//!   · the envelope names no image, no path, no mount and no sandbox kind: the VM is always this node's own worker image
//!     (agent.rs `image()`, built locally, never pulled), with the same flags as every job (no host folder, no DNS, a
//!     host-only network that reaches this job's broker and nothing else, fixed memory and CPUs);
//!   · every byte comes in through the broker, inside the VM: an uploaded folder (`/work/in/<n>`, its SHA-256 checked),
//!     a repository read through the Gate's read-only git door (`/work/git/<n>`), the project's files (read only);
//!   · four steps, each a process in the same VM, and the broker opens only that step's doors (broker.rs `WorkDoor`):
//!       1. bring in (the work's own user): fetch, check, unpack, check out;
//!       2. note it as sent (root): a snapshot of each thing brought, in a root-only folder the work can't touch;
//!       3. run (the work's own user): the command or the agent turn, with its grants and its slot, nothing of `/work`;
//!       4. send back (root, with a token only that process holds): per thing brought, a patch against the snapshot and
//!          the new and changed files as a bundle, within caps; then the VM, its disk and its network are removed.
//!   · nothing is pushed anywhere, and no SSH key is lent: the git door only reads.
//! Nothing from the envelope is put into a shell command line: the scripts are fixed text and the request's words reach
//! them as environment variables, checked here first.
use crate::agent::{self, Account};
use crate::broker::{Broker, WorkDoor, WORK_DONE, WORK_IN, WORK_OUT, WORK_RUN};
use crate::sandbox::{self, JobSpec, Runtime, SandboxEnv};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub const MAX_BRING: usize = 4;
pub const MAX_COMMAND: usize = 8000;
pub const MAX_PROMPT: usize = 48 * 1024;
pub const MAX_TIMEOUT_S: u64 = 3600;
/// Bringing in and sending back each have their own time, beside the work's.
pub const STEP_S: u64 = 900;

#[derive(Clone, Debug, PartialEq)]
pub enum What { Command(String), Agent { prompt: String, harness: &'static str, model: Option<String> } }
#[derive(Clone, Debug, PartialEq)]
pub enum Kind { Folder { sha256: String, size: u64, zip: bool }, Git { url: String, git_ref: String }, ProjectFiles }
#[derive(Clone, Debug, PartialEq)]
pub struct Bring { pub n: usize, pub kind: Kind, pub dir: String }
#[derive(Clone, Debug)]
pub struct RemoteJob {
    pub job: String, pub project: String, pub what: What, pub bring: Vec<Bring>, pub timeout_s: u64,
    pub memory_mib: u64, pub cpus: u32, pub grants: std::collections::HashMap<String, crate::broker::Grant>,
    /// An agent turn on the sending member's own slot on this machine (accounts.rs): its broker adds the slot's token.
    pub slot: Option<String>, pub budget: crate::accounts::Budget, pub requested_by: String,
}

/// One folder name in /work: what the Gate checked (gate/src/remote-work.ts `asOk`), checked again.
pub fn dir_ok(a: &str) -> bool {
    !a.is_empty() && a.len() <= 60 && a.as_bytes()[0].is_ascii_alphanumeric() && !a.ends_with('.') && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
/// A branch, tag or commit to fetch, or HEAD: nothing git or a shell could read as an option or a path.
pub fn ref_ok(r: &str) -> bool {
    r == "HEAD" || (agent::ref_ok(r) && !r.starts_with('/') && !r.contains("//"))
}
/// `https://host/owner/name`: only to print and to name; the VM never reaches it (the Gate's git door does, by number).
pub fn url_ok(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("https://") else { return false };
    let Some((host, path)) = rest.split_once('/') else { return false };
    let label = |l: &str| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    u.len() <= 300 && host.contains('.') && host.split('.').all(label)
        && path.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && !s.starts_with('-') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
}

/// Every check on a `kind: "remote"` envelope, after its signature, machine, sequence and expiry (link.rs).
pub fn validate(env: &Value, now_ms: u64) -> Result<RemoteJob, String> {
    if env["kind"] != "remote" { return Err("not a member's agent's work".into()); }
    if now_ms > env["expiresAt"].as_u64().unwrap_or(0) { return Err("the job expired before it arrived".into()); }
    let job = env["job"].as_str().filter(|j| agent::job_id_ok(j)).ok_or("a job id")?.to_string();
    // The envelope names no image: whatever it says, the node's own worker image runs it.
    if env["image"].as_str().is_some_and(|i| !i.is_empty()) { return Err("work from a member's agent names no image; this node runs it in its own".into()); }
    if env.get("warm").is_some_and(|w| !w.is_null()) { return Err("work from a member's agent runs in a fresh sandbox, never a warm one".into()); }
    let r = &env["remote"];
    if !r.is_object() { return Err("a remote job carries its remote part".into()); }
    let what = &r["what"];
    let what = if let Some(c) = what["command"].as_str() {
        if c.trim().is_empty() || c.len() > MAX_COMMAND || c.contains('\0') { return Err(format!("the command is 1 to {MAX_COMMAND} characters")); }
        What::Command(c.to_string())
    } else if what["agent"].is_object() {
        let a = &what["agent"];
        let prompt = a["prompt"].as_str().filter(|p| !p.trim().is_empty() && p.len() <= MAX_PROMPT && !p.contains('\0')).ok_or("the agent's prompt is 1 character to 48 KiB")?;
        let harness = match a["harness"].as_str().unwrap_or("claude-code") { h => agent::HARNESSES.into_iter().find(|x| *x == h).ok_or_else(|| format!("unknown harness {h:?}"))? };
        let model = match &a["model"] { Value::Null => None, v => Some(v.as_str().filter(|m| agent::model_ok(m)).ok_or("bad model name")?.to_string()) };
        What::Agent { prompt: prompt.to_string(), harness, model }
    } else { return Err("a remote job runs a command or an agent turn".into()) };
    let list = r["bring"].as_array().cloned().unwrap_or_default();
    if list.len() > MAX_BRING { return Err(format!("at most {MAX_BRING} things brought")); }
    let mut bring = vec![];
    for (i, b) in list.iter().enumerate() {
        if b["n"].as_u64() != Some(i as u64) { return Err("the things brought are numbered in order".into()); }
        let dir = b["as"].as_str().filter(|d| dir_ok(d)).ok_or("each thing brought has a plain folder name")?.to_string();
        if bring.iter().any(|x: &Bring| x.dir.eq_ignore_ascii_case(&dir)) { return Err(format!("two things are brought as {dir}")); }
        let kind = match b["kind"].as_str() {
            Some("folder") => {
                let sha = b["sha256"].as_str().filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))).ok_or("a folder carries its sha256")?;
                let size = b["size"].as_u64().filter(|s| *s > 0 && *s <= 100 * 1024 * 1024).ok_or("a folder is 1 byte to 100 MB")?;
                let zip = match b["format"].as_str() { Some("zip") => true, Some("tgz") | None => false, Some(f) => return Err(format!("unknown folder format {f:?}")) };
                Kind::Folder { sha256: sha.into(), size, zip }
            }
            Some("git") => {
                let url = b["url"].as_str().filter(|u| url_ok(u)).ok_or("a repository is https://host/owner/name")?;
                let git_ref = b["ref"].as_str().filter(|r| ref_ok(r)).ok_or("a repository's ref is a branch, a tag, a commit or HEAD")?;
                Kind::Git { url: url.into(), git_ref: git_ref.into() }
            }
            Some("project_files") => Kind::ProjectFiles,
            _ => return Err("a thing brought is a folder, a repository or the project's files".into()),
        };
        bring.push(Bring { n: i, kind, dir });
    }
    let timeout_s = r["timeoutS"].as_u64().or(env["timeoutS"].as_u64()).unwrap_or(1800).clamp(30, MAX_TIMEOUT_S);
    let slot = match (r["account"].as_str(), r["slot"].as_str()) {
        (Some("slot"), Some(s)) if crate::accounts::slot_id_ok(s) => Some(s.to_string()),
        (None, None) => None,
        _ => return Err("an agent turn runs on a slot of this machine (account \"slot\", slot slt_…)".into()),
    };
    if let What::Agent { harness, .. } = &what {
        if slot.is_none() { return Err("an agent turn from a member's agent runs on their own slot here".into()); }
        if r["harness"].as_str().is_some_and(|h| h != *harness) { return Err("the slot's harness and the agent's differ".into()); }
    } else if slot.is_some() { return Err("a command runs on no slot".into()); }
    let budget = match &r["slot_budget"] {
        Value::Null => crate::accounts::Budget::default(),
        b => { let n = |k: &str| b[k].as_u64().filter(|x| (1000..=10_000_000_000).contains(x)); crate::accounts::Budget { turn: n("turn_tokens"), day: n("day_tokens") } }
    };
    // A piece of work its machine approved by itself (nobody answered its owner): only if this computer's own ceiling
    // allows that for this kind, and its own time has passed since the request (MACHINES.md §5e). Never the Gate's word alone.
    // Always a member's agent's work, said so, with its work id: a job that carries one and says otherwise is refused (review M-C).
    if env["origin"] != "member-agent" || r["origin"] != "member-agent" { return Err("work from a member's agent says so (origin member-agent)".into()); }
    let work = r["work"].as_str().filter(|w| work_id_ok(w)).ok_or("work from a member's agent names its work (wrk_…)")?;
    if !r["approval"].is_null() { auto_ok(&r["approval"], false, &crate::ceiling::load_remote().0, now_ms, first_seen(work))?; }
    let by = env["requestedBy"]["name"].as_str().filter(|v| !v.is_empty() && v.len() <= 200 && !v.contains(['\0', '\n', '\r'])).unwrap_or("a member").to_string();
    let min_mem = if matches!(what, What::Agent { .. }) { 2048 } else { 512 };
    Ok(RemoteJob { job, project: env["project"].as_str().unwrap_or("default").into(), what, bring, timeout_s,
        memory_mib: env["memoryMiB"].as_u64().unwrap_or(2048).clamp(min_mem, 16384), cpus: env["cpus"].as_u64().unwrap_or(2).clamp(1, 8) as u32,
        grants: agent::grants_of(env), slot, budget, requested_by: by })
}

/// Whether an auto-approval the Gate sent holds by this machine's own ceiling and clock: it is marked auto, of this kind;
/// this machine is unattended with an auto-approval for that kind; and its time has passed since **this node first heard
/// of the request** (`remote.asked`, kept in its own state file) — never since a time the Gate says (review M-C).
pub fn auto_ok(a: &Value, media: bool, cfg: &crate::ceiling::Remote, now_ms: u64, first_seen: Option<u64>) -> Result<(), String> {
    if a["auto"] != true || a["kind"].as_str() != Some(if media { "media" } else { "work" }) { return Err("an approval this node can't read".into()); }
    let Some(after) = cfg.after(media) else { return Err("this computer's ceiling doesn't let work be approved by itself (remote: unattended, auto_approve)".into()) };
    let Some(seen) = first_seen.filter(|t| *t <= now_ms) else { return Err("this computer never heard of this request, so it can't have waited for its owner".into()) };
    if now_ms - seen < after * 1000 { return Err(format!("approved by itself too soon: this computer waits {} min for its owner", after / 60)); }
    Ok(())
}
pub fn work_id_ok(w: &str) -> bool { w.len() == 20 && w.starts_with("wrk_") && w[4..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) }

/// When this node first heard of each request to its owner (`remote.asked` from the pavilion), in its own state folder:
/// an unattended machine's timer runs from then. Entries older than three days go.
fn seen_path() -> std::path::PathBuf { crate::state::dir().join("remote-seen.json") }
fn seen_map() -> serde_json::Map<String, Value> { std::fs::read(seen_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default() }
pub fn first_seen(work: &str) -> Option<u64> { seen_map().get(work).and_then(Value::as_u64) }
/// Notes a request (once: a later notice never moves the time); answers whether it is now noted.
pub fn note_seen(work: &str, now_ms: u64) -> bool {
    if !work_id_ok(work) { return false; }
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut m = seen_map();
    m.retain(|_, v| v.as_u64().is_some_and(|t| now_ms.saturating_sub(t) < 3 * 86_400_000));
    if m.contains_key(work) { return true; }
    if m.len() >= 5000 { return false; }
    m.insert(work.into(), json!(now_ms));
    crate::state::write_private(&seen_path(), &serde_json::to_vec(&m).unwrap_or_default()).is_ok()
}

/// What the scripts read of the job: one line per thing brought (`n|kind|dir|zip|sha256`), all of it checked above.
pub fn bring_lines(j: &RemoteJob) -> String {
    j.bring.iter().map(|b| match &b.kind {
        Kind::Folder { sha256, zip, .. } => format!("{}|folder|{}|{}|{sha256}|", b.n, b.dir, if *zip { "zip" } else { "tgz" }),
        Kind::Git { git_ref, .. } => format!("{}|git|{}|-|-|{git_ref}", b.n, b.dir),
        Kind::ProjectFiles => format!("{}|project_files|{}|-|-|", b.n, b.dir),
    }).collect::<Vec<_>>().join("\n")
}

/// Small HTTP through the broker, inside the VM (the image has python3, not curl): a GET to a file, a PUT of a file,
/// a zip opened safely, the project's files read. Run with `python3 -I`.
const HTTP_PY: &str = r#"import json, os, sys, urllib.request, zipfile
op = sys.argv[1]
def req(url, data=None, method='GET', headers=None):
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    return urllib.request.urlopen(r, timeout=900)
if op == 'get':
    with req(sys.argv[2]) as r, open(sys.argv[3], 'wb') as f:
        while True:
            b = r.read(1 << 20)
            if not b: break
            f.write(b)
elif op == 'put':
    data = open(sys.argv[3], 'rb').read()
    with req(sys.argv[2], data, 'PUT', {'content-type': 'application/octet-stream', 'x-pavilion-out': os.environ.get('PAVILION_OUT_TOKEN', '')}) as r: r.read()
elif op == 'unzip':
    dest = os.path.realpath(sys.argv[3])
    with zipfile.ZipFile(sys.argv[2]) as z:
        names = z.infolist()
        if len(names) > 20000: sys.exit('too many files in the zip')
        for i in names:
            p = os.path.realpath(os.path.join(dest, i.filename))
            if p != dest and not p.startswith(dest + os.sep): sys.exit('a zip entry points outside its folder: ' + i.filename[:80])
        z.extractall(dest)
elif op == 'project':
    base, dest = sys.argv[2], os.path.realpath(sys.argv[3])
    def post(o, body):
        with req(base + '/v1/project/' + o, json.dumps(body).encode(), 'POST', {'content-type': 'application/json'}) as r: return r.read()
    files = json.loads(post('list', {'recursive': True})).get('files') or []
    if len(files) > 5000: sys.exit('the project has more than 5000 files')
    total = 0
    for f in files:
        path = f.get('path') or ''
        p = os.path.realpath(os.path.join(dest, path))
        if not path or path.startswith('/') or not p.startswith(dest + os.sep): continue
        b = post('read', {'path': path})
        total += len(b)
        if total > 200 * 1024 * 1024: sys.exit('the project files are over 200 MB')
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as out: out.write(b)
"#;

/// Step 1, as the work's own user: everything it brings, through the broker, into /work/<dir>.
pub const BRING_SCRIPT: &str = r#"exec 2>&1
set -u
say() { printf 'pavilion: %s\n' "$*"; }
B=${PAVILION_BROKER:-} W=/work D=${HOME:-/tmp}/.pavilion-in
[ -n "$B" ] || { say "no broker"; exit 70; }
mkdir -p "$D" "$W" || { say "couldn't make the work folders"; exit 70; }
printf %s "${PAVILION_HTTP_PY_B64:-}" | base64 -d > "$D/http.py" || exit 70
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$D/gitconfig"
git config --global init.defaultBranch main && git config --global advice.detachedHead false && git config --global core.hooksPath /dev/null || exit 70
printf '%s\n' "${PAVILION_BRING:-}" > "$D/bring"
while IFS='|' read -r n kind dir fmt sha ref; do
  [ -n "${n:-}" ] || continue
  T="$W/$dir"
  mkdir -p "$T" || exit 70
  case "$kind" in
    folder)
      say "bringing the uploaded folder into $T"
      python3 -I "$D/http.py" get "$B/work/in/$n" "$D/in$n" || { say "couldn't fetch the uploaded folder $n"; exit 71; }
      [ "$(sha256sum "$D/in$n" | cut -d' ' -f1)" = "$sha" ] || { say "folder $n isn't the bundle that was uploaded (its SHA-256 differs)"; exit 71; }
      if [ "$fmt" = zip ]; then python3 -I "$D/http.py" unzip "$D/in$n" "$T" || { say "couldn't open folder $n"; exit 71; }
      else tar -xzf "$D/in$n" -C "$T" --no-same-owner --no-same-permissions || { say "couldn't open folder $n"; exit 71; }
      fi
      rm -f "$D/in$n" ;;
    git)
      say "fetching repository $n at $ref into $T (read only, through the pavilion)"
      git init -q "$T" && git -C "$T" remote add origin "$B/work/git/$n" || exit 71
      git -C "$T" fetch -q --depth=50 --no-tags origin "$ref" || { say "couldn't fetch repository $n at $ref"; exit 71; }
      git -C "$T" checkout -q --detach FETCH_HEAD || { say "couldn't check out repository $n"; exit 71; }
      git -C "$T" remote remove origin
      say "repository $n is at $(git -C "$T" rev-parse HEAD)" ;;
    project_files)
      say "bringing the project's files into $T (read only)"
      python3 -I "$D/http.py" project "$B" "$T" || { say "couldn't read the project's files"; exit 71; } ;;
    *) say "unknown thing to bring"; exit 70 ;;
  esac
done < "$D/bring"
rm -rf "$D"
say "brought in"
"#;

/// Step 2, as root: a snapshot of each thing as it was brought, in a folder only root reads and writes. The patches are
/// made against these, so the work can't change what it is compared with.
pub const SNAPSHOT_SCRIPT: &str = r#"exec 2>&1
set -u
say() { printf 'pavilion: %s\n' "$*"; }
S=/var/pavilion-sent W=/work
umask 077
mkdir -p "$S" && chmod 700 "$S" || { say "couldn't make the snapshot folder"; exit 72; }
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$S/gitconfig"
git config --global user.name "Cloud Pavilion" && git config --global user.email remote-work@cloudpavilion.invalid \
  && git config --global init.defaultBranch main && git config --global core.hooksPath /dev/null || exit 72
printf '%s\n' "${PAVILION_BRING:-}" | while IFS='|' read -r n kind dir fmt sha ref; do
  [ -n "${n:-}" ] || continue
  G="$S/$n.git" T="$W/$dir"
  # Never through a link: /work and the folder are real folders, exactly where they are said to be.
  { [ -L "$W" ] || [ -L "$T" ] || [ "$(realpath -e "$T" 2>/dev/null)" != "$T" ]; } && { say "$dir isn't a plain folder"; exit 72; }
  git config --global --add safe.directory "$T" || exit 72
  git --git-dir="$G" --work-tree="$T" init -q && git --git-dir="$G" --work-tree="$T" add -A \
    && git --git-dir="$G" --work-tree="$T" commit -q --no-verify --allow-empty -m "as sent" || { say "couldn't note $dir as it was sent"; exit 72; }
  up=$( [ "$kind" = git ] && git -C "$T" rev-parse HEAD 2>/dev/null || printf none)
  printf '%s %s\n' "$n" "$up" > "$S/$n.base"
done || exit 72
say "noted as sent"
"#;

/// Step 3, as the work's own user: the command, or the agent turn, in /work (in the thing brought, when there is one).
pub const RUN_SCRIPT: &str = r#"exec 2>&1
set -u
say() { printf 'pavilion: %s\n' "$*"; }
W=/work D=${HOME:-/tmp}/.pavilion-run
mkdir -p "$D" || exit 70
cd "$W/${PAVILION_START:-.}" 2>/dev/null || cd "$W" || exit 70
T=${PAVILION_TIMEOUT_S:-1800}
case "${PAVILION_WHAT:-}" in
  command)
    printf %s "${PAVILION_CMD_B64:-}" | base64 -d > "$D/cmd" || { say "the command didn't decode"; exit 70; }
    unset PAVILION_CMD_B64
    say "the command starts in $(pwd) (up to $T s)"
    timeout "$T" sh "$D/cmd" < /dev/null
    code=$? name="the command" ;;
  agent)
    printf %s "${PAVILION_PROMPT_B64:-}" | base64 -d > "$D/prompt" || { say "the prompt didn't decode"; exit 70; }
    unset PAVILION_PROMPT_B64
    {
      printf '%s\n' "You are working in a Cloud Pavilion sandbox: a Linux VM on a team member's computer, sent work by a member's own agent."
      printf '%s\n' "- What you were given is in /work (you start in it). Change files there; what you change is sent back as a patch."
      printf '%s\n' "- Don't push anything anywhere. There is no internet here beyond what this work was granted; don't install anything."
      printf '%s\n' "- End with a short summary of what you changed and what you checked."
    } > "$D/system.md"
    set --
    [ -n "${PAVILION_MODEL:-}" ] && set -- -m "$PAVILION_MODEL"
    case "${PAVILION_HARNESS:-claude-code}" in
      codex)
        C=${CODEX_HOME:-$HOME/.codex}
        mkdir -p "$C" && chmod 700 "$C" && printf %s "${PAVILION_CODEX_AUTH_B64:-}" | base64 -d > "$C/auth.json" && chmod 600 "$C/auth.json" || { say "the Codex sign-in placeholder didn't decode"; exit 70; }
        unset PAVILION_CODEX_AUTH_B64
        { cat "$D/system.md"; printf '\n'; cat "$D/prompt"; } > "$D/prompt.full"
        say "Codex starts (up to $T s)"
        timeout "$T" codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check \
          -c "openai_base_url=\"$PAVILION_CODEX_BASE\"" -c "chatgpt_base_url=\"$PAVILION_CODEX_CHATGPT_BASE\"" "$@" - < "$D/prompt.full"
        code=$? name=Codex ;;
      plan)
        name=${PAVILION_AGENT_NAME:-The agent}
        say "$name starts (up to $T s)"
        plan_turn "$D/system.md" "$D/summary"
        code=$?
        cat "$D/summary" 2>/dev/null ;;
      pi)
        A=${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}
        mkdir -p "$A" && chmod 700 "$A" || { say "couldn't make Pi's folder"; exit 70; }
        printf '{"providers":{"pavilion":{"name":"Pavilion","baseUrl":"%s","api":"%s","apiKey":"pavilion-placeholder","models":[{"id":"%s","name":"%s","contextWindow":200000,"maxTokens":32000,"input":["text","image"]}]}}}\n' \
          "${PAVILION_PI_BASE:-}" "${PAVILION_PI_API:-openai-completions}" "${PAVILION_MODEL:-}" "${PAVILION_MODEL:-}" > "$A/models.json" || exit 70
        say "Pi starts (up to $T s)"
        timeout "$T" pi --print --offline --no-session --provider pavilion --model "${PAVILION_MODEL:-}" \
          --append-system-prompt "$D/system.md" "Do the task in the message above." < "$D/prompt"
        code=$? name=Pi ;;
      gemini-cli)
        { cat "$D/system.md"; printf '\n'; cat "$D/prompt"; } > "$D/prompt.full"
        say "Gemini CLI starts (up to $T s)"
        timeout "$T" gemini --yolo --skip-trust -o text "$@" -p "Do the task above." < "$D/prompt.full"
        code=$? name="Gemini CLI" ;;
      *)
        say "Claude Code starts (up to $T s)"
        timeout "$T" claude -p --dangerously-skip-permissions --output-format text --model "${PAVILION_MODEL:-opus}" --append-system-prompt-file "$D/system.md" < "$D/prompt"
        code=$? name="Claude Code" ;;
    esac ;;
  *) say "nothing to run"; exit 70 ;;
esac
[ "$code" -eq 124 ] && say "$name was stopped at its time limit"
say "$name exited $code"
exit "$code"
"#;

/// Step 4, as root with the step's token: per thing brought, what changed against its snapshot — a binary patch, and
/// the new and changed files as a gzipped tar — each sent back within its cap; then one result line per thing.
pub const RETURN_SCRIPT: &str = r#"exec 2>&1
set -u
S=/var/pavilion-sent W=/work O=/var/pavilion-out B=${PAVILION_BROKER:-}
umask 077
mkdir -p "$O" || exit 73
export GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$S/gitconfig"
printf %s "${PAVILION_HTTP_PY_B64:-}" | base64 -d > "$O/http.py" || exit 73
PMAX=${PAVILION_PATCH_MAX:-10485760} BMAX=${PAVILION_BUNDLE_MAX:-52428800}
# Nothing of the work runs while what it changed is read: every process of its user is stopped first.
WU=$(id -u agent 2>/dev/null || echo 1001) i=0
# Killed again and again while any is left (a process can start another); if some still run after 5 s, nothing is read
# or sent back at all (review L-E): what they could still change is not what the work left.
command -v ps >/dev/null && command -v pkill >/dev/null || { printf 'pavilion: this image has no ps or pkill; nothing was sent back\n'; exit 74; }
# One that has ended and only waits to be collected (Z) runs nothing.
while ps -o stat= -U "$WU" -u "$WU" 2>/dev/null | grep -qv '^Z'; do
  [ "$i" -ge 50 ] && { printf 'pavilion: some of the work'"'"'s processes could not be stopped; nothing was sent back\n'; exit 74; }
  pkill -KILL -u "$WU" 2>/dev/null; pkill -KILL -U "$WU" 2>/dev/null; sleep 0.1; i=$((i + 1))
done
printf '%s\n' "${PAVILION_BRING:-}" | while IFS='|' read -r n kind dir fmt sha ref; do
  [ -n "${n:-}" ] || continue
  G="$S/$n.git" T="$W/$dir" over=""
  read -r _ up < "$S/$n.base" 2>/dev/null || up=none
  g() { git --git-dir="$G" --work-tree="$T" "$@"; }
  if [ ! -d "$T" ]; then printf 'pavilion-result: {"n":%s,"over":"its folder is gone"}\n' "$n"; continue; fi
  if [ -L "$W" ] || [ -L "$T" ] || [ "$(realpath -e "$T" 2>/dev/null)" != "$T" ]; then printf 'pavilion-result: {"n":%s,"over":"its folder became a link; nothing read"}\n' "$n"; continue; fi
  g add -A >/dev/null 2>&1
  g diff --cached --binary HEAD > "$O/$n.patch" 2>/dev/null
  st=$(g diff --cached --name-status HEAD 2>/dev/null)
  a=$(printf '%s\n' "$st" | grep -c '^A') m=$(printf '%s\n' "$st" | grep -c '^[MRT]') d=$(printf '%s\n' "$st" | grep -c '^D')
  g diff --cached --name-only -z --diff-filter=AMRT HEAD > "$O/$n.list" 2>/dev/null
  if [ -s "$O/$n.list" ]; then tar -C "$T" --null --verbatim-files-from --no-recursion -T "$O/$n.list" -czf "$O/$n.tgz" 2>/dev/null || over="its files couldn't be bundled"; fi
  ps=$(wc -c < "$O/$n.patch" | tr -d ' ') bs=0
  [ -f "$O/$n.tgz" ] && bs=$(wc -c < "$O/$n.tgz" | tr -d ' ')
  if [ "$ps" -gt "$PMAX" ]; then over="its patch is over $((PMAX / 1048576)) MB"; ps=0
  elif [ "$ps" -gt 0 ]; then python3 -I "$O/http.py" put "$B/work/out/$n.patch" "$O/$n.patch" >/dev/null 2>&1 || { over="its patch couldn't be sent"; ps=0; }; fi
  if [ "$bs" -gt "$BMAX" ]; then over="${over:+$over; }its files are over $((BMAX / 1048576)) MB"; bs=0
  elif [ "$bs" -gt 0 ]; then python3 -I "$O/http.py" put "$B/work/out/$n.tgz" "$O/$n.tgz" >/dev/null 2>&1 || { over="${over:+$over; }its files couldn't be sent"; bs=0; }; fi
  [ "$up" = none ] && up=null || up="\"$up\""
  printf 'pavilion-result: {"n":%s,"base":%s,"added":%s,"changed":%s,"removed":%s,"patch_bytes":%s,"bundle_bytes":%s,"over":"%s"}\n' "$n" "$up" "$a" "$m" "$d" "$ps" "$bs" "$over"
done
"#;

/// The result lines of step 4 (only its own output is read: the work's can't speak for it).
pub fn parse_results(out: &str, count: usize) -> Vec<Value> {
    let mut v: Vec<Value> = vec![];
    for l in out.lines() {
        let Some(j) = l.strip_prefix("pavilion-result: ") else { continue };
        let Ok(x) = serde_json::from_str::<Value>(j) else { continue };
        let Some(n) = x["n"].as_u64().map(|n| n as usize).filter(|n| *n < count) else { continue };
        if v.iter().any(|y| y["n"].as_u64() == Some(n as u64)) { continue; }
        let num = |k: &str| x[k].as_u64().unwrap_or(0);
        let base = x["base"].as_str().filter(|s| agent::sha_ok(s)).map(String::from);
        v.push(json!({ "n": n, "base": base, "added": num("added"), "changed": num("changed"), "removed": num("removed"), "patch_bytes": num("patch_bytes"),
            "bundle_bytes": num("bundle_bytes"), "over": x["over"].as_str().filter(|s| !s.is_empty()).map(|s| s.chars().take(200).collect::<String>()) }));
    }
    v
}

/// The environment every step gets (the broker's address is filled in by sandbox.rs): the plan, the scripts' helper,
/// and for the run the command or the agent's prompt and its harness's placeholders. Never a token.
pub fn env(j: &RemoteJob) -> Vec<(String, String)> {
    let mut e: Vec<(String, String)> = vec![
        ("PAVILION_BRING".into(), bring_lines(j)),
        ("PAVILION_HTTP_PY_B64".into(), STANDARD.encode(HTTP_PY)),
        ("PAVILION_TIMEOUT_S".into(), j.timeout_s.to_string()),
        ("PAVILION_REQUESTED_BY".into(), j.requested_by.clone()),
        ("PAVILION_PATCH_MAX".into(), (10 * 1024 * 1024).to_string()),
        ("PAVILION_BUNDLE_MAX".into(), crate::broker::WORK_OUT_MAX.to_string()),
    ];
    if j.bring.len() == 1 { e.push(("PAVILION_START".into(), j.bring[0].dir.clone())); }
    match &j.what {
        What::Command(c) => { e.push(("PAVILION_WHAT".into(), "command".into())); e.push(("PAVILION_CMD_B64".into(), STANDARD.encode(c))); }
        What::Agent { prompt, harness, model } => {
            e.push(("PAVILION_WHAT".into(), "agent".into()));
            e.push(("PAVILION_PROMPT_B64".into(), STANDARD.encode(prompt)));
            let key = j.slot.as_deref().is_some_and(crate::accounts::slot_is_key);
            if key { e.push(("PAVILION_HARNESS".into(), (*harness).into())); }
            e.extend(agent::harness_env_for(harness, model.as_deref(), Account::Slot, crate::accounts::key_kind(j.slot.as_deref())));
            // The person's own work on their own slot: their service keys (Prson) come along, through the broker.
            if j.slot.is_some() { e.extend(agent::service_env(&j.job)); }
        }
    }
    e
}

/// The sandbox's flags and size, as for every job (sandbox.rs): only the fields the flags read.
fn spec_for(j: &RemoteJob, image: &str) -> JobSpec {
    JobSpec { job: j.job.clone(), project: j.project.clone(), image: image.into(), cmd: String::new(), cpus: j.cpus, memory_mib: j.memory_mib,
        timeout_s: j.timeout_s, grants: j.grants.clone(), env: vec![], warm: None, slot: j.slot.clone(), packages: vec![], rosetta: false, private: vec![] }
}

/// `run -d` of the VM: this node's labels and flags (no host folder, no DNS, its own host-only network), the image's own
/// user, the broker's address and the job's environment, kept up by `sleep` while the steps run in it.
fn start_args(rt: &Runtime, name: &str, j: &RemoteJob, image: &str, env: &SandboxEnv) -> Vec<String> {
    let mut a: Vec<String> = vec!["run".into(), "-d".into()];
    if *rt == Runtime::Apple { a.extend(["--progress".into(), "none".into()]); }
    a.extend(sandbox::sandbox_flags(rt, name, &spec_for(j, image)));
    for x in ["--label", &format!("pavilion.job={}", j.job), "--label", &format!("pavilion.project={}", j.project), "--label", "pavilion.kind=remote"] { a.push(x.to_string()); }
    a.extend(env.args());
    // The sandbox's first process is root's: it can't be stopped from inside, so as the work's user's it would count as work
    // still running (nothing was ever sent back, found 7 Dec 2026), and the work could hide in it.
    a.extend(["--user".into(), "0:0".into()]);
    a.extend([image.to_string(), "sleep".into(), (j.timeout_s + 2 * STEP_S + 300).to_string()]);
    a
}
/// The VM's environment: the broker's address and the job's own.
fn start_env(j: &RemoteJob, broker: &str) -> SandboxEnv {
    let mut e = SandboxEnv::new(&env(j), broker);
    e.add("PAVILION_BROKER", broker.into());
    e.add("PAVILION_JOB", j.job.clone());
    e
}
/// The worker image's own user (node/images/dev/Dockerfile).
const WORK_USER: &str = "agent";
/// `exec` of one step: `sh -c <the step's fixed script>`, as root or the work's user; extra variables for that process only.
fn exec_args(name: &str, script: &str, root: bool, extra: &SandboxEnv) -> Vec<String> {
    let mut a: Vec<String> = vec!["exec".into()];
    a.extend(["--user".into(), if root { "0:0" } else { WORK_USER }.into()]);
    a.extend(extra.args());
    a.extend([name.to_string(), "sh".into(), "-c".into(), script.to_string()]);
    a
}

/// Runs one piece of work. The outcome is the run step's (its exit code and output, with the other steps' lines around
/// it); the result is what step 4 said came back.
pub async fn run(j: RemoteJob, image: &str, gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey) -> anyhow::Result<(sandbox::Outcome, Value)> {
    let rt = sandbox::detect()?;
    let name = crate::sandbox::box_of(&j.job);
    let (gw, sub) = sandbox::make_network(&rt, &name, &format!("pavilion.job={}", j.job)).await?;
    let token: String = (0..32).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    let door = Arc::new(WorkDoor { phase: std::sync::atomic::AtomicU8::new(WORK_IN), out_token: token.clone() });
    if j.slot.is_some() { crate::accounts::set_budget(&j.job, j.budget); }
    if let (What::Agent { prompt, harness, model }, false) = (&j.what, j.slot.as_deref().map_or(true, crate::accounts::slot_is_key)) {
        crate::plan_box::expect(&j.job, crate::plan_box::Ask { harness, model: model.clone(), prompt: prompt.clone(), timeout_s: j.timeout_s, place: None });
        crate::plan_box::place(&j.job, crate::plan_box::Place::Box { name: name.clone(), user: Some(WORK_USER) });
    }
    let broker = Arc::new(Broker { private: vec![], packages: vec![], gate: gate.into(), pavilion: pavilion.into(), job: j.job.clone(), key, grants: j.grants.clone(), subnet: sub,
        http: crate::tls::builder().redirect(reqwest::redirect::Policy::none()).build()?, role: None, work: Some(door.clone()),
        slot: j.slot.as_deref().and_then(|s| crate::accounts::door_for(s, &j.job)).map(Arc::new) });
    let (port, broker_task) = match broker.serve().await { Ok(x) => x, Err(e) => { sandbox::remove_named(&name).await; return Err(e); } };
    let base = format!("http://{gw}:{port}");
    let r = steps(&rt, &name, &j, image, &base, &door, &token).await;
    door.phase.store(WORK_DONE, Ordering::SeqCst);
    broker_task.abort();
    sandbox::remove_named(&name).await; // the VM, its disk and its network: nothing is kept
    crate::accounts::clear_budget(&j.job);
    crate::plan_box::forget(&j.job);
    r
}

/// What is held of a step's output, per stream: the last megabyte. Only 16,000 characters are sent, and the results' lines
/// come last; a step that printed without end filled this computer's memory (audit 7 Dec 2026).
const STEP_OUTPUT: usize = 1 << 20;

async fn steps(rt: &Runtime, name: &str, j: &RemoteJob, image: &str, base: &str, door: &WorkDoor, token: &str) -> anyhow::Result<(sandbox::Outcome, Value)> {
    let cli = rt.cli();
    let go = |args: Vec<String>, env: SandboxEnv, t: u64, note: String| async move {
        let (c, input) = env.command(cli, &args);
        sandbox::finish(sandbox::output_fed(c, input, STEP_OUTPUT, None), t, note).await
    };
    let step = |script: &str, root: bool, extra: &SandboxEnv| exec_args(name, script, root, extra);
    let none = SandboxEnv::default();
    let env = start_env(j, base);
    let (c, o, n) = go(start_args(rt, name, j, image, &env), env, 300, String::new()).await;
    if c != 0 { anyhow::bail!("couldn't start the sandbox: {}", if n.is_empty() { o.trim().chars().take(400).collect::<String>() } else { n }); }
    let describe = format!("sandbox: {} · fresh, {image}", rt.describe());
    // 1. Bring in, as the work's own user; 2. note it as sent, as root.
    let (c1, o1, n1) = go(step(BRING_SCRIPT, false, &none), none.clone(), STEP_S, String::new()).await;
    if c1 != 0 { return Ok((sandbox::Outcome { exit_code: if c1 > 0 { c1 } else { 71 }, output: sandbox::tail(o1), note: if n1.is_empty() { "couldn't bring everything in".into() } else { n1 } }, json!({ "brought": [] }))); }
    let (c2, o2, _) = go(step(SNAPSHOT_SCRIPT, true, &none), none.clone(), STEP_S, String::new()).await;
    if c2 != 0 { return Ok((sandbox::Outcome { exit_code: 72, output: sandbox::tail(format!("{o1}{o2}")), note: "couldn't note what was sent".into() }, json!({ "brought": [] }))); }
    // 3. Run: grants and the slot open, nothing of /work.
    door.phase.store(WORK_RUN, Ordering::SeqCst);
    let (c3, o3, n3) = go(step(&format!("{}{RUN_SCRIPT}", agent::PLAN_TURN), false, &none), none.clone(), j.timeout_s + 60, describe).await;
    // What the work left running is stopped as its own user first: on Linux the sandbox's root may not signal another user.
    let _ = go(step("kill -KILL -1", false, &none), none.clone(), 30, String::new()).await;
    // 4. Send back, as root, with the token only that process holds.
    door.phase.store(WORK_OUT, Ordering::SeqCst);
    let mut held = SandboxEnv::default(); held.add("PAVILION_OUT_TOKEN", token.into());
    let (_, o4, _) = go(step(RETURN_SCRIPT, true, &held), held, STEP_S, String::new()).await;
    door.phase.store(WORK_DONE, Ordering::SeqCst);
    let brought = parse_results(&o4, j.bring.len());
    let shown: String = o4.lines().filter(|l| !l.starts_with("pavilion-result: ")).collect::<Vec<_>>().join("\n");
    let output = sandbox::tail(format!("{o1}{o3}{}", if shown.trim().is_empty() { String::new() } else { format!("\n{shown}\n") }));
    Ok((sandbox::Outcome { exit_code: c3, output, note: n3 }, json!({ "brought": brought })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }
    fn envelope() -> Value {
        json!({ "v": 1, "kind": "remote", "job": "job_r1", "project": "site", "machine": "mch_1", "seq": 3, "expiresAt": now() + 60_000, "image": "",
            "cmd": "[remote work]", "cpus": 2, "memoryMiB": 2048, "timeoutS": 600, "requestedBy": { "key": "k", "name": "Ana" }, "grants": [],
            "origin": "member-agent",
            "remote": { "origin": "member-agent", "work": "wrk_0123456789abcdef", "what": { "command": "make test" }, "bring": [
                { "kind": "folder", "n": 0, "as": "app", "sha256": "a".repeat(64), "size": 1234, "format": "tgz" },
                { "kind": "git", "n": 1, "as": "lib", "url": "https://github.com/acme/lib", "ref": "main" },
                { "kind": "project_files", "n": 2, "as": "project" } ], "timeoutS": 600 } })
    }
    fn with(path: &[&str], v: Value) -> Value { let mut e = envelope(); let mut x = &mut e; for p in &path[..path.len() - 1] { x = if let Ok(i) = p.parse::<usize>() { &mut x[i] } else { &mut x[*p] }; } x[path[path.len() - 1]] = v; e }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_steps_output_is_held_to_its_last_part() {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "head -c 3000000 /dev/zero | tr '\\0' a; echo; echo 'pavilion-result: last'; echo oops >&2; exit 3"]);
        let o = sandbox::output_tail(c, 1000, None).await.unwrap();
        assert!(o.stdout.len() == 1000 && o.stdout.ends_with(b"\npavilion-result: last\n"));
        assert_eq!((o.stderr.as_slice(), o.status.code()), (&b"oops\n"[..], Some(3)));
    }

    #[test]
    fn a_checked_envelope_becomes_a_job() {
        let j = validate(&envelope(), now()).unwrap();
        assert_eq!(j.what, What::Command("make test".into()));
        assert_eq!(j.bring.len(), 3);
        assert_eq!(j.bring[1].kind, Kind::Git { url: "https://github.com/acme/lib".into(), git_ref: "main".into() });
        assert_eq!(bring_lines(&j), format!("0|folder|app|tgz|{}|\n1|git|lib|-|-|main\n2|project_files|project|-|-|", "a".repeat(64)));
    }

    #[test]
    fn nothing_in_the_request_names_a_host_path_an_image_or_a_warm_sandbox() {
        // Folder names are one plain name in /work: no path, no parent, no home, no option.
        for bad in ["../etc", "/Users/bruno", "a/b", "~", "-rf", ".ssh", "", "a b", "x\n"] {
            assert!(validate(&with(&["remote", "bring", "0", "as"], json!(bad)), now()).is_err(), "{bad:?} passed");
        }
        // An image, a warm sandbox, or a kind of thing to bring that is a path: refused.
        assert!(validate(&with(&["image"], json!("docker.io/library/alpine:3")), now()).unwrap_err().contains("names no image"));
        assert!(validate(&with(&["warm"], json!({ "key": "p/tsk_1", "keepS": 60 })), now()).unwrap_err().contains("fresh sandbox"));
        assert!(validate(&with(&["remote", "bring", "0", "kind"], json!("host_path")), now()).is_err());
        // Repositories: https names only — never file://, ssh, a local path, a user, a port or an option.
        for bad in ["file:///Users/bruno/repo", "/Users/bruno/repo", "git@github.com:a/b.git", "https://user:pw@github.com/a/b", "https://github.com:22/a/b",
            "https://localhost/a", "https://github.com/../etc", "https://github.com/-u/x", "http://github.com/a/b", "https://github.com/a/b?x=1"] {
            assert!(validate(&with(&["remote", "bring", "1", "url"], json!(bad)), now()).is_err(), "{bad:?} passed");
        }
        for bad in ["--upload-pack=sh", "-x", "a..b", "a b", "a;b", "$(id)", "a/../b", "/abs", "a//b", ".hidden"] {
            assert!(validate(&with(&["remote", "bring", "1", "ref"], json!(bad)), now()).is_err(), "{bad:?} passed");
        }
        assert!(validate(&with(&["remote", "bring", "1", "ref"], json!("HEAD")), now()).is_ok());
        // Out of order, too many, or twice the same folder.
        assert!(validate(&with(&["remote", "bring", "1", "n"], json!(5)), now()).is_err());
        assert!(validate(&with(&["remote", "bring", "1", "as"], json!("APP")), now()).unwrap_err().contains("two things"));
    }

    #[test]
    fn the_sandbox_has_no_host_mount_and_runs_in_the_nodes_own_image() {
        let j = validate(&envelope(), now()).unwrap();
        for rt in [Runtime::Apple, Runtime::Podman { oci: "krun" }] {
            let env = start_env(&j, "http://10.89.3.1:47100");
            let a = start_args(&rt, "pav-job_r1", &j, "pavilion-dev:2", &env);
            let s = a.join(" ");
            for f in ["--mount", "-v", "--volume", "--privileged", "--network=host", "--pid=host", "--userns=host", "/Users", "/home/", "/var/run"] {
                assert!(!a.iter().any(|x| x == f || x.starts_with(&format!("{f}="))) && !s.contains(f), "{f} in {s}");
            }
            assert!(a.windows(2).any(|w| w[0] == "--network" && w[1] == "pav-job_r1"), "its own network: {s}");
            assert!(a.contains(&"pavilion-dev:2".to_string()) && a.last().map(|x| x.parse::<u64>().is_ok()).unwrap_or(false));
            // A bare -e KEY is one of the node's own names, with its value set on the tool (else this computer's own
            // value would be copied in).
            let (tool, _) = env.command(rt.cli(), &a);
            let set: std::collections::HashMap<String, String> = tool.as_std().get_envs().filter_map(|(k, v)| Some((k.to_string_lossy().to_string(), v?.to_string_lossy().to_string()))).collect();
            for w in a.windows(2) { if w[0] == "-e" { assert!(w[1].contains('=') || w[1].starts_with("PAVILION_") && set.contains_key(&w[1]), "{}", w[1]); } }
            assert_eq!(set["PAVILION_BROKER"], "http://10.89.3.1:47100");
        }
        let e = exec_args("pav-job_r1", RUN_SCRIPT, false, &SandboxEnv::default());
        assert_eq!(&e[..6], &["exec", "--user", "agent", "pav-job_r1", "sh", "-c"], "the work is never root's");
        let s = start_args(&Runtime::Apple, "pav-job_r1", &j, "pavilion-dev:2", &start_env(&j, "http://g:1"));
        assert!(s.windows(2).any(|w| w == ["--user", "0:0"]), "the first process is not the work's user's: {s:?}");
        let mut held = SandboxEnv::default(); held.add("PAVILION_OUT_TOKEN", "t".into());
        let r = exec_args("pav-job_r1", RETURN_SCRIPT, true, &held);
        assert_eq!(&r[..6], &["exec", "--user", "0:0", "-e", "PAVILION_OUT_TOKEN", "pav-job_r1"], "the token isn't on the command line");
    }

    #[test]
    fn the_command_and_the_prompt_never_reach_a_command_line() {
        let j = validate(&with(&["remote", "what"], json!({ "command": "echo $HOME; rm -rf / # '\"`x`" })), now()).unwrap();
        let e = env(&j);
        let cmd = e.iter().find(|(k, _)| k == "PAVILION_CMD_B64").unwrap();
        assert_eq!(STANDARD.decode(&cmd.1).unwrap(), b"echo $HOME; rm -rf / # '\"`x`");
        for script in [BRING_SCRIPT, SNAPSHOT_SCRIPT, RUN_SCRIPT, RETURN_SCRIPT] { assert!(!script.contains("rm -rf /\n") && !script.contains("echo $HOME")); }
        let a = start_args(&Runtime::Apple, "pav-x", &j, "pavilion-dev:2", &start_env(&j, "http://g:1"));
        assert!(!a.iter().any(|x| x.contains("rm -rf") || x.contains(&cmd.1)), "the command went on a command line, base64 or not");
    }

    #[test]
    fn an_agent_turn_runs_on_the_members_own_slot_only() {
        let agent = |extra: Value| { let mut e = with(&["remote", "what"], json!({ "agent": { "prompt": "fix the tests", "harness": "claude-code" } })); if let (Some(r), Some(x)) = (e["remote"].as_object_mut(), extra.as_object()) { r.extend(x.clone()); } e };
        assert!(validate(&agent(json!({})), now()).unwrap_err().contains("own slot"));
        let j = validate(&agent(json!({ "account": "slot", "slot": "slt_abc123", "harness": "claude-code" })), now()).unwrap();
        assert_eq!(j.slot.as_deref(), Some("slt_abc123"));
        let e = env(&j);
        assert!(e.iter().any(|(k, v)| k == "PAVILION_HARNESS" && v == "plan") && !e.iter().any(|(k, _)| k.starts_with("ANTHROPIC") || k.starts_with("CLAUDE")), "its tool runs in the login VM: {e:?}");
        assert!(validate(&with(&["remote", "account"], json!("slot")), now()).is_err(), "a command on a slot");
    }

    #[test]
    fn an_auto_approval_holds_only_by_this_machines_own_ceiling_and_time() {
        use crate::ceiling::Remote;
        let t = 1_800_000_000_000u64;
        let a = json!({ "auto": true, "asked_at": t - 20 * 60_000, "kind": "work" });
        let unattended = Remote { unattended: true, work_after_s: Some(15 * 60), media_after_s: None, media_on_host: false };
        let seen = Some(t - 20 * 60_000);
        assert!(auto_ok(&a, false, &unattended, t, seen).is_ok());
        // A forged one: this computer has somebody at it, or allows no auto-approval, or not for this kind, or too soon.
        assert!(auto_ok(&a, false, &Remote { unattended: false, ..unattended }, t, seen).unwrap_err().contains("doesn't let"));
        assert!(auto_ok(&a, false, &Remote::default(), t, seen).is_err());
        assert!(auto_ok(&json!({ "auto": true, "asked_at": t - 20 * 60_000, "kind": "media" }), true, &unattended, t, seen).is_err());
        assert!(auto_ok(&json!({ "auto": false, "asked_at": 1, "kind": "work" }), false, &unattended, t, seen).is_err());
        // Timed from when this node heard of it, whatever the Gate says it asked: an old asked_at with a recent first sight
        // is too soon; a request this node never heard of is refused.
        assert!(auto_ok(&json!({ "auto": true, "asked_at": t - 86_400_000, "kind": "work" }), false, &unattended, t, Some(t - 60_000)).unwrap_err().contains("too soon"));
        assert!(auto_ok(&a, false, &unattended, t, None).unwrap_err().contains("never heard"));
        assert!(auto_ok(&a, false, &unattended, t, Some(t + 1)).is_err());
        // Origin is required on the job; missing or other with a work id: refused.
        assert!(validate(&with(&["origin"], json!(null)), now()).unwrap_err().contains("origin member-agent"));
        assert!(validate(&with(&["remote", "origin"], json!("person")), now()).is_err());
        assert!(validate(&with(&["remote", "work"], json!("../x")), now()).is_err());
        // And the envelope check uses it: with no ceiling here (the tests' default), an auto-approved job is refused.
        let e = with(&["remote", "approval"], json!({ "auto": true, "asked_at": now() - 3_600_000, "kind": "work" }));
        assert!(validate(&e, now()).unwrap_err().contains("doesn't let"));
    }

    #[test]
    fn only_the_return_steps_own_lines_say_what_came_back() {
        let out = "pavilion-result: {\"n\":0,\"base\":null,\"added\":1,\"changed\":2,\"removed\":0,\"patch_bytes\":300,\"bundle_bytes\":900,\"over\":\"\"}\n\
                   pavilion-result: {\"n\":0,\"added\":99}\npavilion-result: {\"n\":9}\npavilion-result: not json\n";
        let v = parse_results(out, 1);
        assert_eq!(v, vec![json!({ "n": 0, "base": null, "added": 1, "changed": 2, "removed": 0, "patch_bytes": 300, "bundle_bytes": 900, "over": null })]);
    }

    #[test]
    fn the_steps_scripts_hold_what_they_promise() {
        // Bringing in: hashes checked, zips checked for entries outside their folder, tar without owners; git through the broker only.
        assert!(BRING_SCRIPT.contains("sha256sum") && BRING_SCRIPT.contains("--no-same-owner") && BRING_SCRIPT.contains("\"$B/work/git/$n\""));
        assert!(HTTP_PY.contains("points outside its folder"));
        // The snapshot and the return run as root in a 700 folder; the return sends with the step's token.
        assert!(SNAPSHOT_SCRIPT.contains("chmod 700") && RETURN_SCRIPT.contains("$B/work/out/$n.patch") && HTTP_PY.contains("PAVILION_OUT_TOKEN"));
        // Security review of 30 Nov 2026 (L1): the work's processes are stopped before its changes are read; no link is
        // followed for /work or a folder; a file list is read as names, never as options; git trusts each folder by name only.
        assert!(RETURN_SCRIPT.find("pkill -KILL -u").unwrap() < RETURN_SCRIPT.find("diff --cached").unwrap());
        // Killed in a loop; survivors mean nothing is sent back (review L-E).
        assert!(RETURN_SCRIPT.contains("while ps -o stat= -U \"$WU\" -u \"$WU\"") && RETURN_SCRIPT.contains("nothing was sent back") && RETURN_SCRIPT.contains("exit 74"));
        for s in [SNAPSHOT_SCRIPT, RETURN_SCRIPT] { assert!(s.contains(r#"[ -L "$T" ]"#) && s.contains(r#"[ -L "$W" ]"#) && s.contains("realpath -e")); }
        assert!(RETURN_SCRIPT.contains("--verbatim-files-from") && !SNAPSHOT_SCRIPT.contains("safe.directory '*'") && SNAPSHOT_SCRIPT.contains(r#"safe.directory "$T""#));
        // Nothing pushes.
        for s in [BRING_SCRIPT, SNAPSHOT_SCRIPT, RUN_SCRIPT, RETURN_SCRIPT] { assert!(!s.contains("git push") && !s.contains("receive-pack")); }
    }
}
