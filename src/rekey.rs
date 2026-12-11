//! A new key when this machine's key moves into the Keychain (security audit 3 Dec 2026, M4, and its review): copies
//! of the old `node.key` file (a backup, a sync tool, an APFS snapshot) must stop working, so the move doesn't copy the
//! key, it replaces it. Once this version has reached the pavilion (link.rs, after rollback.rs is satisfied):
//!
//!   1. a new Ed25519 key is made and kept in its own Keychain item, waiting (state.rs `rekey_plan`);
//!   2. `POST /p/<pav>/node/rekey`, signed with the old key, carries the new public key and the new key's signature over
//!      `pavilion-machine-rekey-v1\n<pavilion>\n<machine>\n<old key id>\n<new key id>` (gate/src/machine-rekey.ts);
//!      the Gate checks both, switches the machine to the new key and refuses the old one from then on;
//!   3. only then does the new key become the machine's (Keychain), and the file goes (state.rs `rekey_done`).
//!
//! Crash-safe: until step 3 the old key keeps working and the waiting key is reused. Cut short after the Gate switched
//! but before step 3, the old key is refused: the next start asks again signed with the waiting key, which the Gate
//! answers "already" (the move is idempotent), and step 3 runs. A Gate without the route (404) leaves everything as
//! it was, said, and tried again at the next connection.
use crate::signing::{b64, key_id, signed_headers};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

pub const PREFIX: &str = "pavilion-machine-rekey-v1";

/// What the new key signs: which pavilion, which machine, from which key to which.
pub fn proof_message(pavilion: &str, machine: &str, old_id: &str, new_id: &str) -> String { format!("{PREFIX}\n{pavilion}\n{machine}\n{old_id}\n{new_id}") }
/// The request's body.
pub fn body(pavilion: &str, machine: &str, old: &SigningKey, new: &SigningKey) -> Value {
    let (oid, nid) = (key_id(&old.verifying_key()), key_id(&new.verifying_key()));
    json!({ "publicKey": b64(new.verifying_key().as_bytes()), "proof": b64(&new.sign(proof_message(pavilion, machine, &oid, &nid).as_bytes()).to_bytes()) })
}

/// How one try went.
#[derive(Debug, PartialEq)]
pub enum Answer { Took, NotThisKey, NoRoute, Refused(String) }
pub fn answer(status: u16, v: &Value) -> Answer {
    match status {
        200 if v["ok"] == true => Answer::Took,
        401 => Answer::NotThisKey,
        404 | 405 => Answer::NoRoute,
        s => Answer::Refused(v["error"].as_str().map(|e| e.chars().filter(|c| !c.is_control()).take(200).collect()).unwrap_or_else(|| format!("HTTP {s}"))),
    }
}

async fn send(gate: &str, path: &str, signer: &SigningKey, body: &[u8]) -> Result<Answer, String> {
    let url = reqwest::Url::parse(gate).map_err(|e| e.to_string())?;
    let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let http = crate::tls::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(30)).build().map_err(|e| e.to_string())?;
    let mut rb = http.post(format!("{}{path}", gate.trim_end_matches('/'))).header("content-type", "application/json").body(body.to_vec());
    // Signed with exactly this key: `signed_headers` would swap in a key this run already moved to.
    for (k, v) in signed_headers(signer, &host, "POST", path, body) { rb = rb.header(k, v); }
    let r = rb.send().await.map_err(|e| format!("the pavilion: {e}"))?;
    let status = r.status().as_u16();
    Ok(answer(status, &r.json().await.unwrap_or(json!({}))))
}

/// Does this node's key move if it has one to do. Returns what to say, if anything.
pub async fn run(st: &crate::state::State) -> Option<String> {
    let (old, new) = match crate::state::rekey_plan() { Ok(Some(p)) => p, Ok(None) => return None, Err(e) => return Some(format!("the key stays in its file for now: {e}")) };
    // The old key's word that the new one follows it, for viewers who remember the old one (key_moves.rs).
    if let Err(e) = crate::key_moves::note(st, &old, &new) { eprintln!("key: couldn't keep the old key's word for the new one ({e:#}): viewers will be told of a new key"); }
    let path = format!("/p/{}/node/rekey", st.pavilion);
    let b = serde_json::to_vec(&body(&st.pavilion, &st.machine, &old, &new)).unwrap_or_default();
    // The old key first; if the pavilion no longer knows it, it may have taken the new one already (a move cut short).
    let mut said = String::new();
    for signer in [&old, &new] {
        match send(&st.gate, &path, signer, &b).await {
            Ok(Answer::Took) => return Some(match crate::state::rekey_done(&old, &new) { Ok(s) => s, Err(e) => format!("the pavilion took the new key, but {e}") }),
            Ok(Answer::NotThisKey) => continue,
            Ok(Answer::NoRoute) => return Some("the pavilion doesn't take a new machine key yet (its Gate is older); the old key stays in use".into()),
            Ok(Answer::Refused(e)) => { said = format!("the pavilion refused the new key: {e}"); break; }
            Err(e) => { said = e; break; }
        }
    }
    Some(if said.is_empty() { "the pavilion took neither key for the move; the old key stays in use".into() } else { format!("{said}; the old key stays in use, tried again at the next connection") })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;
    /// The new key (seed 2) and its proof for acme/mch_one from the seed-1 key: deterministic Ed25519.
    const VECTOR: (&str, &str) = ("gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q", "PzqVXAgzfjLUTc0jx4H3iOEAfiSrYF2Y5mSvm08vgCgYtUwaNP84MGTfqE4rFMkzLzemcOGpgq2dy53Q_vMQAA");

    #[test]
    fn the_new_key_signs_where_it_goes_and_the_answers_read_right() {
        let (old, new) = (SigningKey::from_bytes(&[1u8; 32]), SigningKey::from_bytes(&[2u8; 32]));
        let b = body("acme", "mch_one", &old, &new);
        assert_eq!(b["publicKey"], b64(new.verifying_key().as_bytes()));
        let sig = ed25519_dalek::Signature::from_slice(&crate::signing::unb64(b["proof"].as_str().unwrap()).unwrap()).unwrap();
        let msg = proof_message("acme", "mch_one", &key_id(&old.verifying_key()), &key_id(&new.verifying_key()));
        assert!(new.verifying_key().verify(msg.as_bytes(), &sig).is_ok());
        assert!(old.verifying_key().verify(msg.as_bytes(), &sig).is_err());
        // The same string the Gate checks (gate/src/machine-rekey.ts REKEY_PREFIX).
        assert!(msg.starts_with("pavilion-machine-rekey-v1\nacme\nmch_one\n"));
        // The vector gate/test/machine-rekey.test.ts checks too (keys from seeds 1 and 2).
        assert_eq!(b, json!({ "publicKey": VECTOR.0, "proof": VECTOR.1 }));
        assert_eq!(answer(200, &json!({ "ok": true })), Answer::Took);
        assert_eq!(answer(200, &json!({})), Answer::Refused("HTTP 200".into()));
        assert_eq!(answer(401, &json!({ "error": "this key is not a machine of this pavilion" })), Answer::NotThisKey);
        assert_eq!(answer(404, &json!({})), Answer::NoRoute);
        assert_eq!(answer(400, &json!({ "error": "bad\u{1b}proof" })), Answer::Refused("badproof".into()));
    }
}
