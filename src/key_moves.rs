//! This machine's past keys, each vouching for the next (docs/STREAMS.md §2f). When the node moves its key into the
//! Keychain (rekey.rs) it makes a new one, and a browser or phone that remembered the old key would warn of a new
//! machine key. So the old key, before it is destroyed, signs which key follows it, and the new key signs the same:
//!
//! ```text
//! pavilion-machine-moved-v1 \n <pavilion> \n <machine> \n <old public key> \n <new public key> \n <at, ms>
//! ```
//! Kept here (`key-moves.json`, public keys and signatures only) and reported in the inventory; the Gate passes on the
//! ones that lead to the machine's key now. The viewer checks them itself.
use crate::signing::b64;
use crate::state::State;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const PREFIX: &str = "pavilion-machine-moved-v1";
pub const MAX: usize = 8;

pub fn make(pavilion: &str, machine: &str, old: &SigningKey, new: &SigningKey, at: u64) -> Value {
    let (from, to) = (b64(old.verifying_key().as_bytes()), b64(new.verifying_key().as_bytes()));
    let m = format!("{PREFIX}\n{pavilion}\n{machine}\n{from}\n{to}\n{at}");
    json!({ "from": from, "to": to, "at": at, "old": b64(&old.sign(m.as_bytes()).to_bytes()), "new": b64(&new.sign(m.as_bytes()).to_bytes()) })
}
fn file() -> PathBuf { crate::state::dir().join("key-moves.json") }
fn read(f: &Path, st: &State) -> Vec<Value> {
    std::fs::read(f).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(|v| v["pavilion"] == st.pavilion.as_str() && v["machine"] == st.machine.as_str()).and_then(|v| v["moves"].as_array().cloned()).unwrap_or_default()
}
/// Before the pavilion is asked to take the new key: a crash after that must not lose the old key's word. A move that
/// never happens is harmless, since it leads to a key the machine doesn't have.
pub fn note(st: &State, old: &SigningKey, new: &SigningKey) -> anyhow::Result<()> { note_in(&file(), st, old, new, crate::orders::now_ms()) }
fn note_in(f: &Path, st: &State, old: &SigningKey, new: &SigningKey, at: u64) -> anyhow::Result<()> {
    let mut l = read(f, st);
    let m = make(&st.pavilion, &st.machine, old, new, at);
    if l.iter().any(|x| x["from"] == m["from"] && x["to"] == m["to"]) { return Ok(()); }
    l.push(m);
    let l = l.split_off(l.len().saturating_sub(MAX));
    crate::state::write_private(&f.to_path_buf(), &serde_json::to_vec_pretty(&json!({ "pavilion": st.pavilion, "machine": st.machine, "moves": l }))?)
}
/// For the inventory.
pub fn list(st: &State) -> Vec<Value> { read(&file(), st) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shared_vector_and_the_kept_list() {
        let k = |n: u8| SigningKey::from_bytes(&[n; 32]);
        // gate/test/machine-moves.test.ts checks the same.
        let m = make("acme", "mch_one", &k(1), &k(2), 1_800_000_000_000);
        assert_eq!(m["old"], "dR4a74nxnRa2MqsP--XWUqYXMFaNbJ_yQU8o1fk6YFG-rISsi1bpjwzQUlIQN-mhtBOsOxqBumwmqYG92BeKDQ");
        assert_eq!(m["new"], "t68DD0t05-TWIpJvUUpscm1BnUdS9AA1f2HrP0HwsliPSzDBypkjW-NlWmyOPVdhQ3CMpioOJu0Uqio9BdXSAg");
        let d = std::env::temp_dir().join(format!("moves-{}", crate::signing::random_b64(9)));
        std::fs::create_dir_all(&d).unwrap();
        let (f, st) = (d.join("k.json"), crate::link_sign::tests::st());
        for _ in 0..2 { note_in(&f, &st, &k(1), &k(2), 5).unwrap(); }
        assert_eq!(read(&f, &st).len(), 1, "asked again, noted once");
        for n in 2..14 { note_in(&f, &st, &k(n), &k(n + 1), 5).unwrap(); }
        assert_eq!(read(&f, &st).len(), MAX);
        let mut other = st.clone(); other.machine = "mch_two".into();
        assert!(read(&f, &other).is_empty(), "joined again: another machine's moves don't count");
        let _ = std::fs::remove_dir_all(&d);
    }
}
