//! Who may sign a pavilion-node release, and how their signature is read (docs/NODE-RELEASE.md "Two keys",
//! docs/MACHINES.md §10). Two kinds of signer, both listed in `release/release-keys.json`, built into the binary:
//!
//! - **The owner's YubiKey** (offline, a PIN and a touch for every signature): `release.json.sig`, a small JSON
//!   envelope `{"v":1,"alg":"ES256"|"Ed25519","key":"<key id>","sig":"<base64>"}` over the exact bytes of release.json.
//!   ES256 is ECDSA P-256 with SHA-256, the signature in the DER form yubico-piv-tool writes; Ed25519 is pure Ed25519
//!   over the bytes. A key id is the first 16 hex characters of the SHA-256 of the public key's raw bytes (the 65-byte
//!   uncompressed point for P-256, the 32 bytes for Ed25519), so it is worked out here, never taken on trust.
//! - **The transition key** (`alg: "minisign"`): the minisign release key `AD38F9D8AFA16DC5` that signed releases before
//!   the YubiKey, checked as `release.json.minisig`. Its entry is removed from release-keys.json once a release carrying
//!   the YubiKey's key has shipped (NODE-RELEASE.md "Retiring the minisign release key").
//!
//! The freshness key (selfupdate.rs, `release/freshness.pub`) is not here and can't be: it only says "this release is
//! still current", never "install this".
use crate::minisign;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The most keys the list may hold, and the longest envelope read.
const MAX_KEYS: usize = 16;
const MAX_ENVELOPE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg { Es256, Ed25519, Minisign }
impl Alg {
    pub fn word(self) -> &'static str { match self { Alg::Es256 => "ES256", Alg::Ed25519 => "Ed25519", Alg::Minisign => "minisign" } }
    fn parse(s: &str) -> Option<Alg> { Some(match s { "ES256" => Alg::Es256, "Ed25519" => Alg::Ed25519, "minisign" => Alg::Minisign, _ => return None }) }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseKey { pub id: String, pub alg: Alg, pub key: Vec<u8>, pub note: String }

/// A YubiKey key's id: the first 16 hex characters of the SHA-256 of its raw public key.
pub fn key_id(raw: &[u8]) -> String { Sha256::digest(raw).iter().take(8).map(|b| format!("{b:02x}")).collect() }

/// Reads release-keys.json: a list of `{id, alg, public_key, note}`. Every entry is checked (a key of the right shape, an
/// id that is the key's own), so a typo can't add a key nobody meant.
pub fn parse_keys(text: &str) -> Result<Vec<ReleaseKey>, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("release-keys.json isn't JSON: {e}"))?;
    let list = v.as_array().ok_or("release-keys.json is a list")?;
    if list.len() > MAX_KEYS { return Err("release-keys.json lists too many keys".into()); }
    let mut keys: Vec<ReleaseKey> = Vec::new();
    for e in list {
        let o = e.as_object().ok_or("each release key is an object")?;
        if let Some(k) = o.keys().find(|k| !["id", "alg", "public_key", "note"].contains(&k.as_str())) { return Err(format!("a release key has an unknown field {k:?}")); }
        let id = o.get("id").and_then(Value::as_str).ok_or("a release key has no id")?;
        let alg = o.get("alg").and_then(Value::as_str).and_then(Alg::parse).ok_or_else(|| format!("release key {id}: alg is ES256, Ed25519 or minisign"))?;
        let b64 = o.get("public_key").and_then(Value::as_str).ok_or_else(|| format!("release key {id} has no public_key"))?;
        let key = STANDARD.decode(b64).map_err(|_| format!("release key {id}: public_key isn't base64"))?;
        let want = match alg {
            Alg::Es256 => {
                if key.len() != 65 || key[0] != 4 { return Err(format!("release key {id}: an ES256 key is the 65-byte uncompressed P-256 point")); }
                p256::PublicKey::from_sec1_bytes(&key).map_err(|_| format!("release key {id}: not a point on P-256"))?;
                key_id(&key)
            }
            Alg::Ed25519 => {
                let raw: [u8; 32] = key.as_slice().try_into().map_err(|_| format!("release key {id}: an Ed25519 key is 32 bytes"))?;
                ed25519_dalek::VerifyingKey::from_bytes(&raw).map_err(|_| format!("release key {id}: not a valid Ed25519 key"))?;
                key_id(&key)
            }
            // The base64 line of a minisign public key file; its id is minisign's own (as `minisign -G` prints it).
            Alg::Minisign => minisign::parse_public_key(b64).map_err(|e| format!("release key {id}: {e}"))?.id_hex(),
        };
        if id != want { return Err(format!("release key {id}: its id should be {want} (worked out from the key)")); }
        if keys.iter().any(|k| k.id == id) { return Err(format!("release key {id} is listed twice")); }
        keys.push(ReleaseKey { id: id.into(), alg, key, note: o.get("note").and_then(Value::as_str).unwrap_or_default().into() });
    }
    Ok(keys)
}

/// Checks a `.sig` envelope over `message`. Ok: the id of the key that signed it.
pub fn verify_envelope(keys: &[ReleaseKey], message: &[u8], envelope: &[u8]) -> Result<String, String> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519};
    if envelope.len() > MAX_ENVELOPE { return Err("the signature envelope is too long".into()); }
    let v: Value = serde_json::from_slice(envelope).map_err(|_| "the signature envelope isn't JSON")?;
    let o = v.as_object().ok_or("the signature envelope isn't an object")?;
    if o.len() != 4 || o.get("v") != Some(&Value::from(1)) { return Err("not a version 1 signature envelope (v, alg, key, sig)".into()); }
    let alg = o.get("alg").and_then(Value::as_str).and_then(Alg::parse).filter(|a| *a != Alg::Minisign).ok_or("the envelope's alg is ES256 or Ed25519")?;
    let id = o.get("key").and_then(Value::as_str).filter(|k| k.len() == 16 && k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).ok_or("the envelope's key is a 16-character key id")?;
    let sig = o.get("sig").and_then(Value::as_str).and_then(|s| STANDARD.decode(s).ok()).ok_or("the envelope's sig isn't base64")?;
    let k = keys.iter().find(|k| k.id == id).ok_or_else(|| format!("signed with key {id}, which isn't one of this node's release keys"))?;
    if k.alg != alg { return Err(format!("the envelope says {} but release key {id} is {}", alg.word(), k.alg.word())); }
    let ok = match alg {
        // DER (ASN.1) ECDSA-Sig-Value, as yubico-piv-tool and OpenSSL write it: at most 72 bytes for P-256.
        Alg::Es256 => (8..=72).contains(&sig.len()) && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &k.key).verify(message, &sig).is_ok(),
        Alg::Ed25519 => sig.len() == 64 && UnparsedPublicKey::new(&ED25519, &k.key).verify(message, &sig).is_ok(),
        Alg::Minisign => false,
    };
    if !ok { return Err(format!("the signature doesn't match release.json: it isn't what release key {id} signed")); }
    Ok(id.into())
}

/// Checks a `.minisig` over `message` with the transition key(s). Ok: the key's id.
pub fn verify_minisig(keys: &[ReleaseKey], message: &[u8], sig: &str) -> Result<String, String> {
    let mut why = String::from("no minisign release key is trusted any more (the YubiKey signs releases)");
    for k in keys.iter().filter(|k| k.alg == Alg::Minisign) {
        let pk = minisign::parse_public_key(&STANDARD.encode(&k.key))?;
        match minisign::verify(&pk, message, sig) { Ok(_) => return Ok(k.id.clone()), Err(e) => why = e }
    }
    Err(why)
}

/// release.json's signature: the envelope (`.sig`) or the transition key's `.minisig`, whichever is there and good.
/// Ok: the id of the key that signed it.
pub fn verify_release(keys: &[ReleaseKey], message: &[u8], envelope: Option<&[u8]>, minisig: Option<&str>) -> Result<String, String> {
    let mut why = Vec::new();
    if let Some(e) = envelope { match verify_envelope(keys, message, e) { Ok(id) => return Ok(id), Err(e) => why.push(format!(".sig: {e}")) } }
    if let Some(m) = minisig { match verify_minisig(keys, message, m) { Ok(id) => return Ok(id), Err(e) => why.push(format!(".minisig: {e}")) } }
    if why.is_empty() { return Err("release.json has no signature (neither release.json.sig nor release.json.minisig)".into()); }
    Err(why.join("; "))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A software stand-in for a YubiKey's P-256 key: the key pair and its release-keys.json entry.
    pub fn es256() -> (EcdsaKeyPair, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let raw = kp.public_key().as_ref().to_vec();
        let entry = serde_json::json!({ "id": key_id(&raw), "alg": "ES256", "public_key": STANDARD.encode(&raw), "note": "test" });
        (kp, entry)
    }
    pub fn es256_envelope(kp: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
        let sig = kp.sign(&SystemRandom::new(), msg).unwrap();
        serde_json::json!({ "v": 1, "alg": "ES256", "key": key_id(kp.public_key().as_ref()), "sig": STANDARD.encode(sig.as_ref()) }).to_string().into_bytes()
    }
    pub fn ed25519(seed: u8) -> (ed25519_dalek::SigningKey, Value) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let raw = sk.verifying_key().to_bytes();
        (sk, serde_json::json!({ "id": key_id(&raw), "alg": "Ed25519", "public_key": STANDARD.encode(raw), "note": "test" }))
    }
    pub fn ed25519_envelope(sk: &ed25519_dalek::SigningKey, msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        serde_json::json!({ "v": 1, "alg": "Ed25519", "key": key_id(&sk.verifying_key().to_bytes()), "sig": STANDARD.encode(sk.sign(msg).to_bytes()) }).to_string().into_bytes()
    }
    /// The test minisign key (minisign.rs) as a transition entry.
    pub fn minisign_entry() -> Value {
        let (_, pk, text) = crate::minisign::tests::keypair();
        serde_json::json!({ "id": pk.id_hex(), "alg": "minisign", "public_key": text.lines().nth(1).unwrap(), "note": "transition" })
    }

    #[test]
    fn the_keys_in_the_repository_parse_and_the_transition_key_is_the_minisign_release_key() {
        let keys = parse_keys(include_str!("../release/release-keys.json")).unwrap();
        let release = crate::minisign::parse_public_key(include_str!("../release/minisign.pub")).unwrap();
        // While the minisign release key is listed, it is exactly release/minisign.pub.
        for k in keys.iter().filter(|k| k.alg == Alg::Minisign) { assert_eq!(k.id, release.id_hex()); assert_eq!(&k.key[10..], &release.key); }
        // The freshness key is never a release key.
        let fresh = crate::minisign::parse_public_key(include_str!("../release/freshness.pub")).unwrap();
        assert!(keys.iter().all(|k| k.id != fresh.id_hex() && !k.key.ends_with(&fresh.key)), "the freshness key must not be able to sign a release");
    }

    #[test]
    fn both_algorithms_verify_and_anything_else_is_refused() {
        let (kp, e1) = es256();
        let (sk, e2) = ed25519(3);
        let keys = parse_keys(&Value::Array(vec![e1.clone(), e2.clone()]).to_string()).unwrap();
        let msg = b"{\"v\":1,\"product\":\"pavilion-node\"}";
        assert_eq!(verify_envelope(&keys, msg, &es256_envelope(&kp, msg)).unwrap(), e1["id"]);
        assert_eq!(verify_envelope(&keys, msg, &ed25519_envelope(&sk, msg)).unwrap(), e2["id"]);
        // One byte changed: refused, for both.
        assert!(verify_envelope(&keys, b"{\"v\":1,\"product\":\"pavilion-nodE\"}", &es256_envelope(&kp, msg)).unwrap_err().contains("doesn't match"));
        assert!(verify_envelope(&keys, b"x", &ed25519_envelope(&sk, msg)).unwrap_err().contains("doesn't match"));
        // A key that isn't listed, even a well-formed one.
        let (other, _) = ed25519(4);
        assert!(verify_envelope(&keys, msg, &ed25519_envelope(&other, msg)).unwrap_err().contains("isn't one of"));
        // The right key id, the wrong algorithm word: refused before any maths.
        let mut env: Value = serde_json::from_slice(&ed25519_envelope(&sk, msg)).unwrap();
        env["alg"] = "ES256".into();
        assert!(verify_envelope(&keys, msg, env.to_string().as_bytes()).unwrap_err().contains("but release key"));
        // Envelope shape: another version, a minisign alg, an id in capitals, not base64; then an extra field, too long.
        for (k, v) in [("v", Value::from(2)), ("alg", "minisign".into()), ("key", "AAAAAAAAAAAAAAAA".into()), ("sig", "***".into())] {
            let mut env: Value = serde_json::from_slice(&ed25519_envelope(&sk, msg)).unwrap();
            env[k] = v;
            assert!(verify_envelope(&keys, msg, env.to_string().as_bytes()).is_err(), "{k}");
        }
        let mut env: Value = serde_json::from_slice(&ed25519_envelope(&sk, msg)).unwrap();
        env["extra"] = 1.into();
        assert!(verify_envelope(&keys, msg, env.to_string().as_bytes()).is_err());
        assert!(verify_envelope(&keys, msg, &vec![b' '; 5000]).unwrap_err().contains("too long"));
        // An Ed25519 signature put under the ES256 key's id (and the other way round) never verifies.
        let mut env: Value = serde_json::from_slice(&ed25519_envelope(&sk, msg)).unwrap();
        env["alg"] = "ES256".into(); env["key"] = e1["id"].clone();
        assert!(verify_envelope(&keys, msg, env.to_string().as_bytes()).is_err());
    }

    #[test]
    fn a_signature_made_by_openssl_verifies() {
        // Made with OpenSSL 3 and throwaway keys deleted after (scripts/test-release-signing.sh --fixtures): the DER
        // form `openssl dgst -sha256 -sign` writes is the one yubico-piv-tool writes, and pure Ed25519 from pkeyutl -rawin.
        let keys = parse_keys(include_str!("../testdata/release/envelope-keys.json")).unwrap();
        let meta = include_bytes!("../testdata/release/envelope-release.json");
        for (sig, alg) in [(&include_bytes!("../testdata/release/envelope-release.json.es256.sig")[..], Alg::Es256), (&include_bytes!("../testdata/release/envelope-release.json.ed25519.sig")[..], Alg::Ed25519)] {
            let id = verify_envelope(&keys, meta, sig).unwrap();
            assert_eq!(keys.iter().find(|k| k.id == id).unwrap().alg, alg);
            // The keys built into this node didn't sign them.
            assert!(verify_envelope(&parse_keys(include_str!("../release/release-keys.json")).unwrap(), meta, sig).is_err());
        }
    }

    #[test]
    fn the_key_list_is_checked() {
        let (_, e) = es256();
        let (_, d) = ed25519(5);
        assert!(parse_keys("[]").unwrap().is_empty());
        let mut wrong_id = e.clone(); wrong_id["id"] = "0000000000000000".into();
        assert!(parse_keys(&Value::Array(vec![wrong_id]).to_string()).unwrap_err().contains("should be"));
        assert!(parse_keys(&Value::Array(vec![e.clone(), e.clone()]).to_string()).unwrap_err().contains("twice"));
        let mut not_a_point = e.clone(); let mut raw = STANDARD.decode(e["public_key"].as_str().unwrap()).unwrap(); raw[64] ^= 1;
        not_a_point["public_key"] = STANDARD.encode(&raw).into(); not_a_point["id"] = key_id(&raw).into();
        assert!(parse_keys(&Value::Array(vec![not_a_point]).to_string()).unwrap_err().contains("P-256"));
        let mut wrong_alg = d.clone(); wrong_alg["alg"] = "ES256".into();
        assert!(parse_keys(&Value::Array(vec![wrong_alg]).to_string()).is_err());
        let mut unknown = d.clone(); unknown["trusted"] = true.into();
        assert!(parse_keys(&Value::Array(vec![unknown]).to_string()).unwrap_err().contains("unknown field"));
        assert!(parse_keys(&Value::Array(vec![d.clone(); 17]).to_string()).unwrap_err().contains("too many"));
        assert!(parse_keys("{}").is_err());
        let mut m = minisign_entry(); m["id"] = "0807060504030201".into();
        assert_eq!(parse_keys(&Value::Array(vec![m]).to_string()).unwrap()[0].alg, Alg::Minisign);
    }

    #[test]
    fn the_transition_key_still_signs_by_minisig_and_either_signature_will_do() {
        use crate::minisign::tests::{keypair, sign};
        let (msk, mpk, _) = keypair();
        let (kp, e) = es256();
        let msg = b"release.json";
        let both = parse_keys(&Value::Array(vec![e.clone(), minisign_entry()]).to_string()).unwrap();
        let minisig = sign(&msk, mpk.key_id, msg, true, "pavilion-node release metadata");
        assert_eq!(verify_release(&both, msg, None, Some(&minisig)).unwrap(), mpk.id_hex());
        assert_eq!(verify_release(&both, msg, Some(&es256_envelope(&kp, msg)[..]), None).unwrap(), e["id"]);
        // A stale or bad .sig beside a good .minisig (or the other way round): the good one counts.
        assert!(verify_release(&both, msg, Some(&b"{}"[..]), Some(&minisig)).is_ok());
        assert!(verify_release(&both, msg, Some(&es256_envelope(&kp, msg)[..]), Some("garbage")).is_ok());
        // Neither good, or neither there: refused, saying why.
        assert!(verify_release(&both, msg, Some(&b"{}"[..]), Some("garbage")).unwrap_err().contains(".sig:"));
        assert!(verify_release(&both, msg, None, None).unwrap_err().contains("no signature"));
        // Once the transition key is removed from the list, its .minisig counts for nothing.
        let yubikey_only = parse_keys(&Value::Array(vec![e]).to_string()).unwrap();
        assert!(verify_release(&yubikey_only, msg, None, Some(&minisig)).unwrap_err().contains("no minisign release key"));
    }
}
