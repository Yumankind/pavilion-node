//! Checking a minisign signature (the format scripts/release-node.sh makes with our release key, docs/NODE-RELEASE.md),
//! written here with ed25519-dalek and our own BLAKE2b (blake2b.rs), no new crate.
//!
//! A public key is `untrusted comment: …` then base64 of `"Ed" ‖ key id (8 bytes) ‖ Ed25519 public key (32)`.
//! A signature file is four lines: `untrusted comment: …`; base64 of `alg (2) ‖ key id (8) ‖ signature (64)`, where
//! alg `Ed` signs the file itself and `ED` (minisign's default since 0.10) signs its BLAKE2b-512; `trusted comment: …`;
//! and base64 of the global signature, over `signature ‖ trusted comment`. Both signatures must check, so the trusted
//! comment can't be changed either.
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};

#[derive(Clone, Debug, PartialEq)]
pub struct PublicKey { pub key_id: [u8; 8], pub key: [u8; 32] }

impl PublicKey {
    /// The key id as minisign prints it (`AD38F9D8AFA16DC5`): the 8 bytes read as a little-endian number.
    pub fn id_hex(&self) -> String { format!("{:016X}", u64::from_le_bytes(self.key_id)) }
}

/// A public key file's text, or its base64 line alone.
pub fn parse_public_key(text: &str) -> Result<PublicKey, String> {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("untrusted comment:")).ok_or("an empty public key")?;
    let b = STANDARD.decode(line).map_err(|_| "the public key isn't base64")?;
    if b.len() != 42 || &b[..2] != b"Ed" { return Err("not a minisign Ed25519 public key".into()); }
    Ok(PublicKey { key_id: b[2..10].try_into().unwrap(), key: b[10..42].try_into().unwrap() })
}

/// What a good signature vouches for besides the file: its trusted comment.
#[derive(Debug, PartialEq)]
pub struct Verified { pub trusted_comment: String }

/// Checks `sig_file` (the `.minisig` text) over `message` with `pk`. Every failure says why, in plain words.
pub fn verify(pk: &PublicKey, message: &[u8], sig_file: &str) -> Result<Verified, String> {
    if sig_file.len() > 4096 { return Err("the signature file is too long".into()); }
    let lines: Vec<&str> = sig_file.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.len() < 4 || !lines[0].starts_with("untrusted comment:") { return Err("not a minisign signature file".into()); }
    let sig = STANDARD.decode(lines[1].trim()).map_err(|_| "the signature line isn't base64")?;
    if sig.len() != 74 { return Err("the signature line has the wrong length".into()); }
    let (alg, key_id, sig) = (&sig[..2], &sig[2..10], &sig[10..74]);
    if key_id != pk.key_id { return Err(format!("signed with another key than the release key {}", pk.id_hex())); }
    let tc = lines[2].strip_prefix("trusted comment: ").ok_or("the trusted comment line is missing")?;
    let global = STANDARD.decode(lines[3].trim()).map_err(|_| "the global signature isn't base64")?;
    let vk = VerifyingKey::from_bytes(&pk.key).map_err(|_| "the release key isn't a valid Ed25519 key")?;
    let s = Signature::from_slice(sig).map_err(|_| "a damaged signature")?;
    let signed: Vec<u8> = match alg {
        b"Ed" => message.to_vec(),
        b"ED" => crate::blake2b::blake2b_512(message).to_vec(),
        _ => return Err("an unknown minisign signature kind".into()),
    };
    vk.verify_strict(&signed, &s).map_err(|_| "the signature doesn't match the file: it isn't what our release key signed")?;
    let g = Signature::from_slice(&global).map_err(|_| "a damaged global signature")?;
    let mut both = sig.to_vec();
    both.extend_from_slice(tc.as_bytes());
    vk.verify_strict(&both, &g).map_err(|_| "the trusted comment was changed after signing")?;
    Ok(Verified { trusted_comment: tc.to_string() })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// A minisign key pair and signature made in the test, in the real file formats.
    pub fn keypair() -> (SigningKey, PublicKey, String) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = PublicKey { key_id: [1, 2, 3, 4, 5, 6, 7, 8], key: sk.verifying_key().to_bytes() };
        let mut b = b"Ed".to_vec(); b.extend_from_slice(&pk.key_id); b.extend_from_slice(&pk.key);
        (sk, pk, format!("untrusted comment: minisign public key {}\n{}\n", "0807060504030201", STANDARD.encode(b)))
    }
    pub fn sign(sk: &SigningKey, key_id: [u8; 8], msg: &[u8], prehash: bool, tc: &str) -> String {
        let signed = if prehash { crate::blake2b::blake2b_512(msg).to_vec() } else { msg.to_vec() };
        let sig = sk.sign(&signed).to_bytes();
        let mut line = if prehash { b"ED".to_vec() } else { b"Ed".to_vec() };
        line.extend_from_slice(&key_id); line.extend_from_slice(&sig);
        let mut both = sig.to_vec(); both.extend_from_slice(tc.as_bytes());
        format!("untrusted comment: signature from minisign secret key\n{}\ntrusted comment: {tc}\n{}\n", STANDARD.encode(line), STANDARD.encode(sk.sign(&both).to_bytes()))
    }

    #[test]
    fn the_release_key_in_the_repository_parses() {
        let pk = parse_public_key(include_str!("../release/minisign.pub")).unwrap();
        assert_eq!(pk.id_hex(), "AD38F9D8AFA16DC5");
    }
    #[test]
    fn both_kinds_verify_and_any_change_is_refused() {
        let (sk, pk, text) = keypair();
        assert_eq!(parse_public_key(&text).unwrap(), pk);
        for prehash in [false, true] {
            let s = sign(&sk, pk.key_id, b"release.json bytes", prehash, "pavilion-node 0.3.0");
            assert_eq!(verify(&pk, b"release.json bytes", &s).unwrap().trusted_comment, "pavilion-node 0.3.0");
            assert!(verify(&pk, b"release.json byteS", &s).is_err());
            // The trusted comment can't be edited.
            assert!(verify(&pk, b"release.json bytes", &s.replace("pavilion-node 0.3.0", "pavilion-node 9.9.9")).unwrap_err().contains("trusted comment"));
        }
        // Another key, even with the same key id, is refused.
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let s = sign(&other, pk.key_id, b"x", true, "t");
        assert!(verify(&pk, b"x", &s).is_err());
        // Another key id is refused before any maths.
        let s = sign(&sk, [0; 8], b"x", true, "t");
        assert!(verify(&pk, b"x", &s).unwrap_err().contains("another key"));
        assert!(verify(&pk, b"x", "garbage").is_err());
    }
}
