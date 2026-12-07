//! Who watches a live screen (docs/STREAMS.md §2c; audit of 7 Dec 2026). A stream's key agreement proves the machine to
//! the viewer; nothing proved the viewer to the machine, so a Gate or relay that lied (or a company's TLS-inspecting
//! proxy) could open a stream and be its viewer. A member's `hello` may now carry `proof`: an order (orders.rs, the same
//! device key and the same words) of kind `watch`, or `watch-mac` for this computer's own screen, over the stream and the
//! viewer's one-time key. Checked against the keys this machine believes; it covers that one key, so a copy of it is
//! worth nothing to anyone else.
//!
//! Older consoles and the phone apps send none and watch as before, unless the root-owned ceiling says
//! `screens: signed`. Then every screen here is shown only to a viewer who proved it, live and sealed: no stills and no
//! list of open windows either, since those pass through the Gate readable.
use crate::orders::{self, Policy};
use crate::state::State;
use serde_json::Value;

/// The ceiling's `screens:` line: `signed` shows screens only to proved viewers; no line or `any`, as before. A mistake
/// counts as `signed`: whoever wrote the line meant something other than the default.
pub fn parse_signed_only(text: &str) -> bool { !matches!(orders::ceiling_line(text, "screens").as_deref(), None | Some("any")) }
/// This computer's rule now. It can only refuse more, so it is read even from a file the node wouldn't otherwise trust
/// (as `commands: signed`).
/// No file: no rule. A file that is there but can't be read as text: refused, since it may hold the line.
pub fn signed_only() -> bool {
    match crate::ceiling::read(&crate::ceiling::path()) { Ok(t) => parse_signed_only(&t), Err(e) => e.kind() != std::io::ErrorKind::NotFound }
}

/// Why there are no stills and no window list under `screens: signed`.
pub const NOT_SEALED: &str = "this machine shows its screens only live, encrypted to a person's signed device (screens: signed in its ceiling)";

/// Checks a viewer's `hello`. Ok(Some(name)): a device this machine knows signed for exactly this key. Ok(None): no proof
/// it can use, and none needed. Err: refused, in words for the viewer.
pub fn check(policy: &Policy, st: &State, own_screen: bool, stream: &str, hello: &Value, only: bool, now_ms: u64) -> Result<Option<String>, String> {
    let fields = [("stream", stream.to_string()), ("pub", hello["pub"].as_str().unwrap_or_default().to_string())];
    // No nonce store: the order names this stream and the viewer's one-time key, so using it twice gives nothing.
    let v = orders::check(policy, st, if own_screen { "watch-mac" } else { "watch" }, &fields, &hello["proof"], now_ms, &mut |_, _| true)?;
    match (v.by(), only) {
        (Some(name), _) => Ok(Some(name)),
        (None, false) => Ok(None),
        (None, true) => Err(format!("this machine shows its screens only to a person's signed device{}. Open it in the console, on a device in Settings › Signed commands", if own_screen { ", an owner's for its own screen" } else { "" })),
    }
}
/// `check` with what this machine holds now. Without its state nobody can be checked: refused only under `screens: signed`.
/// `emulator`: where simulator actions need a member's signature, so does watching an emulator.
pub fn check_now(own_screen: bool, emulator: bool, stream: &str, hello: &Value) -> Result<Option<String>, String> {
    let only = signed_only();
    match crate::state::load() {
        Ok(st) => { let p = Policy::now(&st); let only = only || (emulator && p.required("sim")); check(&p, &st, own_screen, stream, hello, only, orders::now_ms()) }
        Err(_) if only || emulator => Err("this machine couldn't read its own state".into()),
        Err(_) => Ok(None),
    }
}

/// For `pavilion-node status`.
pub fn status_line() -> &'static str {
    if signed_only() { "screens: shown only live, encrypted, to a person's signed device (ceiling: screens: signed)" }
    else { "screens: live ones are encrypted to whoever the pavilion lets watch; small stills pass through the pavilion (screens: signed in the ceiling stops both)" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orders::tests::{list, member, order, st};
    use serde_json::json;
    const NOW: u64 = 1_800_000_000_000;
    const STREAM: &str = "str_0123456789abcdef0123";

    fn hello(m: &crate::orders::tests::Member, kind: &str, machine: &str, stream: &str, signed_pub: &str, sent_pub: &str) -> Value {
        json!({ "t": "hello", "pub": sent_pub, "proof": order(m, machine, kind, &[("stream", stream.into()), ("pub", signed_pub.into())], NOW, "nonce-nonce-nonce-1") })
    }

    #[test]
    fn a_proof_covers_one_key_of_one_stream_on_one_machine() {
        let (owner, op, stranger) = (member(1), member(2), member(3));
        let s = st(&owner);
        let (payload, sigs) = list(1, &[(&owner, "owner"), (&op, "operator")], &[], &owner);
        let p = Policy { list: Some(orders::accept_list(&payload, &sigs, None, &s).unwrap()), ..Default::default() };
        let go = |h: &Value, mac: bool, only: bool| check(&p, &s, mac, STREAM, h, only, NOW);
        assert!(go(&hello(&owner, "watch-mac", "mch_one", STREAM, "K", "K"), true, true).unwrap().is_some());
        assert!(go(&hello(&op, "watch", "mch_one", STREAM, "K", "K"), false, true).unwrap().is_some());
        // A relay that put its own key beside someone's proof, or took one from another stream: refused under either rule.
        for only in [true, false] {
            assert!(go(&hello(&owner, "watch-mac", "mch_one", STREAM, "K", "EVIL"), true, only).is_err());
            assert!(go(&hello(&owner, "watch-mac", "mch_one", "str_ffffffffffffffffffff", "K", "K"), true, only).is_err());
            assert!(go(&hello(&owner, "watch", "mch_one", STREAM, "K", "K"), true, only).is_err(), "signed to watch a sandbox, not this computer");
        }
        // Not proved: as before without the line, refused with it.
        for h in [json!({ "t": "hello", "pub": "K" }), hello(&stranger, "watch-mac", "mch_one", STREAM, "K", "K"), hello(&op, "watch-mac", "mch_one", STREAM, "K", "K"),
            hello(&owner, "watch-mac", "mch_two", STREAM, "K", "K"), hello(&owner, "watch-mac", "*", STREAM, "K", "K"), json!({ "t": "hello", "pub": "K", "proof": "yes" })] {
            assert_eq!(go(&h, true, false), Ok(None), "{h}");
            assert!(go(&h, true, true).unwrap_err().contains("signed device"), "{h}");
        }
        // A damaged key file believes nobody.
        let d = Policy { damaged: Some("x".into()), ..Default::default() };
        assert!(check(&d, &s, true, STREAM, &hello(&owner, "watch-mac", "mch_one", STREAM, "K", "K"), true, NOW).is_err());
    }

    #[test]
    fn the_shared_vector_matches_the_console() {
        // gate/test/console-stream-proof.test.ts signs the same with WebCrypto.
        let o = order(&member(1), "mch_one", "watch-mac", &[("stream", STREAM.into()), ("pub", "BPub".into())], NOW, "nonce-nonce-nonce-1");
        assert_eq!(o["sig"], "_pbvMe6Fp_E3nb2PyRPpOoXgOsaZx6_oxgmyY00R71avEBbatXrXAG_uc6jt-czDGe_JU22oPJ2nfZSU1mqJBQ");
    }

    #[test]
    fn the_ceilings_screens_line_only_tightens() {
        for (t, only) in [("", false), ("screen:\n  watch: on\n", false), ("screens: any\n", false), ("#screens: signed\n", false), ("jobs:\n  screens: signed\n", false), ("screens: signed   # mine\n", true), ("screens: singed\n", true), ("screens:\n", true), ("\u{feff}screens: signed\n", true)] {
            assert_eq!(parse_signed_only(t), only, "{t:?}");
        }
        // The line leaves every other section as it was.
        let text = "screen:\n  watch: on\nscreens: signed\njobs: none\n";
        assert_eq!(crate::ceiling::parse_screen(text), crate::ceiling::parse_screen("screen:\n  watch: on\njobs: none\n"));
        assert!(crate::ceiling::parse_screen(text).unwrap().watch && crate::ceiling::parse(text).is_ok());
        assert_eq!(format!("{:?}", crate::ceiling::parse_jobs(text)), format!("{:?}", crate::ceiling::parse_jobs("jobs: none\n")));
    }
}
