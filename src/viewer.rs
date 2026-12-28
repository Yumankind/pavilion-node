//! Who watches a live screen (docs/STREAMS.md §2c; audit of 7 Dec 2026). A stream's key agreement proves the machine to
//! the viewer; nothing proved the viewer to the machine, so a Gate or relay that lied (or a company's TLS-inspecting
//! proxy) could open a stream and be its viewer. A member's `hello` may now carry `proof`: an order (orders.rs, the same
//! device key and the same words) of kind `watch`, or `watch-mac` for this computer's own screen, over the stream and the
//! viewer's one-time key. Checked against the keys this machine believes; it covers that one key, so a copy of it is
//! worth nothing to anyone else.
//!
//! Older consoles and phone apps send none and watch as before, except where this computer's `Rule` asks for one: its own
//! screen on a machine joined since 7 Dec 2026 (`Own`), every screen under the ceiling's `screens: signed` (`All`). Where
//! a proof is needed, the unsealed still or window list that passes through the Gate readable is refused too; the sealed
//! ones (one_shot.rs) work with the same proof.
use crate::orders::{self, Policy};
use crate::state::State;
use serde_json::Value;

/// Who this computer shows its screens to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Rule { Any, Own, All }
impl Rule {
    /// The ceiling's word for it, and the inventory's.
    pub fn word(self) -> &'static str { match self { Rule::Any => "any", Rule::Own => "own-signed", Rule::All => "signed" } }
}
/// The ceiling's `screens:` line: `signed`, every screen only to proved viewers; `own-signed`, this computer's own one; `any`,
/// whoever the pavilion lets watch. A mistake counts as `signed`: whoever wrote the line meant to limit something. (A node
/// from before `own-signed` reads it as `signed`.)
pub fn parse_rule(text: &str) -> Option<Rule> { orders::ceiling_line(text, "screens").map(|l| match l.as_str() { "any" => Rule::Any, "own-signed" => Rule::Own, _ => Rule::All }) }

/// A machine joined by this version or later (`viewers.json`, written at join): its own screen, the list of its windows
/// and its control are for proved viewers, without its owner writing anything. Machines joined before keep what they had;
/// nothing else writes the file, and one that can't be read counts. The ceiling's line always wins.
fn default_file() -> std::path::PathBuf { crate::state::dir().join("viewers.json") }
pub fn set_new_machine() -> anyhow::Result<()> { crate::state::write_private(&default_file(), br#"{"own_screen":"signed"}"#) }
fn default_at(f: &std::path::Path) -> Rule { match std::fs::symlink_metadata(f) { Err(e) if e.kind() == std::io::ErrorKind::NotFound => Rule::Any, _ => Rule::Own } }

/// The line, when there is one, against what the machine has by itself. A line can tighten from a file the node wouldn't
/// otherwise trust (as `commands: signed`), and loosen only from the root-owned one.
fn decide(line: Option<Rule>, by_default: Rule, trusted: impl Fn() -> bool) -> Rule {
    match line { None => by_default, Some(Rule::Any) if by_default != Rule::Any && !trusted() => by_default, Some(r) => r }
}
/// This computer's rule now. A ceiling that is there but can't be read as text may hold the line: `signed`.
pub fn rule() -> Rule {
    // Tests never read this computer's own node folder.
    let by_default = if cfg!(test) { Rule::Any } else { default_at(&default_file()) };
    let p = crate::ceiling::path();
    match crate::ceiling::read(&p) {
        Ok(t) => decide(parse_rule(&t), by_default, || crate::ceiling::trusted(&p).is_ok()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => by_default,
        Err(_) => Rule::All,
    }
}
pub fn signed_only() -> bool { rule() == Rule::All }
pub fn own_signed() -> bool { rule() != Rule::Any }

/// Why there are no unsealed stills and no unsealed window list.
pub const NOT_SEALED: &str = "this machine shows its screens only encrypted to a person's signed device (screens: signed in its ceiling)";
pub const OWN_NOT_SEALED: &str = "this computer lists its windows only to an owner's signed device, encrypted. Open it in an up-to-date console, or write screens: any in its ceiling";

/// Checks a viewer's `hello`. Ok(Some(name)): a device this machine knows signed for exactly this key. Ok(None): no proof
/// it can use, and none needed. Err: refused, in words for the viewer.
pub fn check(policy: &Policy, st: &State, own_screen: bool, stream: &str, hello: &Value, only: bool, now_ms: u64) -> Result<Option<String>, String> {
    let fields = [("stream", stream.to_string()), ("pub", hello["pub"].as_str().unwrap_or_default().to_string())];
    // No nonce store: the order names this stream and the viewer's one-time key, so using it twice gives nothing.
    let v = orders::check(policy, st, if own_screen { "watch-mac" } else { "watch" }, &fields, &hello["proof"], now_ms, &mut |_, _| true)?;
    match (v.by(), only) {
        (Some(name), _) => Ok(Some(name)),
        (None, false) => Ok(None),
        (None, true) => Err(format!("this machine shows its screens only to a person's signed device{}. Open it in the console, on a device in Settings › Signed commands{}", if own_screen { ", an owner's for its own screen" } else { "" },
            if own_screen { ". Or someone at this computer writes screens: any in its ceiling" } else { "" })),
    }
}
/// Who opens this computer's own screen (docs/STREAMS.md §4h): the name its own key list has for the device that signed,
/// and whether that is an Owner's. The screen may be shared with other members by the pavilion's word, which this computer
/// can't check: their name is proved the same way, and `owner` false makes the caller ask the person here (screen_here.rs `asks`).
pub fn check_own(policy: &Policy, st: &State, stream: &str, hello: &Value, only: bool, now_ms: u64) -> Result<(Option<String>, bool), String> {
    if let Some(name) = check(policy, st, true, stream, hello, false, now_ms)? { return Ok((Some(name), true)); }
    let fields = [("stream", stream.to_string()), ("pub", hello["pub"].as_str().unwrap_or_default().to_string())];
    if let Some(name) = orders::check_from(policy, st, "watch-mac", "operator", &fields, &hello["proof"], now_ms, &mut |_, _| true)?.by() { return Ok((Some(name), false)); }
    check(policy, st, true, stream, hello, only, now_ms).map(|n| (n, false))
}
/// `check_own` with what this machine holds now.
pub fn check_own_now(stream: &str, hello: &Value) -> Result<(Option<String>, bool), String> {
    let only = own_signed();
    match crate::state::load() {
        Ok(st) => check_own(&Policy::now(&st), &st, stream, hello, only, orders::now_ms()),
        Err(_) if only => Err("this machine couldn't read its own state".into()),
        Err(_) => Ok((None, false)),
    }
}

/// `check` with what this machine holds now. Without its state nobody can be checked: refused only where a proof is needed.
/// `emulator`: where simulator actions need a member's signature, so does watching an emulator.
pub fn check_now(own_screen: bool, emulator: bool, stream: &str, hello: &Value) -> Result<Option<String>, String> {
    let only = if own_screen { own_signed() } else { signed_only() };
    match crate::state::load() {
        Ok(st) => { let p = Policy::now(&st); let only = only || (emulator && p.required("sim")); check(&p, &st, own_screen, stream, hello, only, orders::now_ms()) }
        Err(_) if only || emulator => Err("this machine couldn't read its own state".into()),
        Err(_) => Ok(None),
    }
}

/// For `pavilion-node status`.
pub fn status_line() -> &'static str {
    match rule() {
        Rule::All => "screens: shown only encrypted to a person's signed device (ceiling: screens: signed)",
        Rule::Own => "screens: this computer's own screen, its window list and its control only for an owner's signed device (screens: any in the ceiling changes that); sandboxes for whoever the pavilion lets watch",
        Rule::Any => "screens: live ones are encrypted to whoever the pavilion lets watch; older consoles' small stills pass through the pavilion (screens: own-signed or signed in the ceiling limits that)",
    }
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
        // Its own screen shared with an Operator: known by name, never as an Owner; a stranger is still refused.
        let own = |h: &Value, only: bool| check_own(&p, &s, STREAM, h, only, NOW);
        assert!(matches!(own(&hello(&owner, "watch-mac", "mch_one", STREAM, "K", "K"), true), Ok((Some(_), true))));
        assert!(matches!(own(&hello(&op, "watch-mac", "mch_one", STREAM, "K", "K"), true), Ok((Some(_), false))));
        assert!(own(&hello(&stranger, "watch-mac", "mch_one", STREAM, "K", "K"), true).is_err());
        assert!(own(&hello(&op, "watch-mac", "mch_one", STREAM, "K", "EVIL"), false).is_err());
        assert_eq!(own(&json!({ "t": "hello", "pub": "K" }), false), Ok((None, false)));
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
        use Rule::*;
        for (t, r) in [("", None), ("screen:\n  watch: on\n", None), ("screens: any\n", Some(Any)), ("#screens: signed\n", None), ("jobs:\n  screens: signed\n", None), ("screens: own-signed # x\n", Some(Own)),
            ("screens: signed   # mine\n", Some(All)), ("screens: singed\n", Some(All)), ("screens:\n", Some(All)), ("\u{feff}screens: signed\n", Some(All))] {
            assert_eq!(parse_rule(t), r, "{t:?}");
        }
        // A new machine's own screen is signed by default; an old one's isn't; a line wins, but `any` only from a trusted file.
        for (line, by_default, trusted, want) in [(None, Own, true, Own), (None, Any, true, Any), (Some(Any), Own, true, Any), (Some(Any), Own, false, Own), (Some(Any), Any, false, Any),
            (Some(All), Own, false, All), (Some(All), Any, true, All), (Some(Own), Any, false, Own)] {
            assert_eq!(decide(line, by_default, || trusted), want, "{line:?} {by_default:?} {trusted}");
        }
        let f = std::env::temp_dir().join(format!("viewers-{}", crate::signing::random_b64(9)));
        assert_eq!(default_at(&f), Any);
        std::fs::write(&f, "not json").unwrap();
        assert_eq!(default_at(&f), Own, "one that can't be read counts");
        let _ = std::fs::remove_file(&f);
        // The line leaves every other section as it was.
        let text = "screen:\n  watch: on\nscreens: signed\njobs: none\n";
        assert_eq!(crate::ceiling::parse_screen(text), crate::ceiling::parse_screen("screen:\n  watch: on\njobs: none\n"));
        assert!(crate::ceiling::parse_screen(text).unwrap().watch && crate::ceiling::parse(text).is_ok());
        assert_eq!(format!("{:?}", crate::ceiling::parse_jobs(text)), format!("{:?}", crate::ceiling::parse_jobs("jobs: none\n")));
    }
}
