//! Who can see this computer's own screen now: the choice of the person at it (docs/MACHINE-ACCESS.md §7c; the owner,
//! 28 Dec 2026: "so no one can see or control my mac while I'm here"; "the host needs to allow if supervised, or if not
//! supervised it's an installation setting"). Three answers:
//!   nobody   no screen session opens, the windows aren't listed, and one open now ends within a second;
//!   ask      each viewer waits for Allow in this app's own window, before anything is captured;
//!   let      Owners without asking: for when nobody is here. A member the screen is shared with (STREAMS.md §4h) is still
//!            asked about, unless the person said `let team`: this computer can't check who it is shared with.
//! With no choice made, a supervised computer asks and an unsupervised one lets in (`supervised: no`, chosen when it was
//! installed).
//!
//! It only narrows, like Pause here (access.rs), so it needs no signature and no administrator: a file the node owns
//! (`screen-here.json`, 0600). The ceiling's `screen:` stays the most there is. Nothing the pavilion sends writes the
//! file, and one that can't be read is `nobody`. It touches no work: jobs, sandboxes' screens and cameras are as before.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// What a viewer is told. The person's name and why stay at the machine.
pub const WORDS: &str = "the person at this computer closed its screen";
pub const SAID_NO: &str = "the person at the computer said no";
pub const NO_ANSWER: &str = "nobody at the computer answered";
/// How long the question stays on the screen.
pub const ASK_S: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Who { Nobody, Ask, Let }
impl Who {
    pub fn word(self) -> &'static str { match self { Who::Nobody => "nobody", Who::Ask => "ask", Who::Let => "let" } }
    pub fn read(w: &str) -> Option<Who> { [Who::Nobody, Who::Ask, Who::Let].into_iter().find(|x| x.word() == w) }
}

/// Whether the person here is asked about this viewer first. `owner`: an Owner, by this computer's own key list, or by
/// the pavilion's word where no signature is needed.
pub fn asks(who: Who, team: bool, owner: bool) -> bool { match who { Who::Let => !owner && !team, Who::Ask | Who::Nobody => true } }
/// `let team`: the members the screen is shared with come in without asking too. Said at this computer, like the rest.
pub fn team() -> bool { team_at(&path()) }
fn team_at(path: &Path) -> bool { matches!(read(path), Ok(Some(v)) if v["who"] == "let" && v["team"] == true) }

fn path() -> PathBuf { crate::state::root().join("screen-here.json") }
/// One answer for the whole computer, whichever pavilion asks (docs/MACHINES.md, "One machine, several pavilions"). "Let
/// them in" said before a pavilion joined wasn't said about it: that one asks until the person chooses again.
pub fn who() -> Who { who_for(&path(), crate::ceiling::supervised(), crate::pavilions::joined_at()) }
fn who_for(path: &Path, supervised: bool, joined: Option<u64>) -> Who {
    let w = who_at(path, supervised);
    if w == Who::Let && joined.is_some_and(|j| read(path).ok().flatten().and_then(|v| v["since"].as_u64()).map_or(true, |s| s <= j)) { Who::Ask } else { w }
}
pub fn who_at(path: &Path, supervised: bool) -> Who {
    match read(path) {
        Ok(None) => if supervised { Who::Ask } else { Who::Let },
        Ok(Some(v)) => v["who"].as_str().and_then(Who::read).unwrap_or(Who::Nobody),
        Err(()) => Who::Nobody,
    }
}
/// None: no file. At most 1 KiB is read: the file is a few dozen bytes, and whatever else sits there closes the screen.
fn read(path: &Path) -> Result<Option<Value>, ()> {
    use std::io::Read;
    let mut bytes = Vec::new();
    match std::fs::File::open(path) {
        Ok(f) => { f.take(1024).read_to_end(&mut bytes).map_err(|_| ())?; }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|_| ())
}
fn write(path: &Path, v: &Value) -> anyhow::Result<()> {
    if let Some(d) = path.parent() { std::fs::create_dir_all(d)?; }
    crate::state::write_private(&path.to_path_buf(), &serde_json::to_vec(v)?)
}

/// "Take back control" at the Mac holds until somebody there allows control again, also over a restart of the node
/// (security review 28 Dec 2026): a mark beside the choice. One that can't be written is said in the log; the lock of
/// the running node holds either way.
fn taken_path() -> PathBuf { crate::state::root().join("screen-taken.json") }
pub fn was_taken() -> bool { !matches!(read(&taken_path()), Ok(None)) }
pub fn keep_taken(on: bool) {
    if cfg!(test) { return; }
    let done = if on { write(&taken_path(), &json!({ "since": crate::orders::now_ms() })) }
        else { match std::fs::remove_file(taken_path()) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()), _ => Ok(()) } };
    if let Err(e) = done { eprintln!("screen: couldn't keep that control was taken back: {e}"); }
}

/// Why this computer's own screen can't be shown now, or None. Every way to it asks this: a stream, the list of windows
/// (plain and sealed), and each second of a session that runs. `Ask` passes here; `serve` then asks before it captures.
pub fn refusal(sc: &crate::ceiling::Screen, problem: Option<String>, who: Who) -> Option<String> {
    if !sc.watch { return Some(problem.unwrap_or_else(|| format!("this computer's own screen is off: someone at it switches it on in {} (screen: watch: on)", crate::ceiling::path().display()))); }
    (who == Who::Nobody).then(|| WORDS.to_string())
}

/// The question the person here reads. `proved`: the name is the one this computer's own key list has for that device;
/// otherwise it is only what the pavilion says, and the question says so.
pub fn question(name: &str, proved: bool, control: bool, now_s: u64) -> crate::devices::Ask {
    crate::devices::Ask {
        text: format!("Let {name} see this screen?"), reason: None, agent: name.to_string(), device: None,
        detail: format!("Everything on it, live, until you press Stop.{}{}", if control { " Controlling it is asked separately, unless this computer's limits say without asking." } else { "" },
            if proved { "" } else { "\nThe name is the pavilion's word: this device's own signature wasn't shown." }),
        presence: false, expires_at: now_s + ASK_S,
    }
}

/// `pavilion-node screen [nobody|ask|let [team]]`.
pub fn cli(args: &[String]) -> anyhow::Result<()> {
    let (sc, problem) = crate::ceiling::load_screen();
    let says = |w: Who| match w {
        Who::Nobody => "Nobody can see this screen. Work goes on.",
        Who::Ask => "You are asked each time someone wants to see this screen.",
        Who::Let if team() => "Owners, and the members this screen is shared with, can see it without asking.",
        Who::Let => if crate::pavilions::list().len() > 1 { "Owners of the pavilions here can see this screen without asking. You are asked about others it is shared with." } else { "Owners of your pavilion can see this screen without asking. You are asked about others it is shared with." },
    };
    match args.first().map(String::as_str) {
        None => match refusal(&sc, problem, Who::Let) { Some(why) => println!("Nobody can see this screen: {why}."), None => println!("{}", says(who())) },
        Some(w) => {
            let everyone = args.len() == 2 && w == "let" && args[1] == "team";
            let Some(w) = Who::read(w).filter(|_| args.len() == 1 || everyone) else { anyhow::bail!("usage: pavilion-node screen [nobody|ask|let [team]]") };
            let mut v = json!({ "who": w.word(), "since": crate::orders::now_ms() });
            if everyone { v["team"] = json!(true); }
            write(&path(), &v)?;
            if crate::monitor::run_older() { println!("This has no effect yet: the node running now is older. Restart it (pavilion-node service restart)."); }
            else if !sc.watch && w != Who::Nobody { println!("Kept, but this computer's limits have its screen off."); }
            else { println!("{}", says(w)); }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ceiling::Screen;
    fn tmp(n: &str) -> PathBuf { std::env::temp_dir().join(format!("screen-here-{n}-{}.json", std::process::id())) }

    #[test]
    fn with_no_choice_a_supervised_computer_asks_and_the_choice_is_kept() {
        let p = tmp("a"); let _ = std::fs::remove_file(&p);
        assert_eq!((who_at(&p, true), who_at(&p, false)), (Who::Ask, Who::Let));
        for w in [Who::Nobody, Who::Ask, Who::Let] {
            write(&p, &json!({ "who": w.word() })).unwrap();
            assert_eq!((who_at(&p, true), who_at(&p, false)), (w, w)); assert_eq!(Who::read(w.word()), Some(w));
        }
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600); }
        let _ = std::fs::remove_file(&p);
    }
    #[test]
    fn a_member_who_is_no_owner_is_asked_about_unless_the_person_here_said_team() {
        assert_eq!([asks(Who::Let, false, true), asks(Who::Let, false, false), asks(Who::Let, true, false), asks(Who::Ask, true, true)], [false, true, false, true]);
        let p = tmp("t");
        for (v, want) in [(json!({ "who": "let" }), false), (json!({ "who": "let", "team": true }), true), (json!({ "who": "ask", "team": true }), false), (json!({ "who": "let", "team": "yes" }), false)] {
            write(&p, &v).unwrap(); assert_eq!(team_at(&p), want, "{v}"); assert_ne!(who_at(&p, true), Who::Nobody);
        }
        let _ = std::fs::remove_file(&p); assert!(!team_at(&p));
    }
    #[test]
    fn one_answer_holds_for_every_pavilion_and_let_in_only_for_those_that_were_there() {
        let p = tmp("many"); let _ = std::fs::remove_file(&p);
        assert_eq!(who_for(&p, true, Some(100)), Who::Ask, "no choice yet: asked");
        for w in [Who::Nobody, Who::Ask] { write(&p, &json!({ "who": w.word(), "since": 50 })).unwrap(); assert_eq!((who_for(&p, true, None), who_for(&p, true, Some(100))), (w, w)); }
        write(&p, &json!({ "who": "let", "since": 50 })).unwrap();
        assert_eq!((who_for(&p, true, None), who_for(&p, true, Some(100))), (Who::Let, Who::Ask), "said before the second one joined");
        write(&p, &json!({ "who": "let", "since": 101 })).unwrap();
        assert_eq!(who_for(&p, true, Some(100)), Who::Let);
        write(&p, &json!({ "who": "let" })).unwrap();
        assert_eq!(who_for(&p, true, Some(100)), Who::Ask);
        let _ = std::fs::remove_file(&p);
    }
    #[test]
    fn a_damaged_file_closes_the_screen() {
        let p = tmp("b");
        for bad in ["{oops", "", "{}", r#"{"who":"everyone"}"#, r#"{"who":1}"#] { std::fs::write(&p, bad).unwrap(); assert_eq!(who_at(&p, false), Who::Nobody, "{bad}"); }
        let _ = std::fs::remove_file(&p);
        let d = tmp("c"); std::fs::create_dir_all(&d).unwrap(); assert_eq!(who_at(&d, false), Who::Nobody); let _ = std::fs::remove_dir(&d);
    }
    #[test]
    fn it_narrows_the_ceiling_and_never_widens_it() {
        let on = Screen { watch: true, control: true, without_asking: true };
        assert_eq!((refusal(&on, None, Who::Let), refusal(&on, None, Who::Ask)), (None, None));
        assert_eq!(refusal(&on, None, Who::Nobody).as_deref(), Some(WORDS));
        for w in [Who::Nobody, Who::Ask, Who::Let] { assert!(refusal(&Screen::default(), None, w).unwrap().contains("screen: watch: on")); }
        assert_eq!(refusal(&Screen::default(), Some("a mistake".into()), Who::Let).as_deref(), Some("a mistake"));
    }
    #[test]
    fn the_question_says_whose_word_the_name_is() {
        assert!(!question("Ana", true, false, 0).detail.contains("pavilion's word")); assert!(question("Ana", false, true, 0).detail.contains("pavilion's word"));
        assert_eq!(question("Ana", true, true, 5).expires_at, 5 + ASK_S);
    }
    /// Every place that reads the ceiling's screen switch to show the screen asks `refusal` too, and the question comes
    /// before anything is captured: none can be forgotten.
    #[test]
    fn every_way_to_the_screen_asks_it() {
        let src = include_str!("stream.rs"); let code = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(code.matches("ceiling::load_screen()").count(), code.matches("screen_here::refusal(").count());
        assert!(!code.contains("!sc.watch"));
        let serve = code.split("async fn serve(").nth(1).unwrap();
        assert!(serve.find("let_in(&mut ws").unwrap() < serve.find("Source::host(").unwrap());
        // The next viewers too: a key is agreed in two places, the first after `let_in`, the other after `admit`.
        assert_eq!((code.matches(" agree(stream, ").count(), serve.matches("screen_here::asks(").count()), (2, 2));
    }
}
