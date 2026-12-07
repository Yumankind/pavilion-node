//! The Terminal command on a Mac (docs/MAC-INSTALL.md "The Terminal command"): `pavilion-node` typed in a new Terminal
//! window runs the program inside Pavilion Node.app. The Monitor's button runs `pavilion-node setup terminal add`.
//!
//! Two things make it work: the link `~/.local/bin/pavilion-node` (setup.rs `link_cli`), and that folder in the shell's
//! PATH, which macOS doesn't have by itself. `add` makes the link and, only if a new Terminal window still wouldn't find
//! it, adds one line at the end of the person's own shell startup file. The folder goes last in PATH, so no other command
//! changes. Nothing runs as root, and nothing in that file is changed or removed.
#![cfg(target_os = "macos")]

use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NOTE: &str = "# Pavilion Node: the pavilion-node command";
const LINE: &str = "export PATH=\"$PATH:$HOME/.local/bin\"";

/// This account's home folder and shell, as macOS has them (not the environment).
fn account() -> Option<(PathBuf, PathBuf)> {
    let p = unsafe { libc::getpwuid(libc::getuid()) };
    if p.is_null() { return None; }
    let s = |c: *const libc::c_char| PathBuf::from(std::ffi::OsString::from_vec(unsafe { std::ffi::CStr::from_ptr(c) }.to_bytes().to_vec()));
    Some(unsafe { (s((*p).pw_dir), s((*p).pw_shell)) })
}

fn kind(shell: &Path) -> Option<&'static str> { match shell.file_name()?.to_str()? { "zsh" => Some("zsh"), "bash" => Some("bash"), _ => None } }

/// The startup file the line goes in: zsh's, or the one bash reads in a new Terminal window.
fn startup(shell: &Path, home: &Path) -> Option<PathBuf> {
    Some(match kind(shell)? {
        "zsh" => home.join(".zshrc"),
        _ => [".bash_profile", ".bash_login", ".profile"].iter().map(|f| home.join(f)).find(|f| f.exists()).unwrap_or_else(|| home.join(".bash_profile")),
    })
}

/// Whether `bin` is the program inside this app.
fn ours(bin: &Path, app: &Path) -> bool {
    matches!((std::fs::canonicalize(bin), std::fs::canonicalize(app.join(crate::setup::BIN))), (Ok(a), Ok(b)) if a == b)
}

/// A quick look that runs nothing: the link, and the folder named in a startup file. `known`: `add` saw it work before.
fn looks_ready(shell: &Path, home: &Path, app: &Path, known: bool) -> bool {
    let files: &[&str] = if kind(shell) == Some("bash") { &[".bash_profile", ".bash_login", ".profile", ".bashrc"] } else { &[".zshenv", ".zprofile", ".zshrc", ".zlogin"] };
    ours(&home.join(".local/bin/pavilion-node"), app) && (known || files.iter().any(|f| std::fs::read(home.join(f)).is_ok_and(|b|
        String::from_utf8_lossy(&b).lines().any(|l| !l.trim_start().starts_with('#') && l.contains(".local/bin")))))
}

/// What a new Terminal window finds for `pavilion-node`, asked of the person's own shell as Terminal starts it, with none
/// of this process's environment. `Err`: it didn't answer.
fn found(shell: &Path, home: &Path) -> Result<Option<PathBuf>, String> {
    let quiet = || "Your shell didn’t answer. Open Terminal to see why, then try again.".to_string();
    let mut c = Command::new(shell);
    c.args(["-l", "-i", "-c", "printf '\\n<pavilion:%s>\\n' \"$(command -v pavilion-node)\""]).env_clear().current_dir(home)
        .envs([("HOME", home.as_os_str()), ("SHELL", shell.as_os_str()), ("TERM", "dumb".as_ref()), ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin".as_ref())])
        .envs(["USER", "LOGNAME", "TMPDIR", "LANG"].iter().filter_map(|k| std::env::var_os(k).map(|v| (*k, v))))
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    // A session of its own: an interactive shell never takes over the terminal this was typed in, and it ends as one.
    unsafe { c.pre_exec(|| { libc::setsid(); Ok(()) }); }
    let mut child = c.spawn().map_err(|_| quiet())?;
    let pid = child.id() as i32;
    let mut out = child.stdout.take().ok_or_else(quiet)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let (mut all, mut b) = (Vec::new(), [0u8; 4096]);
        while let Ok(n) = out.read(&mut b) {
            if n == 0 || all.len() > 1 << 20 { break; }
            all.extend_from_slice(&b[..n]);
            // Its answer is the last thing it says; something a startup file left running may hold the pipe open.
            if let Some(a) = answer(&String::from_utf8_lossy(&all)) { let _ = tx.send(a); return; }
        }
    });
    let t = Instant::now();
    let r = rx.recv_timeout(Duration::from_secs(15));
    while r.is_ok() && t.elapsed() < Duration::from_secs(16) && matches!(child.try_wait(), Ok(None)) { std::thread::sleep(Duration::from_millis(20)); }
    if matches!(child.try_wait(), Ok(None)) { unsafe { libc::kill(-pid, libc::SIGKILL); } let _ = child.wait(); }
    r.map_err(|_| quiet()).map(|a| Some(a).filter(|a| !a.is_empty()).map(PathBuf::from))
}
fn answer(said: &str) -> Option<String> { Some(said.rsplit_once("\n<pavilion:")?.1.split_once(">\n")?.0.to_string()) }

/// One line at the end of `file`, never twice; what is there stays as it is.
fn append(file: &Path) -> std::io::Result<()> {
    let had = match std::fs::read(file) { Ok(b) => b, Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![], Err(e) => return Err(e) };
    if String::from_utf8_lossy(&had).lines().any(|l| l == LINE) { return Ok(()); }
    let gap = if had.is_empty() { "" } else if had.ends_with(b"\n") { "\n" } else { "\n\n" };
    std::fs::OpenOptions::new().append(true).create(true).open(file)?.write_all(format!("{gap}{NOTE}\n{LINE}\n").as_bytes())
}

/// Makes it work, and checks that it does. Returns the startup file it added the line to, if it had to.
fn add_at(shell: &Path, home: &Path, app: &Path) -> Result<Option<PathBuf>, String> {
    crate::setup::link_cli(app, home);
    if !ours(&home.join(".local/bin/pavilion-node"), app) { return Err("Something else is at ~/.local/bin/pavilion-node. Move it, then try again.".into()); }
    let Some(file) = startup(shell, home) else { return Err("Your shell isn’t zsh or bash: add ~/.local/bin to its PATH.".into()) };
    let other = |p: PathBuf| Err(format!("Terminal finds another pavilion-node first: {}", p.display()));
    match found(shell, home)? { Some(p) if ours(&p, app) => return Ok(None), Some(p) => return other(p), None => {} }
    let name = file.file_name().unwrap_or_default().to_string_lossy().to_string();
    append(&file).map_err(|e| format!("Couldn’t write ~/{name} ({e}). Add this line to it: {LINE}"))?;
    match found(shell, home)? { Some(p) if ours(&p, app) => Ok(Some(file)), Some(p) => other(p), None => Err(format!("The line is in ~/{name}, but Terminal doesn’t find the command yet. Another startup file may change PATH after it.")) }
}

/// `pavilion-node setup terminal [add]`.
pub fn cli(add: bool) -> Result<Value, String> {
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).map_err(|e| e.to_string())?;
    let app = crate::selfupdate::app_of(&exe).ok_or("The command comes with Pavilion Node.app; this program isn’t in it.")?;
    let (own, shell) = account().ok_or("macOS doesn’t say which shell this account has.")?;
    let home = crate::setup::home();
    // A test build never writes in the person's real home folder.
    if cfg!(debug_assertions) && std::fs::canonicalize(&home).ok() == std::fs::canonicalize(&own).ok() { return Err("a test build needs its own HOME".into()); }
    if !add { return Ok(json!({ "terminal": if looks_ready(&shell, &home, &app, crate::state::config()["terminal_command"] == json!(true)) { "ready" } else { "missing" } })); }
    if !crate::setup::in_place(&app) { return Err("Install Pavilion Node first.".into()); }
    let file = add_at(&shell, &home, &app)?;
    let _ = crate::state::set_config("terminal_command", json!(true));
    Ok(json!({ "terminal": "ready", "file": file }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::BIN;

    fn place(name: &str) -> (PathBuf, PathBuf) {
        let h = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("pav-terminal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&h);
        let app = h.join("Applications").join(crate::devices::helper::APP_NAME);
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        std::fs::write(app.join(BIN), "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(app.join(BIN), std::fs::Permissions::from_mode(0o755)).unwrap();
        (h, app)
    }

    #[test]
    fn a_new_terminal_window_finds_the_command_after_one_line_added_once() {
        for (shell, file) in [("/bin/zsh", ".zshrc"), ("/bin/bash", ".bash_profile")] {
            let shell = Path::new(shell);
            let (h, app) = place(&file[1..]);
            std::fs::write(h.join(file), "# ~/.local/bin is only a comment here\nexport MINE=1").unwrap();
            assert!(!looks_ready(shell, &h, &app, false));
            assert_eq!(found(shell, &h), Ok(None));
            assert_eq!(add_at(shell, &h, &app), Ok(Some(h.join(file))));
            let t = std::fs::read_to_string(h.join(file)).unwrap();
            assert_eq!(t, format!("# ~/.local/bin is only a comment here\nexport MINE=1\n\n{NOTE}\n{LINE}\n"));
            assert!(looks_ready(shell, &h, &app, false));
            assert_eq!(add_at(shell, &h, &app), Ok(None), "works already: nothing is written");
            assert_eq!(std::fs::read_to_string(h.join(file)).unwrap(), t);
            let _ = std::fs::remove_dir_all(&h);
        }
    }

    #[test]
    fn no_startup_file_yet_someone_elses_command_and_other_shells() {
        let zsh = Path::new("/bin/zsh");
        let (h, app) = place("own");
        assert_eq!(add_at(zsh, &h, &app), Ok(Some(h.join(".zshrc"))), "made when there is none");
        // Another pavilion-node earlier in PATH is said, not fought.
        std::fs::create_dir_all(h.join("bin")).unwrap();
        std::fs::copy(app.join(BIN), h.join("bin/pavilion-node")).unwrap();
        std::fs::write(h.join(".zshrc"), "export PATH=\"$HOME/bin:$PATH\"\n").unwrap();
        assert!(add_at(zsh, &h, &app).unwrap_err().contains("another pavilion-node"));
        assert_eq!(std::fs::read_to_string(h.join(".zshrc")).unwrap(), "export PATH=\"$HOME/bin:$PATH\"\n");
        assert!(add_at(Path::new("/opt/homebrew/bin/fish"), &h, &app).unwrap_err().contains("isn’t zsh or bash"));
        // A file of the person's own where the link goes is left alone.
        std::fs::remove_file(h.join(".local/bin/pavilion-node")).unwrap();
        std::fs::write(h.join(".local/bin/pavilion-node"), "mine").unwrap();
        assert!(add_at(zsh, &h, &app).unwrap_err().contains("Something else"));
        assert_eq!(std::fs::read_to_string(h.join(".local/bin/pavilion-node")).unwrap(), "mine");
        assert_eq!(answer("hi\n<pavilion:>\nbye"), Some(String::new()));
        assert_eq!(answer("no answer"), None);
        let _ = std::fs::remove_dir_all(&h);
    }
}
