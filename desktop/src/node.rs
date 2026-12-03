//! Talking to pavilion-node: its `accounts` commands, by argument list (never a shell), JSON back (docs/ACCOUNTS-APP.md).
//! This program never holds a credential: a plan's sign-in runs in the node, an API key is handed to the node on its
//! stdin and dropped here at once, and the person's own key stays in the node's folder.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};

/// Where pavilion-node is: beside this program, then where the installers put it (`~/.local/bin`, `/usr/local/bin`,
/// `/usr/bin`; `%LOCALAPPDATA%\pavilion-node\bin`). Never looked up on PATH or by a bare name: the window's buttons
/// start and stop the node, so only the node at these places is run. `PAVILION_NODE` chooses another, in debug builds only.
pub fn node_path() -> Option<std::path::PathBuf> {
    if cfg!(debug_assertions) { if let Some(p) = std::env::var_os("PAVILION_NODE") { return Some(p.into()); } }
    let exe = if cfg!(windows) { "pavilion-node.exe" } else { "pavilion-node" };
    let mut at: Vec<std::path::PathBuf> = vec![];
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) { at.push(d); }
    #[cfg(windows)]
    if let Some(l) = std::env::var_os("LOCALAPPDATA") { at.push(std::path::PathBuf::from(l).join("pavilion-node").join("bin")); }
    #[cfg(unix)]
    {
        if let Some(h) = std::env::var_os("HOME") { at.push(std::path::PathBuf::from(h).join(".local/bin")); }
        at.extend(["/usr/local/bin", "/usr/bin"].map(std::path::PathBuf::from));
    }
    at.into_iter().map(|d| d.join(exe)).find(|p| p.is_absolute() && p.is_file())
}

fn node_command() -> Result<Command, String> {
    #[allow(unused_mut)]
    let mut c = Command::new(node_path().ok_or("pavilion-node isn't installed here. Install it: https://cloudpavilion.net/install")?);
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; c.creation_flags(0x0800_0000); } // CREATE_NO_WINDOW
    Ok(c)
}
fn command(args: &[&str]) -> Result<Command, String> {
    let mut c = node_command()?;
    c.arg("accounts").args(args);
    Ok(c)
}

/// The last JSON line a command printed: its answer, or `{"t":"failed","error":…}`.
fn answer(out: &[u8]) -> Result<Value, String> {
    let text = String::from_utf8_lossy(out);
    let v = text.lines().rev().find_map(|l| serde_json::from_str::<Value>(l.trim()).ok()).ok_or_else(|| {
        let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("pavilion-node said nothing").trim().to_string();
        if first.is_empty() { "pavilion-node said nothing".into() } else { first }
    })?;
    if v["t"] == "failed" { return Err(v["error"].as_str().unwrap_or("it didn't work").to_string()); }
    Ok(v)
}
/// Runs one command to the end, `input` on its stdin.
pub fn run(args: &[&str], input: Option<&[u8]>) -> Result<Value, String> {
    let mut c = command(args)?;
    c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("couldn't run pavilion-node ({e}). Is it installed? https://cloudpavilion.net/install"))?;
    if let (Some(i), Some(mut w)) = (input, child.stdin.take()) { let _ = w.write_all(i); }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    answer(&out.stdout).map_err(|e| if out.stdout.is_empty() && !out.stderr.is_empty() { String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("").trim().to_string() } else { e })
}

pub fn list() -> Result<Value, String> { run(&["--json"], None) }
pub fn order() -> Result<Value, String> { run(&["order", "--json"], None) }
pub fn set_order(body: &str) -> Result<Value, String> { run(&["order", "set"], Some(body.as_bytes())) }
/// `disable`, `enable` or `remove` one of this computer's accounts.
pub fn change(op: &str, harness: &str, label: &str) -> Result<Value, String> { run(&[op, crate::model::provider_arg(harness), label, "--json"], None) }
/// Hands the person's API key to the node on its stdin; the caller drops (and wipes) its copy straight after.
pub fn add_key(harness: &str, label: &str, key: &str) -> Result<Value, String> {
    let mut line = key.trim().as_bytes().to_vec();
    line.push(b'\n');
    let r = run(&["key", crate::model::vendor_arg(harness), label], Some(&line));
    line.iter_mut().for_each(|b| *b = 0);
    r
}
pub fn sign_out() -> Result<Value, String> { run(&["person", "sign-out"], None) }
/// Pavilion credits for your own work on this computer, on or off (the node keeps it; WORK-ROUTING §21e).
pub fn set_local_credits(on: bool) -> Result<Value, String> { run(&["credits", if on { "on" } else { "off" }, "--json"], None) }

/// A sign-in still going on (a plan's own, or the person's): its events arrive on `events`, and `send` types a line
/// into the provider's sign-in (a pasted code). Dropping it cancels the sign-in.
pub struct Flow { child: Child, stdin: Option<ChildStdin>, pub events: std::sync::mpsc::Receiver<Value> }
impl Flow {
    pub fn send(&mut self, line: &str) { if let Some(w) = self.stdin.as_mut() { let _ = w.write_all(format!("{}\n", line.replace(['\r', '\n'], "")).as_bytes()); let _ = w.flush(); } }
    pub fn cancel(&mut self) { if let Some(mut w) = self.stdin.take() { let _ = w.write_all(b"\x03\n"); } let _ = self.child.kill(); let _ = self.child.wait(); }
}
impl Drop for Flow { fn drop(&mut self) { if matches!(self.child.try_wait(), Ok(None)) { self.cancel(); } } }

fn flow(args: &[&str], keep_stdin: bool) -> Result<Flow, String> {
    let mut c = command(args)?;
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| format!("couldn't run pavilion-node ({e})"))?;
    let out = child.stdout.take().ok_or("no output from pavilion-node")?;
    let err = child.stderr.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut last_err = String::new();
        if let Some(e) = err { std::thread::spawn(move || { for _ in BufReader::new(e).lines() {} }); }
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            match serde_json::from_str::<Value>(&line) { Ok(v) => { if tx.send(v).is_err() { return; } } Err(_) => last_err = line }
        }
        let _ = tx.send(serde_json::json!({ "t": "ended", "said": last_err }));
    });
    let stdin = child.stdin.take();
    Ok(Flow { child, stdin: if keep_stdin { stdin } else { drop(stdin); None }, events: rx })
}
/// `accounts add <provider> <label> --app`: the provider's own sign-in, run by the node.
pub fn add_plan(harness: &str, label: &str) -> Result<Flow, String> { flow(&["add", crate::model::provider_arg(harness), label, "--app"], true) }
/// `accounts person sign-in --app`: the pavilion's sign-in page in the browser; the key is made and kept by the node.
pub fn sign_in() -> Result<Flow, String> { flow(&["person", "sign-in", "--app"], true) }

/// The node's buttons: runs `steps` one after another (model::Action::steps), each a fixed argument list of
/// pavilion-node, and stops at the first that fails. Returns what the last one said, or why one failed in its words.
pub fn control(steps: &[crate::model::Step]) -> Result<String, String> {
    let mut said = String::new();
    for s in steps {
        let mut c = node_command()?;
        c.args(s.args()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = c.output().map_err(|e| format!("Couldn't run pavilion-node ({e})"))?;
        let (o, e) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if !out.status.success() { return Err(crate::model::plain_error(if e.trim().is_empty() { &o } else { &e })); }
        said = o.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
    }
    Ok(said)
}

/// Opens a link in the browser: only an https one, by argument list.
pub fn open_link(url: &str) {
    if !url.starts_with("https://") { return; }
    #[cfg(target_os = "macos")]
    let _ = Command::new("/usr/bin/open").arg(url).status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    #[cfg(windows)]
    let _ = Command::new("rundll32.exe").arg("url.dll,FileProtocolHandler").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_answer_is_the_last_json_line() {
        assert_eq!(answer(b"noise\n{\"t\":\"done\",\"ok\":true}\n").unwrap()["ok"], true);
        assert_eq!(answer(b"{\"t\":\"failed\",\"error\":\"no such slot\"}\n").unwrap_err(), "no such slot");
        assert_eq!(answer(b"Error: not joined\n").unwrap_err(), "Error: not joined");
    }
}
