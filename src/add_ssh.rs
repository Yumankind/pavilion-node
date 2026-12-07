//! `pavilion-node add ssh [user@]host [--port N] [--gate <url>]` (docs/MACHINES.md §3, step 2; built 2 Dec 2026):
//! joins a Linux server from your own computer, over **your** SSH. The cloud never holds SSH credentials, and nothing
//! secret lands in a command line or a shell history on either side.
//!
//!   1. The machine link (Machines › Add a machine) or pairing code is read here, from this terminal, and checked
//!      (`onboard::join_target`, `gate_ok`).
//!   2. `uname -sm` over SSH says which binary the server needs (linux-x86_64 or linux-aarch64; anything else is refused
//!      in words).
//!   3. The signed release for that platform is fetched and checked here exactly as an update is (selfupdate.rs
//!      `binary_for`: signatures, freshness, SHA-256, size).
//!   4. The binary goes over the SSH channel's stdin to a fixed script on the server, which writes it to
//!      `~/.local/share/pavilion-node/add-ssh/`, checks its SHA-256 there, and only then moves it to
//!      `~/.local/bin/pavilion-node` (where the install line puts it). A different pavilion-node already there is left
//!      alone: the command stops and says so.
//!   5. `pavilion-node join` runs on the server with the link or code on its stdin, so the server's own `ps` and history
//!      never see it, and the owner confirms the machine in the console as for any join.
//!
//! One SSH connection is shared by the three steps (OpenSSH's ControlMaster, its socket in a private temporary
//! folder), so a password or a security key is asked once. Every value reaching the server's shell is fixed text or
//! hex this program made; the destination and the port are checked, and `--` ends ssh's own options.
use anyhow::{anyhow, bail, Result};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// `[user@]host`: letters, digits and `._-` for the user; a name or an IPv4/IPv6 address for the host. Never starting
/// with `-` (ssh would read it as an option).
pub fn dest_ok(d: &str) -> bool {
    if d.is_empty() || d.len() > 255 || d.starts_with('-') { return false; }
    let (user, host) = match d.rsplit_once('@') { Some((u, h)) => (Some(u), h), None => (None, d) };
    let user_ok = user.is_none_or(|u| !u.is_empty() && u.len() <= 64 && !u.starts_with('-') && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)));
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host_ok = !host.is_empty() && !host.starts_with(['-', '.']) && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b));
    user_ok && host_ok
}

/// What `uname -sm` on the server says, as a release platform; refused in words otherwise.
pub fn platform_of(uname: &str) -> Result<&'static str, String> {
    let mut w = uname.split_whitespace();
    let (os, arch) = (w.next().unwrap_or_default(), w.next().unwrap_or_default());
    match (os, arch) {
        ("Linux", "x86_64" | "amd64") => Ok("linux-x86_64"),
        ("Linux", "aarch64" | "arm64") => Ok("linux-aarch64"),
        ("Darwin", _) => Err("that's a Mac: install Pavilion Node there with the app or the install line, then join on the Mac itself".into()),
        ("", _) => Err("the server didn't say what it is (uname)".into()),
        (os, arch) => Err(format!("{os} on {arch} has no pavilion-node release yet (Linux on x86_64 or aarch64 only)")),
    }
}

/// The script that takes the binary from stdin on the server: written aside, its SHA-256 checked, then put in place.
/// `size` and `sha` are this program's own digits and hex. No single quote anywhere (it is sent as `sh -c '…'`).
pub fn copy_script(size: usize, sha: &str) -> String {
    assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
    format!(r#"set -eu
umask 077
d="$HOME/.local/share/pavilion-node/add-ssh"; b="$HOME/.local/bin"; f="$d/pavilion-node.new"
mkdir -p "$d" "$b"
rm -f "$f"
head -c {size} > "$f"
sum() {{ if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d" " -f1; }}
s=$(sum "$f")
if [ "$s" != "{sha}" ]; then rm -f "$f"; echo "pavilion: the copy on the server has SHA-256 $s, not {sha}: nothing was installed" >&2; exit 3; fi
if [ -e "$b/pavilion-node" ] && [ "$(sum "$b/pavilion-node")" != "{sha}" ]; then
  rm -f "$f"; echo "pavilion: $b/pavilion-node is already there and is another version: left alone. Update or remove it, then try again" >&2; exit 4
fi
chmod 755 "$f"; mv -f "$f" "$b/pavilion-node"
echo "pavilion: copied, SHA-256 $s"
"#)
}

/// The command that joins on the server: the link or code arrives on its stdin.
pub const JOIN_SCRIPT: &str = r#"exec "$HOME/.local/bin/pavilion-node" join"#;

/// One SSH destination, its connection shared by every step.
pub struct Ssh {
    prog: String,
    dest: String,
    port: Option<u16>,
    ctl: PathBuf,
    /// Extra environment for ssh (tests give a fake server its own HOME).
    pub env: Vec<(String, String)>,
}

impl Ssh {
    pub fn new(dest: &str, port: Option<u16>) -> Result<Ssh> {
        if !dest_ok(dest) { bail!("{dest:?} isn't [user@]host"); }
        // Made here and now, for this user only, under /tmp: a Mac's own temporary folder is so long that ssh refused
        // the socket's path ("ControlPath too long", at most 103 bytes), so this never worked there (audit of 7 Dec 2026).
        #[cfg(unix)]
        let ctl = { use std::os::unix::fs::DirBuilderExt; let d = PathBuf::from(format!("/tmp/pav-ssh-{}", rand_hex())); std::fs::DirBuilder::new().mode(0o700).create(&d)?; d };
        #[cfg(not(unix))]
        let ctl = PathBuf::new();
        Ok(Ssh { prog: ssh_program(), dest: dest.into(), port, ctl, env: vec![] })
    }
    fn args(&self, script: &str) -> Vec<String> {
        let mut a: Vec<String> = vec!["-T".into()];
        // Windows' ssh can't share a connection: it asks for the password at each step instead.
        if cfg!(unix) { a.extend(["-o".into(), "ControlMaster=auto".into(), "-o".into(), format!("ControlPath={}/c", self.ctl.display()), "-o".into(), "ControlPersist=120".into()]); }
        if let Some(p) = self.port { a.extend(["-p".into(), p.to_string()]); }
        a.extend(["--".into(), self.dest.clone(), format!("sh -c '{script}'")]);
        a
    }
    /// Runs `script` on the server with `input` on its stdin. `capture`: its stdout is returned, else it goes to this
    /// terminal as it comes. Its stderr always goes to this terminal.
    pub fn run(&self, script: &str, input: &[u8], capture: bool) -> Result<String> {
        assert!(!script.contains('\''), "a script sent as sh -c '…' has no single quote");
        let mut c = Command::new(&self.prog);
        c.args(self.args(script)).stdin(Stdio::piped()).stdout(if capture { Stdio::piped() } else { Stdio::inherit() }).stderr(Stdio::inherit());
        for (k, v) in &self.env { c.env(k, v); }
        let mut child = c.spawn().map_err(|e| anyhow!("couldn't start ssh: {e}"))?;
        let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin for ssh"))?;
        let data = input.to_vec();
        let writer = std::thread::spawn(move || { let _ = stdin.write_all(&data); });
        let out = child.wait_with_output()?;
        let _ = writer.join();
        if !out.status.success() { bail!("ssh to {} ended with {}", self.dest, out.status.code().map_or("a signal".into(), |c| c.to_string())); }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}
impl Drop for Ssh {
    fn drop(&mut self) {
        if cfg!(not(unix)) { return; }
        // Closes the shared connection, then removes its folder.
        let _ = Command::new(&self.prog).args(["-O", "exit", "-o"]).arg(format!("ControlPath={}/c", self.ctl.display())).arg("--").arg(&self.dest)
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str()))).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        let _ = std::fs::remove_dir_all(&self.ctl);
    }
}

fn rand_hex() -> String { format!("{:016x}", rand::random::<u64>()) }
/// `ssh`, or in a debug build PAVILION_SSH (the tests' stand-in server).
fn ssh_program() -> String {
    if cfg!(debug_assertions) { if let Ok(p) = std::env::var("PAVILION_SSH") { if !p.is_empty() { return p; } } }
    "ssh".into()
}

/// What goes to the server's `join`: the link as given, or a pairing code as `<gate>/pair/<CODE>` (so the server
/// joins the Gate this computer checked).
pub fn what_to_send(raw: &str, args: &[String]) -> Result<String> {
    use crate::onboard::{gate_for, gate_ok, join_target, JoinWith};
    match join_target(raw).map_err(|e| anyhow!(e))? {
        JoinWith::Link { gate, pavilion, token } => {
            gate_ok(&gate).map_err(|w| anyhow!(w))?;
            Ok(format!("{gate}/m/{pavilion}/{token}"))
        }
        JoinWith::Code(code) => {
            let gate = gate_for(args, raw.trim());
            gate_ok(&gate).map_err(|w| anyhow!(w))?;
            Ok(format!("{gate}/pair/{code}"))
        }
    }
}

/// Steps 4 and 5 (step 2 is `platform_of`, step 3 the caller's): copy, check, join.
pub fn copy_and_join(ssh: &Ssh, bin: &[u8], send: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let sha: String = Sha256::digest(bin).iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("Copying pavilion-node ({:.1} MB, SHA-256 {}…) over SSH.", bin.len() as f64 / 1e6, &sha[..16]);
    let said = ssh.run(&copy_script(bin.len(), &sha), bin, true)?;
    if !said.contains(&format!("SHA-256 {sha}")) { bail!("the server didn't confirm the copy's SHA-256; not joining"); }
    eprintln!("The server has it, and its SHA-256 matches. Joining: confirm the machine in the console when it asks.");
    ssh.run(JOIN_SCRIPT, format!("{send}\n").as_bytes(), false).map(|_| ())
}

/// `pavilion-node add ssh …`.
pub async fn cli(args: &[String]) -> Result<()> {
    const USAGE: &str = "usage: pavilion-node add ssh [user@]host [--port N] [--gate <url>]";
    if args.first().map(String::as_str) != Some("ssh") { bail!(USAGE); }
    let rest = &args[1..];
    let dest = rest.first().filter(|d| !d.starts_with("--")).ok_or_else(|| anyhow!(USAGE))?;
    let port = match rest.iter().position(|a| a == "--port") {
        Some(i) => Some(rest.get(i + 1).and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0).ok_or_else(|| anyhow!("--port is a number from 1 to 65535"))?),
        None => None,
    };
    if !dest_ok(dest) { bail!("{dest:?} isn't [user@]host"); }
    eprint!("Paste the link from Machines › Add a machine, or type the pairing code (it isn't shown or saved): ");
    let mut raw = String::new();
    std::io::stdin().read_line(&mut raw)?;
    let send = zeroize::Zeroizing::new(what_to_send(&raw, rest)?);
    { use zeroize::Zeroize; raw.zeroize(); }
    let ssh = Ssh::new(dest, port)?;
    eprintln!("Asking {dest} what it is (ssh)…");
    let plat = platform_of(&ssh.run("uname -sm", b"", true)?).map_err(|e| anyhow!(e))?;
    eprintln!("It's {plat}. Fetching the signed release for it…");
    let (v, bin) = crate::selfupdate::binary_for(plat).await.map_err(|e| anyhow!(e))?;
    eprintln!("pavilion-node {} checked against the release keys.", crate::selfupdate::version_text(v));
    copy_and_join(&ssh, &bin, &send)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_and_platforms() {
        for ok in ["server", "bruno@server.example.com", "ops_1@10.0.0.4", "root@[2001:db8::1]", "u.ser-x@host-1"] { assert!(dest_ok(ok), "{ok}"); }
        for bad in ["", "-oProxyCommand=x", "a@-host", "user@", "@host", "us er@host", "user@host;rm", "user@host$(x)", "-l root host", "user@.host", "a'b@host"] { assert!(!dest_ok(bad), "{bad}"); }
        assert_eq!(platform_of("Linux x86_64\n"), Ok("linux-x86_64"));
        assert_eq!(platform_of("Linux aarch64"), Ok("linux-aarch64"));
        assert!(platform_of("Darwin arm64").unwrap_err().contains("Mac"));
        assert!(platform_of("FreeBSD amd64").unwrap_err().contains("no pavilion-node release"));
        assert!(platform_of("").is_err());
    }

    #[test]
    fn what_reaches_the_server() {
        let link = format!("https://gate.example/m/acme/{}", "a".repeat(43));
        assert_eq!(what_to_send(&format!("  '{link}'\n"), &[]).unwrap(), link);
        assert_eq!(what_to_send("k7qm-2xpa\n", &["--gate".into(), "https://gate.example".into()]).unwrap(), "https://gate.example/pair/K7QM2XPA");
        assert!(what_to_send("k7qm-2xpa", &["--gate".into(), "http://evil.example".into()]).unwrap_err().to_string().contains("https"));
        assert!(what_to_send(&format!("http://gate.example/m/acme/{}", "a".repeat(43)), &[]).is_err(), "a link over plain http is refused");
        assert!(what_to_send("hello; rm -rf ~", &[]).is_err());
        // The scripts are fixed text, never a single quote (each is sent as sh -c '…').
        let s = copy_script(10, &"a".repeat(64));
        assert!(!s.contains('\'') && !JOIN_SCRIPT.contains('\''));
        assert!(s.contains("head -c 10 >"));
    }

    /// The whole copy and join against a stand-in server: a script in place of ssh that runs the command in this
    /// computer's `sh` with its own HOME. The binary is a script that writes what `join` got on its stdin.
    #[cfg(unix)]
    #[test]
    fn copies_checks_and_joins_through_a_stand_in_server() {
        use std::os::unix::fs::PermissionsExt;
        let t = std::env::temp_dir().join(format!("pav-add-ssh-{}-{}", std::process::id(), rand_hex()));
        let home = t.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let fake = t.join("ssh");
        // Options until `--`, then the destination, then the command; `-O exit` (closing the connection) does nothing.
        std::fs::write(&fake, "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = \"-O\" ] && exit 0; done\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift 2\nexec /bin/sh -c \"$1\"\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mk = || { let mut s = Ssh::new("bruno@server", Some(2222)).unwrap(); s.prog = fake.to_string_lossy().into(); s.env = vec![("HOME".into(), home.to_string_lossy().into())]; s };
        let ssh = mk();
        assert!(ssh.args("x").windows(2).any(|w| w[0] == "--" && w[1] == "bruno@server"), "-- ends ssh's options");
        assert!(ssh.args("x").windows(2).any(|w| w[0] == "-p" && w[1] == "2222"));
        // ssh's socket path, with the 17 characters it adds while making it, fits in the 104 bytes macOS has for it.
        let path = ssh.args("x").iter().find_map(|a| a.strip_prefix("ControlPath=").map(String::from)).unwrap();
        assert!(path.len() + 17 < 104 && !path.contains('%'), "{path}");
        assert_eq!(std::fs::metadata(&ssh.ctl).unwrap().permissions().mode() & 0o777, 0o700);
        let bin = b"#!/bin/sh\n[ \"$1\" = join ] || exit 9\ncat > \"$HOME/joined-with\"\n".to_vec();
        let link = format!("https://gate.example/m/acme/{}", "b".repeat(43));
        copy_and_join(&ssh, &bin, &link).unwrap();
        assert_eq!(std::fs::read(home.join(".local/bin/pavilion-node")).unwrap(), bin);
        assert_eq!(std::fs::read_to_string(home.join("joined-with")).unwrap(), format!("{link}\n"));
        let mode = std::fs::metadata(home.join(".local/bin/pavilion-node")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        // The same binary again: fine. Another one already there: left alone, nothing joined.
        copy_and_join(&ssh, &bin, &link).unwrap();
        std::fs::remove_file(home.join("joined-with")).unwrap();
        let other = b"#!/bin/sh\nexit 0\n".to_vec();
        assert!(copy_and_join(&ssh, &other, &link).is_err());
        assert_eq!(std::fs::read(home.join(".local/bin/pavilion-node")).unwrap(), bin, "left alone");
        assert!(!home.join("joined-with").exists());
        // A copy that arrives damaged is never put in place: the script checks the hash it was told.
        let s = copy_script(bin.len(), &"0".repeat(64));
        assert!(ssh.run(&s, &bin, true).is_err());
        drop(ssh);
        let _ = std::fs::remove_dir_all(&t);
    }
}
