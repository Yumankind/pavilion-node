// The real thing on this computer: a server with /bin/sh on a pseudo-terminal, `attach`, `tail` and `close` as the
// Gate runs them, reading the frames it reads (docs/TERMINAL.md §3).
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pavilion-term");

fn dir(tag: &str) -> PathBuf {
    let d = PathBuf::from(format!("/tmp/pt-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}
fn serve(d: &Path, id: &str) -> Child {
    let c = Command::new(BIN).args(["serve", id, "--dir"]).arg(d).args(["--shell", "/bin/sh", "--cols", "80", "--rows", "24", "--cwd", "/tmp"])
        .env("PS1", "$ ").env("ENV", "/dev/null").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !d.join(format!("{id}.sock")).exists() { assert!(Instant::now() < until, "no socket"); std::thread::sleep(Duration::from_millis(20)); }
    c
}
struct Att { child: Child, inp: ChildStdin, out: ChildStdout }
fn attach(d: &Path, id: &str) -> Att {
    let mut child = Command::new(BIN).args(["attach", id, "--dir"]).arg(d).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    Att { inp: child.stdin.take().unwrap(), out: child.stdout.take().unwrap(), child }
}
fn frame(kind: u8, p: &[u8]) -> Vec<u8> { let mut v = ((1 + p.len()) as u32).to_be_bytes().to_vec(); v.push(kind); v.extend_from_slice(p); v }
fn read(out: &mut ChildStdout) -> (u8, Vec<u8>) {
    let mut len = [0u8; 4]; out.read_exact(&mut len).unwrap();
    let mut b = vec![0u8; u32::from_be_bytes(len) as usize]; out.read_exact(&mut b).unwrap();
    (b[0], b[1..].to_vec())
}
/// Reads frames until the output so far holds `want` (or a kind `stop` comes); returns the kinds seen and the text.
fn until(a: &mut Att, want: &str) -> (Vec<u8>, String) {
    let (mut kinds, mut text) = (vec![], String::new());
    while !text.contains(want) {
        let (k, p) = read(&mut a.out);
        kinds.push(k);
        if k == 0x10 || k == 0x13 { text.push_str(&String::from_utf8_lossy(&p)); }
        if k == 0x11 { text.push_str(&format!("[exit {}]", i32::from_be_bytes([p[0], p[1], p[2], p[3]]))); }
        if k == 0x12 { text.push_str(&format!("[size {}x{}]", u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))); }
    }
    (kinds, text)
}

#[test]
fn a_shell_on_a_terminal_from_attach_to_exit() {
    let (d, id) = (dir("a"), "app_test0001");
    let mut srv = serve(&d, id);
    let mode = std::fs::metadata(d.join(format!("{id}.sock"))).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777).unwrap();
    assert_eq!(mode, 0o600, "only its user reaches the socket");
    let mut a = attach(&d, id);
    let (kinds, _) = until(&mut a, "[size 80x24]");
    assert_eq!(kinds[0], 0x12, "the size comes first");
    // Typed bytes reach the shell; its answer comes back as output.
    a.inp.write_all(&frame(0x20, b"echo hel''lo\n")).unwrap();
    until(&mut a, "hello\r\n");
    // A new size: the kernel tells the shell, and every client hears it.
    a.inp.write_all(&frame(0x21, &[0, 100, 0, 30])).unwrap();
    until(&mut a, "[size 100x30]");
    a.inp.write_all(&frame(0x20, b"stty size\n")).unwrap();
    until(&mut a, "30 100");
    // A second viewer gets what was there (HISTORY), then READY, then live output.
    let mut b = attach(&d, id);
    let (kinds, text) = until(&mut b, "30 100");
    assert_eq!(kinds[0], 0x12);
    assert!(kinds.contains(&0x13) && text.contains("hello"), "{text}");
    // tail: the last bytes, raw.
    let t = Command::new(BIN).args(["tail", id, "--bytes", "64", "--dir"]).arg(&d).output().unwrap();
    assert!(String::from_utf8_lossy(&t.stdout).contains("30 100"));
    assert!(t.stdout.len() <= 64);
    // A frame that isn't one ends that client only.
    b.inp.write_all(&frame(0x10, b"not mine")).unwrap();
    let _ = b.child.wait();
    a.inp.write_all(&frame(0x20, b"echo still\n")).unwrap();
    until(&mut a, "still\r\n");
    // The shell ends: EXIT with its code, and the files go.
    a.inp.write_all(&frame(0x20, b"exit 3\n")).unwrap();
    until(&mut a, "[exit 3]");
    srv.wait().unwrap();
    assert!(!d.join(format!("{id}.sock")).exists());
    assert_eq!(std::fs::read_to_string(d.join(format!("{id}.exit"))).unwrap().trim(), "3");
    let _ = a.child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn close_ends_it_and_refuses_what_isnt_an_id() {
    let (d, id) = (dir("b"), "app_test0002");
    let mut srv = serve(&d, id);
    let again = Command::new(BIN).args(["serve", id, "--dir"]).arg(&d).args(["--shell", "/bin/sh"]).output().unwrap();
    assert_eq!(again.status.code(), Some(5), "one server per app");
    let st = Command::new(BIN).args(["close", id, "--dir"]).arg(&d).status().unwrap();
    assert!(st.success());
    srv.wait().unwrap();
    assert!(!d.join(format!("{id}.sock")).exists());
    for bad in ["../x", "app_ABCDEFGH", "app_1234567"] {
        assert_eq!(Command::new(BIN).args(["attach", bad]).output().unwrap().status.code(), Some(2));
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_flood_of_output_is_kept_to_the_scrollback_and_still_takes_ctrl_c() {
    let (d, id) = (dir("c"), "app_test0003");
    let mut srv = Command::new(BIN).args(["serve", id, "--dir"]).arg(&d).args(["--shell", "/bin/sh", "--scrollback", "65536", "--cwd", "/tmp"])
        .env("PS1", "$ ").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let t0 = Instant::now();
    while !d.join(format!("{id}.sock")).exists() { assert!(t0.elapsed() < Duration::from_secs(5)); std::thread::sleep(Duration::from_millis(20)); }
    let mut a = attach(&d, id);
    until(&mut a, "[size");
    a.inp.write_all(&frame(0x20, b"yes flood | head -c 300000; echo done\n")).unwrap();
    until(&mut a, "done\r\n");
    // Nobody reading for a while: the shell waits, nothing grows without bound, and ^C still reaches it.
    a.inp.write_all(&frame(0x20, b"while true; do echo x; done\n")).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    a.inp.write_all(&frame(0x20, &[3])).unwrap();
    a.inp.write_all(&frame(0x20, b"echo after\n")).unwrap();
    until(&mut a, "after\r\n");
    let t = Command::new(BIN).args(["tail", id, "--bytes", "999999", "--dir"]).arg(&d).output().unwrap();
    assert!(t.stdout.len() <= 64 * 1024);
    let _ = Command::new(BIN).args(["close", id, "--dir"]).arg(&d).status();
    let _ = srv.wait();
    let _ = a.child.wait();
    let _ = std::fs::remove_dir_all(&d);
}
