//! `pavilion-vmguest`: runs inside a Cloud Pavilion macOS VM, as the VM's only user (`agent`, logged in automatically),
//! started by a LaunchAgent baked into the Xcode image (docs/MACHINES.md §13c, node/macos/vmhost/README.md).
//!
//!   pavilion-vmguest serve                       vsock: control on 1024, the broker on the host's 1025, proxy 127.0.0.1:3128
//!   pavilion-vmguest serve --unix CTRL --broker-unix BROKER [--proxy-port N]     the same over Unix sockets (tests)
//!
//! Two things, and nothing else:
//! - **The node's way in.** It answers the node on the control port: run a program (an argument array, its output and
//!   exit code back), send a file or folder out, take one in (proto.rs, pack.rs). Only the host can open a vsock
//!   connection to the VM; the VM has no network device at all.
//! - **The job's way out.** A proxy on 127.0.0.1:3128 inside the VM: every connection to it is carried to the host's
//!   vsock port 1025, where the node's helper hands it to this job's own broker. That is the only route out of the VM.
//!
//! A job runs as the same user as this program, so it can stop or replace it. Nothing it sends back is trusted by the
//! node, which checks every frame and every packed path.
use pavilion_vmguest::{pack, proto::*};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
mod vsock {
    //! VM sockets on a macOS guest (sys/vsock.h): AF_VSOCK 40, `struct sockaddr_vm` packed, CID 2 is the host.
    use std::io;
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixStream;
    #[repr(C, packed)]
    struct SockaddrVm { len: u8, family: u8, reserved1: u16, port: u32, cid: u32 }
    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;
    pub const CID_ANY: u32 = u32::MAX;
    pub const CID_HOST: u32 = 2;
    extern "C" {
        fn socket(domain: i32, ty: i32, proto: i32) -> i32;
        fn bind(fd: i32, addr: *const SockaddrVm, len: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        fn accept(fd: i32, addr: *mut SockaddrVm, len: *mut u32) -> i32;
        fn connect(fd: i32, addr: *const SockaddrVm, len: u32) -> i32;
        fn close(fd: i32) -> i32;
    }
    fn addr(cid: u32, port: u32) -> SockaddrVm { SockaddrVm { len: std::mem::size_of::<SockaddrVm>() as u8, family: AF_VSOCK as u8, reserved1: 0, port, cid } }
    pub struct Listener(i32);
    pub fn listen_on(port: u32) -> io::Result<Listener> {
        unsafe {
            let fd = socket(AF_VSOCK, SOCK_STREAM, 0);
            if fd < 0 { return Err(io::Error::last_os_error()); }
            let a = addr(CID_ANY, port);
            if bind(fd, &a, std::mem::size_of::<SockaddrVm>() as u32) != 0 || listen(fd, 16) != 0 { let e = io::Error::last_os_error(); close(fd); return Err(e); }
            Ok(Listener(fd))
        }
    }
    impl Listener {
        /// The next connection, and the peer's CID.
        pub fn accept(&self) -> io::Result<(UnixStream, u32)> {
            unsafe {
                let mut a = addr(0, 0);
                let mut l = std::mem::size_of::<SockaddrVm>() as u32;
                let fd = accept(self.0, &mut a, &mut l);
                if fd < 0 { return Err(io::Error::last_os_error()); }
                // Read/write/shutdown on a stream socket don't care about its family.
                Ok((UnixStream::from_raw_fd(fd), a.cid))
            }
        }
    }
    pub fn connect_to(cid: u32, port: u32) -> io::Result<UnixStream> {
        unsafe {
            let fd = socket(AF_VSOCK, SOCK_STREAM, 0);
            if fd < 0 { return Err(io::Error::last_os_error()); }
            let a = addr(cid, port);
            if connect(fd, &a, std::mem::size_of::<SockaddrVm>() as u32) != 0 { let e = io::Error::last_os_error(); close(fd); return Err(e); }
            Ok(UnixStream::from_raw_fd(fd))
        }
    }
}

#[derive(Clone)]
enum Broker { #[allow(dead_code)] Vsock, Unix(String) }

fn broker_conn(b: &Broker) -> io::Result<UnixStream> {
    match b {
        #[cfg(target_os = "macos")]
        Broker::Vsock => vsock::connect_to(vsock::CID_HOST, BROKER_PORT),
        #[cfg(not(target_os = "macos"))]
        Broker::Vsock => Err(io::Error::other("vsock is for a macOS guest")),
        Broker::Unix(p) => UnixStream::connect(p),
    }
}

/// Copies one way until the end, then half-closes the other side so the far end sees it.
fn pipe(mut from: impl Read, mut to: impl Write, done: impl FnOnce()) { let _ = io::copy(&mut from, &mut to); let _ = to.flush(); done(); }

fn proxy(l: TcpListener, b: Broker) {
    for c in l.incoming() {
        let Ok(c) = c else { continue };
        let b = b.clone();
        std::thread::spawn(move || {
            let Ok(up) = broker_conn(&b) else { return };
            let (c2, up2) = (c.try_clone(), up.try_clone());
            let (Ok(c2), Ok(up2)) = (c2, up2) else { return };
            let up_w = up.try_clone().ok();
            let t = std::thread::spawn(move || pipe(c2, up2, move || { if let Some(u) = up_w { let _ = u.shutdown(std::net::Shutdown::Write); } }));
            let c_w = c.try_clone().ok();
            pipe(up, c, move || { if let Some(c) = c_w { let _ = c.shutdown(std::net::Shutdown::Write); } });
            let _ = t.join();
        });
    }
}

fn user() -> String { std::env::var("USER").unwrap_or_else(|_| "agent".into()) }

fn handle(mut s: UnixStream, proxy_port: u16) -> io::Result<()> {
    let line = read_line(&mut s)?;
    let req: Value = serde_json::from_str(&line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a request that isn't JSON"))?;
    match req["op"].as_str().unwrap_or("") {
        "ping" => write_line(&mut s, &json!({ "ok": true, "v": VERSION, "user": user(), "proxy": proxy_port, "home": std::env::var("HOME").unwrap_or_default() })),
        "exec" => exec(s, &req),
        "get" => {
            let p = req["path"].as_str().unwrap_or("");
            let mut w = FrameWriter::new(s.try_clone()?, PACK);
            match pack::pack(std::path::Path::new(p), &mut w).and_then(|_| w.flush()) {
                Ok(()) => write_frame(&mut s, END, b"{}"),
                Err(e) => write_frame(&mut s, FAIL, format!("{p}: {e}").as_bytes()),
            }
        }
        "put" => {
            let p = std::path::PathBuf::from(req["path"].as_str().unwrap_or(""));
            let lim = pack::Limits { max_bytes: req["max_bytes"].as_u64().unwrap_or(8 << 30), max_entries: req["max_entries"].as_u64().unwrap_or(500_000) as usize, links: req["links"] == true };
            let r = std::fs::create_dir_all(&p).map_err(|e| e.to_string())
                .and_then(|_| if std::fs::read_dir(&p).map(|mut d| d.next().is_none()).unwrap_or(false) { Ok(()) } else { Err(format!("{} isn't an empty folder", p.display())) })
                .and_then(|_| { let mut fr = FrameReader::new(s.try_clone().map_err(|e| e.to_string())?, STDIN); pack::unpack(&mut fr, &p, lim) });
            match r { Ok(u) => write_frame(&mut s, END, json!({ "entries": u.entries, "bytes": u.bytes }).to_string().as_bytes()), Err(e) => write_frame(&mut s, FAIL, e.as_bytes()) }
        }
        other => write_frame(&mut s, FAIL, format!("unknown op {other:?}").as_bytes()),
    }
}

fn exec(s: UnixStream, req: &Value) -> io::Result<()> {
    let argv: Vec<String> = req["argv"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let w = Arc::new(Mutex::new(s.try_clone()?));
    let fail = |m: String| { let mut g = w.lock().unwrap(); let _ = write_frame(&mut *g, ERR, m.as_bytes()); write_frame(&mut *g, EXIT, &(-1i32).to_be_bytes()) };
    if argv.is_empty() { return fail("no program".into()); }
    let mut c = Command::new(&argv[0]);
    c.args(&argv[1..]).env_clear();
    for k in ["HOME", "USER", "LOGNAME", "TMPDIR", "SHELL"] { if let Ok(v) = std::env::var(k) { c.env(k, v); } }
    c.env("PATH", "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin").env("LANG", "en_US.UTF-8");
    if let Some(env) = req["env"].as_array() { for kv in env { if let (Some(k), Some(v)) = (kv[0].as_str(), kv[1].as_str()) { c.env(k, v); } } }
    if let Some(cwd) = req["cwd"].as_str() { c.current_dir(cwd); }
    use std::os::unix::process::CommandExt;
    c.process_group(0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match c.spawn() { Ok(c) => c, Err(e) => return fail(format!("couldn't start {}: {e}", argv[0])) };
    let pgid = child.id() as i32;
    let killed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The node's frames: input for the program, the end of input, or stop.
    let mut stdin = child.stdin.take();
    let (mut rs, k2) = (s.try_clone()?, killed.clone());
    std::thread::spawn(move || {
        while let Ok(Some((kind, b))) = read_frame(&mut rs) {
            match kind {
                STDIN if b.is_empty() => { stdin = None; }
                STDIN => { if let Some(i) = stdin.as_mut() { if i.write_all(&b).is_err() { stdin = None; } } }
                KILL => { k2.store(true, std::sync::atomic::Ordering::SeqCst); unsafe { libc_kill(-pgid, 9); } }
                _ => {}
            }
        }
        // The node went away: nobody is left to read the output, so the program stops too.
        k2.store(true, std::sync::atomic::Ordering::SeqCst);
        unsafe { libc_kill(-pgid, 9); }
    });
    let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let r2 = read.clone();
    let pump = move |mut r: Box<dyn Read + Send>, kind: u8, w: Arc<Mutex<UnixStream>>| { let read = r2.clone(); std::thread::spawn(move || {
        let mut b = vec![0u8; 64 << 10];
        loop { match r.read(&mut b) { Ok(0) | Err(_) => break, Ok(n) => { read.fetch_add(n as u64, std::sync::atomic::Ordering::SeqCst); if write_frame(&mut *w.lock().unwrap(), kind, &b[..n]).is_err() { break; } } } }
    }) };
    let t1 = pump(Box::new(child.stdout.take().unwrap()), OUT, w.clone());
    let t2 = pump(Box::new(child.stderr.take().unwrap()), ERR, w.clone());
    let limit = Duration::from_secs(req["timeout_s"].as_u64().unwrap_or(3600).clamp(1, 6 * 3600));
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? { break st; }
        if start.elapsed() > limit { timed_out = true; unsafe { libc_kill(-pgid, 9); } }
        std::thread::sleep(Duration::from_millis(100));
    };
    // Whatever the program left running in its group goes with it, so the output ends.
    unsafe { libc_kill(-pgid, 9); }
    // One that left the group (a daemon) may hold the output open for ever: what is there is read, then it ends.
    let (end, mut last, mut quiet) = (Instant::now() + Duration::from_secs(60), read.load(std::sync::atomic::Ordering::SeqCst), Instant::now());
    while !(t1.is_finished() && t2.is_finished()) && Instant::now() < end && quiet.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
        let now = read.load(std::sync::atomic::Ordering::SeqCst);
        if now != last { (last, quiet) = (now, Instant::now()); }
    }
    let code = if timed_out { 124 } else if killed.load(std::sync::atomic::Ordering::SeqCst) && status.code().is_none() { -1 } else { status.code().unwrap_or(-1) };
    let mut g = w.lock().unwrap();
    write_frame(&mut *g, EXIT, &code.to_be_bytes())
}

extern "C" { #[link_name = "kill"] fn libc_kill(pid: i32, sig: i32) -> i32; }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let opt = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    if args.get(1).map(String::as_str) != Some("serve") {
        eprintln!("usage: pavilion-vmguest serve [--unix CTRL --broker-unix BROKER] [--proxy-port N]");
        std::process::exit(2);
    }
    let proxy_port: u16 = opt("--proxy-port").and_then(|p| p.parse().ok()).unwrap_or(PROXY_PORT);
    let broker = match opt("--broker-unix") { Some(p) => Broker::Unix(p), None => Broker::Vsock };
    let l = TcpListener::bind(("127.0.0.1", proxy_port)).unwrap_or_else(|e| { eprintln!("pavilion-vmguest: the proxy port {proxy_port}: {e}"); std::process::exit(1) });
    let proxy_port = l.local_addr().map(|a| a.port()).unwrap_or(proxy_port);
    std::thread::spawn(move || proxy(l, broker));
    if let Some(p) = opt("--unix") {
        let _ = std::fs::remove_file(&p);
        let l = UnixListener::bind(&p).unwrap_or_else(|e| { eprintln!("pavilion-vmguest: {p}: {e}"); std::process::exit(1) });
        println!("{}", json!({ "state": "listening", "proxy": proxy_port }));
        for s in l.incoming().flatten() { std::thread::spawn(move || { let _ = handle(s, proxy_port); }); }
        return;
    }
    #[cfg(target_os = "macos")]
    {
        // Only the job account answers the node: if the owner's admin account is logged in too (preparing an image),
        // its copy stays idle, so a job never runs as an account that may use sudo.
        if user() != "agent" && std::env::var_os("PAVILION_VMGUEST_ANY_USER").is_none() {
            eprintln!("pavilion-vmguest: idle, not the agent account");
            loop { std::thread::sleep(Duration::from_secs(3600)); }
        }
        let l = vsock::listen_on(CONTROL_PORT).unwrap_or_else(|e| { eprintln!("pavilion-vmguest: vsock {CONTROL_PORT}: {e}"); std::process::exit(1) });
        loop {
            match l.accept() {
                // Only the host opens connections to a guest's vsock port; anything else is dropped.
                Ok((s, cid)) if cid == vsock::CID_HOST => { std::thread::spawn(move || { let _ = handle(s, proxy_port); }); }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    { let _ = TcpStream::connect; eprintln!("pavilion-vmguest: vsock is for a macOS guest; use --unix"); std::process::exit(2); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daemon_left_behind_doesnt_keep_the_program_from_ending() {
        let (mut node, guest) = UnixStream::pair().unwrap();
        std::thread::spawn(move || { let _ = handle(guest, 0); });
        // It leaves the program's group and keeps its output open for 20 s.
        let sh = "/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); sleep 20' & sleep 0.5; echo hi";
        node.write_all(format!("{}\n", json!({ "op": "exec", "argv": ["/bin/sh", "-c", sh], "env": [["PATH", "/bin:/usr/bin"]], "timeout_s": 60 })).as_bytes()).unwrap();
        let (t, mut out) = (Instant::now(), vec![]);
        let code = loop {
            match read_frame(&mut node).unwrap().unwrap() { (EXIT, b) => break b, (_, b) => out.extend(b) }
        };
        assert_eq!((code, out), (vec![0, 0, 0, 0], b"hi\n".to_vec()));
        assert!(t.elapsed() < Duration::from_secs(12), "{:?}", t.elapsed());
    }
}
