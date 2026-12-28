//! One machine, several pavilions (docs/MACHINES.md): the real program, joined to two stand-in Gates, each with its own
//! signing key. The sandbox tool is a stand-in too (a script first on PATH), so no VM starts, nothing on the computer that
//! runs the test is touched, and everything is in a folder of its own that goes at the end.
//!
//! macOS only: on Linux the node looks for Podman and a strong runtime, which the stand-in script doesn't play.
#![cfg(target_os = "macos")]

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::{handshake::server::{Request, Response}, Message};

const BIN: &str = env!("CARGO_BIN_EXE_pavilion-node");
fn b64(b: &[u8]) -> String { base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b) }
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 }

/* ---------------------------------------------------------------- a stand-in Gate */

#[derive(Clone)]
struct Gate { url: String, key: SigningKey, pavilion: String, machine: String, heard: Arc<Mutex<Vec<Value>>>, keys: Arc<Mutex<Vec<String>>>, out: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<Message>>>>, seq: Arc<Mutex<u64>> }

impl Gate {
    async fn open(pavilion: &str, machine: &str) -> Gate {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let g = Gate { url: format!("http://{}", l.local_addr().unwrap()), key: SigningKey::from_bytes(&rand::random()), pavilion: pavilion.into(), machine: machine.into(),
            heard: Default::default(), keys: Default::default(), out: Default::default(), seq: Default::default() };
        let me = g.clone();
        tokio::spawn(async move { while let Ok((s, _)) = l.accept().await { let g = me.clone(); tokio::spawn(async move { g.serve(s).await }); } });
        g
    }
    async fn serve(&self, mut s: tokio::net::TcpStream) {
        let mut head = [0u8; 2048];
        let n = s.peek(&mut head).await.unwrap_or(0);
        let head = String::from_utf8_lossy(&head[..n]).to_string();
        if !head.lines().next().unwrap_or_default().contains(&format!("/p/{}/node/socket", self.pavilion)) {
            let mut b = [0u8; 65536];
            let _ = s.read(&mut b).await;
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
            return;
        }
        let keys = self.keys.clone();
        #[allow(clippy::result_large_err)]
        let ws = tokio_tungstenite::accept_hdr_async(s, |r: &Request, a: Response| { keys.lock().unwrap().push(r.headers().get("x-pavilion-key").map(|k| k.to_str().unwrap().to_string()).unwrap_or_default()); Ok(a) }).await;
        let Ok(ws) = ws else { return };
        let (mut tx, mut rx) = ws.split();
        let (out, mut todo) = tokio::sync::mpsc::unbounded_channel::<Message>();
        let _ = out.send(Message::Text(json!({ "t": "ready" }).to_string()));
        *self.out.lock().unwrap() = Some(out.clone());
        loop {
            tokio::select! {
                m = rx.next() => match m {
                    Some(Ok(Message::Text(t))) => { let v: Value = serde_json::from_str(&t).unwrap(); if v["t"] == "ping" { let _ = out.send(Message::Text("{\"t\":\"pong\"}".into())); } self.heard.lock().unwrap().push(v); }
                    Some(Ok(_)) => {}
                    _ => return,
                },
                m = todo.recv() => { let Some(m) = m else { return }; if tx.send(m).await.is_err() { return; } }
            }
        }
    }
    fn say(&self, v: Value) { let _ = self.out.lock().unwrap().as_ref().expect("connected").send(Message::Text(v.to_string())); }
    /// A command job, signed with this pavilion's key.
    fn job(&self, id: &str, cmd: &str) -> Value {
        let seq = { let mut s = self.seq.lock().unwrap(); *s += 1; *s };
        let env = json!({ "job": id, "machine": self.machine, "seq": seq, "expiresAt": now_ms() + 600_000, "kind": "command", "project": "site", "image": "docker.io/library/alpine:3.22", "cmd": cmd, "cpus": 1, "memoryMiB": 1024, "timeoutS": 300, "grants": {} });
        let p = b64(env.to_string().as_bytes());
        let sig = b64(&self.key.sign(format!("pavilion-job-v1\n{p}").as_bytes()).to_bytes());
        json!({ "t": "event", "event": { "t": "job", "payload": p, "sig": sig } })
    }
    fn ends(&self) -> Vec<Value> { self.heard.lock().unwrap().iter().filter(|v| v["t"] == "job" && v["status"] != "running").cloned().collect() }
    fn end_of(&self, job: &str) -> Option<Value> { self.ends().into_iter().find(|v| v["job"] == job) }
    fn all(&self) -> String { self.heard.lock().unwrap().iter().map(Value::to_string).collect::<Vec<_>>().join("\n") }
    fn state(&self, name: &str) -> Value {
        json!({ "gate": self.url, "pavilion": self.pavilion, "machine": self.machine, "name": name, "pavilion_key": b64(self.key.verifying_key().as_bytes()), "owner_key_id": "own_1", "owner_alg": "Ed25519", "owner_public_key": b64(&[1u8; 32]), "last_seq": 0 })
    }
}

/* ---------------------------------------------------------------- a computer of its own */

/// The sandbox tool: a probe finds nothing open; a job's box writes down that it runs, waits for `go/<its box>`, and says
/// its command back.
const TOOL: &str = r#"#!/bin/sh
F="$FAKE"
case "$1 $2" in
  "network list") echo "[]"; exit 0;;
  "network inspect") echo '[{"status":{"ipv4Gateway":"10.89.9.1","ipv4Subnet":"10.89.9.0/24"}}]'; exit 0;;
  network*) exit 0;;
  "image inspect") exit 1;;
esac
case "$1" in
  list) printf '['; s=; for f in "$F"/boxes/*; do [ -f "$f" ] || continue; printf '%s' "$s"; cat "$f"; s=,; done; echo ']'; exit 0;;
  stats) echo "[]"; exit 0;;
  stop|delete) for a in "$@"; do n=$a; done; rm -f "$F/boxes/$n"; echo "$1 $n" >> "$F/log"; exit 0;;
  run) ;;
  *) exit 0;;
esac
n=; node=; job=; p=
for a in "$@"; do
  [ "$p" = --name ] && n=$a
  case "$a" in pavilion.node=*) node=${a#*=};; pavilion.job=*) job=${a#*=};; esac
  p=$a
done
case "$n" in pav-probe-*) echo "PROBE DONE"; exit 0;; esac
printf '{"configuration":{"id":"%s","labels":{"pavilion.node":"%s","pavilion.job":"%s"},"resources":{"memoryInBytes":1073741824,"cpus":1}},"status":{"state":"running"}}' "$n" "$node" "$job" > "$F/boxes/$n"
echo "start $n $node" >> "$F/log"
i=0; while [ -f "$F/boxes/$n" ] && [ ! -f "$F/go/$n" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
rm -f "$F/boxes/$n"
echo "end $n" >> "$F/log"
echo "said: $PAVILION_CMD"
"#;

struct Computer { dir: PathBuf, run: Option<Child> }
impl Computer {
    fn new(name: &str) -> Computer {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("pav-many-{name}-{}-{:x}", std::process::id(), rand::random::<u32>()));
        for d in ["home", "node", "bin", "fake/boxes", "fake/go", "tmp"] { std::fs::create_dir_all(dir.join(d)).unwrap(); }
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(dir.join("bin/container"), TOOL).unwrap();
        std::fs::set_permissions(dir.join("bin/container"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let c = Computer { dir, run: None };
        c.room(1024);
        c
    }
    /// A calm computer with room for `mib` of sandboxes: a quarter (4 GiB at least) is its person's, 2 GiB macOS's.
    fn room(&self, mib: u64) {
        let s = json!({ "mem_total_mib": 4096 + 2048 + mib, "mem_free_pct": 80, "pressure": 1, "swap_total_mib": 0, "swap_used_mib": 0, "disk_free_mib": 100_000, "disk_total_mib": 200_000, "storage": "/" });
        std::fs::write(self.dir.join("sample.json"), s.to_string()).unwrap();
    }
    fn root(&self) -> PathBuf { self.dir.join("node") }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args).env_clear().stdin(Stdio::null())
            .env("HOME", self.dir.join("home")).env("TMPDIR", self.dir.join("tmp")).env("PAVILION_NODE_HOME", self.root()).env("FAKE", self.dir.join("fake"))
            .env("PATH", format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.dir.join("bin").display())).env("PAVILION_TEST_SAMPLE", self.dir.join("sample.json"))
            .env("PAVILION_CEILING", self.dir.join("no-ceiling.json"));
        c
    }
    fn say(&self, args: &[&str]) -> (bool, String) {
        let o = self.cmd(args).output().unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    }
    fn start(&mut self) {
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        self.run = Some(self.cmd(&["run"]).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
    }
    fn stop(&mut self) {
        let Some(mut c) = self.run.take() else { return };
        unsafe { libc::kill(c.id() as i32, libc::SIGTERM); }
        let end = Instant::now() + Duration::from_secs(25);
        while Instant::now() < end { if c.try_wait().unwrap().is_some() { return; } std::thread::sleep(Duration::from_millis(100)); }
        let _ = c.kill();
        let _ = c.wait();
    }
    /// The first pavilion as today's node leaves it: its files in the root, and nothing else.
    fn joined(&self, g: &Gate) { self.joined_in(&self.root(), g, 7) }
    fn joined_in(&self, d: &Path, g: &Gate, key: u8) {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join("state.json"), serde_json::to_vec_pretty(&g.state("mac")).unwrap()).unwrap();
        std::fs::write(d.join("node.key"), [key; 32]).unwrap();
        use std::os::unix::fs::PermissionsExt;
        for (f, m) in [(d.to_path_buf(), 0o700), (d.join("state.json"), 0o600), (d.join("node.key"), 0o600)] { std::fs::set_permissions(f, std::fs::Permissions::from_mode(m)).unwrap(); }
    }
    /// Another one beside it, in the folder the node names it by.
    fn beside(&self, g: &Gate) -> PathBuf {
        use sha2::Digest;
        let h = sha2::Sha256::digest(format!("{}\n{}", g.url, g.pavilion).as_bytes());
        let d = self.root().join("pavilions").join(format!("pv-{}", h.iter().take(6).map(|b| format!("{b:02x}")).collect::<String>()));
        self.joined_in(&d, g, 9);
        d
    }
    fn log(&self) -> String { std::fs::read_to_string(self.dir.join("fake/log")).unwrap_or_default() }
    fn node_log(&self) -> String { std::fs::read_to_string(self.dir.join("log")).unwrap_or_default() }
    fn go(&self, name: &str) { std::fs::write(self.dir.join("fake/go").join(name), "").unwrap(); }
    /// The boxes in the order they started.
    fn started(&self) -> Vec<String> { self.log().lines().filter_map(|l| l.strip_prefix("start ").and_then(|l| l.split(' ').next()).map(String::from)).collect() }
}
impl Drop for Computer {
    fn drop(&mut self) {
        self.stop();
        if std::thread::panicking() {
            eprintln!("--- the node said\n{}\n--- the sandbox tool heard\n{}", self.node_log(), self.log());
            for e in std::fs::read_dir(self.root().join("pavilions")).into_iter().flatten().flatten() { eprintln!("--- another pavilion's process said\n{}", std::fs::read_to_string(e.path().join("node.err.log")).unwrap_or_default()); }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
/// What this pavilion was told about its jobs, for a failed test.
fn told(g: &Gate) -> String { g.heard.lock().unwrap().iter().filter(|v| v["t"] == "job").map(|v| format!("{}: {v}", g.pavilion)).collect::<Vec<_>>().join("\n") }
async fn until(what: &str, most: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(most);
    while !ok() { assert!(Instant::now() < end, "waited {most} s: {what}"); tokio::time::sleep(Duration::from_millis(100)).await; }
}
/// Connected, and its sandboxes were checked: it takes jobs.
async fn ready(g: &Gate) { until(&format!("{} to be ready", g.pavilion), 60, || g.heard.lock().unwrap().iter().any(|v| v["t"] == "inventory" && v["inventory"]["sandbox_exposure"]["checked"] == true)).await }
fn files(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut v = vec![];
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() { let p = e.path(); if p.is_dir() { v.extend(files(&p)); } else { v.push((p.clone(), std::fs::read(&p).unwrap_or_default())); } }
    v
}

/* ---------------------------------------------------------------- the tests */

#[tokio::test(flavor = "multi_thread")]
async fn two_pavilions_share_a_computer_take_turns_and_never_meet() {
    let (a, b) = (Gate::open("acme-prod", "mch_prod").await, Gate::open("beta-staging", "mch_stag").await);
    let mut c = Computer::new("two");
    c.joined(&a);
    let bdir = c.beside(&b);
    let tag = &bdir.file_name().unwrap().to_str().unwrap()[3..11].to_string();
    c.start();
    ready(&a).await;
    ready(&b).await;
    // Each link is signed with that pavilion's own key.
    let (ka, kb) = (a.keys.lock().unwrap().clone(), b.keys.lock().unwrap().clone());
    assert!(!ka.is_empty() && !kb.is_empty() && !ka[0].is_empty() && ka[0] != kb[0], "{ka:?} {kb:?}");

    // A's envelope on B's link: not B's signature, so it is never B's job, and no number of B's is used up by it.
    let stray = a.job("job_stray", "echo stray");
    b.say(stray);
    // The same with B's machine id in it, signed with A's key.
    let forged = Gate { machine: b.machine.clone(), ..a.clone() }.job("job_forged", "echo forged");
    b.say(forged);
    until("the refusal", 10, || std::fs::read_to_string(bdir.join("node.err.log")).unwrap_or_default().matches("bad signature").count() >= 2).await;
    assert!(b.ends().is_empty(), "nothing is said to B about it");

    // Room for one job at a time. A sends four; B's one, sent last, goes second: they take turns.
    for n in 1..=4 { a.say(a.job(&format!("job_a{n}"), &format!("echo SECRET-OF-A-{n}"))); }
    until("the first of A", 30, || { let s = c.started(); assert!(!s.is_empty() || a.ends().is_empty(), "{}", told(&a)); s == ["pav-job_a1"] }).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    b.say(b.job("job_b1", "echo SECRET-OF-B"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(c.started(), ["pav-job_a1"], "one at a time, whoever it is for");
    let bbox = format!("pav-x{tag}-job_b1");
    // The person here sees both; each row says whose it is.
    let v: Value = serde_json::from_str(&c.say(&["status", "--json"]).1).unwrap();
    assert_eq!(v["pavilions"].as_array().unwrap().iter().map(|p| (p["name"].as_str().unwrap(), p["state"].as_str().unwrap(), p["first"].as_bool().unwrap())).collect::<Vec<_>>(), [("acme-prod", "connected", true), ("beta-staging", "connected", false)]);
    assert!(v["work"]["running"].as_array().unwrap().iter().any(|w| w["id"] == "job_a1" && w["pavilion"] == "acme-prod"), "{}", v["work"]);
    assert!(v["work"]["waiting"].as_array().unwrap().iter().any(|w| w["id"] == "job_b1" && w["pavilion"] == "beta-staging"), "{}", v["work"]);
    c.go("pav-job_a1");
    until("B's turn", 30, || c.started().len() == 2).await;
    assert_eq!(c.started()[1], bbox);
    c.go(&bbox);
    for n in 2..=4 { c.go(&format!("pav-job_a{n}")); }
    until("every job's end", 60, || a.ends().len() == 4 && b.ends().len() == 1).await;
    assert_eq!(c.started(), ["pav-job_a1".to_string(), bbox, "pav-job_a2".into(), "pav-job_a3".into(), "pav-job_a4".into()]);
    for v in a.ends().iter().chain(&b.ends()) { assert_eq!(v["status"], "done", "{v}\n{}\n{}", told(&a), told(&b)); }
    assert!(b.end_of("job_b1").unwrap()["output"].as_str().unwrap().contains("SECRET-OF-B"));

    // Nothing of one ever reached the other: not on its link, not in its folder, not in its process's words.
    let (sa, sb) = (a.all(), b.all());
    for x in ["SECRET-OF-B", "beta-staging", "mch_stag", "job_b1", &tag[..], &b.url] { assert!(!sa.contains(x), "A heard {x}"); }
    for x in ["SECRET-OF-A", "acme-prod", "mch_prod", "job_a", &a.url] { assert!(!sb.contains(x), "B heard {x}"); }
    for (p, bytes) in files(&bdir) { let t = String::from_utf8_lossy(&bytes); for x in ["SECRET-OF-A", "acme-prod", "mch_prod", "job_a"] { assert!(!t.contains(x), "{} holds {x}", p.display()); } }
    for (p, bytes) in files(&c.root()).into_iter().filter(|(p, _)| !p.starts_with(c.root().join("pavilions"))) { let t = String::from_utf8_lossy(&bytes); for x in ["SECRET-OF-B", "beta-staging", "mch_stag", "job_b1"] { assert!(!t.contains(x), "{} holds {x}", p.display()); } }
    assert!(!c.node_log().contains("job_b1") && !c.node_log().contains("beta-staging"));

    // A pause of one: it takes nothing, and the other goes on.
    let (ok, said) = c.say(&["pause", "--pavilion", "beta-staging"]);
    assert!(ok && said.contains("beta-staging"), "{said}");
    b.say(b.job("job_b2", "echo no"));
    until("B's refusal", 20, || b.end_of("job_b2").is_some()).await;
    assert_eq!(b.end_of("job_b2").unwrap()["status"], "refused");
    c.go("pav-job_a5");
    a.say(a.job("job_a5", "echo yes"));
    until("A goes on", 30, || a.end_of("job_a5").is_some()).await;
    assert_eq!(a.end_of("job_a5").unwrap()["status"], "done");
    assert!(!b.end_of("job_b2").unwrap().to_string().contains("acme"));
    let (ok, said) = c.say(&["resume", "--pavilion", "beta-staging"]);
    assert!(ok, "{said}");

    // Leaving one takes its folder, its key and its process, and nothing of the other.
    let before = std::fs::read(c.root().join("node.key")).unwrap();
    let (ok, said) = c.say(&["leave", "beta-staging", "--yes"]);
    assert!(ok, "{said}");
    assert!(!bdir.exists() && c.root().join("state.json").exists());
    assert_eq!(std::fs::read(c.root().join("node.key")).unwrap(), before);
    c.go("pav-job_a6");
    a.say(a.job("job_a6", "echo still"));
    until("A works on", 30, || a.end_of("job_a6").is_some()).await;
    assert_eq!(a.keys.lock().unwrap().len(), ka.len(), "A's link was never dropped");
    // Stopping the node stops everything it started.
    c.stop();
    assert!(c.node_log().contains("stopping: removed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_with_one_pavilion_works_as_before_and_leaving_the_first_leaves_the_other() {
    let (a, b) = (Gate::open("acme-prod", "mch_prod").await, Gate::open("beta-staging", "mch_stag").await);
    let mut c = Computer::new("one");
    c.joined(&a);
    let (st, key) = (std::fs::read(c.root().join("state.json")).unwrap(), std::fs::read(c.root().join("node.key")).unwrap());
    c.start();
    ready(&a).await;
    // Today's install after an update: the same files in the same place, no line, no folder of pavilions.
    a.say(a.job("job_1", "echo one"));
    until("the first", 30, || { assert!(a.ends().is_empty(), "{}", told(&a)); c.started().len() == 1 }).await;
    a.say(a.job("job_2", "echo two"));
    until("the second's refusal", 20, || a.end_of("job_2").is_some()).await;
    let no = a.end_of("job_2").unwrap();
    assert!(no["status"] == "refused" && no["note"].as_str().unwrap().starts_with("no memory"), "{no}");
    c.go("pav-job_1");
    until("the first's end", 30, || a.end_of("job_1").is_some()).await;
    assert!(!c.root().join("pavilions").exists() && !c.root().join("machine/turns.json").exists());
    assert_eq!(std::fs::read(c.root().join("node.key")).unwrap(), key);
    let mut was: Value = serde_json::from_slice(&st).unwrap();
    was["last_seq"] = json!(2);
    assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(c.root().join("state.json")).unwrap()).unwrap(), was, "only the last job's number moved");
    let (_, said) = c.say(&["pavilions"]);
    assert!(said.contains("acme-prod") && said.contains("connected"), "{said}");

    // Another one joins while it runs: taken up within seconds, without a restart.
    let pid = c.run.as_ref().unwrap().id();
    let bdir = c.beside(&b);
    ready(&b).await;
    assert_eq!(c.run.as_ref().unwrap().id(), pid);
    // The first one is left: its own files go, and the other works on in the same program.
    let (ok, said) = c.say(&["leave", "acme-prod", "--yes"]);
    assert!(ok, "{said}");
    until("the first one's files to go", 20, || !c.root().join("state.json").exists() && !c.root().join("node.key").exists()).await;
    assert!(bdir.join("state.json").exists());
    let tag = &bdir.file_name().unwrap().to_str().unwrap()[3..11].to_string();
    c.go(&format!("pav-x{tag}-job_9"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    b.say(b.job("job_9", "echo nine"));
    until("the other's work", 60, || b.end_of("job_9").is_some()).await;
    assert_eq!(b.end_of("job_9").unwrap()["status"], "done", "{:?}", b.end_of("job_9"));
    assert!(c.run.as_mut().unwrap().try_wait().unwrap().is_none(), "the program runs on");
    // A second program for one of them is refused in words.
    let (ok, said) = c.say(&["leave", "acme-prod", "--yes"]);
    assert!(!ok && said.contains("isn't in a pavilion"), "{said}");
}
