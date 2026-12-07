//! Private destinations (docs/PRIVATE-NETWORKS.md, phases 2 and 3): the hosts inside this computer's own network that
//! jobs here may reach, named one `host:port` at a time in the root-owned ceiling's `network: private:` list. The route
//! lives here, on the machine, never in the Gate: the Gate keeps refusing IP addresses and local names.
//!
//! - `Dest`: one entry of the list, parsed strictly (a mistake anywhere means nothing is open, ceiling.rs).
//! - `check`: whether each listed destination answers a TCP connect (no data sent), for the inventory; on a change of
//!   the list and every hour.
//! - `open`: the broker's connection for a job, made from this computer with its own DNS (so a VPN's split DNS works),
//!   after checking the job's grant and the ceiling as it is on disk now.
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// At most this many entries in `private:`: each one is a door, named on purpose.
pub const MAX_DESTS: usize = 64;
/// The widest address range an entry may open: a /16 (65 536 hosts). Ranges are allowed but discouraged.
pub const WIDEST_RANGE_BITS: u8 = 16;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DestHost {
    /// A host name, lowercase, resolved on this computer when a job connects.
    Name(String),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// An IPv4 range, written `10.2.0.0/28`: the network (host bits zero) and its prefix length.
    Range4 { net: Ipv4Addr, bits: u8 },
}

/// One private destination: a host (or a range) and one port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dest { pub host: DestHost, pub port: u16 }

fn label_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// A host name as written in the ceiling or asked for by a job: lowercase labels, 253 characters at most. A single label
/// (`gitlab`) is allowed: inside a company network search domains make those work. Never `localhost`: write the address.
pub fn name_ok(h: &str) -> bool {
    h.len() <= 253 && !h.is_empty() && h.split('.').all(label_ok) && h.bytes().any(|b| b.is_ascii_lowercase() || b == b'-')
}
fn port_of(p: &str) -> Result<u16, String> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) { return Err(format!("{p:?} isn't a port (1 to 65535)")); }
    match p.parse::<u32>() { Ok(n) if (1..=65535).contains(&n) => Ok(n as u16), _ => Err(format!("{p:?} isn't a port (1 to 65535)")) }
}
fn v4_ok(a: Ipv4Addr) -> Result<(), String> {
    if a.is_unspecified() || a.is_broadcast() || a.is_multicast() { return Err(format!("{a} can't be a destination")); }
    Ok(())
}
fn v6_ok(a: Ipv6Addr) -> Result<(), String> {
    if a.is_unspecified() || a.is_multicast() { return Err(format!("{a} can't be a destination")); }
    Ok(())
}

impl Dest {
    /// `git.corp.example:443`, `10.2.0.15:5432`, `[fd00::5]:22`, or a range `10.2.0.0/28:5432`. Strict: a port is always
    /// written, a host name is lowercase, a range is at most a /16 and written from its first address.
    pub fn parse(s: &str) -> Result<Dest, String> {
        let s = s.trim();
        if s.len() > 300 { return Err("a destination is at most 300 characters".into()); }
        if let Some(rest) = s.strip_prefix('[') {
            let (ip, port) = rest.split_once("]:").ok_or_else(|| format!("{s:?} should be [address]:port"))?;
            let a: Ipv6Addr = ip.parse().map_err(|_| format!("{ip:?} isn't an IPv6 address"))?;
            v6_ok(a)?;
            return Ok(Dest { host: DestHost::V6(a), port: port_of(port)? });
        }
        let (host, port) = s.rsplit_once(':').ok_or_else(|| format!("{s:?} needs a port, like {s}:443"))?;
        if host.contains(':') { return Err(format!("{s:?}: write an IPv6 address in brackets, like [fd00::5]:22")); }
        let port = port_of(port)?;
        if host == "*" || host.contains('*') { return Err(format!("{s:?}: name each host; wildcards aren't allowed")); }
        if let Some((ip, bits)) = host.split_once('/') {
            let a: Ipv4Addr = ip.parse().map_err(|_| format!("{ip:?} isn't an IPv4 address (ranges are IPv4 only)"))?;
            let bits: u8 = bits.parse().map_err(|_| format!("/{bits} isn't a prefix length"))?;
            if !(WIDEST_RANGE_BITS..=32).contains(&bits) { return Err(format!("{host}: a range is at most a /{WIDEST_RANGE_BITS}; better, name each host")); }
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            if u32::from(a) & !mask != 0 { return Err(format!("{host}: write the range from its first address, {}/{bits}", Ipv4Addr::from(u32::from(a) & mask))); }
            v4_ok(a)?;
            if bits == 32 { return Ok(Dest { host: DestHost::V4(a), port }); }
            return Ok(Dest { host: DestHost::Range4 { net: a, bits }, port });
        }
        if let Ok(a) = host.parse::<Ipv4Addr>() { v4_ok(a)?; return Ok(Dest { host: DestHost::V4(a), port }); }
        if host != host.to_ascii_lowercase() { return Err(format!("{host:?}: write host names in lowercase")); }
        if host == "localhost" || host.ends_with(".localhost") { return Err(format!("{host}: write the address (127.0.0.1) instead of a local name")); }
        if !name_ok(host) { return Err(format!("{host:?} isn't a host name or an address")); }
        Ok(Dest { host: DestHost::Name(host.to_string()), port })
    }

    /// The host part as written (`10.2.0.0/28` for a range).
    pub fn host_text(&self) -> String {
        match &self.host {
            DestHost::Name(n) => n.clone(),
            DestHost::V4(a) => a.to_string(),
            DestHost::V6(a) => format!("[{a}]"),
            DestHost::Range4 { net, bits } => format!("{net}/{bits}"),
        }
    }
    pub fn is_range(&self) -> bool { matches!(self.host, DestHost::Range4 { .. }) }
    /// How many hosts the entry opens: 1, or the size of the range.
    pub fn hosts(&self) -> u64 { match self.host { DestHost::Range4 { bits, .. } => 1u64 << (32 - bits as u32), _ => 1 } }

    /// Whether a job's connection to `target` falls under this entry. A name matches only itself (never an address it
    /// resolves to); an address matches an address entry or a range that holds it; the port always matches exactly.
    pub fn covers(&self, target: &Dest) -> bool {
        if self.port != target.port { return false; }
        match (&self.host, &target.host) {
            (DestHost::Range4 { net, bits }, DestHost::V4(a)) => {
                let mask = u32::MAX << (32 - *bits as u32);
                u32::from(*a) & mask == u32::from(*net)
            }
            (DestHost::Range4 { .. }, DestHost::Range4 { .. }) => self == target,
            (a, b) => a == b,
        }
    }
    /// A short word for the console ("database", "web", "SSH"), from the port alone. Only a hint.
    pub fn kind(&self) -> &'static str {
        match self.port {
            22 => "ssh",
            80 | 443 | 8080 | 8443 | 3000 | 8000 | 9000 => "web",
            5432 | 3306 | 1433 | 1521 | 27017 | 6379 | 9200 | 5984 | 8123 | 26257 => "database",
            389 | 636 => "directory",
            445 | 2049 => "files",
            _ => "other",
        }
    }
}

impl std::fmt::Display for Dest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}:{}", self.host_text(), self.port) }
}

/// A job's private destinations as its envelope names them: each a single host and port (a job names the host it wants,
/// even inside a range the ceiling opens), at most 16, no repeats. Anything else refuses the job: it asked for
/// something, and running it without that would only fail later.
pub fn job_dests(env: &Value) -> Result<Vec<Dest>, String> {
    let Some(arr) = env.get("private") else { return Ok(vec![]) };
    if arr.is_null() { return Ok(vec![]); }
    let arr = arr.as_array().ok_or("private: should be a list of host:port")?;
    if arr.len() > 16 { return Err("a job may name at most 16 private destinations".into()); }
    let mut out: Vec<Dest> = vec![];
    for v in arr {
        let s = v.as_str().ok_or("private: should be a list of host:port")?;
        let d = Dest::parse(s).map_err(|e| format!("private destination {s:?}: {e}"))?;
        if d.is_range() { return Err(format!("private destination {s}: a job names one host, not a range")); }
        if !out.contains(&d) { out.push(d); }
    }
    Ok(out)
}

/// The signed form of a job's private destinations (orders.rs OPTIONAL): sorted, joined by commas. The same as
/// `privateValue` in gate/src/machine-orders.ts and console/machine-orders.js.
pub fn signed_value(env: &Value) -> String {
    let mut v: Vec<String> = env["private"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(|s| s.trim().to_string())).collect();
    v.sort();
    v.join(",")
}

/// Why this computer won't open `want` for a job now, in words; None when its ceiling lists it.
pub fn refusal(listed: &[Dest], want: &Dest) -> Option<String> {
    if listed.iter().any(|d| d.covers(want)) { return None; }
    Some(if listed.is_empty() {
        format!("this computer's ceiling lists no private destinations, so it can't reach {want} (whoever installed it adds `network: private:` lines)")
    } else {
        format!("this computer's ceiling doesn't list {want} under network: private:")
    })
}

/* ---------------------------------------------------------------- reachability, for the inventory */

/// One destination's last check: it answered a TCP connect, or why not. Nothing is sent on the connection.
#[derive(Clone, Debug)]
pub struct Reach { pub dest: Dest, pub reachable: Option<bool>, pub note: Option<String> }

struct Checked { list: Vec<Dest>, at: Instant, at_ms: u64, results: Vec<Reach> }
static LAST: Mutex<Option<Checked>> = Mutex::new(None);
/// Checked again when the list changes, and every hour.
pub const RECHECK: Duration = Duration::from_secs(3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// Whether an address a name resolved to may be connected to: never this computer's loopback, an unspecified or
/// multicast address, or a link-local one (where cloud metadata services live). A name in the ceiling that now resolves
/// there was changed under it (DNS rebinding); an address written in the ceiling is taken as written.
pub fn resolved_ok(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_link_local()),
        IpAddr::V6(a) => {
            let link_local = (a.segments()[0] & 0xffc0) == 0xfe80;
            let mapped = a.to_ipv4_mapped().map(|v| v.is_loopback() || v.is_link_local() || v.is_unspecified()).unwrap_or(false);
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || link_local || mapped)
        }
    }
}

/// The addresses to try for `d`, with this computer's own resolver (getaddrinfo: the system's DNS, a VPN's split DNS
/// included). Addresses `resolved_ok` refuses are dropped; none left is an error saying why.
pub async fn addresses(d: &Dest) -> Result<Vec<SocketAddr>, String> {
    match &d.host {
        DestHost::V4(a) => Ok(vec![SocketAddr::new(IpAddr::V4(*a), d.port)]),
        DestHost::V6(a) => Ok(vec![SocketAddr::new(IpAddr::V6(*a), d.port)]),
        DestHost::Range4 { .. } => Err(format!("{d} is a range: a job connects to one address inside it")),
        DestHost::Name(n) => {
            let found: Vec<SocketAddr> = match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((n.as_str(), d.port))).await {
                Ok(Ok(it)) => it.collect(),
                Ok(Err(e)) => return Err(format!("{n} doesn't resolve on this computer ({e})")),
                Err(_) => return Err(format!("{n} didn't resolve in time on this computer")),
            };
            let ok: Vec<SocketAddr> = found.iter().copied().filter(|a| resolved_ok(a.ip())).collect();
            if ok.is_empty() && !found.is_empty() { return Err(format!("{n} resolves to {} here, which a name may not lead to (loopback or link-local); write the address in the ceiling if that is meant", found[0].ip())); }
            if ok.is_empty() { return Err(format!("{n} doesn't resolve on this computer")); }
            Ok(ok)
        }
    }
}

/// A TCP connection from this computer to `d`: each address in turn, 4 seconds each.
pub async fn connect(d: &Dest) -> Result<(tokio::net::TcpStream, SocketAddr), String> {
    let addrs = addresses(d).await?;
    let mut last = String::new();
    for a in addrs.iter().take(4) {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(a)).await {
            Ok(Ok(s)) => { let _ = s.set_nodelay(true); return Ok((s, *a)); }
            Ok(Err(e)) => last = format!("{e}"),
            Err(_) => last = "no answer in 4 seconds".into(),
        }
    }
    Err(format!("{d} didn't answer from this computer ({last})"))
}

/// Checks every listed destination (a range is listed, not probed: it has no one address).
pub async fn check_now(list: &[Dest]) -> Vec<Reach> {
    let mut tasks = vec![];
    for d in list.iter().cloned() {
        tasks.push(tokio::spawn(async move {
            if d.is_range() { return Reach { dest: d, reachable: None, note: Some("a range: not checked".into()) }; }
            match connect(&d).await {
                Ok((s, _)) => { drop(s); Reach { dest: d, reachable: Some(true), note: None } }
                Err(why) => Reach { dest: d, reachable: Some(false), note: Some(why) },
            }
        }));
    }
    let mut out = vec![];
    for t in tasks { if let Ok(r) = t.await { out.push(r); } }
    out
}

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// The last check of this list, made again when the list changed or it is an hour old.
pub async fn checked(list: &[Dest]) -> (Vec<Reach>, u64) {
    {
        let g = LAST.lock().unwrap();
        if let Some(c) = g.as_ref() { if c.list == list && c.at.elapsed() < RECHECK { return (c.results.clone(), c.at_ms); } }
    }
    let results = check_now(list).await;
    let at_ms = now_ms();
    *LAST.lock().unwrap() = Some(Checked { list: list.to_vec(), at: Instant::now(), at_ms, results: results.clone() });
    (results, at_ms)
}

/// The `network` part of the inventory: the names and ports this computer lists (never anything else), whether each
/// answered, whether the pavilion's cloud computers may use this door (phase 5), and a problem that closed it all.
pub async fn inventory() -> Value {
    let (n, problem) = crate::ceiling::load_network();
    let (results, at_ms) = if n.private.is_empty() { (vec![], 0) } else { checked(&n.private).await };
    inventory_json(&n, problem.as_deref(), &results, at_ms)
}

pub fn inventory_json(n: &crate::ceiling::Network, problem: Option<&str>, results: &[Reach], at_ms: u64) -> Value {
    let private: Vec<Value> = n.private.iter().map(|d| {
        let r = results.iter().find(|r| &r.dest == d);
        json!({ "dest": d.to_string(), "host": d.host_text(), "port": d.port, "kind": d.kind(), "hosts": d.hosts(),
            "reachable": r.and_then(|r| r.reachable), "note": r.and_then(|r| r.note.clone()) })
    }).collect();
    json!({ "private": private, "relay_from_cloud": n.relay_from_cloud, "checked_at": if at_ms > 0 { json!(at_ms) } else { Value::Null },
        "problem": problem, "proxy": crate::proxy::describe_short() })
}

/// A fingerprint of the list as it is on disk now, so the link can send the inventory again when it changes.
pub fn fingerprint() -> String {
    let (n, p) = crate::ceiling::load_network();
    format!("{}|{}|{}", n.private.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(","), n.relay_from_cloud, p.unwrap_or_default())
}

/// In one line, for `pavilion-node status`.
pub fn status_line() -> String {
    let (n, problem) = crate::ceiling::load_network();
    if let Some(p) = problem { return format!("private destinations: none ({p})"); }
    if n.private.is_empty() { return "private destinations: none (network: private: lists none)".into(); }
    let ranges: u64 = n.private.iter().filter(|d| d.is_range()).map(|d| d.hosts()).sum();
    format!("private destinations: {}{}{}", n.private.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "),
        if ranges > 0 { format!(" (ranges open {ranges} addresses; name each host instead)") } else { String::new() },
        if n.relay_from_cloud { " · relay_from_cloud: on (not used yet)" } else { "" })
}

/* ---------------------------------------------------------------- activity rows */

/// One private connection, reported when it ends: the job, the destination, the bytes each way and how long it was
/// open. Never what was sent. On the socket as `{"t": "private", …}` (the Gate keeps it in the machine's activity) and
/// in this node's own log.
pub fn report(job: &str, dest: &Dest, via: &str, up: u64, down: u64, ms: u64, result: &str) {
    eprintln!("private: {job} → {dest} ({via}) {result}: {up} B up, {down} B down, {ms} ms");
    crate::live::report(job, json!({ "t": "private", "dest": dest.to_string(), "via": via, "bytes_up": up, "bytes_down": down, "ms": ms, "result": result }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_parse_strictly() {
        let d = Dest::parse("git.corp.example:443").unwrap();
        assert_eq!(d, Dest { host: DestHost::Name("git.corp.example".into()), port: 443 });
        assert_eq!(d.to_string(), "git.corp.example:443");
        assert_eq!(d.kind(), "web");
        assert_eq!(Dest::parse("10.2.0.15:5432").unwrap().host, DestHost::V4("10.2.0.15".parse().unwrap()));
        assert_eq!(Dest::parse("10.2.0.15:5432").unwrap().kind(), "database");
        assert_eq!(Dest::parse("[fd00::5]:22").unwrap().to_string(), "[fd00::5]:22");
        assert_eq!(Dest::parse("gitlab:22").unwrap().host, DestHost::Name("gitlab".into()));
        let r = Dest::parse("10.2.0.0/28:5432").unwrap();
        assert!(r.is_range() && r.hosts() == 16 && r.to_string() == "10.2.0.0/28:5432");
        assert_eq!(Dest::parse("10.2.0.7/32:80").unwrap().host, DestHost::V4("10.2.0.7".parse().unwrap()));
        for bad in ["git.corp.example", "git.corp.example:", "git.corp.example:0", "git.corp.example:65536", "git.corp.example:http",
            "Git.Corp.Example:443", "*.corp.example:443", "*:443", "localhost:5432", "db.localhost:5432", "10.0.0.0/8:22", "10.2.0.5/28:22",
            "0.0.0.0:80", "255.255.255.255:80", "224.0.0.1:80", "fd00::5:22", "[fd00::5]22", "[::]:22", "-bad.example:443", "a..b:443",
            "10.2.0.0/33:22", "host name:22", "under_score.example:443", "123:443"] {
            assert!(Dest::parse(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn a_job_reaches_only_what_an_entry_covers() {
        let p = |s: &str| Dest::parse(s).unwrap();
        assert!(p("git.corp.example:443").covers(&p("git.corp.example:443")));
        assert!(!p("git.corp.example:443").covers(&p("git.corp.example:22")));
        assert!(!p("git.corp.example:443").covers(&p("evil.git.corp.example:443")));
        assert!(p("10.2.0.0/28:5432").covers(&p("10.2.0.15:5432")));
        assert!(!p("10.2.0.0/28:5432").covers(&p("10.2.0.16:5432")));
        assert!(!p("10.2.0.0/28:5432").covers(&p("10.2.0.15:5433")));
        // A name never matches an address entry, nor the other way round (the name may resolve anywhere).
        assert!(!p("10.2.0.15:5432").covers(&p("db.corp.example:5432")));
        let listed = vec![p("git.corp.example:443"), p("10.2.0.0/28:5432")];
        assert!(refusal(&listed, &p("10.2.0.3:5432")).is_none());
        assert!(refusal(&listed, &p("db.corp.example:5432")).unwrap().contains("doesn't list db.corp.example:5432"));
        assert!(refusal(&[], &p("db.corp.example:5432")).unwrap().contains("lists no private destinations"));
    }

    #[test]
    fn a_jobs_list_is_single_hosts_without_repeats() {
        assert_eq!(job_dests(&json!({})).unwrap(), vec![]);
        assert_eq!(job_dests(&json!({ "private": null })).unwrap(), vec![]);
        let v = job_dests(&json!({ "private": ["git.corp.example:443", "10.2.0.15:5432", "git.corp.example:443"] })).unwrap();
        assert_eq!(v.len(), 2);
        assert!(job_dests(&json!({ "private": ["10.2.0.0/28:5432"] })).unwrap_err().contains("not a range"));
        assert!(job_dests(&json!({ "private": ["git.corp.example"] })).is_err());
        assert!(job_dests(&json!({ "private": "git.corp.example:443" })).is_err());
        assert!(job_dests(&json!({ "private": [5] })).is_err());
        let many: Vec<String> = (1..=17).map(|i| format!("h{i}.corp.example:443")).collect();
        assert!(job_dests(&json!({ "private": many })).unwrap_err().contains("at most 16"));
        assert_eq!(signed_value(&json!({ "private": ["b.example:1", "a.example:2"] })), "a.example:2,b.example:1");
        assert_eq!(signed_value(&json!({})), "");
    }

    #[test]
    fn names_never_lead_to_loopback_or_link_local() {
        for bad in ["127.0.0.1", "0.0.0.0", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1"] {
            assert!(!resolved_ok(bad.parse().unwrap()), "{bad}");
        }
        for ok in ["10.2.0.15", "192.168.64.5", "172.16.0.1", "8.8.8.8", "fd00::5"] { assert!(resolved_ok(ok.parse().unwrap()), "{ok}"); }
    }

    #[tokio::test]
    async fn the_check_connects_and_sends_nothing() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let got = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![];
            let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await;
            buf.len()
        });
        let closed = { let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); l.local_addr().unwrap().port() };
        let list = vec![Dest::parse(&format!("127.0.0.1:{port}")).unwrap(), Dest::parse(&format!("127.0.0.1:{closed}")).unwrap(), Dest::parse("10.9.0.0/30:22").unwrap()];
        let r = check_now(&list).await;
        assert_eq!(r[0].reachable, Some(true));
        assert_eq!(r[1].reachable, Some(false));
        assert!(r[1].note.as_deref().unwrap().contains("didn't answer"));
        assert_eq!(r[2].reachable, None);
        assert_eq!(got.await.unwrap(), 0, "the check sends no data");
        let n = crate::ceiling::Network { private: list.clone(), ..Default::default() };
        let inv = inventory_json(&n, None, &r, 1);
        assert_eq!(inv["private"][0]["reachable"], true);
        assert_eq!(inv["private"][2]["hosts"], 4);
        assert_eq!(inv["relay_from_cloud"], false);
    }
}
