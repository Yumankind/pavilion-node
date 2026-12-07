//! Direct WebRTC between a viewer's browser and this node (docs/STREAMS.md §2a, step 6b).
//!
//! The relay stays the stream's spine: the keys, the viewer's words, Take control's input. What moves here is only the
//! pictures, node → viewer, each already sealed for that viewer (stream.rs `seal`). So this path adds no trust: a relay
//! that swapped the DTLS fingerprint in the SDP would get what it already gets, ciphertext. Nothing the browser sends on
//! the channel is read.
//!
//! Signalling rides the relay as the viewer's words (`rtc.offer`, `rtc.ice` in; `rtc.answer`, `rtc.ice`, `rtc.no` out).
//! Per viewer there is one peer: `str0m` (the one WebRTC library we use rather than write) with its own UDP sockets, one
//! per IPv4 address of this machine. One socket per address, not one on 0.0.0.0, because str0m must be told which of our
//! addresses a packet came in on, and a socket bound to one address knows. Our candidates: those addresses (host), and
//! the address the Internet sees, from our own STUN Binding request to Cloudflare (server-reflexive). The browser brings
//! its own, Cloudflare TURN among them; we only ever send to those, there is no TURN client here.
//!
//! On the `pav` channel each sealed message goes as chunks of at most 16 KiB: `[msg id u32][index u16][count u16]` and
//! the bytes, all big-endian. The browser puts them back together by msg id. When the channel can't take a whole message
//! (a slow link), the message is dropped whole and stream.rs asks for a whole screen a little later (`Event::Behind`).
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::task::Poll;
use std::time::{Duration, Instant};
use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event as RtcEvent, IceConnectionState, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// The data channel the browser opens.
pub const LABEL: &str = "pav";
/// A chunk's most bytes, and its header (msg id, index, count).
pub const CHUNK: usize = 16 * 1024;
pub const HEAD: usize = 8;
/// An SDP or a candidate above this is ignored.
const MAX_TEXT: usize = 4096;
/// The most remote candidates a peer takes.
const MAX_REMOTE: usize = 20;
/// A viewer may offer once every 10 s.
const OFFER_EVERY: Duration = Duration::from_secs(10);
/// A peer whose channel isn't open by then gives up; the viewer stays on the relay.
const OPEN_WAIT: Duration = Duration::from_secs(30);
/// At most this many direct viewers on one stream (each holds up to `BUFFERED` while its link is slow); the rest stay
/// on the relay.
const MAX_PEERS: usize = 8;
/// Bytes a channel may hold unacknowledged: anything the relay carries (under 1 MiB) fits whole, with its chunks'
/// headers. A whole screen is about 210 kB.
const BUFFERED: usize = (1 << 20) + (64 << 10);
/// Messages waiting for a peer's task; more than that and the newest is dropped (`Event::Behind`).
const QUEUE: usize = 8;
/// The most local addresses (so sockets) per peer.
const MAX_ADDRS: usize = 4;
/// Where the node learns the address the Internet sees for it (RFC 8489 Binding).
pub const STUN_SERVER: &str = "stun.cloudflare.com:3478";
const MAGIC: u32 = 0x2112_A442;
/// When a Binding request goes out (again), from the moment the server's address is known; then it's given up.
const STUN_AT: [u64; 4] = [0, 500, 1500, 3500];

/// A sealed message as chunks for the data channel: `[id u32][index u16][count u16]` + at most `CHUNK` bytes. Empty
/// when it would take more than 65,535 chunks (1 GiB; never for a stream's messages).
pub fn chunks(id: u32, msg: &[u8]) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = if msg.is_empty() { vec![msg] } else { msg.chunks(CHUNK).collect() };
    let Ok(count) = u16::try_from(parts.len()) else { return vec![] };
    parts.iter().enumerate().map(|(i, p)| {
        let mut c = Vec::with_capacity(HEAD + p.len());
        c.extend_from_slice(&id.to_be_bytes()); c.extend_from_slice(&(i as u16).to_be_bytes()); c.extend_from_slice(&count.to_be_bytes()); c.extend_from_slice(p);
        c
    }).collect()
}

/// A STUN Binding request (RFC 8489 §5): no attributes, no credentials.
pub fn stun_request(tid: &[u8; 12]) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[..2].copy_from_slice(&0x0001u16.to_be_bytes());
    b[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    b[8..].copy_from_slice(tid);
    b
}

/// The address in a Binding success response to our request `tid`: its XOR-MAPPED-ADDRESS, IPv4 only (our sockets
/// are). None for anything else. A forged answer could only make us tell the viewer a wrong address.
pub fn stun_mapped(b: &[u8], tid: &[u8; 12]) -> Option<SocketAddr> {
    if b.len() < 20 || b[..2] != [0x01, 0x01] || b[4..8] != MAGIC.to_be_bytes() || &b[8..20] != tid { return None; }
    let end = 20 + u16::from_be_bytes([b[2], b[3]]) as usize;
    if end > b.len() || !end.is_multiple_of(4) { return None; }
    let mut i = 20;
    while i + 4 <= end {
        let (kind, len) = (u16::from_be_bytes([b[i], b[i + 1]]), u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize);
        let v = b.get(i + 4..i + 4 + len).filter(|_| i + 4 + len <= end)?;
        if kind == 0x0020 {
            if v.len() != 8 || v[1] != 0x01 { return None; }
            let port = u16::from_be_bytes([v[2], v[3]]) ^ (MAGIC >> 16) as u16;
            let ip = Ipv4Addr::from(u32::from_be_bytes([v[4], v[5], v[6], v[7]]) ^ MAGIC);
            return (port != 0 && !ip.is_unspecified()).then_some(SocketAddr::from((ip, port)));
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    None
}

/// Interfaces a browser can't reach and sandboxes can: never offered (containers, VMs, their bridges).
/// Interfaces never offered as candidates: sandboxes' bridges (they can reach those), and VPNs (utun, Tailscale,
/// WireGuard, ZeroTier, PPP): a viewer would otherwise make this machine probe a private network for it (review #13).
const NOT_OFFERED: [&str; 18] = ["bridge", "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "lxc", "lxd", "cni", "podman", "utun", "tailscale", "wg", "zt", "ppp", "ipsec", "tun"];

#[cfg(unix)]
fn offered(interface: &str) -> bool { !NOT_OFFERED.iter().any(|n| interface.starts_with(n)) }

/// This machine's IPv4 addresses a browser might reach: the one the default route leaves from first, then the others
/// that are up. Never loopback, link-local, or a container's bridge; at most `MAX_ADDRS`.
pub fn local_ipv4s() -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = vec![];
    #[cfg(unix)]
    let mut hidden: Vec<Ipv4Addr> = vec![]; // addresses of interfaces in NOT_OFFERED: the default route may be a VPN's
    // Connecting a UDP socket sends nothing: it only picks the route (to a documentation address, RFC 5737).
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.0.2.1:9").is_ok() { if let Ok(SocketAddr::V4(a)) = s.local_addr() { out.push(*a.ip()); } }
    }
    #[cfg(unix)]
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) == 0 {
            let mut p = list;
            while !p.is_null() {
                let a = (*p).ifa_addr;
                let name = if (*p).ifa_name.is_null() { String::new() } else { std::ffi::CStr::from_ptr((*p).ifa_name).to_string_lossy().into_owned() };
                if !a.is_null() && (*a).sa_family as i32 == libc::AF_INET && (*p).ifa_flags & libc::IFF_UP as libc::c_uint != 0 {
                    let sin = &*(a as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if offered(&name) { out.push(ip) } else { hidden.push(ip) }
                }
                p = (*p).ifa_next;
            }
            libc::freeifaddrs(list);
        }
    }
    #[cfg(unix)]
    out.retain(|ip| !hidden.contains(ip));
    let mut seen = vec![];
    for ip in out {
        if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || seen.contains(&ip) { continue; }
        seen.push(ip);
    }
    seen.truncate(MAX_ADDRS);
    seen
}

/// A remote candidate we send to: UDP to an IPv4 unicast address (our sockets are IPv4), never this machine's
/// loopback (`loopback` is for tests). Browsers' mDNS names (`….local`) don't parse and are left out.
pub fn usable(c: &Candidate, loopback: bool) -> bool {
    if c.proto() != Protocol::Udp || c.addr().port() == 0 { return false; }
    match c.addr().ip() {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && (loopback || !ip.is_loopback()),
        IpAddr::V6(_) => false,
    }
}

/// A viewer's candidate line, when it is one we send to.
fn checked(s: &str, loopback: bool) -> Option<Candidate> {
    if s.is_empty() || s.len() > MAX_TEXT { return None; }
    Candidate::from_sdp_string(s.trim().trim_start_matches("a=")).ok().filter(|c| usable(c, loopback))
}
/// An offer without its `a=candidate` lines, and those lines.
fn without_candidates(sdp: &str) -> (String, Vec<String>) {
    let (cands, rest): (Vec<&str>, Vec<&str>) = sdp.lines().partition(|l| l.trim_start().starts_with("a=candidate"));
    (rest.iter().map(|l| format!("{}\r\n", l.trim_end())).collect(), cands.iter().map(|l| l.trim().to_string()).collect())
}

/// What a viewer's peer tells the stream.
#[derive(Debug)]
pub enum Event {
    /// One of our candidates, as the browser's `RTCIceCandidateInit`: said to the viewer as `rtc.ice`.
    Candidate(Value),
    /// The `pav` channel is open: this viewer's pictures go there from now on.
    Open,
    /// The peer is gone; `was_open`: the viewer was on it and is back on the relay.
    Closed { was_open: bool, why: String },
    /// A message was dropped because the channel couldn't take it whole: the viewer needs a whole screen.
    Behind,
}

/// How peers are made: where STUN asks, and whether loopback is allowed (tests only).
#[derive(Clone)]
pub struct Opts { pub stun: Option<String>, pub loopback: bool }
impl Opts {
    pub fn machine() -> Opts { Opts { stun: Some(STUN_SERVER.into()), loopback: false } }
}

enum Cmd { Remote(Candidate), Send(Vec<u8>) }
enum Up { Candidate(Value), Open, Closed(String), Behind }

struct Peer { gen: u64, tx: mpsc::Sender<Cmd>, open: bool, remotes: usize, task: tokio::task::JoinHandle<()> }
impl Drop for Peer {
    fn drop(&mut self) { self.task.abort(); }
}

/// The direct peers of one stream, by seat. Dropped with the stream, which ends every peer and closes its sockets.
pub struct Peers {
    opts: Opts,
    peers: BTreeMap<u8, Peer>,
    offered: BTreeMap<u8, Instant>,
    gen: u64,
    up_tx: mpsc::UnboundedSender<(u8, u64, Up)>,
    up_rx: mpsc::UnboundedReceiver<(u8, u64, Up)>,
}

impl Peers {
    pub fn new(opts: Opts) -> Peers {
        let (up_tx, up_rx) = mpsc::unbounded_channel();
        Peers { opts, peers: BTreeMap::new(), offered: BTreeMap::new(), gen: 0, up_tx, up_rx }
    }

    /// A viewer's `rtc.offer`: our answer, or why not (`rtc.no`), or None when it's ignored (too big, too soon).
    pub fn offer(&mut self, seat: u8, sdp: &str) -> Option<std::result::Result<String, String>> {
        if sdp.is_empty() || sdp.len() > MAX_TEXT { return None; }
        let now = Instant::now();
        if self.offered.get(&seat).is_some_and(|t| now.duration_since(*t) < OFFER_EVERY) { return None; }
        self.offered.insert(seat, now);
        // One peer per viewer. An open one stays (if it breaks, it closes and a new offer is taken); one still trying
        // is replaced.
        if self.peers.get(&seat).is_some_and(|p| p.open) { return Some(Err("this viewer already has a direct connection".into())); }
        self.peers.remove(&seat);
        if self.peers.len() >= MAX_PEERS { return Some(Err(format!("this stream already has {MAX_PEERS} direct viewers"))); }
        Some(self.start(seat, sdp).map_err(|e| e.to_string()))
    }

    fn start(&mut self, seat: u8, sdp: &str) -> Result<String> {
        // A data channel and nothing else: an offer with audio or video isn't one of ours.
        let m: Vec<&str> = sdp.lines().filter(|l| l.starts_with("m=")).collect();
        if m.len() != 1 || !m[0].starts_with("m=application ") { bail!("only one data channel is taken here"); }
        let mid = sdp.lines().find_map(|l| l.trim_end().strip_prefix("a=mid:"))
            .filter(|m| (1..=32).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            .ok_or_else(|| anyhow!("the offer names no mid"))?.to_string();
        // Candidates inside the offer get the same checks and limit as trickled ones (audit 7 Dec 2026): given to str0m
        // with the offer, they'd make this machine send packets to any address a viewer wrote there, its own included.
        let (sdp, inside) = without_candidates(sdp);
        let offer = SdpOffer::from_sdp_string(&sdp).map_err(|e| anyhow!("the offer isn't one: {e}"))?;
        let ips = if self.opts.loopback { vec![Ipv4Addr::LOCALHOST] } else { local_ipv4s() };
        let mut socks = vec![];
        for ip in ips {
            let Ok(s) = std::net::UdpSocket::bind((ip, 0)) else { continue };
            if s.set_nonblocking(true).is_err() { continue; }
            if let Ok(s) = UdpSocket::from_std(s) { socks.push(s); }
        }
        if socks.is_empty() { bail!("this machine has no UDP socket to offer"); }
        let local: Vec<SocketAddr> = socks.iter().filter_map(|s| s.local_addr().ok()).collect();
        if local.len() != socks.len() { bail!("a socket without an address"); }

        let mut rtc = Rtc::builder().clear_codecs().set_sctp_max_buffered_amount(BUFFERED).build(Instant::now());
        let mut events = vec![];
        let mut ours = vec![];
        for a in &local {
            let c = Candidate::host(*a, "udp").map_err(|e| anyhow!("{e}"))?;
            if let Some(c) = rtc.add_local_candidate(c) { ours.push(c.to_sdp_string()); }
            drain(&mut rtc, &socks, &local, &mut events).map_err(|e| anyhow!(e))?;
        }
        let answer = rtc.sdp_api().accept_offer(offer).map_err(|e| anyhow!("the offer can't be answered: {e}"))?;
        let mut remotes = 0;
        for c in inside.iter().filter_map(|c| checked(c, self.opts.loopback)).take(MAX_REMOTE) { rtc.add_remote_candidate(c); remotes += 1; }
        drain(&mut rtc, &socks, &local, &mut events).map_err(|e| anyhow!(e))?;

        self.gen += 1;
        let (gen, up) = (self.gen, self.up_tx.clone());
        let (tx, rx) = mpsc::channel(QUEUE);
        let say = move |u: Up| { let _ = up.send((seat, gen, u)); };
        for c in ours { say(Up::Candidate(json!({ "candidate": c, "sdpMid": mid, "sdpMLineIndex": 0 }))); }
        let task = tokio::spawn(run(Run { rtc, socks, local, events, mid, stun: self.opts.stun.clone() }, rx, say));
        self.peers.insert(seat, Peer { gen, tx, open: false, remotes, task });
        Ok(answer.to_sdp_string())
    }

    /// A viewer's `rtc.ice` (its `c`): checked, then given to its peer. `null` (the end of gathering) needs nothing.
    pub fn remote(&mut self, seat: u8, c: &Value) {
        let Some(p) = self.peers.get_mut(&seat) else { return };
        let Some(s) = c["candidate"].as_str() else { return };
        if p.remotes >= MAX_REMOTE { return; }
        let Some(cand) = checked(s, self.opts.loopback) else { return };
        p.remotes += 1;
        let _ = p.tx.try_send(Cmd::Remote(cand));
    }

    /// A sealed message for this viewer: taken when its channel is open (sent, or dropped with `Event::Behind` when the
    /// channel is full), else given back for the relay.
    pub fn send(&mut self, seat: u8, sealed: Vec<u8>) -> Option<Vec<u8>> {
        let Some(p) = self.peers.get(&seat).filter(|p| p.open) else { return Some(sealed) };
        // Bigger than the channel could ever hold (nothing the sources make today): the relay rather than never.
        if sealed.len() + sealed.len().div_ceil(CHUNK) * HEAD > BUFFERED { return Some(sealed); }
        if p.tx.try_send(Cmd::Send(sealed)).is_err() { let _ = self.up_tx.send((seat, p.gen, Up::Behind)); }
        None
    }

    /// The viewer left: its peer ends.
    pub fn remove(&mut self, seat: u8) { self.peers.remove(&seat); }

    /// The next thing a peer says. Waits forever when there is nothing (so it can sit in a `select!`).
    pub async fn next(&mut self) -> (u8, Event) {
        loop {
            let Some((seat, gen, up)) = self.up_rx.recv().await else { return std::future::pending().await };
            let Some(p) = self.peers.get_mut(&seat).filter(|p| p.gen == gen) else { continue }; // an old peer's
            let e = match up {
                Up::Candidate(c) => Event::Candidate(c),
                Up::Open => { p.open = true; Event::Open }
                Up::Behind => Event::Behind,
                Up::Closed(why) => { let was_open = p.open; self.peers.remove(&seat); Event::Closed { was_open, why } }
            };
            return (seat, e);
        }
    }
}

/// Polls `rtc` until it has nothing more to say: its packets go out on the socket they belong to (dropped when the
/// socket is full; SCTP sends again), its events are kept for the loop. The time it wants to be woken at.
fn drain(rtc: &mut Rtc, socks: &[UdpSocket], local: &[SocketAddr], events: &mut Vec<RtcEvent>) -> std::result::Result<Instant, String> {
    loop {
        match rtc.poll_output().map_err(|e| e.to_string())? {
            Output::Timeout(t) => return Ok(t),
            Output::Transmit(t) => {
                let i = local.iter().position(|a| *a == t.source).unwrap_or(0);
                let _ = socks[i].try_send_to(&t.contents, t.destination);
            }
            Output::Event(e) => events.push(e),
        }
    }
}

/// The next datagram on any of the sockets: (which, length, from), or None after a socket error (an ICMP answer to an
/// earlier packet, on some systems).
fn recv_any<'a>(socks: &'a [UdpSocket], buf: &'a mut [u8]) -> impl std::future::Future<Output = Option<(usize, usize, SocketAddr)>> + 'a {
    std::future::poll_fn(move |cx| {
        for (i, s) in socks.iter().enumerate() {
            let mut rb = tokio::io::ReadBuf::new(&mut *buf);
            match s.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(from)) => return Poll::Ready(Some((i, rb.filled().len(), from))),
                Poll::Ready(Err(_)) => return Poll::Ready(None),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
}

struct Run { rtc: Rtc, socks: Vec<UdpSocket>, local: Vec<SocketAddr>, events: Vec<RtcEvent>, mid: String, stun: Option<String> }

/// One viewer's peer, until its channel closes, its path is lost, it never opens, or the stream drops it.
async fn run(r: Run, mut cmds: mpsc::Receiver<Cmd>, say: impl Fn(Up)) {
    let Run { mut rtc, socks, local, mut events, mid, stun } = r;
    let begun = Instant::now();
    let mut buf = vec![0u8; 2048];
    let (mut cid, mut msg_id, mut behind): (Option<ChannelId>, u32, bool) = (None, 0, false);
    // STUN: the server's address once looked up, a transaction per socket, which have answered, when to ask again.
    let mut resolve = std::pin::pin!(async move {
        let host = stun?;
        let found = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(host)).await.ok()?.ok()?;
        found.into_iter().find(|a| a.is_ipv4())
    });
    let (mut resolving, mut stun_to, mut stun_try) = (true, None::<SocketAddr>, 0usize);
    let mut tids = vec![[0u8; 12]; socks.len()];
    for t in &mut tids { rand::thread_rng().fill_bytes(t); }
    let mut answered = vec![false; socks.len()];
    let mut stun_at = begun;
    let mut wake = match drain(&mut rtc, &socks, &local, &mut events) { Ok(t) => t, Err(e) => { say(Up::Closed(e)); return } };

    let why: Option<String> = loop {
        for e in events.drain(..) {
            match e {
                RtcEvent::ChannelOpen(id, label) if label == LABEL && cid.is_none() => { cid = Some(id); say(Up::Open); }
                RtcEvent::ChannelClose(id) if Some(id) == cid => return say(Up::Closed("the viewer closed the channel".into())),
                RtcEvent::IceConnectionStateChange(IceConnectionState::Disconnected) if cid.is_some() => return say(Up::Closed("the direct path was lost".into())),
                _ => {} // what the browser writes on the channel, and other channels, are never read
            }
        }
        if !rtc.is_alive() { break Some("the peer ended".into()); }
        if cid.is_none() && begun.elapsed() >= OPEN_WAIT { break Some("no direct path came up".into()); }
        let asking = stun_to.is_some() && stun_try < STUN_AT.len() && answered.contains(&false);
        let mut until = wake;
        if cid.is_none() { until = until.min(begun + OPEN_WAIT); }
        if asking { until = until.min(stun_at); }

        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(until)) => {
                let now = Instant::now();
                if asking && now >= stun_at {
                    let to = stun_to.expect("asking");
                    for (i, s) in socks.iter().enumerate() { if !answered[i] { let _ = s.try_send_to(&stun_request(&tids[i]), to); } }
                    stun_try += 1;
                    if let Some(ms) = STUN_AT.get(stun_try) { stun_at += Duration::from_millis(ms - STUN_AT[stun_try - 1]); }
                }
                if let Err(e) = rtc.handle_input(Input::Timeout(now)) { break Some(e.to_string()); }
            }
            got = recv_any(&socks, &mut buf) => {
                let Some((i, n, from)) = got else { continue };
                if Some(from) == stun_to && !answered[i] {
                    if let Some(seen) = stun_mapped(&buf[..n], &tids[i]) {
                        answered[i] = true;
                        // The same address as the socket's (no NAT) is already said as a host candidate.
                        if seen != local[i] {
                            if let Ok(c) = Candidate::server_reflexive(seen, local[i], "udp") {
                                if let Some(c) = rtc.add_local_candidate(c) { say(Up::Candidate(json!({ "candidate": c.to_sdp_string(), "sdpMid": mid, "sdpMLineIndex": 0 }))); }
                            }
                        }
                    }
                } else if let Ok(rx) = Receive::new(Protocol::Udp, from, local[i], &buf[..n]) {
                    // Only what belongs to this peer: STUN with its credentials, or packets from a remote it checks.
                    let input = Input::Receive(Instant::now(), rx);
                    if rtc.accepts(&input) { if let Err(e) = rtc.handle_input(input) { break Some(e.to_string()); } }
                }
            }
            found = &mut resolve, if resolving => { resolving = false; stun_to = found; stun_at = Instant::now(); }
            cmd = cmds.recv() => match cmd {
                None => break None, // the stream let go of this viewer
                Some(Cmd::Remote(c)) => rtc.add_remote_candidate(c),
                Some(Cmd::Send(msg)) => {
                    msg_id = msg_id.wrapping_add(1);
                    match write(&mut rtc, &socks, &local, &mut events, cid, msg_id, &msg) {
                        Ok(true) => behind = false,
                        Ok(false) => if !behind { behind = true; say(Up::Behind); },
                        Err(e) => break Some(e),
                    }
                }
            },
        }
        wake = match drain(&mut rtc, &socks, &local, &mut events) { Ok(t) => t, Err(e) => break Some(e) };
    };
    if let Some(why) = why { say(Up::Closed(why)); }
}

/// One sealed message as chunks on the channel, all or none: false when the channel can't take it whole now.
fn write(rtc: &mut Rtc, socks: &[UdpSocket], local: &[SocketAddr], events: &mut Vec<RtcEvent>, cid: Option<ChannelId>, id: u32, msg: &[u8]) -> std::result::Result<bool, String> {
    let Some(cid) = cid else { return Ok(false) };
    let parts = chunks(id, msg);
    let total: usize = parts.iter().map(|p| p.len()).sum();
    match rtc.channel(cid) { Some(mut ch) => if parts.is_empty() || ch.buffered_amount() + total > BUFFERED { return Ok(false) }, None => return Ok(false) }
    for p in parts {
        // Each write is followed by a full drain (str0m's rule: one change, then poll until it has nothing more).
        let took = match rtc.channel(cid) { Some(mut ch) => ch.write(true, &p).map_err(|e| e.to_string())?, None => false };
        drain(rtc, socks, local, events)?;
        if !took { return Ok(false); } // the rest is dropped; the browser drops the incomplete message
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use str0m::change::SdpAnswer;

    /// The browser's rules (docs/STREAMS.md §2a): put together by msg id; once a message is whole, every older one
    /// still incomplete is dropped, and older chunks that come later are ignored.
    #[derive(Default)]
    struct Reassembly { parts: BTreeMap<u32, (u16, BTreeMap<u16, Vec<u8>>)>, last: Option<u32> }
    impl Reassembly {
        fn take(&mut self, c: &[u8]) -> Option<Vec<u8>> {
            if c.len() < HEAD { return None; }
            let id = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            let (i, n) = (u16::from_be_bytes([c[4], c[5]]), u16::from_be_bytes([c[6], c[7]]));
            if n == 0 || i >= n || self.last.is_some_and(|l| id <= l) { return None; }
            let e = self.parts.entry(id).or_insert((n, BTreeMap::new()));
            if e.0 != n { return None; }
            e.1.insert(i, c[HEAD..].to_vec());
            if e.1.len() < n as usize { return None; }
            let (_, got) = self.parts.remove(&id)?;
            self.parts.retain(|k, _| *k > id);
            self.last = Some(id);
            Some(got.into_values().flatten().collect())
        }
    }

    #[test]
    fn a_message_goes_as_chunks_and_comes_back_whole() {
        let msg: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let c = chunks(7, &msg);
        assert_eq!(c.len(), 3);
        assert_eq!(&c[0][..HEAD], &[0, 0, 0, 7, 0, 0, 0, 3]);
        assert_eq!(&c[2][..HEAD], &[0, 0, 0, 7, 0, 2, 0, 3]);
        assert_eq!(c[0].len(), HEAD + CHUNK);
        assert_eq!(c[2].len(), HEAD + 40_000 - 2 * CHUNK);
        assert!(c.iter().all(|p| p.len() <= HEAD + CHUNK));
        assert_eq!(chunks(1, &[]), vec![vec![0, 0, 0, 1, 0, 0, 0, 1]], "an empty message is one empty chunk");
        assert_eq!(chunks(1, &vec![0; CHUNK]).len(), 1, "exactly one chunk's worth");

        // Out of order comes back whole.
        let mut r = Reassembly::default();
        assert_eq!(r.take(&c[2]), None);
        assert_eq!(r.take(&c[0]), None);
        assert_eq!(r.take(&c[1]), Some(msg.clone()));

        // A newer message completes first: the older, incomplete one is dropped, and its late chunks too.
        let (old, new) = (chunks(8, &msg), chunks(9, b"tiles"));
        assert_eq!(r.take(&old[0]), None);
        assert_eq!(r.take(&new[0]), Some(b"tiles".to_vec()));
        assert_eq!(r.take(&old[1]), None);
        assert_eq!(r.take(&old[2]), None);
        assert!(r.parts.is_empty());
        assert_eq!(r.take(&[0, 0, 0, 10, 0, 1, 0, 1]), None, "an index past its count");
    }

    #[test]
    fn a_binding_request_and_its_answer() {
        let tid = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let req = stun_request(&tid);
        assert_eq!(&req[..8], &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(&req[8..], &tid);
        // RFC 5769 §2.2, the sample IPv4 response: 192.0.2.1:32853 behind SOFTWARE, then MESSAGE-INTEGRITY and FINGERPRINT.
        let hex = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643\
                   000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96";
        let res: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        assert_eq!(stun_mapped(&res, &tid), Some("192.0.2.1:32853".parse().unwrap()));
        let mut other = tid; other[0] ^= 1;
        assert_eq!(stun_mapped(&res, &other), None, "someone else's transaction");
        assert_eq!(stun_mapped(&res[..60], &tid), None, "cut short");
        let mut err = res.clone(); err[0] = 0x01; err[1] = 0x11;
        assert_eq!(stun_mapped(&err, &tid), None, "an error response");
        let mut long = res.clone(); long[23] = 0xff;
        assert_eq!(stun_mapped(&long, &tid), None, "an attribute longer than the message");
    }

    /// Against Cloudflare's real STUN server (needs the Internet): `cargo test cloudflare_stun -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn cloudflare_stun_says_our_address() {
        let to = tokio::net::lookup_host(STUN_SERVER).await.unwrap().find(|a| a.is_ipv4()).unwrap();
        let s = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let tid = [9u8; 12];
        s.send_to(&stun_request(&tid), to).await.unwrap();
        let mut buf = [0u8; 600];
        let (n, from) = tokio::time::timeout(Duration::from_secs(3), s.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from, to);
        let seen = stun_mapped(&buf[..n], &tid).expect("an XOR-MAPPED-ADDRESS");
        eprintln!("the Internet sees this machine at {}:<port>", match seen.ip() { IpAddr::V4(ip) => format!("{}.x.x.x", ip.octets()[0]), _ => "?".into() });

        // And a peer as the stream makes it: host candidates for this machine's addresses, then the one STUN found.
        let mut peers = Peers::new(Opts::machine());
        peers.offer(1, &chrome_offer()).unwrap().unwrap();
        let kinds = tokio::time::timeout(Duration::from_secs(5), async {
            let mut kinds = vec![];
            while !kinds.contains(&"srflx") {
                if let (1, Event::Candidate(c)) = peers.next().await { kinds.push(if c["candidate"].as_str().unwrap().contains("typ srflx") { "srflx" } else { "host" }); }
            }
            kinds
        }).await.expect("a server-reflexive candidate");
        eprintln!("candidates: {kinds:?}");
    }

    #[test]
    fn remote_candidates_are_checked() {
        let c = |s: &str| Candidate::from_sdp_string(s).unwrap();
        assert!(usable(&c("candidate:1 1 udp 2113937151 192.168.1.20 50000 typ host"), false));
        assert!(usable(&c("candidate:2 1 udp 8265471 104.30.0.1 3478 typ relay raddr 0.0.0.0 rport 0"), false));
        assert!(!usable(&c("candidate:1 1 udp 2113937151 127.0.0.1 50000 typ host"), false), "this machine");
        assert!(usable(&c("candidate:1 1 udp 2113937151 127.0.0.1 50000 typ host"), true));
        assert!(!usable(&c("candidate:1 1 udp 2113937151 224.0.0.1 50000 typ host"), false));
        assert!(!usable(&c("candidate:1 1 udp 2113937151 ::1 50000 typ host"), true), "IPv6: our sockets are IPv4");
        assert!(!usable(&c("candidate:3 1 tcp 1518280447 192.168.1.20 9 typ host tcptype active"), false));
        assert!(Candidate::from_sdp_string("candidate:1 1 udp 2113937151 7c1f6a2e.local 50000 typ host").is_err(), "mDNS names aren't taken");
        for ip in local_ipv4s() { assert!(!ip.is_loopback() && !ip.is_link_local()); }
    }

    /// An offer as Chrome makes it for one data channel, candidates trickled.
    fn chrome_offer() -> String {
        let fp = (0..32).map(|i| format!("{:02X}", i * 7)).collect::<Vec<_>>().join(":");
        format!("v=0\r\no=- 4215775240449105457 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\na=extmap-allow-mixed\r\n\
            a=msid-semantic: WMS\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:Hx3c\r\n\
            a=ice-pwd:qv0FzEuF9vFDoTRv2xOYQ3Yd\r\na=ice-options:trickle\r\na=fingerprint:sha-256 {fp}\r\na=setup:actpass\r\na=mid:0\r\n\
            a=sctp-port:5000\r\na=max-message-size:262144\r\n")
    }

    /// Chrome's offer is answered, with nothing but the channel.
    #[tokio::test]
    async fn a_chrome_offer_is_answered() {
        let sdp = chrome_offer();
        let mut peers = Peers::new(Opts { stun: None, loopback: true });
        let answer = peers.offer(3, &sdp).expect("taken").expect("answered");
        assert!(answer.contains("m=application") && answer.contains("a=mid:0") && answer.contains("a=fingerprint:sha-256"), "{answer}");
        assert!(!answer.contains("m=audio") && !answer.contains("m=video"));
        match peers.next().await { (3, Event::Candidate(c)) => { assert_eq!(c["sdpMid"], "0"); assert_eq!(c["sdpMLineIndex"], 0); assert!(c["candidate"].as_str().unwrap().contains("127.0.0.1")); } other => panic!("{other:?}") }
        assert!(peers.offer(4, &sdp.replace("a=mid:0", "a=mid:0 1")).unwrap().is_err(), "a mid that isn't one");
        assert!(peers.offer(5, &"x".repeat(5000)).is_none(), "too big");
    }

    /// Audit 7 Dec 2026: candidates written into the offer skipped the checks trickled ones get.
    #[tokio::test]
    async fn candidates_inside_an_offer_are_checked_like_trickled_ones() {
        let line = |ip: &str, port: u16| format!("a=candidate:1 1 udp 2113937151 {ip} {port} typ host\r\n");
        let sdp = chrome_offer() + &line("127.0.0.1", 50000) + &line("224.0.0.1", 50000) + &line("192.168.77.20", 50001);
        let (rest, inside) = without_candidates(&sdp);
        assert!(!rest.contains("a=candidate") && rest == chrome_offer() && inside.len() == 3);
        // A machine's own rules (no loopback), so only the LAN address counts.
        let mut peers = Peers::new(Opts { stun: None, loopback: false });
        match peers.offer(1, &sdp).expect("taken") {
            Ok(_) => assert_eq!(peers.peers[&1].remotes, 1),
            Err(why) => assert!(why.contains("no UDP socket"), "{why}"), // a computer with no network
        }
        // And no more than MAX_REMOTE of them.
        let many = chrome_offer() + &(0..40).map(|i| line("127.0.0.1", 50000 + i)).collect::<String>();
        let mut peers = Peers::new(Opts { stun: None, loopback: true });
        peers.offer(1, &many).expect("taken").expect("answered");
        assert_eq!(peers.peers[&1].remotes, MAX_REMOTE);
    }

    /// Plays the browser: an offerer with the `pav` channel on its own socket, until the channel is open, then hands
    /// every chunk it receives to the test.
    async fn browser(mut b: Rtc, sock: UdpSocket, mut cands: mpsc::UnboundedReceiver<Candidate>, data: mpsc::UnboundedSender<Vec<u8>>) {
        let local = sock.local_addr().unwrap();
        let mut buf = vec![0u8; 2048];
        loop {
            let wake = loop {
                match b.poll_output().unwrap() {
                    Output::Timeout(t) => break t,
                    Output::Transmit(t) => { let _ = sock.send_to(&t.contents, t.destination).await; }
                    Output::Event(RtcEvent::ChannelData(d)) => { let _ = data.send(d.data); }
                    Output::Event(_) => {}
                }
            };
            tokio::select! {
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => b.handle_input(Input::Timeout(Instant::now())).unwrap(),
                r = sock.recv_from(&mut buf) => {
                    let (n, from) = r.unwrap();
                    if let Ok(rx) = Receive::new(Protocol::Udp, from, local, &buf[..n]) { b.handle_input(Input::Receive(Instant::now(), rx)).unwrap(); }
                }
                c = cands.recv() => match c { Some(c) => b.add_remote_candidate(c), None => return },
            }
        }
    }

    #[tokio::test]
    async fn a_browser_on_loopback_gets_a_200_kb_message_whole() {
        let mut peers = Peers::new(Opts { stun: None, loopback: true });
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut b = Rtc::builder().build(Instant::now());
        let mine = Candidate::host(sock.local_addr().unwrap(), "udp").unwrap();
        b.add_local_candidate(mine.clone());
        let mut change = b.sdp_api();
        change.add_channel(LABEL.into());
        let (offer, pending) = change.apply().unwrap();
        // Trickled, as the browser does: no candidates in the offer itself.
        let sdp: String = offer.to_sdp_string().split_inclusive("\r\n").filter(|l| !l.starts_with("a=candidate")).collect();
        assert!(!sdp.contains("a=candidate"));

        let answer = peers.offer(1, &sdp).expect("taken").expect("answered");
        assert!(peers.offer(1, &sdp).is_none(), "one offer per 10 s");
        assert_eq!(peers.offer(2, "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"), Some(Err("only one data channel is taken here".into())));
        b.sdp_api().accept_answer(pending, SdpAnswer::from_sdp_string(&answer).unwrap()).unwrap();
        peers.remote(1, &json!({ "candidate": mine.to_sdp_string(), "sdpMid": "0", "sdpMLineIndex": 0 }));
        peers.remote(1, &Value::Null);
        assert_eq!(peers.send(1, vec![1, 2, 3]), Some(vec![1, 2, 3]), "not open yet: the relay carries it");

        let (cand_tx, cand_rx) = mpsc::unbounded_channel();
        let (data_tx, mut data_rx) = mpsc::unbounded_channel();
        let player = tokio::spawn(browser(b, sock, cand_rx, data_tx));
        let msg: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match peers.next().await {
                    (1, Event::Candidate(c)) => cand_tx.send(Candidate::from_sdp_string(c["candidate"].as_str().unwrap()).unwrap()).unwrap(),
                    (1, Event::Open) => break,
                    other => panic!("{other:?}"),
                }
            }
        }).await.expect("the channel opens");
        assert!(peers.send(1, msg.clone()).is_none(), "open: the channel carries it");
        let mut r = Reassembly::default();
        let got = tokio::time::timeout(Duration::from_secs(20), async {
            loop { if let Some(m) = r.take(&data_rx.recv().await.unwrap()) { return m; } }
        }).await.expect("the message arrives");
        assert_eq!(got.len(), 200_000);
        assert!(got == msg, "intact");
        assert_eq!(peers.send(1, vec![0; 2 << 20]).map(|m| m.len()), Some(2 << 20), "more than a channel ever holds: the relay");

        // The viewer leaves: its peer ends and its sockets close.
        peers.remove(1);
        assert!(peers.peers.is_empty());
        assert_eq!(peers.send(1, vec![9]), Some(vec![9]));
        player.abort();
    }
}
