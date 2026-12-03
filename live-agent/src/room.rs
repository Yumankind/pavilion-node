//! The agent in its LiveKit room (docs/LIVE.md §3, §4b): signalling on the broker's `/live/rtc` WebSocket with the room
//! token the Gate gave (`/live/job`), media straight to this machine's LiveKit on the sandbox network's gateway (the
//! packet filter opens 7882/UDP and 7881/TCP for this session only).
//!
//! Two peer connections, as LiveKit has them: a **publisher** we offer (our voice as one PCMU track, and the
//! `_reliable`/`_lossy` data channels LiveKit expects), and a **subscriber** the server offers (everyone else's tracks,
//! and its own data channels carrying what people send). Each has its own UDP socket, so a packet's address says
//! which peer it is for. WebRTC itself (ICE, DTLS, SRTP, SCTP) is `str0m`; everything LiveKit-specific is ours.
//!
//! Only PCMU (G.711 µ-law, 8 kHz) is taken: our console publishes it first, and LiveKit forwards it untouched. An
//! Opus track (another client) is refused in the answer, and the agent says once that it can't hear it.
use crate::signal::{self, Down, Person, Target, UserData};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, Reliability};
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event as RtcEvent, IceConnectionState, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

/// Our voice's client id, also its track id in the SDP (LiveKit pairs `AddTrackRequest.cid` with the SDP's msid).
pub const VOICE_CID: &str = "pavilion-agent-voice";
/// The most remote candidates a peer takes, and the largest signalling frame read.
const MAX_REMOTE: usize = 20;
const MAX_SIGNAL: usize = 256 * 1024;

#[derive(Debug)]
pub enum Cmd { Play(Vec<i16>), Leave }

#[derive(Debug, Clone, PartialEq)]
pub enum Ev {
    /// Joined, the publisher's media path is up: the agent can be heard.
    Up,
    /// 20 ms of someone's voice (participant sid, PCM at 8 kHz).
    Audio { sid: String, pcm: Vec<i16> },
    Data(UserData),
    People(Vec<Person>),
    /// A track we can't hear (not PCMU), once a session.
    Unheard,
    Closed(String),
}

/// Joins and runs the room until it closes or `Leave`; events go out on `ev`.
pub async fn run(ws_url: String, gateway: IpAddr, mut cmd: mpsc::Receiver<Cmd>, ev: mpsc::Sender<Ev>) {
    let why = match join(ws_url, gateway, &mut cmd, &ev).await { Ok(()) => "left".to_string(), Err(e) => e };
    let _ = ev.send(Ev::Closed(why)).await;
}

struct Peer { rtc: Rtc, sock: UdpSocket, local: SocketAddr, remote: usize }

impl Peer {
    async fn new(gateway: IpAddr) -> Result<Peer, String> {
        // Our address on the sandbox's network: the one the kernel would use towards the gateway.
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
        probe.connect(SocketAddr::new(gateway, 9)).map_err(|e| e.to_string())?;
        let ip = probe.local_addr().map_err(|e| e.to_string())?.ip();
        let sock = UdpSocket::bind(SocketAddr::new(ip, 0)).await.map_err(|e| e.to_string())?;
        let local = sock.local_addr().map_err(|e| e.to_string())?;
        let mut rtc = Rtc::builder().clear_codecs().enable_pcmu(true, false).build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").map_err(|e| e.to_string())?);
        Ok(Peer { rtc, sock, local, remote: 0 })
    }
    fn candidate(&mut self, c: &str) {
        if self.remote >= MAX_REMOTE || c.len() > 1024 || !c.contains(" udp ") && !c.contains(" UDP ") { return; }
        if let Ok(cand) = Candidate::from_sdp_string(c.trim().trim_start_matches("a=")) { self.rtc.add_remote_candidate(cand); self.remote += 1; }
    }
    /// Sends what str0m has to send, collects its events, and says when it next needs a turn.
    fn drain(&mut self, out: &mut Vec<RtcEvent>) -> Result<Instant, String> {
        loop {
            match self.rtc.poll_output().map_err(|e| e.to_string())? {
                Output::Timeout(t) => return Ok(t),
                Output::Transmit(t) => { let _ = self.sock.try_send_to(&t.contents, t.destination); }
                Output::Event(e) => out.push(e),
            }
        }
    }
    fn input(&mut self, from: SocketAddr, data: &[u8]) {
        if let Ok(rx) = Receive::new(Protocol::Udp, from, self.local, data) {
            let i = Input::Receive(Instant::now(), rx);
            if self.rtc.accepts(&i) { let _ = self.rtc.handle_input(i); }
        }
    }
}

async fn join(ws_url: String, gateway: IpAddr, cmd: &mut mpsc::Receiver<Cmd>, ev: &mpsc::Sender<Ev>) -> Result<(), String> {
    let (ws, _) = tokio::time::timeout(Duration::from_secs(20), tokio_tungstenite::connect_async(ws_url)).await
        .map_err(|_| "the room's signalling didn't answer in time".to_string())?.map_err(|e| format!("the room refused: {e}"))?;
    let (mut tx, mut rx) = ws.split();
    let send = |b: Vec<u8>| Message::Binary(b);

    let mut publ = Peer::new(gateway).await?;
    let mut sub = Peer::new(gateway).await?;
    let mut pending: Option<SdpPendingOffer> = None;
    let mut early: Vec<String> = Vec::new(); // publisher candidates before its answer
    let mut voice: Option<Mid> = None;
    let mut owners: HashMap<Mid, String> = HashMap::new();
    let mut by_mid: HashMap<String, String> = HashMap::new();
    let mut joined = false;
    let mut up = false;
    let mut unheard = false;
    let mut ping = tokio::time::interval(Duration::from_secs(5));
    let t0 = Instant::now();
    let (mut b1, mut b2) = ([0u8; 2048], [0u8; 2048]);
    let mut events = Vec::new();

    loop {
        // Each peer has said everything it had to say before we wait again.
        // The agent is up when its publisher's path is (its voice can be heard); a lost path on either ends it.
        let w1 = publ.drain(&mut events)?;
        let from_publisher = events.len();
        let w2 = sub.drain(&mut events)?;
        for (i, e) in events.drain(..).enumerate() {
            match e {
                // str0m may go from Checking straight to Completed.
                RtcEvent::IceConnectionStateChange(IceConnectionState::Connected | IceConnectionState::Completed) if i < from_publisher && !up && voice.is_some() => { up = true; let _ = ev.send(Ev::Up).await; }
                RtcEvent::IceConnectionStateChange(IceConnectionState::Disconnected) if up => return Err("the room's media path was lost".into()),
                RtcEvent::MediaAdded(m) => { if let Some(sid) = by_mid.get(&m.mid.to_string()) { owners.insert(m.mid, sid.clone()); } }
                RtcEvent::MediaData(d) => {
                    if d.params.spec().codec != Codec::PCMU { if !unheard { unheard = true; let _ = ev.try_send(Ev::Unheard); } continue; }
                    if d.data.len() > 1600 { continue; }
                    if let Some(sid) = owners.get(&d.mid).cloned().or_else(|| by_mid.get(&d.mid.to_string()).cloned()) {
                        let _ = ev.try_send(Ev::Audio { sid, pcm: crate::audio::decode(&d.data) });
                    }
                }
                RtcEvent::ChannelData(c) if c.data.len() <= 64 * 1024 => {
                    if let Some(u) = signal::read_data(&c.data) { let _ = ev.try_send(Ev::Data(u)); }
                }
                _ => {}
            }
        }
        let wake = w1.min(w2);
        tokio::select! {
            m = rx.next() => {
                let b = match m {
                    Some(Ok(Message::Binary(b))) if b.len() <= MAX_SIGNAL => b,
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_))) => continue,
                    Some(Ok(Message::Close(_))) | None => return Err("the room's signalling closed".into()),
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => return Err(format!("the room's signalling failed: {e}")),
                };
                match signal::read(&b) {
                    Down::Join { others, ping_interval_s, .. } => {
                        joined = true;
                        if ping_interval_s > 0 { ping = tokio::time::interval(Duration::from_secs(ping_interval_s.clamp(2, 60))); }
                        let _ = ev.send(Ev::People(others)).await;
                        tx.send(send(signal::add_track(VOICE_CID, "agent voice"))).await.map_err(|e| e.to_string())?;
                    }
                    Down::Published { cid, .. } if cid == VOICE_CID && voice.is_none() && pending.is_none() => {
                        let mut api = publ.rtc.sdp_api();
                        let mid = api.add_media(MediaKind::Audio, Direction::SendOnly, Some("pavilion-agent".into()), Some(VOICE_CID.into()), None);
                        api.add_channel_with_config(ChannelConfig { label: "_reliable".into(), ordered: true, reliability: Reliability::Reliable, ..Default::default() });
                        api.add_channel_with_config(ChannelConfig { label: "_lossy".into(), ordered: false, reliability: Reliability::MaxRetransmits { retransmits: 0 }, ..Default::default() });
                        let Some((offer, p)) = api.apply() else { return Err("no offer to make".into()) };
                        voice = Some(mid); pending = Some(p);
                        tx.send(send(signal::offer(&offer.to_sdp_string()))).await.map_err(|e| e.to_string())?;
                    }
                    Down::Answer(sdp) => {
                        let (Some(p), Ok(a)) = (pending.take(), SdpAnswer::from_sdp_string(&sdp)) else { continue };
                        publ.rtc.sdp_api().accept_answer(p, a).map_err(|e| format!("the room's answer can't be taken: {e}"))?;
                        for c in early.drain(..) { publ.candidate(&c); }
                    }
                    Down::Offer(sdp) => {
                        for (mid, sid) in signal::mids_to_participants(&sdp) { by_mid.insert(mid, sid); }
                        let offer = SdpOffer::from_sdp_string(&sdp).map_err(|e| format!("the room's offer doesn't read: {e}"))?;
                        let answer = sub.rtc.sdp_api().accept_offer(offer).map_err(|e| format!("the room's offer can't be answered: {e}"))?;
                        tx.send(send(signal::answer(&answer.to_sdp_string()))).await.map_err(|e| e.to_string())?;
                    }
                    Down::Trickle { candidate, target } => match target {
                        Target::Subscriber => sub.candidate(&candidate),
                        Target::Publisher if pending.is_some() || voice.is_none() => { if early.len() < MAX_REMOTE { early.push(candidate); } }
                        Target::Publisher => publ.candidate(&candidate),
                    },
                    Down::Update(people) => { let _ = ev.send(Ev::People(people)).await; }
                    Down::Leave => return Err("the room closed".into()),
                    _ => {}
                }
            }
            r = publ.sock.recv_from(&mut b1) => { if let Ok((n, from)) = r { publ.input(from, &b1[..n]); } }
            r = sub.sock.recv_from(&mut b2) => { if let Ok((n, from)) = r { sub.input(from, &b2[..n]); } }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {
                let now = Instant::now();
                let _ = publ.rtc.handle_input(Input::Timeout(now));
                let _ = sub.rtc.handle_input(Input::Timeout(now));
            }
            _ = ping.tick(), if joined => {
                let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
                tx.send(send(signal::ping(ms))).await.map_err(|e| e.to_string())?;
                tx.send(send(signal::ping_req(ms))).await.map_err(|e| e.to_string())?;
            }
            c = cmd.recv() => match c {
                Some(Cmd::Play(pcm)) => {
                    let (Some(mid), true) = (voice, up) else { continue };
                    let rtp = t0.elapsed().as_micros() as u64 * 8 / 1000;
                    let pt = publ.rtc.writer(mid).and_then(|w| w.payload_params().find(|p| p.spec().codec == Codec::PCMU).map(|p| p.pt()));
                    if let (Some(pt), Some(w)) = (pt, publ.rtc.writer(mid)) {
                        let _ = w.write(pt, Instant::now(), MediaTime::new(rtp, Frequency::EIGHT_KHZ), crate::audio::encode(&pcm));
                    }
                }
                Some(Cmd::Leave) | None => {
                    let _ = tx.send(send(signal::leave())).await;
                    let _ = tx.close().await;
                    return Ok(());
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    //! The room against a stand-in LiveKit on loopback: our own signalling server speaking the same protobuf, and a
    //! `str0m` peer on its side for each of the agent's two connections. It proves the order of things (join, add the
    //! track, offer, answer, the server's offer, answer) and that voice and data flow both ways — not LiveKit itself.
    use super::*;
    use crate::pb::W;
    use crate::signal::data_packet;

    struct Side { rtc: Rtc, sock: UdpSocket, local: SocketAddr }
    impl Side {
        async fn new() -> Side {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = sock.local_addr().unwrap();
            let mut rtc = Rtc::builder().clear_codecs().enable_pcmu(true, false).build(Instant::now());
            rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
            Side { rtc, sock, local }
        }
    }
    fn sdp_of(frame: &[u8], want: u32) -> String {
        let (f, v) = crate::pb::R::new(frame).next().unwrap();
        assert_eq!(f, want);
        crate::pb::R::new(v.as_bytes()).find(|(f, _)| *f == 2).unwrap().1.as_str().to_string()
    }

    #[tokio::test]
    async fn the_agent_joins_publishes_its_voice_and_hears_the_room() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (ev_tx, mut ev_rx) = mpsc::channel(512);
        tokio::spawn(run(format!("ws://127.0.0.1:{port}/rtc?access_token=t"), "127.0.0.1".parse().unwrap(), cmd_rx, ev_tx));
        let (tcp, _) = l.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let bin = Message::Binary;
        async fn next(ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) -> Vec<u8> {
            loop {
                // Keep-alives (ping 14, ping_req 16) come whenever; skip them.
                match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap() {
                    Some(Ok(Message::Binary(b))) if matches!(crate::pb::R::new(&b).next(), Some((14 | 16, _))) => continue,
                    Some(Ok(Message::Binary(b))) => return b,
                    o => panic!("{o:?}"),
                }
            }
        }
        let ana = W::new().str(1, "PA_ana").str(2, "member:k1").str(9, "Ana");
        ws.send(bin(W::new().msg(1, W::new().msg(2, W::new().str(1, "PA_agent").str(2, "agent")).msg(3, ana).bool(6, true)).done())).await.unwrap();
        assert!(matches!(ev_rx.recv().await, Some(Ev::People(p)) if p[0].name == "Ana"));

        // The agent asks to publish its voice, then offers it with the data channels.
        assert_eq!(next(&mut ws).await, signal::add_track(VOICE_CID, "agent voice"));
        ws.send(bin(W::new().msg(6, W::new().str(1, VOICE_CID).msg(2, W::new().str(1, "TR_agent"))).done())).await.unwrap();
        let sdp = sdp_of(&next(&mut ws).await, 1);
        assert!(sdp.contains("PCMU") && sdp.contains(VOICE_CID) && sdp.contains("webrtc-datachannel"), "{sdp}");
        let mut publ = Side::new().await;
        let answer = publ.rtc.sdp_api().accept_offer(SdpOffer::from_sdp_string(&sdp).unwrap()).unwrap();
        ws.send(bin(W::new().msg(2, W::new().str(1, "answer").str(2, &answer.to_sdp_string())).done())).await.unwrap();

        // The server offers Ana's voice and its own data channel on the subscriber connection.
        let mut sub = Side::new().await;
        let mut api = sub.rtc.sdp_api();
        let ana_mid = api.add_media(MediaKind::Audio, Direction::SendOnly, Some("PA_ana|TR_ana".into()), Some("TR_ana".into()), None);
        api.add_channel("_reliable".into());
        let (soffer, pending) = api.apply().unwrap();
        ws.send(bin(W::new().msg(3, W::new().str(1, "offer").str(2, &soffer.to_sdp_string())).done())).await.unwrap();
        let ssdp = sdp_of(&next(&mut ws).await, 2);
        sub.rtc.sdp_api().accept_answer(pending, SdpAnswer::from_sdp_string(&ssdp).unwrap()).unwrap();

        // Both server sides run until the agent is up, hears Ana, gets her data, and its own voice is heard.
        let (mut got_up, mut heard_ana, mut got_data, mut heard_agent) = (false, false, false, false);
        let (mut chan, mut sent_data) = (None, false);
        let t0 = Instant::now();
        let (mut buf, mut buf2) = ([0u8; 2048], [0u8; 2048]);
        let deadline = Instant::now() + Duration::from_secs(15);
        while !(got_up && heard_ana && got_data && heard_agent) {
            assert!(Instant::now() < deadline, "up {got_up} heard {heard_ana} data {got_data} agent {heard_agent}");
            for s in [&mut publ, &mut sub] {
                loop {
                    match s.rtc.poll_output().unwrap() {
                        Output::Timeout(_) => break,
                        Output::Transmit(t) => { let _ = s.sock.send_to(&t.contents, t.destination).await; }
                        Output::Event(RtcEvent::MediaData(d)) => { if d.params.spec().codec == Codec::PCMU && d.data.iter().any(|&b| b != 0xff) { heard_agent = true; } }
                        Output::Event(RtcEvent::ChannelOpen(id, _)) => chan = Some(id),
                        Output::Event(_) => {}
                    }
                }
            }
            // Ana speaks 20 ms each turn, and sends a still's chunk once the channel is open.
            let rtp = t0.elapsed().as_micros() as u64 * 8 / 1000;
            let pt = sub.rtc.writer(ana_mid).and_then(|w| w.payload_params().find(|p| p.spec().codec == Codec::PCMU).map(|p| p.pt()));
            if let (Some(pt), Some(w)) = (pt, sub.rtc.writer(ana_mid)) { let _ = w.write(pt, Instant::now(), MediaTime::new(rtp, Frequency::EIGHT_KHZ), vec![0x10u8; 160]); }
            if let (Some(id), false) = (chan, sent_data) { if let Some(mut c) = sub.rtc.channel(id) { sent_data = c.write(true, &data_packet("member:k1", "pavilion.still", b"\x01hi")).unwrap_or(false); } }
            if got_up { let _ = cmd_tx.try_send(Cmd::Play(vec![3000; 160])); }
            tokio::select! {
                r = publ.sock.recv_from(&mut buf) => { let (n, from) = r.unwrap(); if let Ok(rx) = Receive::new(Protocol::Udp, from, publ.local, &buf[..n]) { let _ = publ.rtc.handle_input(Input::Receive(Instant::now(), rx)); } }
                r = sub.sock.recv_from(&mut buf2) => { let (n, from) = r.unwrap(); if let Ok(rx) = Receive::new(Protocol::Udp, from, sub.local, &buf2[..n]) { let _ = sub.rtc.handle_input(Input::Receive(Instant::now(), rx)); } }
                e = ev_rx.recv() => match e.unwrap() {
                    Ev::Up => got_up = true,
                    Ev::Audio { sid, pcm } => { assert_eq!(sid, "PA_ana"); assert_eq!(pcm.len(), 160); heard_ana = true; }
                    Ev::Data(d) => { assert_eq!((d.from.as_str(), d.topic.as_str(), d.payload.as_slice()), ("member:k1", "pavilion.still", &b"\x01hi"[..])); got_data = true; }
                    Ev::Closed(why) => panic!("closed: {why}"),
                    _ => {}
                },
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
            let now = Instant::now();
            let _ = publ.rtc.handle_input(Input::Timeout(now));
            let _ = sub.rtc.handle_input(Input::Timeout(now));
        }
        // Leaving says so to the server.
        cmd_tx.send(Cmd::Leave).await.unwrap();
        loop {
            if let Message::Binary(b) = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap() { if b == signal::leave() { break; } }
        }
    }
}
