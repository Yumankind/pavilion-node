//! LiveKit's signalling messages, the ones a participant that speaks and listens needs (field numbers from
//! livekit/protocol `livekit_rtc.proto` and `livekit_models.proto`, read 2 Dec 2026). Binary protobuf frames on the
//! WebSocket at `/rtc` (through the broker's `/live/rtc`): `SignalRequest` up, `SignalResponse` down.
use crate::pb::{R, W};

/// Which peer connection a candidate is for (`SignalTarget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target { Publisher, Subscriber }
#[cfg(test)]
impl Target { fn n(self) -> u64 { match self { Target::Publisher => 0, Target::Subscriber => 1 } } }

/* ------------------------------------------------------------------ up: SignalRequest */

fn sdp(kind: &str, sdp: &str) -> W { W::new().str(1, kind).str(2, sdp) }
/// Our offer for the publisher connection (`SignalRequest.offer` = 1).
pub fn offer(s: &str) -> Vec<u8> { W::new().msg(1, sdp("offer", s)).done() }
/// Our answer to the server's subscriber offer (`SignalRequest.answer` = 2).
pub fn answer(s: &str) -> Vec<u8> { W::new().msg(2, sdp("answer", s)).done() }
/// (Our own candidates go in the SDP; this is the shape, for tests.) One ICE candidate (`TrickleRequest`: candidateInit = 1 as the browser's JSON, target = 2).
#[cfg(test)]
pub fn trickle(candidate: &str, target: Target) -> Vec<u8> {
    let init = serde_json::json!({ "candidate": candidate, "sdpMid": "0", "sdpMLineIndex": 0 }).to_string();
    W::new().msg(3, W::new().str(1, &init).u64(2, target.n())).done()
}
/// Asks to publish the agent's voice (`AddTrackRequest`: cid 1, name 2, type 3 = AUDIO 0, source 8 = MICROPHONE 2,
/// disable_red 13: we send plain G.711, no redundancy).
pub fn add_track(cid: &str, name: &str) -> Vec<u8> { W::new().msg(4, W::new().str(1, cid).str(2, name).u64(3, 0).u64(8, 2).bool(13, true)).done() }
/// Leaving for good (`LeaveRequest`: can_reconnect false, reason CLIENT_INITIATED = 1, action DISCONNECT = 0).
pub fn leave() -> Vec<u8> { W::new().msg(8, W::new().u64(2, 1)).done() }
/// A keep-alive: the old `ping` (14, int64 ms) and `ping_req` (16, `Ping{timestamp}`), as clients send both.
pub fn ping(now_ms: u64) -> Vec<u8> { W::new().u64(14, now_ms).done() }
pub fn ping_req(now_ms: u64) -> Vec<u8> { W::new().msg(16, W::new().u64(1, now_ms)).done() }

/* ------------------------------------------------------------------ down: SignalResponse */

/// A participant as the server describes it (`ParticipantInfo`: sid 1, identity 2, state 3, name 9, kind 14).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Person { pub sid: String, pub identity: String, pub name: String, pub gone: bool, pub agent: bool }

fn person(b: &[u8]) -> Person {
    let mut p = Person::default();
    for (f, v) in R::new(b) {
        match f {
            1 => p.sid = v.as_str().into(),
            2 => p.identity = v.as_str().into(),
            3 => p.gone = v.as_u64() == 3, // DISCONNECTED
            9 => p.name = v.as_str().into(),
            14 => p.agent = v.as_u64() == 4, // AGENT
            _ => {}
        }
    }
    p
}

#[derive(Debug, Clone, PartialEq)]
pub enum Down {
    /// `join` (1): who we are, who is here, how often to ping.
    Join { me: Person, others: Vec<Person>, subscriber_primary: bool, ping_interval_s: u64, ping_timeout_s: u64 },
    /// `answer` (2) to our publisher offer.
    Answer(String),
    /// `offer` (3) for the subscriber connection.
    Offer(String),
    /// `trickle` (4): a candidate (the browser's JSON) for one of our two connections.
    Trickle { candidate: String, target: Target },
    /// `update` (5): people joined, changed or left.
    Update(Vec<Person>),
    /// `track_published` (6): our track has its server id.
    Published { cid: String, sid: String },
    /// `leave` (8): the server closes us.
    Leave,
    Other,
}

/// Reads one `SignalResponse`. Anything we don't use, or a malformed frame, is `Other`.
pub fn read(b: &[u8]) -> Down {
    let mut r = R::new(b);
    let Some((f, v)) = r.next() else { return Down::Other };
    let m = v.as_bytes();
    let sdp_of = |m: &[u8]| R::new(m).find(|(f, _)| *f == 2).map(|(_, v)| v.as_str().to_string()).unwrap_or_default();
    match f {
        1 => {
            let (mut me, mut others, mut primary, mut pi, mut pt) = (Person::default(), vec![], false, 0, 0);
            for (f, v) in R::new(m) {
                match f { 2 => me = person(v.as_bytes()), 3 => others.push(person(v.as_bytes())), 6 => primary = v.as_u64() != 0, 10 => pt = v.as_u64(), 11 => pi = v.as_u64(), _ => {} }
            }
            Down::Join { me, others, subscriber_primary: primary, ping_interval_s: pi, ping_timeout_s: pt }
        }
        2 => Down::Answer(sdp_of(m)),
        3 => Down::Offer(sdp_of(m)),
        4 => {
            let (mut c, mut t) = (String::new(), Target::Publisher);
            for (f, v) in R::new(m) { match f { 1 => c = v.as_str().into(), 2 => if v.as_u64() == 1 { t = Target::Subscriber }, _ => {} } }
            let candidate = serde_json::from_str::<serde_json::Value>(&c).ok().and_then(|j| j["candidate"].as_str().map(str::to_string)).unwrap_or_default();
            Down::Trickle { candidate, target: t }
        }
        5 => Down::Update(R::new(m).filter(|(f, _)| *f == 1).map(|(_, v)| person(v.as_bytes())).collect()),
        6 => {
            let (mut cid, mut sid) = (String::new(), String::new());
            for (f, v) in R::new(m) { match f { 1 => cid = v.as_str().into(), 2 => sid = R::new(v.as_bytes()).find(|(f, _)| *f == 1).map(|(_, v)| v.as_str().to_string()).unwrap_or_default(), _ => {} } }
            Down::Published { cid, sid }
        }
        8 => Down::Leave,
        _ => Down::Other,
    }
}

/// A data packet from the room (`DataPacket`): who sent it, as the server stamps it (participant_identity 4, or the
/// user packet's own 5, which the server also overwrites), the topic and the bytes of a `UserPacket` (2). Never who
/// the payload says it is from.
#[derive(Debug, Clone, PartialEq)]
pub struct UserData { pub from: String, pub topic: String, pub payload: Vec<u8> }

pub fn read_data(b: &[u8]) -> Option<UserData> {
    let (mut from, mut user) = (String::new(), None);
    for (f, v) in R::new(b) { match f { 4 => from = v.as_str().into(), 2 => user = Some(v.as_bytes()), _ => {} } }
    let user = user?;
    let (mut topic, mut payload, mut from2) = (String::new(), Vec::new(), String::new());
    for (f, v) in R::new(user) { match f { 2 => payload = v.as_bytes().to_vec(), 4 => topic = v.as_str().into(), 5 => from2 = v.as_str().into(), _ => {} } }
    let from = if from.is_empty() { from2 } else { from };
    (!from.is_empty()).then_some(UserData { from, topic, payload })
}

/// For tests and for a stand-in room: a data packet as the server forwards it.
#[cfg(test)]
pub fn data_packet(from: &str, topic: &str, payload: &[u8]) -> Vec<u8> {
    W::new().msg(2, W::new().bytes(2, payload).opt_str(4, topic)).str(4, from).done()
}

/// Which participant each of the subscriber offer's media sections carries: LiveKit names the stream
/// `<participant sid>|<track sid>` in `a=msid:` (older servers: the participant sid alone). Our own parse of the SDP's
/// text, so the agent knows whose voice a packet is.
pub fn mids_to_participants(sdp: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut mid, mut sid): (Option<String>, Option<String>) = (None, None);
    let mut flush = |mid: &mut Option<String>, sid: &mut Option<String>| { if let (Some(m), Some(s)) = (mid.take(), sid.take()) { out.push((m, s)); } };
    for line in sdp.lines().map(str::trim) {
        if line.starts_with("m=") { flush(&mut mid, &mut sid); }
        else if let Some(m) = line.strip_prefix("a=mid:") { mid = Some(m.to_string()); }
        else if let Some(m) = line.strip_prefix("a=msid:") { sid = m.split_whitespace().next().map(|s| s.split('|').next().unwrap_or(s).to_string()); }
    }
    flush(&mut mid, &mut sid);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_the_bytes_livekit_expects() {
        // SignalRequest{offer: SessionDescription{type: "offer", sdp: "v=0"}}: 0a 0c (0a 05 "offer") (12 03 "v=0").
        assert_eq!(offer("v=0"), b"\x0a\x0c\x0a\x05offer\x12\x03v=0".to_vec());
        assert_eq!(answer("x"), b"\x12\x0b\x0a\x06answer\x12\x01x".to_vec());
        // AddTrackRequest{cid "a", name "v", type AUDIO (0, not written), source MICROPHONE 2, disable_red true}.
        assert_eq!(add_track("a", "v"), vec![0x22, 0x0a, 0x0a, 0x01, b'a', 0x12, 0x01, b'v', 0x40, 0x02, 0x68, 0x01]);
        // LeaveRequest{reason CLIENT_INITIATED}: 42 02 10 01.
        assert_eq!(leave(), vec![0x42, 0x02, 0x10, 0x01]);
        assert_eq!(ping(1), vec![0x70, 0x01]);
        assert_eq!(ping_req(1), vec![0x82, 0x01, 0x02, 0x08, 0x01]);
        let t = trickle("candidate:1 1 udp 1 10.0.0.2 5000 typ host", Target::Subscriber);
        let Down::Trickle { candidate, target } = read(&{ let mut x = t.clone(); x[0] = 0x22; x }) else { panic!() };
        assert_eq!((candidate.as_str(), target), ("candidate:1 1 udp 1 10.0.0.2 5000 typ host", Target::Subscriber));
    }

    #[test]
    fn responses_read_into_what_the_agent_uses() {
        let me = W::new().str(1, "PA_me").str(2, "agent").u64(14, 4);
        let ana = W::new().str(1, "PA_ana").str(2, "member:k1").str(9, "Ana");
        let join = W::new().msg(1, W::new().msg(2, me).msg(3, ana).bool(6, true).u64(10, 15).u64(11, 5)).done();
        assert_eq!(read(&join), Down::Join {
            me: Person { sid: "PA_me".into(), identity: "agent".into(), name: "".into(), gone: false, agent: true },
            others: vec![Person { sid: "PA_ana".into(), identity: "member:k1".into(), name: "Ana".into(), gone: false, agent: false }],
            subscriber_primary: true, ping_interval_s: 5, ping_timeout_s: 15 });
        assert_eq!(read(&W::new().msg(3, W::new().str(1, "offer").str(2, "v=0\r\n")).done()), Down::Offer("v=0\r\n".into()));
        assert_eq!(read(&W::new().msg(2, W::new().str(1, "answer").str(2, "v=1")).done()), Down::Answer("v=1".into()));
        let upd = W::new().msg(5, W::new().msg(1, W::new().str(1, "PA_ana").str(2, "member:k1").u64(3, 3))).done();
        assert!(matches!(read(&upd), Down::Update(v) if v[0].gone));
        let publ = W::new().msg(6, W::new().str(1, "voice").msg(2, W::new().str(1, "TR_1"))).done();
        assert_eq!(read(&publ), Down::Published { cid: "voice".into(), sid: "TR_1".into() });
        assert_eq!(read(&W::new().msg(8, W::new()).done()), Down::Leave);
        assert_eq!(read(&W::new().u64(18, 5).done()), Down::Other);
        assert_eq!(read(&[0xff, 0xff]), Down::Other);
    }

    #[test]
    fn data_comes_from_whom_the_server_says_never_from_the_payload() {
        let b = data_packet("member:k1", "pavilion.still", b"\x01abc");
        assert_eq!(read_data(&b), Some(UserData { from: "member:k1".into(), topic: "pavilion.still".into(), payload: b"\x01abc".to_vec() }));
        // No sender stamped: dropped.
        assert_eq!(read_data(&W::new().msg(2, W::new().bytes(2, b"x")).done()), None);
    }

    #[test]
    fn each_media_section_is_mapped_to_its_participant() {
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0\r\na=mid:0\r\na=msid:PA_ana|TR_a TR_a\r\nm=audio 9 UDP/TLS/RTP/SAVPF 0\r\na=mid:1\r\na=msid:PA_bo TR_b\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:2\r\n";
        assert_eq!(mids_to_participants(sdp), vec![("0".into(), "PA_ana".into()), ("1".into(), "PA_bo".into())]);
    }
}
