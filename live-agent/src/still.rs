//! Stills from a consented camera or screen (docs/LIVE.md §11a step 4). The agent decodes no video: the console sends
//! a still on the room's reliable data channel, topic `pavilion.still`, cut in chunks, each a `UserPacket` whose
//! payload is an 11-byte header — version 1, source (1 camera, 2 screen), type (1 JPEG, 2 PNG), the still's id (u32),
//! the chunk's index and the count (u16 each, big-endian) — then at most 12,000 bytes. Put together per sender and id,
//! a still goes to the Gate's frame door, which checks consent (the person, the source, now), the rate and the bytes.
//! The sender is whom the server stamped on the packet, never what the payload says.
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const TOPIC: &str = "pavilion.still";
pub const HEAD: usize = 11;
pub const CHUNK_MAX: usize = 12_000;
pub const STILL_MAX: usize = 256 * 1024;
/// An incomplete still is dropped after this.
pub const STALE: Duration = Duration::from_secs(5);
/// At most one still every 2 s a session (the Gate's own limit; the agent keeps to it so it sends nothing in vain).
pub const EVERY: Duration = Duration::from_secs(2);
/// Stills being put together at once, all senders.
const OPEN_MAX: usize = 4;

#[derive(Debug, Clone, PartialEq)]
pub struct Still { pub from: String, pub source: &'static str, pub mime: &'static str, pub data: Vec<u8> }

struct Part { source: &'static str, mime: &'static str, count: u16, got: Vec<Option<Vec<u8>>>, bytes: usize, since: Instant }

#[derive(Default)]
pub struct Stills { open: HashMap<(String, u32), Part>, last: Option<Instant> }

impl Stills {
    /// One chunk from `from` (a `member:<key>` identity; anything else is ignored). A whole still comes back when its
    /// last chunk arrives and the 2 s since the last one have passed; otherwise it is dropped.
    pub fn chunk(&mut self, from: &str, payload: &[u8], now: Instant) -> Option<Still> {
        self.open.retain(|_, p| now.duration_since(p.since) < STALE);
        if !from.starts_with("member:") || from.len() > 120 || payload.len() <= HEAD || payload.len() > HEAD + CHUNK_MAX || payload[0] != 1 { return None; }
        let source = match payload[1] { 1 => "camera", 2 => "screen", _ => return None };
        let mime = match payload[2] { 1 => "image/jpeg", 2 => "image/png", _ => return None };
        let id = u32::from_be_bytes(payload[3..7].try_into().ok()?);
        let index = u16::from_be_bytes([payload[7], payload[8]]);
        let count = u16::from_be_bytes([payload[9], payload[10]]);
        if count == 0 || index >= count || count as usize * CHUNK_MAX > STILL_MAX + CHUNK_MAX { return None; }
        let key = (from.to_string(), id);
        if !self.open.contains_key(&key) {
            if self.open.len() >= OPEN_MAX { return None; }
            self.open.insert(key.clone(), Part { source, mime, count, got: vec![None; count as usize], bytes: 0, since: now });
        }
        let p = self.open.get_mut(&key)?;
        if p.count != count || p.source != source || p.mime != mime { self.open.remove(&key); return None; }
        let body = &payload[HEAD..];
        if p.got[index as usize].is_none() {
            p.bytes += body.len();
            if p.bytes > STILL_MAX { self.open.remove(&key); return None; }
            p.got[index as usize] = Some(body.to_vec());
        }
        if p.got.iter().any(Option::is_none) { return None; }
        let p = self.open.remove(&key)?;
        if self.last.is_some_and(|l| now.duration_since(l) < EVERY) { return None; }
        let data: Vec<u8> = p.got.into_iter().flatten().flatten().collect();
        let ok = match p.mime { "image/jpeg" => data.starts_with(&[0xff, 0xd8, 0xff]), _ => data.starts_with(&[0x89, b'P', b'N', b'G']) };
        if !ok { return None; }
        self.last = Some(now);
        Some(Still { from: from.to_string(), source: p.source, mime: p.mime, data })
    }
}

/// The chunks of a still, as the console cuts them (for tests, and as the reference for the console's side).
#[cfg(test)]
pub fn cut(source: u8, mime: u8, id: u32, data: &[u8]) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = data.chunks(CHUNK_MAX).collect();
    let count = chunks.len() as u16;
    chunks.iter().enumerate().map(|(i, c)| {
        let mut p = vec![1, source, mime];
        p.extend_from_slice(&id.to_be_bytes()); p.extend_from_slice(&(i as u16).to_be_bytes()); p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(c); p
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn jpeg(n: usize) -> Vec<u8> { let mut v = vec![0xff, 0xd8, 0xff, 0xe0]; v.resize(n, 7); v }

    #[test]
    fn a_still_is_put_together_in_any_order_from_whom_the_server_says() {
        let mut s = Stills::default();
        let t = Instant::now();
        let img = jpeg(30_000);
        let mut parts = cut(1, 1, 9, &img); parts.reverse();
        let mut got = None;
        for p in &parts { got = s.chunk("member:k1", p, t).or(got); }
        assert_eq!(got, Some(Still { from: "member:k1".into(), source: "camera", mime: "image/jpeg", data: img.clone() }));
        // Not a member's identity: ignored.
        for p in cut(2, 1, 10, &img) { assert_eq!(s.chunk("agent", &p, t + Duration::from_secs(10)), None); }
    }

    #[test]
    fn one_still_every_two_seconds_and_nothing_stale_or_oversized_or_mislabelled() {
        let mut s = Stills::default();
        let t = Instant::now();
        let one = cut(1, 1, 1, &jpeg(100)).remove(0);
        assert!(s.chunk("member:a", &one, t).is_some());
        let two = cut(1, 1, 2, &jpeg(100)).remove(0);
        assert!(s.chunk("member:a", &two, t + Duration::from_millis(1500)).is_none(), "too soon");
        let three = cut(2, 1, 3, &jpeg(100)).remove(0);
        assert_eq!(s.chunk("member:a", &three, t + Duration::from_millis(2100)).map(|x| x.source), Some("screen"));
        // Half a still, then 6 s: dropped, and its second half alone makes nothing.
        let halves = cut(1, 1, 4, &jpeg(20_000));
        assert!(s.chunk("member:a", &halves[0], t + Duration::from_secs(10)).is_none());
        assert!(s.chunk("member:a", &halves[1], t + Duration::from_secs(16)).is_none());
        // Bigger than 256 KB, or a PNG that isn't one: dropped.
        let mut big = Stills::default();
        assert!(cut(1, 1, 5, &jpeg(STILL_MAX + 20_000)).iter().all(|p| big.chunk("member:a", p, t).is_none()));
        assert!(cut(1, 2, 6, &jpeg(100)).iter().all(|p| big.chunk("member:a", p, t).is_none()));
        // A bad header: dropped.
        assert!(big.chunk("member:a", &[2, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0xff], t).is_none());
        assert!(big.chunk("member:a", &[1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0xff], t).is_none(), "index past count");
    }
}
