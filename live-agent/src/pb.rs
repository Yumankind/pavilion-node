//! Protocol Buffers, the little of it LiveKit's signalling needs, written here rather than generated (no prost, no
//! protoc): varints and length-delimited fields out, and a reader that walks a message's fields one by one, skipping
//! what it doesn't know. Wire format: protobuf.dev/programming-guides/encoding.

/// A message being written.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct W(pub Vec<u8>);

pub fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 { out.push((v as u8) | 0x80); v >>= 7; }
    out.push(v as u8);
}

impl W {
    pub fn new() -> W { W(Vec::new()) }
    fn key(&mut self, field: u32, wire: u8) { varint(&mut self.0, ((field as u64) << 3) | wire as u64); }
    /// A varint field (int32/int64/uint32/uint64/bool/enum). Zero is the default and isn't written, as proto3 does.
    pub fn u64(mut self, field: u32, v: u64) -> W { if v != 0 { self.key(field, 0); varint(&mut self.0, v); } self }
    pub fn bool(self, field: u32, v: bool) -> W { self.u64(field, v as u64) }
    /// Bytes, a string or an embedded message. Empty strings and bytes aren't written either.
    pub fn bytes(mut self, field: u32, v: &[u8]) -> W { if !v.is_empty() { self.key(field, 2); varint(&mut self.0, v.len() as u64); self.0.extend_from_slice(v); } self }
    pub fn str(self, field: u32, v: &str) -> W { self.bytes(field, v.as_bytes()) }
    /// An embedded message, written even when empty (a oneof's choice must show).
    pub fn msg(mut self, field: u32, m: W) -> W { self.key(field, 2); varint(&mut self.0, m.0.len() as u64); self.0.extend_from_slice(&m.0); self }
    /// An optional string (proto3 `optional`): written even when empty.
    #[cfg(test)]
    pub fn opt_str(mut self, field: u32, v: &str) -> W { self.key(field, 2); varint(&mut self.0, v.len() as u64); self.0.extend_from_slice(v.as_bytes()); self }
    pub fn done(self) -> Vec<u8> { self.0 }
}

/// One field read from a message.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Val<'a> { Varint(u64), Fixed64(u64), Bytes(&'a [u8]), Fixed32(u32) }

impl<'a> Val<'a> {
    pub fn as_u64(&self) -> u64 { match *self { Val::Varint(v) | Val::Fixed64(v) => v, Val::Fixed32(v) => v as u64, Val::Bytes(_) => 0 } }
    pub fn as_bytes(&self) -> &'a [u8] { match *self { Val::Bytes(b) => b, _ => &[] } }
    /// A string field; not UTF-8 reads as empty (nothing here needs a broken one).
    pub fn as_str(&self) -> &'a str { std::str::from_utf8(self.as_bytes()).unwrap_or("") }
}

/// Reads a message's fields in order. A malformed message stops the walk (`next` returns None and `bad` is set).
pub struct R<'a> { buf: &'a [u8], pos: usize, pub bad: bool }

impl<'a> R<'a> {
    pub fn new(buf: &'a [u8]) -> R<'a> { R { buf, pos: 0, bad: false } }
    fn read_varint(&mut self) -> Option<u64> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let b = *self.buf.get(self.pos)?;
            self.pos += 1;
            v |= ((b & 0x7f) as u64) << (7 * i);
            if b & 0x80 == 0 { return Some(v); }
        }
        None
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn field(&mut self) -> Option<(u32, Val<'a>)> {
        let key = self.read_varint()?;
        let (field, wire) = ((key >> 3) as u32, (key & 7) as u8);
        if field == 0 { return None; }
        let v = match wire {
            0 => Val::Varint(self.read_varint()?),
            1 => Val::Fixed64(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            2 => { let n = self.read_varint()?; Val::Bytes(self.take(usize::try_from(n).ok()?)?) }
            5 => Val::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().ok()?)),
            _ => return None, // groups (3, 4) are not used by LiveKit
        };
        Some((field, v))
    }
}

impl<'a> Iterator for R<'a> {
    type Item = (u32, Val<'a>);
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() || self.bad { return None; }
        match self.field() { Some(f) => Some(f), None => { self.bad = true; None } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_and_fields_match_the_spec_examples() {
        // protobuf.dev's own example: field 1 = 150 is 08 96 01.
        assert_eq!(W::new().u64(1, 150).done(), vec![0x08, 0x96, 0x01]);
        // field 2 = "testing" is 12 07 74 65 73 74 69 6e 67.
        assert_eq!(W::new().str(2, "testing").done(), b"\x12\x07testing".to_vec());
        // An embedded message: field 3 = {1: 150} is 1a 03 08 96 01.
        assert_eq!(W::new().msg(3, W::new().u64(1, 150)).done(), vec![0x1a, 0x03, 0x08, 0x96, 0x01]);
        // Defaults aren't written; an empty embedded message is (a oneof's choice).
        assert_eq!(W::new().u64(1, 0).str(2, "").done(), Vec::<u8>::new());
        assert_eq!(W::new().msg(8, W::new()).done(), vec![0x42, 0x00]);
        let mut v = Vec::new(); varint(&mut v, u64::MAX); assert_eq!(v.len(), 10);
    }

    #[test]
    fn the_reader_walks_known_and_unknown_fields_and_stops_at_garbage() {
        let mut buf = W::new().u64(1, 150).str(2, "hi").done();
        buf.extend_from_slice(&[0x1d, 1, 0, 0, 0]); // field 3, fixed32 = 1
        buf.extend_from_slice(&[0x21, 2, 0, 0, 0, 0, 0, 0, 0]); // field 4, fixed64 = 2
        let got: Vec<(u32, u64, Vec<u8>)> = R::new(&buf).map(|(f, v)| (f, v.as_u64(), v.as_bytes().to_vec())).collect();
        assert_eq!(got, vec![(1, 150, vec![]), (2, 0, b"hi".to_vec()), (3, 1, vec![]), (4, 2, vec![])]);
        // A length past the end, a truncated varint, a group: the walk stops and says so.
        for bad in [vec![0x12, 0x09, b'a'], vec![0x08, 0x96], vec![0x0b, 0x00]] {
            let mut r = R::new(&bad);
            while r.next().is_some() {}
            assert!(r.bad, "{bad:?}");
        }
    }
}
