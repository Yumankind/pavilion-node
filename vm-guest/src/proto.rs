//! The control connection between the node and a macOS VM's guest program (docs/MACHINES.md §13c).
//!
//! One request per connection. The node writes one line of JSON (at most 64 KiB), then both sides exchange frames:
//! `[kind: u8][length: u32, big-endian][bytes]`, at most 1 MiB each.
//!
//!   {"op":"ping"}                       → one line of JSON back: {"ok":true,"v":1,"user":…,"proxy":3128}
//!   {"op":"exec","argv":[…],"env":[[k,v]…],"cwd":…,"timeout_s":N}
//!       node → guest: STDIN frames (an empty one is the end of input), KILL
//!       guest → node: OUT, ERR, then EXIT (4 bytes: the exit code, big-endian; 124 for the time limit, -1 killed)
//!   {"op":"get","path":…}                → PACK frames (pack.rs) of that file or folder, then END, or FAIL (words)
//!   {"op":"put","path":…}                ← PACK frames, then an empty STDIN frame; → END, or FAIL (words)
//!
//! A program is always an argument array, never a line for a shell (unless the node itself asks for `sh -c` with its
//! own fixed script, as for Linux jobs).
use std::io::{self, Read, Write};

pub const VERSION: u64 = 1;
/// The vsock port the guest listens on for the node, and the one on the host the guest's proxy reaches the broker by.
pub const CONTROL_PORT: u32 = 1024;
pub const BROKER_PORT: u32 = 1025;
/// Where the job's tools find the broker inside the VM (`PAVILION_BROKER=http://127.0.0.1:3128`).
pub const PROXY_PORT: u16 = 3128;

pub const STDIN: u8 = 0;
pub const OUT: u8 = 1;
pub const ERR: u8 = 2;
pub const EXIT: u8 = 3;
pub const PACK: u8 = 4;
pub const END: u8 = 5;
pub const FAIL: u8 = 6;
pub const KILL: u8 = 9;

pub const MAX_FRAME: usize = 1 << 20;
pub const MAX_LINE: usize = 64 << 10;

pub fn write_frame(w: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME { return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame over 1 MiB")); }
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
    w.write_all(&head)?;
    w.write_all(bytes)?;
    w.flush()
}

/// The next frame, or None at a clean end of the connection.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match r.read_exact(&mut head[..1]) { Ok(()) => {} Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None), Err(e) => return Err(e) }
    r.read_exact(&mut head[1..])?;
    let n = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if n > MAX_FRAME { return Err(io::Error::new(io::ErrorKind::InvalidData, "frame over 1 MiB")); }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    Ok(Some((head[0], b)))
}

/// One line, up to MAX_LINE bytes, read a byte at a time so nothing after it is taken from the stream.
pub fn read_line(r: &mut impl Read) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if r.read(&mut b)? == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the connection ended before a line")); }
        if b[0] == b'\n' { break; }
        out.push(b[0]);
        if out.len() > MAX_LINE { return Err(io::Error::new(io::ErrorKind::InvalidData, "line over 64 KiB")); }
    }
    String::from_utf8(out).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "line isn't UTF-8"))
}

pub fn write_line(w: &mut impl Write, v: &serde_json::Value) -> io::Result<()> {
    let mut s = v.to_string();
    s.push('\n');
    w.write_all(s.as_bytes())?;
    w.flush()
}

/// A frame writer that turns everything written into frames of one kind (a pack stream into PACK frames).
pub struct FrameWriter<W: Write> { pub inner: W, pub kind: u8, buf: Vec<u8> }
impl<W: Write> FrameWriter<W> {
    pub fn new(inner: W, kind: u8) -> Self { FrameWriter { inner, kind, buf: Vec::with_capacity(64 << 10) } }
    pub fn finish(mut self) -> io::Result<W> { self.flush()?; Ok(self.inner) }
}
impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 256 << 10 { self.flush()?; }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() { write_frame(&mut self.inner, self.kind, &self.buf)?; self.buf.clear(); }
        Ok(())
    }
}

/// A reader over frames of one kind, ending at the first frame of `end` kind or an empty frame of its own kind.
/// Any other frame is an error.
pub struct FrameReader<R: Read> { pub inner: R, kind: u8, cur: Vec<u8>, pos: usize, done: bool, pub ended_with: Option<(u8, Vec<u8>)> }
impl<R: Read> FrameReader<R> {
    pub fn new(inner: R, kind: u8) -> Self { FrameReader { inner, kind, cur: vec![], pos: 0, done: false, ended_with: None } }
}
impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.cur.len() {
            if self.done { return Ok(0); }
            match read_frame(&mut self.inner)? {
                None => { self.done = true; return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the connection ended mid-transfer")); }
                Some((k, b)) if k == self.kind && b.is_empty() => { self.done = true; return Ok(0); }
                Some((k, b)) if k == self.kind => { self.cur = b; self.pos = 0; }
                Some((k, b)) => { self.done = true; self.ended_with = Some((k, b)); return Ok(0); }
            }
        }
        let n = out.len().min(self.cur.len() - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frames_round_trip_and_limits() {
        let mut buf = vec![];
        write_frame(&mut buf, OUT, b"hello").unwrap();
        write_frame(&mut buf, EXIT, &7i32.to_be_bytes()).unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r).unwrap(), Some((OUT, b"hello".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), Some((EXIT, 7i32.to_be_bytes().to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), None);
        // A length over the limit is refused before anything is allocated.
        let bad = [OUT, 0x7f, 0xff, 0xff, 0xff];
        assert!(read_frame(&mut &bad[..]).is_err());
        assert!(write_frame(&mut vec![], OUT, &vec![0u8; MAX_FRAME + 1]).is_err());
    }
    #[test]
    fn lines_stop_at_newline_and_limit() {
        let mut r: &[u8] = b"{\"op\":\"ping\"}\nrest";
        assert_eq!(read_line(&mut r).unwrap(), "{\"op\":\"ping\"}");
        assert_eq!(r, b"rest");
        let long = vec![b'a'; MAX_LINE + 2];
        assert!(read_line(&mut &long[..]).is_err());
        assert!(read_line(&mut &b"no end"[..]).is_err());
    }
    #[test]
    fn frame_streams() {
        let mut buf = vec![];
        { let mut w = FrameWriter::new(&mut buf, PACK); w.write_all(&vec![1u8; 300 << 10]).unwrap(); w.finish().unwrap(); }
        write_frame(&mut buf, END, b"{}").unwrap();
        let mut r = FrameReader::new(&buf[..], PACK);
        let mut got = vec![];
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), 300 << 10);
        assert_eq!(r.ended_with, Some((END, b"{}".to_vec())));
    }
}
