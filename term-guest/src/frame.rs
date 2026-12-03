//! The frames between `pavilion-term` and whoever is attached (docs/TERMINAL.md §3): a 4-byte big-endian length, then
//! the frame (a kind byte, then its payload). The same frames go over the server's socket and through `attach`'s stdin
//! and stdout, so the Gate reads exactly what the server writes. Everything that comes in is checked here; a frame that
//! isn't one ends that client, never the terminal.
use std::io::{self, Read, Write};

/// Terminal output, as the shell wrote it (at most MAX_OUT bytes a frame).
pub const OUT: u8 = 0x10;
/// The shell ended: its exit code, i32 big-endian (128 + n for a signal n).
pub const EXIT: u8 = 0x11;
/// The terminal's size now: cols u16, rows u16. First on every attach, and again after every resize.
pub const SIZE: u8 = 0x12;
/// Output from before this attach (the scrollback kept, at most 1 MiB), in order, before any OUT.
pub const HISTORY: u8 = 0x13;
/// The end of HISTORY: everything after it is live.
pub const READY: u8 = 0x14;

/// Bytes typed into the terminal (1..=MAX_IN).
pub const IN: u8 = 0x20;
/// A new size: cols u16, rows u16 (clamped to 2..=500 × 1..=200).
pub const RESIZE: u8 = 0x21;
/// The first frame of a `tail` client: u32 big-endian, how many of the last bytes it wants (at most MAX_TAIL).
pub const TAIL: u8 = 0x22;
/// The first frame of an `attach` client: one flags byte (bit 0: control only, no output is sent to it).
pub const ATTACH: u8 = 0x23;
/// Ends the terminal: the shell and every process in its session (the app was closed).
pub const CLOSE: u8 = 0x24;

pub const MAX_OUT: usize = 16 * 1024;
pub const MAX_IN: usize = 4096;
pub const MAX_TAIL: usize = 64 * 1024;
/// The largest frame anything sends: an OUT or HISTORY frame.
pub const MAX_FRAME: usize = 1 + MAX_OUT;

pub const MIN_COLS: u16 = 2;
pub const MAX_COLS: u16 = 500;
pub const MIN_ROWS: u16 = 1;
pub const MAX_ROWS: u16 = 200;

/// One frame, with its length in front.
pub fn encode(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + payload.len());
    v.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
    v.push(kind);
    v.extend_from_slice(payload);
    v
}

pub fn size_payload(cols: u16, rows: u16) -> [u8; 4] {
    let (c, r) = (cols.to_be_bytes(), rows.to_be_bytes());
    [c[0], c[1], r[0], r[1]]
}

pub fn clamp_size(cols: u16, rows: u16) -> (u16, u16) { (cols.clamp(MIN_COLS, MAX_COLS), rows.clamp(MIN_ROWS, MAX_ROWS)) }

/// A size payload read back, clamped; None when it isn't 4 bytes.
pub fn read_size(p: &[u8]) -> Option<(u16, u16)> {
    if p.len() != 4 { return None; }
    Some(clamp_size(u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]])))
}

/// The next frame: Ok(None) on a clean end between frames; an error for a cut or oversized one.
pub fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "a frame was cut")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let n = u32::from_be_bytes(len) as usize;
    if n < 1 || n > max { return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a frame of {n} bytes"))); }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    let kind = buf[0];
    buf.remove(0);
    Ok(Some((kind, buf)))
}

/// What a client may send after its first frame, checked. Anything else ends that client.
pub fn check_in(kind: u8, p: &[u8]) -> Result<(), &'static str> {
    match kind {
        IN if !p.is_empty() && p.len() <= MAX_IN => Ok(()),
        IN => Err("typed bytes are 1 to 4096 a frame"),
        RESIZE if p.len() == 4 => Ok(()),
        RESIZE => Err("a size is 4 bytes"),
        CLOSE if p.is_empty() => Ok(()),
        _ => Err("not a frame a client sends"),
    }
}

pub fn write_frame(w: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> { w.write_all(&encode(kind, payload)) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip_and_limits() {
        let f = encode(OUT, b"hi");
        assert_eq!(f, vec![0, 0, 0, 3, 0x10, b'h', b'i']);
        let mut r = &f[..];
        assert_eq!(read_frame(&mut r, MAX_FRAME).unwrap(), Some((OUT, b"hi".to_vec())));
        assert_eq!(read_frame(&mut r, MAX_FRAME).unwrap(), None);
        let big = encode(IN, &vec![b'x'; MAX_IN + 1]);
        assert!(read_frame(&mut &big[..], 1 + MAX_IN).is_err());
        assert!(read_frame(&mut &[0u8, 0, 0, 0][..], MAX_FRAME).is_err());
        assert!(read_frame(&mut &[0u8, 0][..], MAX_FRAME).is_err());
        assert!(check_in(IN, b"").is_err());
        assert!(check_in(IN, b"ls\r").is_ok());
        assert!(check_in(RESIZE, &size_payload(80, 24)).is_ok());
        assert!(check_in(RESIZE, &[0, 80]).is_err());
        assert!(check_in(OUT, b"x").is_err());
        assert_eq!(read_size(&size_payload(9999, 0)), Some((MAX_COLS, MIN_ROWS)));
    }
}
