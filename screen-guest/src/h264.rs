//! H.264 for a busy screen (docs/STREAMS.md step 7, D4): the screen as video, played by the browser's own decoder.
//!
//! The encoding is Cisco's openh264, which the machine's owner had the node download from Cisco (node/src/openh264.rs)
//! and which the node copies into the sandbox with `pavilion-h264` (../screen-h264), the small program that loads it:
//! this program is static and can't load a library itself. Here we turn the screen into I420, hand it over a pipe, and
//! turn what comes back (Annex B) into the stream's kind-3 message, exactly as the Mac's helper does
//! (node/src/stream.rs's module doc):
//!   [3][W u16][H u16][flags u8: bit 0 = key frame][ts_ms u32], then on a key frame [avcC len u16][avcC], then the
//!   access unit in AVCC form (NAL units, each after its 4-byte big-endian length).
//! The parameter sets (SPS, PPS) go in the avcC only, as from VideoToolbox. Anything odd from the encoder is an error,
//! and the stream goes back to tiles; the node checks every message again before sealing it.
use pavilion_screen_core::Picture;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

/// The most a kind-3 message may be: the node's limit for a guest message (under the relay's 1 MiB once sealed).
pub const MAX_MSG: usize = 900 * 1024;
/// The most the encoder may say about one frame before we stop listening to it.
const MAX_REPLY: usize = 32 << 20;

/// The encoder program, running, with what it said about itself.
pub struct Encoder { child: Child, input: ChildStdin, out: ChildStdout, start: Instant, pub version: (u8, u8, u8) }

impl Drop for Encoder { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }

impl Encoder {
    /// Starts `helper lib` and waits for it to say it loaded openh264. Err with why (no glibc in this sandbox, no
    /// library, not openh264 2.x…); the stream then stays on tiles.
    pub fn start(helper: &str, lib: &str) -> Result<Encoder, String> {
        let mut child = Command::new(helper).arg(lib).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn()
            .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound && std::path::Path::new(helper).is_file() { format!("{helper} can't run here: this sandbox has no glibc loader (an Alpine image, say)") } else { format!("{helper}: {e}") })?;
        let (input, mut out) = (child.stdin.take().ok_or("no input")?, child.stdout.take().ok_or("no output")?);
        let mut hello = [0u8; 8];
        if out.read_exact(&mut hello).is_err() { let _ = child.kill(); let _ = child.wait(); return Err("the encoder didn't start (its reason is above)".into()); }
        if hello[..5] != [0, 0, 0, 4, b'R'] { let _ = child.kill(); let _ = child.wait(); return Err("the encoder said something else first".into()); }
        Ok(Encoder { child, input, out, start: Instant::now(), version: (hello[5], hello[6], hello[7]) })
    }

    /// One picture as H.264 (a key frame when `key`), as a kind-3 message; None when the encoder skipped it.
    pub fn encode(&mut self, p: &Picture, key: bool) -> Result<Option<Vec<u8>>, String> {
        let (w, h) = (p.w & !1, p.h & !1);
        if w < 16 || h < 16 || w > 4096 || h > 4096 { return Err(format!("a screen of {}×{} isn't one for video", p.w, p.h)); }
        let ts = self.start.elapsed().as_millis() as u32;
        let mut head = Vec::with_capacity(9);
        head.extend_from_slice(&(w as u16).to_be_bytes()); head.extend_from_slice(&(h as u16).to_be_bytes());
        head.push(key as u8); head.extend_from_slice(&ts.to_be_bytes());
        let frame = i420(p, w, h);
        self.input.write_all(&head).and_then(|_| self.input.write_all(&frame)).and_then(|_| self.input.flush()).map_err(|e| format!("the encoder went away ({e})"))?;
        let mut len = [0u8; 4];
        self.out.read_exact(&mut len).map_err(|_| "the encoder stopped (its reason is above)".to_string())?;
        let len = u32::from_be_bytes(len) as usize;
        if !(1..=MAX_REPLY).contains(&len) { return Err(format!("the encoder said {len} bytes")); }
        let mut reply = vec![0u8; len];
        self.out.read_exact(&mut reply).map_err(|_| "the encoder stopped mid-frame".to_string())?;
        if reply[0] == 4 { return Ok(None); } // skipped (it shouldn't: frame skipping is off)
        pack(w as u16, h as u16, ts, &reply[1..]).map(Some)
    }
}

/// A screen (RGB) as I420, `w`×`h` of it (both even): BT.601 with the video range, as decoders assume without a VUI.
pub fn i420(p: &Picture, w: u32, h: u32) -> Vec<u8> {
    let (w, h, stride) = (w as usize, h as usize, p.w as usize * 3);
    let mut out = vec![0u8; w * h * 3 / 2];
    let (ys, rest) = out.split_at_mut(w * h);
    let (us, vs) = rest.split_at_mut(w * h / 4);
    for y in 0..h {
        let row = &p.rgb[y * stride..y * stride + w * 3];
        for x in 0..w {
            let (r, g, b) = (row[x * 3] as i32, row[x * 3 + 1] as i32, row[x * 3 + 2] as i32);
            ys[y * w + x] = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
        }
    }
    for y in 0..h / 2 {
        for x in 0..w / 2 {
            let (mut r, mut g, mut b) = (0i32, 0i32, 0i32);
            for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                let i = (y * 2 + dy) * stride + (x * 2 + dx) * 3;
                r += p.rgb[i] as i32; g += p.rgb[i + 1] as i32; b += p.rgb[i + 2] as i32;
            }
            let (r, g, b) = ((r + 2) / 4, (g + 2) / 4, (b + 2) / 4);
            us[y * (w / 2) + x] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128) as u8;
            vs[y * (w / 2) + x] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128) as u8;
        }
    }
    out
}

/// The NAL units of an Annex B stream (each after a 00 00 01 or 00 00 00 01 start code), without their start codes.
pub fn nal_units(b: &[u8]) -> Vec<&[u8]> {
    let mut starts = vec![];
    let mut i = 0;
    while i + 3 <= b.len() {
        if b[i] == 0 && b[i + 1] == 0 && b[i + 2] == 1 { starts.push(i + 3); i += 3; } else { i += 1; }
    }
    let mut out = vec![];
    for (k, &s) in starts.iter().enumerate() {
        let mut e = starts.get(k + 1).map_or(b.len(), |&n| n - 3);
        while e > s && b[e - 1] == 0 { e -= 1; } // the next start code's leading zero (a NAL unit never ends in one)
        if e > s { out.push(&b[s..e]); }
    }
    out
}

/// What openh264 gave for one frame (Annex B) as a kind-3 message. A key frame (an IDR slice) carries its avcC, made
/// from the SPS and PPS that come with it; access unit delimiters, SPS and PPS are left out of the access unit.
pub fn pack(w: u16, h: u16, ts: u32, annexb: &[u8]) -> Result<Vec<u8>, String> {
    let nals = nal_units(annexb);
    let kind = |n: &[u8]| n[0] & 0x1f;
    let (sps, pps) = (nals.iter().find(|n| kind(n) == 7), nals.iter().find(|n| kind(n) == 8));
    let key = nals.iter().any(|n| kind(n) == 5);
    let au: Vec<&&[u8]> = nals.iter().filter(|n| !(7..=9).contains(&kind(n))).collect();
    if au.is_empty() { return Err("a frame with no picture in it".into()); }
    let mut m = vec![3u8];
    m.extend_from_slice(&w.to_be_bytes()); m.extend_from_slice(&h.to_be_bytes());
    m.push(key as u8); m.extend_from_slice(&ts.to_be_bytes());
    if key {
        let (Some(sps), Some(pps)) = (sps, pps) else { return Err("a key frame without its SPS and PPS".into()) };
        if sps.len() < 4 || sps.len() > 1024 || pps.is_empty() || pps.len() > 1024 { return Err("an SPS or PPS of an odd size".into()); }
        // avcC: version 1, profile, its constraints, level, 4-byte NAL lengths, one SPS, one PPS.
        let mut c = vec![1, sps[1], sps[2], sps[3], 0xff, 0xe1];
        c.extend_from_slice(&(sps.len() as u16).to_be_bytes()); c.extend_from_slice(sps);
        c.push(1); c.extend_from_slice(&(pps.len() as u16).to_be_bytes()); c.extend_from_slice(pps);
        m.extend_from_slice(&(c.len() as u16).to_be_bytes()); m.extend_from_slice(&c);
    }
    for n in au { m.extend_from_slice(&(n.len() as u32).to_be_bytes()); m.extend_from_slice(n); }
    if m.len() > MAX_MSG { return Err(format!("a frame of {} bytes is too big to send", m.len())); }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    /// openh264 2.7.0 (Cisco's arm64 build, in a Debian container through pavilion-h264): the first two frames of a
    /// 320×240 test picture, an IDR with its SPS and PPS, then a P frame.
    pub const IDR_320X240: &str = "000000016742c0338c68141fa01e1108d40000000168ce3c800000000165b800047ff0ffc251400040b6baafffff84aabaafffff84aabaafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517fffff84aabaad7ffff0945faafffff84aa2ebafffff84aab517eb625aac5d62c65e5c4fac55ac58cbcb89f58ab58b1979713eb156b1632f2e27d62ad62c6bfe1c300e13f58a00020c9ffe0180727fc3fc8b4d67525e5eb4d67525e5eb4d67525e5eb4d67525e5ebaebad8d72f5d6eb97aeb75cbd75bae5ebadd7c3f840038575d57ff80601c2b5175d7ff87f820af5d75d72f5d75cbd75d72f5d75d72e2eb156b18a2ebaebaebaebaebaebaebaebae5e5d4bcbd75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d75d780";
    pub const P_320X240: &str = "0000000161e0007e4782a2ff82181462eaaaa2e4e2ece8bfe0860519b379b848f99423f0917c10c0a304d0f44555545c9c5d9d17c1ec0a302141e499bcdc06cc";

    #[test]
    fn colours_go_to_video_range_i420() {
        let p = Picture { w: 3, h: 2, rgb: [[255, 255, 255], [0, 0, 0], [9, 9, 9], [255, 255, 255], [0, 0, 0], [9, 9, 9]].concat() };
        let f = i420(&p, 2, 2); // the odd column is left out
        assert_eq!(f.len(), 6);
        assert_eq!(&f[..4], &[235, 16, 235, 16], "white and black, video range");
        assert_eq!(&f[4..], &[128, 128], "grey has no colour");
        let red = i420(&Picture { w: 2, h: 2, rgb: [255, 0, 0].repeat(4) }, 2, 2);
        assert_eq!(red, vec![82, 82, 82, 82, 90, 240]);
    }

    #[test]
    fn annex_b_splits_on_both_start_codes() {
        assert_eq!(nal_units(&[0, 0, 0, 1, 0x67, 1, 0, 0, 1, 0x68, 2, 0, 0, 0, 1, 0x65, 3, 0]), vec![&[0x67, 1][..], &[0x68, 2], &[0x65, 3]]);
        assert!(nal_units(&[1, 2, 3]).is_empty());
        assert!(nal_units(&[0, 0, 1]).is_empty(), "a start code and nothing after it");
    }

    /// Real openh264 output packed as the Mac's helper packs VideoToolbox's (node/src/stream.rs checks it the same way).
    #[test]
    fn openh264_output_packs_as_kind_3() {
        let m = pack(320, 240, 0, &unhex(IDR_320X240)).unwrap();
        assert_eq!(&m[..10], &[3, 1, 64, 0, 240, 1, 0, 0, 0, 0], "kind 3, 320×240, a key frame at 0 ms");
        let n = u16::from_be_bytes([m[10], m[11]]) as usize;
        let c = &m[12..12 + n];
        assert_eq!(&c[..6], &[1, 0x42, 0xc0, 0x33, 0xff, 0xe1], "avcC: Constrained Baseline, level 5.1, 4-byte lengths, one SPS");
        let mut i = 12 + n;
        let mut kinds = vec![];
        while i < m.len() { let l = u32::from_be_bytes(m[i..i + 4].try_into().unwrap()) as usize; kinds.push(m[i + 4] & 0x1f); i += 4 + l; }
        assert_eq!(i, m.len());
        assert_eq!(kinds, vec![5], "the IDR slice alone: SPS and PPS are in the avcC");
        let d = pack(320, 240, 40, &unhex(P_320X240)).unwrap();
        assert_eq!(&d[..10], &[3, 1, 64, 0, 240, 0, 0, 0, 0, 40], "a delta frame carries no avcC");
        assert_eq!(u32::from_be_bytes(d[10..14].try_into().unwrap()) as usize, d.len() - 14);
        assert!(pack(320, 240, 0, &unhex(&IDR_320X240[..50])).is_err(), "the parameter sets and no picture");
        assert!(pack(320, 240, 0, &unhex(&IDR_320X240[34..])).unwrap_err().contains("SPS"), "an IDR slice without its SPS");
        let mut big = unhex(P_320X240); big.resize(MAX_MSG, 0x55);
        assert!(pack(320, 240, 0, &big).unwrap_err().contains("too big"));
    }

    /// The encoder program's words, with a stand-in for it (/usr/bin/python3): hello, then one reply per frame.
    #[cfg(unix)]
    #[test]
    fn the_encoder_program_stand_in() {
        let dir = std::env::temp_dir().join(format!("pav-h264-guest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("enc");
        std::fs::write(&script, format!(r#"#!/usr/bin/python3 -I
import sys, struct
assert sys.argv[1] == "/lib/x.so"
o = sys.stdout.buffer
o.write(b"\0\0\0\4R\2\7\0"); o.flush()
for reply in [bytes.fromhex("{IDR_320X240}"), bytes.fromhex("{P_320X240}"), b"", None]:
    head = sys.stdin.buffer.read(9)
    w, h, flags, ts = struct.unpack(">HHBI", head)
    assert sys.stdin.buffer.read(w * h * 3 // 2) and (w, h) == (320, 240)
    if reply is None: sys.exit(1)
    kind = 1 if flags & 1 else (4 if not reply else 3)
    o.write(struct.pack(">IB", len(reply) + 1, kind) + reply); o.flush()
"#)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p = Picture { w: 321, h: 240, rgb: vec![40; 321 * 240 * 3] };
        let mut e = Encoder::start(script.to_str().unwrap(), "/lib/x.so").unwrap();
        assert_eq!(e.version, (2, 7, 0));
        let k = e.encode(&p, true).unwrap().unwrap();
        assert_eq!((k[0], k[5]), (3, 1), "a key frame, 320 wide (the odd column left out)");
        assert_eq!(e.encode(&p, false).unwrap().unwrap()[5], 0);
        assert_eq!(e.encode(&p, false).unwrap(), None, "skipped");
        assert!(e.encode(&p, false).is_err(), "it stopped");
        assert!(Encoder::start("/nonexistent/pavilion-h264", "/lib/x.so").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
