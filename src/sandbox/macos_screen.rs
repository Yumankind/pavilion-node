//! Watching an iOS build's simulator live (docs/STREAMS.md, docs/MACHINES.md §13c): the stream's pictures come from the
//! job's own macOS VM, through the guest program's control connection, never through a network.
//!
//! Inside the VM a fixed loop (SIM_LOOP, the same text every time) takes the booted simulator's screen with
//! `xcrun simctl io booted screenshot --type=bmp` (uncompressed, so this side reads it with a few lines of our own code)
//! and writes it out as `PVF<10-digit length><bytes>`, or `PVN0000000000` when no simulator is up, a few times a second.
//! This side reads those messages as untrusted (the job's code runs in the same VM and could write anything): the
//! length is capped, the BMP header is checked field by field, and only 24- and 32-bit pictures up to 4096 a side are
//! read. Each picture then goes through the stream's own tiles (stream.rs), so a still simulator sends nothing.
use anyhow::{anyhow, bail, Result};
use pavilion_screen_core::Picture;
use pavilion_vmguest::proto;
use std::io::Read;

/// The loop that runs in the VM. `$TMPDIR` is the job user's own.
pub const SIM_LOOP: &str = r#"f="${TMPDIR:-/tmp}/pavilion-sim.bmp"
while :; do
  if xcrun simctl io booted screenshot --type=bmp "$f" >/dev/null 2>&1; then
    n=$(wc -c < "$f" | tr -d ' '); printf 'PVF%010d' "$n"; cat "$f"
  else printf 'PVN%010d' 0; sleep 1; fi
  sleep 0.2
done
"#;
pub const MAX_BMP: usize = 4096 * 4096 * 4 + 1024;

/// A BMP as `simctl` writes it (BITMAPINFOHEADER or a later one, 24 or 32 bits, uncompressed or bit fields), as RGB.
pub fn bmp_picture(b: &[u8]) -> Result<Picture> {
    let u16_at = |i: usize| -> Result<u16> { b.get(i..i + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).ok_or_else(|| anyhow!("a BMP cut short")) };
    let u32_at = |i: usize| -> Result<u32> { b.get(i..i + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).ok_or_else(|| anyhow!("a BMP cut short")) };
    if b.len() < 54 || &b[..2] != b"BM" { bail!("not a BMP"); }
    let off = u32_at(10)? as usize;
    let hsize = u32_at(14)?;
    if hsize < 40 { bail!("a BMP header we don't read"); }
    let w = u32_at(18)? as i32;
    let h = u32_at(22)? as i32;
    let bpp = u16_at(28)?;
    let comp = u32_at(30)?;
    if w <= 0 || w > 4096 || h == 0 || h.unsigned_abs() > 4096 { bail!("a BMP of {w}×{h}"); }
    if !(bpp == 24 && comp == 0 || bpp == 32 && (comp == 0 || comp == 3)) { bail!("a BMP of {bpp} bits, compression {comp}"); }
    let (wu, hu) = (w as usize, h.unsigned_abs() as usize);
    let bytes_pp = bpp as usize / 8;
    let stride = (wu * bytes_pp + 3) & !3;
    let need = off.checked_add(stride.checked_mul(hu).ok_or_else(|| anyhow!("too big"))?).ok_or_else(|| anyhow!("too big"))?;
    if off < 54 || need > b.len() { bail!("a BMP shorter than its pixels"); }
    // Channel order: BGR(A) unless bit fields say otherwise (masks right after the 40-byte header).
    let (mut rs, mut gs, mut bs) = (16u32, 8u32, 0u32);
    if comp == 3 {
        let (rm, gm, bm) = (u32_at(54)?, u32_at(58)?, u32_at(62)?);
        let shift = |m: u32| -> Result<u32> { if m.count_ones() != 8 || m >> m.trailing_zeros() != 0xff { bail!("bit fields we don't read") } Ok(m.trailing_zeros()) };
        (rs, gs, bs) = (shift(rm)?, shift(gm)?, shift(bm)?);
    }
    let mut rgb = vec![0u8; wu * hu * 3];
    for y in 0..hu {
        let src_row = if h > 0 { hu - 1 - y } else { y }; // bottom-up unless the height is negative
        let row = &b[off + src_row * stride..off + src_row * stride + wu * bytes_pp];
        for x in 0..wu {
            let p = &row[x * bytes_pp..x * bytes_pp + bytes_pp];
            let v = if bytes_pp == 4 { u32::from_le_bytes([p[0], p[1], p[2], p[3]]) } else { u32::from_le_bytes([p[0], p[1], p[2], 0]) };
            let o = (y * wu + x) * 3;
            rgb[o] = (v >> rs) as u8; rgb[o + 1] = (v >> gs) as u8; rgb[o + 2] = (v >> bs) as u8;
        }
    }
    Ok(Picture { w: wu as u32, h: hu as u32, rgb })
}

/// Reads the loop's messages from a stream of OUT frames: Some(picture), None for "no simulator up now", Err at the end
/// or on anything malformed.
pub struct Frames<R: Read> { r: proto::FrameReader<R> }
impl<R: Read> Frames<R> {
    pub fn new(r: R) -> Self { Frames { r: proto::FrameReader::new(r, proto::OUT) } }
    pub fn next(&mut self) -> Result<Option<Picture>> {
        let mut head = [0u8; 13];
        self.r.read_exact(&mut head).map_err(|_| anyhow!("the simulator's screen stopped coming"))?;
        let n: usize = std::str::from_utf8(&head[3..]).ok().and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("a screen message we don't read"))?;
        match &head[..3] {
            b"PVN" if n == 0 => Ok(None),
            b"PVF" if n > 0 && n <= MAX_BMP => {
                let mut b = vec![0u8; n];
                self.r.read_exact(&mut b).map_err(|_| anyhow!("a screen cut short"))?;
                Ok(Some(bmp_picture(&b)?))
            }
            _ => bail!("a screen message we don't read"),
        }
    }
}

#[cfg(test)]
pub fn test_bmp(w: u32, h: i32, bpp: u16, px: impl Fn(u32, u32) -> [u8; 3]) -> Vec<u8> {
    let bytes_pp = bpp as usize / 8;
    let stride = (w as usize * bytes_pp + 3) & !3;
    let hu = h.unsigned_abs() as usize;
    let off = 54u32;
    let mut b = vec![0u8; off as usize + stride * hu];
    b[..2].copy_from_slice(b"BM");
    let total = b.len() as u32;
    b[2..6].copy_from_slice(&total.to_le_bytes());
    b[10..14].copy_from_slice(&off.to_le_bytes());
    b[14..18].copy_from_slice(&40u32.to_le_bytes());
    b[18..22].copy_from_slice(&w.to_le_bytes());
    b[22..26].copy_from_slice(&h.to_le_bytes());
    b[26..28].copy_from_slice(&1u16.to_le_bytes());
    b[28..30].copy_from_slice(&bpp.to_le_bytes());
    for y in 0..hu {
        let row = if h > 0 { hu - 1 - y } else { y };
        for x in 0..w as usize {
            let [r, g, bl] = px(x as u32, y as u32);
            let o = off as usize + row * stride + x * bytes_pp;
            b[o] = bl; b[o + 1] = g; b[o + 2] = r;
            if bytes_pp == 4 { b[o + 3] = 255; }
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bmps_both_ways_up_and_both_depths() {
        let px = |x: u32, y: u32| [x as u8 * 10, y as u8 * 20, 7];
        for (h, bpp) in [(3, 24), (-3, 24), (3, 32), (-3, 32)] {
            let p = bmp_picture(&test_bmp(5, h, bpp, px)).unwrap();
            assert_eq!((p.w, p.h), (5, 3));
            assert_eq!(&p.rgb[..3], &[0, 0, 7], "{h} {bpp}: top-left first");
            let o = (2 * 5 + 4) * 3;
            assert_eq!(&p.rgb[o..o + 3], &[40, 40, 7], "{h} {bpp}: bottom-right last");
        }
    }
    #[test]
    fn bad_bmps_are_refused() {
        let good = test_bmp(4, 4, 24, |_, _| [1, 2, 3]);
        assert!(bmp_picture(&good[..good.len() - 1]).is_err(), "pixels cut short");
        let mut big = good.clone(); big[18..22].copy_from_slice(&5000u32.to_le_bytes());
        assert!(bmp_picture(&big).is_err());
        let mut rle = good.clone(); rle[30..34].copy_from_slice(&1u32.to_le_bytes());
        assert!(bmp_picture(&rle).is_err());
        let mut off = good.clone(); off[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(bmp_picture(&off).is_err(), "an offset past the end");
        assert!(bmp_picture(b"GIF89a").is_err());
    }
    #[test]
    fn frames_from_the_loop() {
        let bmp = test_bmp(2, 2, 32, |_, _| [9, 9, 9]);
        let mut raw = b"PVN0000000000".to_vec();
        raw.extend_from_slice(format!("PVF{:010}", bmp.len()).as_bytes());
        raw.extend_from_slice(&bmp);
        raw.extend_from_slice(b"PVF9999999999");
        let mut framed = vec![];
        for c in raw.chunks(7) { proto::write_frame(&mut framed, proto::OUT, c).unwrap(); }
        let mut f = Frames::new(&framed[..]);
        assert!(f.next().unwrap().is_none(), "no simulator up");
        assert_eq!(f.next().unwrap().unwrap().w, 2);
        assert!(f.next().is_err(), "a length over the cap");
    }
    #[test]
    fn a_vm_stream_open_names_a_job() {
        let v = |j: serde_json::Value| serde_json::json!({ "t": "stream.open", "stream": "str_0123456789abcdef0123", "source": j, "until": 5 });
        assert_eq!(crate::stream::read_vm_open(&v(serde_json::json!({ "kind": "macos-vm", "job": "job_abc123" }))), Some(("str_0123456789abcdef0123".into(), "job_abc123".into(), 5)));
        for j in ["job_../x", "abc", "job_a b", ""] { assert!(crate::stream::read_vm_open(&v(serde_json::json!({ "kind": "macos-vm", "job": j }))).is_none(), "{j}"); }
        assert!(crate::stream::read_vm_open(&v(serde_json::json!({ "kind": "display" }))).is_none());
    }
    #[test]
    fn the_loop_is_fixed_text() {
        assert!(SIM_LOOP.contains("simctl io booted screenshot --type=bmp") && !SIM_LOOP.contains("$PAV"));
    }
}
