//! A screen's pictures, written once for every place that reads one (docs/STREAMS.md): the node, and the guest
//! program `pavilion-screen` that runs inside a sandbox or a cloud computer. No dependencies and no I/O: the bytes of
//! Xvfb's screen file in, RGB pixels, 64×64 tiles and JPEGs out.
//!   · `parse_xwd`, `xwd_len`: the XWD screen file Xvfb keeps with `-fbdir`, read as untrusted bytes (an error, never a panic);
//!   · `fit`, `crop`: shrinking by averaging, and a rectangle of a picture;
//!   · `jpeg`, `jpeg_size`: our own baseline JPEG encoder (4:4:4, ITU T.81 Annex K's tables);
//!   · `changed`, `pack`: the tiles that differ from the last frame, and a stream frame's message before it is sealed.

/// The side of a stream's tiles.
pub const TILE: u32 = 64;

/// Pixels, 8-bit RGB, rows packed.
#[derive(Debug, Clone, PartialEq)]
pub struct Picture { pub w: u32, pub h: u32, pub rgb: Vec<u8> }

/* ---------------------------------------------------------------- XWD, as Xvfb writes it */

/// An XWD screen file (X11's window dump): a 100-byte header of 25 32-bit fields, the window's name, a colour map,
/// then the pixels. Xvfb writes the header big-endian (the format's convention), but a little-endian one is read too.
/// Only true colour at 24 or 32 bits a pixel is taken, which is what `-screen 0 WxHx24` gives.
pub fn parse_xwd(b: &[u8]) -> Result<Picture, String> {
    if b.len() < 100 { return Err(format!("the screen file is too short")); }
    let field = |i: usize, be: bool| { let x = [b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]; if be { u32::from_be_bytes(x) } else { u32::from_le_bytes(x) } };
    let be = match (field(1, true), field(1, false)) { (7, _) => true, (_, 7) => false, _ => return Err(format!("not an XWD screen file (version 7)")) };
    let f = |i| field(i, be);
    let (header, format, depth, w, h) = (f(0) as usize, f(2), f(3), f(4), f(5));
    let (byte_order, bpp, line, class) = (f(7), f(11), f(12) as usize, f(13));
    let (rm, gm, bm, ncolors) = (f(14), f(15), f(16), f(19) as usize);
    if format != 2 { return Err(format!("the screen file isn't a ZPixmap")); }
    if !(depth == 24 || depth == 32) || !(bpp == 24 || bpp == 32) { return Err(format!("the screen is {depth}-bit at {bpp} bits a pixel: only true colour is read")); }
    if class != 4 && class != 5 { return Err(format!("the screen isn't true colour")); }
    if w == 0 || h == 0 || w > 4096 || h > 4096 { return Err(format!("the screen is {w}×{h}: at most 4096 a side")); }
    let px = (bpp / 8) as usize;
    if line < w as usize * px || line > w as usize * 4 + 64 { return Err(format!("the screen's rows are the wrong length")); }
    if header < 100 || header > 4096 || ncolors > 65_536 { return Err(format!("the screen file's header is the wrong size")); }
    let start = header.checked_add(ncolors.checked_mul(12).ok_or_else(|| "too many colours".to_string())?).ok_or_else(|| "bad header".to_string())?;
    let need = start.checked_add(line.checked_mul(h as usize).ok_or_else(|| "bad size".to_string())?).ok_or_else(|| "bad size".to_string())?;
    if b.len() < need { return Err(format!("the screen file is cut short")); }
    let shift = |m: u32| -> Result<(u32, u32), String> { if m == 0 { return Err(format!("a colour mask is empty")) } let s = m.trailing_zeros(); let bits = (m >> s).count_ones(); if bits > 8 || (m >> s) != (1u32 << bits) - 1 { return Err(format!("an odd colour mask")) } Ok((s, bits)) };
    let (r, g, bl) = (shift(rm)?, shift(gm)?, shift(bm)?);
    let ch = |p: u32, (s, bits): (u32, u32)| -> u8 { let v = (p >> s) & ((1 << bits) - 1); if bits == 8 { v as u8 } else { ((v * 255) / ((1 << bits) - 1)) as u8 } };
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for y in 0..h as usize {
        let row = &b[start + y * line..start + y * line + w as usize * px];
        for c in row.chunks_exact(px) {
            // The pixels' own byte order: 0 is least significant byte first (Xvfb on x86 and Arm).
            let p = match (px, byte_order) {
                (4, 0) => u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                (4, _) => u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
                (_, 0) => u32::from_le_bytes([c[0], c[1], c[2], 0]),
                (_, _) => u32::from_be_bytes([0, c[0], c[1], c[2]]),
            };
            rgb.extend_from_slice(&[ch(p, r), ch(p, g), ch(p, bl)]);
        }
    }
    Ok(Picture { w, h, rgb })
}

/// How many bytes the whole screen file has, from its first 100 bytes (the header), checked as `parse_xwd` checks it.
/// A live stream reads the file again and again, so it needs each copy's length before reading it.
pub fn xwd_len(head: &[u8]) -> Option<usize> {
    if head.len() < 100 { return None; }
    let field = |i: usize, be: bool| { let x = [head[i * 4], head[i * 4 + 1], head[i * 4 + 2], head[i * 4 + 3]]; if be { u32::from_be_bytes(x) } else { u32::from_le_bytes(x) } };
    let be = match (field(1, true), field(1, false)) { (7, _) => true, (_, 7) => false, _ => return None };
    let (header, h, line, ncolors) = (field(0, be) as usize, field(5, be) as usize, field(12, be) as usize, field(19, be) as usize);
    if !(100..=4096).contains(&header) || h == 0 || h > 4096 || line == 0 || line > 4096 * 4 + 64 || ncolors > 65_536 { return None; }
    header.checked_add(ncolors * 12)?.checked_add(line.checked_mul(h)?)
}

/// A rectangle of a picture, clipped to it.
pub fn crop(p: &Picture, x: u32, y: u32, w: u32, h: u32) -> Picture {
    let (w, h) = (w.min(p.w.saturating_sub(x)), h.min(p.h.saturating_sub(y)));
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for yy in y..y + h { let i = ((yy * p.w + x) * 3) as usize; rgb.extend_from_slice(&p.rgb[i..i + (w * 3) as usize]); }
    Picture { w, h, rgb }
}

/* ---------------------------------------------------------------- shrinking */

/// The picture shrunk to fit `max_w` × `max_h`, keeping its shape; never enlarged. Each new pixel is the average of the
/// pixels it covers, so thin text greys instead of vanishing.
pub fn fit(p: &Picture, max_w: u32, max_h: u32) -> Picture {
    let s = (max_w as f64 / p.w as f64).min(max_h as f64 / p.h as f64).min(1.0);
    let (w, h) = (((p.w as f64 * s).round() as u32).max(1), ((p.h as f64 * s).round() as u32).max(1));
    if (w, h) == (p.w, p.h) { return p.clone(); }
    let mut rgb = vec![0u8; (w * h * 3) as usize];
    for y in 0..h {
        let (y0, y1) = ((y as u64 * p.h as u64 / h as u64) as u32, (((y + 1) as u64 * p.h as u64).div_ceil(h as u64) as u32).min(p.h));
        for x in 0..w {
            let (x0, x1) = ((x as u64 * p.w as u64 / w as u64) as u32, (((x + 1) as u64 * p.w as u64).div_ceil(w as u64) as u32).min(p.w));
            let mut sum = [0u64; 3];
            for yy in y0..y1.max(y0 + 1) { for xx in x0..x1.max(x0 + 1) {
                let i = ((yy * p.w + xx) * 3) as usize;
                for c in 0..3 { sum[c] += p.rgb[i + c] as u64; }
            } }
            let n = ((y1.max(y0 + 1) - y0) * (x1.max(x0 + 1) - x0)) as u64;
            let o = ((y * w + x) * 3) as usize;
            for c in 0..3 { rgb[o + c] = ((sum[c] + n / 2) / n) as u8; }
        }
    }
    Picture { w, h, rgb }
}

/* ---------------------------------------------------------------- our own baseline JPEG encoder */

const ZIGZAG: [usize; 64] = [0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63];
const Q_LUMA: [u16; 64] = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99];
const Q_CHROMA: [u16; 64] = [17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99, 47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99];
const DC_LUMA_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_CHROMA_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const AC_LUMA_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
const AC_LUMA_VALS: [u8; 162] = [0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1,
    0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a,
    0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66,
    0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8,
    0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
    0xf7, 0xf8, 0xf9, 0xfa];
const AC_CHROMA_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77];
const AC_CHROMA_VALS: [u8; 162] = [0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42,
    0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65,
    0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6,
    0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6,
    0xf7, 0xf8, 0xf9, 0xfa];

/// A Huffman table as (code, length) per symbol, made from the counts per length (T.81 Annex C).
fn codes(bits: &[u8; 16], vals: &[u8]) -> [(u16, u8); 256] {
    let mut t = [(0u16, 0u8); 256];
    let (mut code, mut k) = (0u16, 0usize);
    for len in 1..=16u8 {
        for _ in 0..bits[len as usize - 1] { t[vals[k] as usize] = (code, len); code += 1; k += 1; }
        code <<= 1;
    }
    t
}

/// The quantisation table at a quality (1–100, the IJG scale), in natural order.
fn scaled(q: &[u16; 64], quality: u8) -> [u16; 64] {
    let quality = quality.clamp(1, 100) as u32;
    let s = if quality < 50 { 5000 / quality } else { 200 - quality * 2 };
    let mut out = [0u16; 64];
    for i in 0..64 { out[i] = ((q[i] as u32 * s + 50) / 100).clamp(1, 255) as u16; }
    out
}

struct Bits { out: Vec<u8>, acc: u32, n: u32 }
impl Bits {
    fn put(&mut self, code: u16, len: u8) {
        self.acc = (self.acc << len) | (code as u32 & ((1 << len) - 1));
        self.n += len as u32;
        while self.n >= 8 {
            let b = (self.acc >> (self.n - 8)) as u8;
            self.out.push(b);
            if b == 0xff { self.out.push(0); } // byte stuffing
            self.n -= 8;
            self.acc &= (1 << self.n) - 1;
        }
    }
    fn flush(&mut self) { if self.n > 0 { let pad = 8 - self.n; self.put((1 << pad) - 1, pad as u8); } }
}

/// A value's size category and its bits, as T.81 F.1.2.1 codes them (negative values: one less, in the low bits).
fn category(v: i32) -> (u8, u16) {
    let a = v.unsigned_abs();
    let n = 32 - a.leading_zeros();
    let bits = if v < 0 { (v - 1) as u32 & ((1 << n) - 1) } else { v as u32 };
    (n as u8, bits as u16)
}

/// The 8×8 forward DCT (separable, T.81 A.3.3), on samples already shifted by −128.
fn fdct(block: &[f32; 64]) -> [f32; 64] {
    static COS: std::sync::OnceLock<[[f32; 8]; 8]> = std::sync::OnceLock::new();
    let c = COS.get_or_init(|| {
        let mut c = [[0f32; 8]; 8];
        for (u, row) in c.iter_mut().enumerate() { for (x, v) in row.iter_mut().enumerate() {
            let a = if u == 0 { (0.125f64).sqrt() } else { 0.5 };
            *v = (a * (((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI) / 16.0).cos()) as f32;
        } }
        c
    });
    let mut tmp = [0f32; 64];
    for y in 0..8 { for u in 0..8 { tmp[y * 8 + u] = (0..8).map(|x| c[u][x] * block[y * 8 + x]).sum(); } }
    let mut out = [0f32; 64];
    for u in 0..8 { for v in 0..8 { out[v * 8 + u] = (0..8).map(|y| c[v][y] * tmp[y * 8 + u]).sum(); } }
    out
}

/// A baseline JPEG (JFIF, 4:4:4, Huffman with the standard tables) of the picture at `quality`.
pub fn jpeg(p: &Picture, quality: u8) -> Vec<u8> {
    let (ql, qc) = (scaled(&Q_LUMA, quality), scaled(&Q_CHROMA, quality));
    let (dcl, dcc, acl, acc) = (codes(&DC_LUMA_BITS, &DC_VALS), codes(&DC_CHROMA_BITS, &DC_VALS), codes(&AC_LUMA_BITS, &AC_LUMA_VALS), codes(&AC_CHROMA_BITS, &AC_CHROMA_VALS));
    let mut o: Vec<u8> = vec![0xff, 0xd8];
    o.extend_from_slice(&[0xff, 0xe0, 0, 16, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0]);
    for (id, q) in [(0u8, &ql), (1, &qc)] {
        o.extend_from_slice(&[0xff, 0xdb, 0, 67, id]);
        for &z in &ZIGZAG { o.push(q[z] as u8); }
    }
    let (w, h) = (p.w as u16, p.h as u16);
    o.extend_from_slice(&[0xff, 0xc0, 0, 17, 8, (h >> 8) as u8, h as u8, (w >> 8) as u8, w as u8, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
    for (class_id, bits, vals) in [(0x00u8, &DC_LUMA_BITS, &DC_VALS[..]), (0x10, &AC_LUMA_BITS, &AC_LUMA_VALS[..]), (0x01, &DC_CHROMA_BITS, &DC_VALS[..]), (0x11, &AC_CHROMA_BITS, &AC_CHROMA_VALS[..])] {
        let len = 2 + 1 + 16 + vals.len();
        o.extend_from_slice(&[0xff, 0xc4, (len >> 8) as u8, len as u8, class_id]);
        o.extend_from_slice(bits);
        o.extend_from_slice(vals);
    }
    o.extend_from_slice(&[0xff, 0xda, 0, 12, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);
    let mut bits = Bits { out: o, acc: 0, n: 0 };
    let mut pred = [0i32; 3];
    let (bw, bh) = (p.w.div_ceil(8), p.h.div_ceil(8));
    for by in 0..bh { for bx in 0..bw {
        let mut planes = [[0f32; 64]; 3];
        for y in 0..8 { for x in 0..8 {
            // Edge blocks repeat the last row and column.
            let (sx, sy) = ((bx * 8 + x).min(p.w - 1), (by * 8 + y).min(p.h - 1));
            let i = ((sy * p.w + sx) * 3) as usize;
            let (r, g, b) = (p.rgb[i] as f32, p.rgb[i + 1] as f32, p.rgb[i + 2] as f32);
            let k = (y * 8 + x) as usize;
            planes[0][k] = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
            planes[1][k] = -0.168_736 * r - 0.331_264 * g + 0.5 * b;
            planes[2][k] = 0.5 * r - 0.418_688 * g - 0.081_312 * b;
        } }
        for c in 0..3 {
            let (q, dc, ac) = if c == 0 { (&ql, &dcl, &acl) } else { (&qc, &dcc, &acc) };
            let d = fdct(&planes[c]);
            let mut z = [0i32; 64];
            for (k, &n) in ZIGZAG.iter().enumerate() { z[k] = (d[n] / q[n] as f32).round() as i32; }
            let diff = z[0] - pred[c];
            pred[c] = z[0];
            let (n, v) = category(diff);
            bits.put(dc[n as usize].0, dc[n as usize].1);
            if n > 0 { bits.put(v, n); }
            let mut run = 0;
            for &coef in &z[1..] {
                if coef == 0 { run += 1; continue; }
                while run > 15 { bits.put(ac[0xf0].0, ac[0xf0].1); run -= 16; }
                let (n, v) = category(coef);
                let sym = (run << 4) | n as usize;
                bits.put(ac[sym].0, ac[sym].1);
                bits.put(v, n);
                run = 0;
            }
            if run > 0 { bits.put(ac[0].0, ac[0].1); }
        }
    } }
    bits.flush();
    let mut o = bits.out;
    o.extend_from_slice(&[0xff, 0xd9]);
    o
}

/// Width and height from a JPEG's start of frame (the same reading as the Gate's `imageSize`).
pub fn jpeg_size(b: &[u8]) -> Option<(u32, u32)> {
    if b.len() < 4 || b[0] != 0xff || b[1] != 0xd8 { return None; }
    let mut i = 2;
    while i + 9 < b.len() {
        if b[i] != 0xff { return None; }
        let m = b[i + 1];
        let len = ((b[i + 2] as usize) << 8) | b[i + 3] as usize;
        if (0xc0..=0xcf).contains(&m) && ![0xc4, 0xc8, 0xcc].contains(&m) { return Some((((b[i + 7] as u32) << 8) | b[i + 8] as u32, ((b[i + 5] as u32) << 8) | b[i + 6] as u32)); }
        if m == 0xda || len < 2 { return None; }
        i += 2 + len;
    }
    None
}

/* ---------------------------------------------------------------- a stream's tiles */

/// The tiles of `now` that differ from `before` (all of them without one): (x, y, w, h).
pub fn changed(now: &Picture, before: Option<&Picture>) -> Vec<(u32, u32, u32, u32)> {
    let mut out = vec![];
    let same_size = before.is_some_and(|b| b.w == now.w && b.h == now.h);
    for ty in (0..now.h).step_by(TILE as usize) {
        for tx in (0..now.w).step_by(TILE as usize) {
            let (w, h) = (TILE.min(now.w - tx), TILE.min(now.h - ty));
            let differs = !same_size || (ty..ty + h).any(|y| {
                let i = ((y * now.w + tx) * 3) as usize;
                now.rgb[i..i + (w * 3) as usize] != before.unwrap().rgb[i..i + (w * 3) as usize]
            });
            if differs { out.push((tx, ty, w, h)); }
        }
    }
    out
}

/// One frame's message before sealing: [1][W u16][H u16][count u16], then per tile [x u16][y u16][w u16][h u16][len u32][JPEG].
pub fn pack(p: &Picture, tiles: &[(u32, u32, u32, u32)], quality: u8) -> Vec<u8> {
    let mut out = vec![1u8];
    for v in [p.w as u16, p.h as u16, tiles.len() as u16] { out.extend_from_slice(&v.to_be_bytes()); }
    for &(x, y, w, h) in tiles {
        let j = jpeg(&crop(p, x, y, w, h), quality);
        for v in [x as u16, y as u16, w as u16, h as u16] { out.extend_from_slice(&v.to_be_bytes()); }
        out.extend_from_slice(&(j.len() as u32).to_be_bytes());
        out.extend_from_slice(&j);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An XWD file as Xvfb writes one: big-endian header, LSB-first 32-bit pixels (B, G, R, X in memory).

    /// An XWD file as Xvfb writes one: big-endian header, LSB-first 32-bit pixels (B, G, R, X in memory).
    fn xwd(w: u32, h: u32, px: impl Fn(u32, u32) -> (u8, u8, u8)) -> Vec<u8> {
        let name = b"Xvfb main window\0";
        let header = 100 + name.len() as u32;
        let f = [header, 7, 2, 24, w, h, 0, 0, 32, 0, 32, 32, w * 4, 4, 0xff0000, 0xff00, 0xff, 8, 256, 0, w, h, 0, 0, 0];
        let mut b: Vec<u8> = f.iter().flat_map(|x| x.to_be_bytes()).collect();
        b.extend_from_slice(name);
        for y in 0..h { for x in 0..w { let (r, g, bl) = px(x, y); b.extend_from_slice(&[bl, g, r, 0]); } }
        b
    }


    #[test]
    fn an_xvfb_screen_file_is_read() {
        let p = parse_xwd(&xwd(4, 2, |x, y| (x as u8 * 60, y as u8 * 100, 7))).unwrap();
        assert_eq!((p.w, p.h), (4, 2));
        assert_eq!(&p.rgb[..6], &[0, 0, 7, 60, 0, 7]);
        assert_eq!(&p.rgb[(4 + 3) * 3..(4 + 3) * 3 + 3], &[180, 100, 7]);
    }

    #[test]
    fn a_bad_screen_file_is_an_error_never_a_panic() {
        let good = xwd(8, 8, |_, _| (1, 2, 3));
        assert!(parse_xwd(&good[..50]).is_err());
        assert!(parse_xwd(&good[..good.len() - 1]).is_err(), "cut short");
        let mut huge = good.clone(); huge[16..20].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(parse_xwd(&huge).is_err(), "too wide");
        let mut colours = good.clone(); colours[76..80].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_xwd(&colours).is_err(), "too many colours");
        let mut mask = good.clone(); mask[56..60].copy_from_slice(&0x00f0f0u32.to_be_bytes());
        assert!(parse_xwd(&mask).is_err(), "an odd mask");
        let mut header = good.clone(); header[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_xwd(&header).is_err(), "a header past the file");
        // Every length of every prefix of a real file, and random bytes: an error or a picture, never a panic.
        for n in 0..good.len() { let _ = parse_xwd(&good[..n]); }
        let mut seed = 0x2545_f491u32;
        for _ in 0..2000 {
            let mut b = good.clone();
            for _ in 0..4 { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; let i = seed as usize % b.len(); b[i] = (seed >> 8) as u8; }
            let _ = parse_xwd(&b);
        }
    }

    #[test]
    fn a_picture_is_shrunk_to_fit_and_averaged() {
        let p = Picture { w: 1280, h: 800, rgb: (0..1280 * 800).flat_map(|i| if (i % 1280) % 2 == 0 { [255, 255, 255] } else { [0, 0, 0] }).collect() };
        let f = fit(&p, 640, 400);
        assert_eq!((f.w, f.h), (640, 400));
        assert!(f.rgb.iter().all(|&v| (126..=129).contains(&v)), "black and white columns average to grey");
        let tall = fit(&Picture { w: 100, h: 1000, rgb: vec![9; 100 * 1000 * 3] }, 640, 400);
        assert_eq!((tall.w, tall.h), (40, 400));
        let small = Picture { w: 10, h: 10, rgb: vec![1; 300] };
        assert_eq!(fit(&small, 640, 400), small, "never enlarged");
    }

    #[test]
    fn the_huffman_tables_are_whole() {
        let sum = |b: &[u8; 16]| b.iter().map(|&x| x as usize).sum::<usize>();
        assert_eq!(sum(&AC_LUMA_BITS), AC_LUMA_VALS.len());
        assert_eq!(sum(&AC_CHROMA_BITS), AC_CHROMA_VALS.len());
        assert_eq!(sum(&DC_LUMA_BITS), DC_VALS.len());
        assert_eq!(sum(&DC_CHROMA_BITS), DC_VALS.len());
        let t = codes(&DC_LUMA_BITS, &DC_VALS);
        assert_eq!(t[0], (0b00, 2)); assert_eq!(t[1], (0b010, 3)); assert_eq!(t[11], (0b1_1111_1110, 9));
        assert_eq!(category(0), (0, 0)); assert_eq!(category(5), (3, 5)); assert_eq!(category(-5), (3, 2)); assert_eq!(category(-1), (1, 0));
    }

    #[test]
    fn a_jpeg_is_well_formed_and_says_its_size() {
        let p = Picture { w: 37, h: 21, rgb: (0..37 * 21).flat_map(|i| [(i * 7) as u8, (i * 3) as u8, 200]).collect() };
        let j = jpeg(&p, 80);
        assert_eq!(&j[..2], &[0xff, 0xd8]);
        assert_eq!(&j[j.len() - 2..], &[0xff, 0xd9]);
        assert_eq!(jpeg_size(&j), Some((37, 21)));
        // In the entropy-coded data every 0xFF is stuffed, so the only markers after the scan header are EOI's.
        let sos = j.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
        let data = &j[sos + 14..j.len() - 2];
        assert!(data.windows(2).all(|w| w[0] != 0xff || w[1] == 0), "an unstuffed 0xFF in the scan");
        assert!(jpeg(&p, 20).len() < jpeg(&p, 95).len());
    }


    #[test]
    fn only_changed_tiles_are_sent() {
        let a = Picture { w: 130, h: 70, rgb: vec![10; 130 * 70 * 3] };
        assert_eq!(changed(&a, None).len(), 3 * 2, "the first frame is every tile, edges included");
        assert!(changed(&a, Some(&a)).is_empty(), "a still screen sends nothing");
        let mut b = a.clone();
        let i = ((66 * 130 + 129) * 3) as usize; b.rgb[i] = 200; // the bottom-right corner tile
        assert_eq!(changed(&b, Some(&a)), vec![(128, 64, 2, 6)]);
        let packed = pack(&b, &changed(&b, Some(&a)), 75);
        assert_eq!(&packed[..7], &[1, 0, 130, 0, 70, 0, 1]);
        assert_eq!(&packed[7..15], &[0, 128, 0, 64, 0, 2, 0, 6]);
        let len = u32::from_be_bytes(packed[15..19].try_into().unwrap()) as usize;
        assert_eq!(packed.len(), 19 + len);
        assert_eq!(jpeg_size(&packed[19..]), Some((2, 6)));
    }
}
