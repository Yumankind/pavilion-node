//! A bzip2 decoder, our own (Cisco ships openh264 as `.so.bz2`, docs/STREAMS.md step 7; openh264.rs).
//!
//! The format: "BZh" and a block size, then blocks, each a Burrows–Wheeler transform of up to 900 kB, written as
//! move-to-front indexes with runs of the first one coded in RUNA/RUNB, under up to six Huffman tables chosen per 50
//! symbols; inside, runs of 4–255 equal bytes were shortened first. Every block has a CRC, and so has the whole stream.
//! Here it only ever reads bytes whose SHA-256 already matched a pinned value, but it is careful all the same: every
//! read is bounded, nothing panics on bad input, and the output stops at `max_out`.

struct Bits<'a> { b: &'a [u8], at: usize }
impl Bits<'_> {
    fn bit(&mut self) -> Result<u32, &'static str> {
        let byte = *self.b.get(self.at / 8).ok_or("the file ends early")?;
        let v = (byte >> (7 - self.at % 8)) & 1;
        self.at += 1;
        Ok(v as u32)
    }
    fn bits(&mut self, n: u32) -> Result<u32, &'static str> { let mut v = 0; for _ in 0..n { v = (v << 1) | self.bit()?; } Ok(v) }
}

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, e) in t.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 { c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04c1_1db7 } else { c << 1 }; }
        *e = c;
    }
    t
}

/// One Huffman table, canonical as bzip2 assigns its codes: by length, then by symbol.
struct Table { min: u32, max: u32, first: [i64; 21], count: [i64; 21], start: [usize; 21], perm: Vec<u16> }
impl Table {
    fn new(lens: &[u8]) -> Result<Table, &'static str> {
        let (min, max) = (*lens.iter().min().ok_or("an empty table")? as u32, *lens.iter().max().ok_or("an empty table")? as u32);
        let mut t = Table { min, max, first: [0; 21], count: [0; 21], start: [0; 21], perm: Vec::with_capacity(lens.len()) };
        let mut code = 0i64;
        for l in min..=max {
            t.first[l as usize] = code;
            t.start[l as usize] = t.perm.len();
            for (s, &n) in lens.iter().enumerate() { if n as u32 == l { t.perm.push(s as u16); } }
            t.count[l as usize] = (t.perm.len() - t.start[l as usize]) as i64;
            code = (code + t.count[l as usize]) << 1;
        }
        Ok(t)
    }
    fn symbol(&self, r: &mut Bits) -> Result<u16, &'static str> {
        let mut v = r.bits(self.min)? as i64;
        for l in self.min..=self.max {
            let i = v - self.first[l as usize];
            if i >= 0 && i < self.count[l as usize] { return Ok(self.perm[self.start[l as usize] + i as usize]); }
            v = (v << 1) | r.bit()? as i64;
        }
        Err("a code that isn't in its table")
    }
}

/// Decodes a whole .bz2 file (one stream), at most `max_out` bytes of it.
pub fn decode(b: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    if b.len() < 4 || &b[..3] != b"BZh" || !(b'1'..=b'9').contains(&b[3]) { return Err("not a bzip2 file"); }
    let block_max = (b[3] - b'0') as usize * 100_000;
    let crcs = crc_table();
    let mut r = Bits { b, at: 32 };
    let (mut out, mut combined) = (Vec::new(), 0u32);
    let mut tt = vec![0u32; block_max];
    loop {
        let magic = ((r.bits(24)? as u64) << 24) | r.bits(24)? as u64;
        let want_crc = r.bits(32)?;
        if magic == 0x1772_4538_5090 {
            if want_crc != combined { return Err("the file's checksum doesn't match"); }
            return Ok(out);
        }
        if magic != 0x3141_5926_5359 { return Err("a block that isn't one"); }
        if r.bit()? != 0 { return Err("a randomised block (an obsolete form)"); }
        let orig = r.bits(24)? as usize;

        // The bytes in use, then the tables and which one codes each 50 symbols.
        let used16 = r.bits(16)?;
        let mut seq = Vec::with_capacity(256);
        for i in 0..16 { if used16 & (0x8000 >> i) != 0 { let m = r.bits(16)?; for j in 0..16 { if m & (0x8000 >> j) != 0 { seq.push((i * 16 + j) as u8); } } } }
        if seq.is_empty() { return Err("a block with no bytes"); }
        let alpha = seq.len() + 2;
        let groups = r.bits(3)? as usize;
        if !(2..=6).contains(&groups) { return Err("a block with an odd number of tables"); }
        let nsel = r.bits(15)? as usize;
        if nsel == 0 { return Err("a block with no table choices"); }
        let mut mtf_g: Vec<u8> = (0..groups as u8).collect();
        let mut sel = Vec::with_capacity(nsel);
        for _ in 0..nsel {
            let mut j = 0;
            while r.bit()? == 1 { j += 1; if j >= groups { return Err("a table choice out of range"); } }
            let g = mtf_g.remove(j); mtf_g.insert(0, g); sel.push(g);
        }
        let mut tables = Vec::with_capacity(groups);
        for _ in 0..groups {
            let mut len = r.bits(5)? as i32;
            let mut lens = Vec::with_capacity(alpha);
            for _ in 0..alpha {
                loop {
                    if !(1..=20).contains(&len) { return Err("a code length out of range"); }
                    if r.bit()? == 0 { break; }
                    len += if r.bit()? == 0 { 1 } else { -1 };
                }
                lens.push(len as u8);
            }
            tables.push(Table::new(&lens)?);
        }

        // The symbols: move-to-front indexes, runs of the first in RUNA/RUNB, then the end of the block.
        let mut mtf: Vec<u8> = (0..=255u8).collect();
        let (mut n, mut count) = (0usize, [0usize; 256]);
        let (mut run, mut run_bit) = (0usize, 0u32);
        let mut block = vec![0u8; 0];
        let (mut gi, mut left) = (0usize, 0usize);
        loop {
            if left == 0 { if gi >= sel.len() { return Err("a block that runs past its table choices"); } left = 50; gi += 1; }
            left -= 1;
            let s = tables[sel[gi - 1] as usize].symbol(&mut r)? as usize;
            if s <= 1 {
                if run_bit > 20 { return Err("a run too long"); }
                run += (s + 1) << run_bit; run_bit += 1;
                continue;
            }
            if run > 0 {
                if n + run > block_max { return Err("a block bigger than it says"); }
                let byte = seq[mtf[0] as usize];
                count[byte as usize] += run; block.resize(n + run, byte); n += run;
                (run, run_bit) = (0, 0);
            }
            if s == alpha - 1 { break; }
            let k = s - 1;
            if k >= seq.len() { return Err("an index past the bytes in use"); }
            let m = mtf.remove(k); mtf.insert(0, m);
            if n >= block_max { return Err("a block bigger than it says"); }
            let byte = seq[m as usize];
            count[byte as usize] += 1; block.push(byte); n += 1;
        }
        if orig >= n { return Err("a block's start that isn't in it"); }

        // Undo the transform: each byte's successor, then walk from the original start.
        let mut at = [0usize; 256];
        let mut sum = 0;
        for c in 0..256 { at[c] = sum; sum += count[c]; }
        for (i, &c) in block.iter().enumerate() { tt[at[c as usize]] = i as u32; at[c as usize] += 1; }
        let mut pos = tt[orig] as usize;
        // Then the first run-length step: four equal bytes are followed by how many more there were.
        let (mut crc, mut last, mut same) = (0xffff_ffffu32, -1i32, 0u32);
        let mut put = |byte: u8, out: &mut Vec<u8>| -> Result<(), &'static str> {
            if out.len() >= max_out { return Err("more than expected"); }
            out.push(byte);
            crc = (crc << 8) ^ crcs[((crc >> 24) as u8 ^ byte) as usize];
            Ok(())
        };
        for _ in 0..n {
            let byte = block[pos];
            pos = tt[pos] as usize;
            if same == 4 {
                for _ in 0..byte { put(last as u8, &mut out)?; }
                (same, last) = (0, -1);
                continue;
            }
            if byte as i32 == last { same += 1; } else { (same, last) = (1, byte as i32); }
            put(byte, &mut out)?;
        }
        let crc = !crc;
        if crc != want_crc { return Err("a block's checksum doesn't match"); }
        combined = combined.rotate_left(1) ^ crc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

    /// `printf '…' | bzip2 -9` on macOS (bzip2 1.0.8): text, then 1,000 a's (runs, RUNA/RUNB) and every byte value.
    #[test]
    fn decodes_what_bzip2_wrote() {
        let want = [b"How does a sandbox's screen play smoothly? ".repeat(3), vec![b'a'; 1000], (0..=255u8).collect()].concat();
        let got = decode(&unhex(SMALL), 1 << 20).unwrap();
        assert_eq!(got, want);
        assert!(decode(&unhex(SMALL), 100).is_err(), "more than max_out");
        let mut bad = unhex(SMALL); let n = bad.len(); bad[n / 2] ^= 0x10;
        assert!(decode(&bad, 1 << 20).is_err(), "a flipped bit");
        assert!(decode(&unhex(SMALL)[..40], 1 << 20).is_err(), "cut short");
        assert!(decode(b"BZh9", 1 << 20).is_err());
        assert!(decode(b"PK\x03\x04", 1 << 20).is_err());
        assert_eq!(decode(&unhex(EMPTY), 10).unwrap(), Vec::<u8>::new(), "an empty file");
    }

    /// Cisco's own files (several blocks), when a test run is given one: PAVILION_TEST_BZ2=path/x.so.bz2 and
    /// PAVILION_TEST_BZ2_SHA256=the .so's SHA-256.
    #[test]
    fn decodes_a_cisco_file_when_given_one() {
        let (Ok(path), Ok(sha)) = (std::env::var("PAVILION_TEST_BZ2"), std::env::var("PAVILION_TEST_BZ2_SHA256")) else { return };
        let out = decode(&std::fs::read(path).unwrap(), 8 << 20).unwrap();
        let hex: String = crate::signing::sha256(&out).iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, sha);
    }

    const EMPTY: &str = "425a683917724538509000000000";
    const SMALL: &str = "425a6839314159265359a722946a0000327fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffb0011b466400000000000000004c0000000000000000260000000000000000000000000001301308000000002601a004c00264c00000046013000000000000000000000000000000000004c0d0cfd52a7e54f4d4f29e43d113d4c4c8c8c41a03134189a0680c4d1ea347a464d1a302323d23c48621a01a62069a18002320d0d34c8d1898269a6119189a03026401a34c216c4e08a2f066948de10e1dc29e3ea6a8aa62042acaf86458758595ac42dae6273842504a60fa1d41614060612d005c5e60ee0a6466686a6df93738393a3b3c3d3e3f404142fd21a27ed14901518a51d2125292d31353808004505152535447abd6386b75c91c75fb07273d8ba6cb66ebb4daa217e09d010410efa109414087b0f458d207b3613835b71bb04beee1404afdba4e13160c5407018139f048314c3104210028f210a0e8d403408215d481f42fe50de12121810046d3bddf4040c16ff81c183e170f89c5e371f9109c9858687e572f99cde74473e27a1d1e94e4ecf4fd050d151d252d353d454d555d656d757d858d959da5adb5bdc5cdd5dde5edf5fe060e161e262e363e464e565e666e767e868e969ea6aeb6bec6ced6dee6eef6ff070f171f272f373b7f47474f575f676f777f878f979ffbd3d7dbdfe3e45407ea6fe7e80fd8bb9229c284853914a350";
}
