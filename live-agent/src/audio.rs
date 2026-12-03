//! Sound, written here: G.711 µ-law (the room's codec, docs/LIVE.md §11b #6: PCMU, which LiveKit's server takes by
//! default and every browser speaks, so nothing needs Opus), WAV in and out, a resampler between the room's 8 kHz and
//! the models' 16 and 24 kHz, a voice detector for the local pipeline, and the mixer that makes one track of a room.
//! Inside the program sound is 16-bit PCM, mono, 8 kHz, in 20 ms frames of 160 samples.

pub const RATE: u32 = 8000;
pub const FRAME: usize = 160;

/* ------------------------------------------------------------------ G.711 µ-law (ITU-T G.711) */

const BIAS: i32 = 0x84;
const CLIP: i32 = 32635;

pub fn ulaw_encode(s: i16) -> u8 {
    let mut x = s as i32;
    let sign = if x < 0 { x = -x; 0x80 } else { 0 };
    if x > CLIP { x = CLIP; }
    x += BIAS;
    let mut exp = 7;
    let mut mask = 0x4000;
    while exp > 0 && x & mask == 0 { exp -= 1; mask >>= 1; }
    let mant = (x >> (exp + 3)) & 0x0f;
    !(sign | (exp << 4) as i32 | mant) as u8
}

pub fn ulaw_decode(u: u8) -> i16 {
    let u = !u;
    let sign = u & 0x80;
    let exp = ((u >> 4) & 0x07) as i32;
    let mant = (u & 0x0f) as i32;
    let x = (((mant << 3) + BIAS) << exp) - BIAS;
    (if sign != 0 { -x } else { x }) as i16
}

pub fn encode(pcm: &[i16]) -> Vec<u8> { pcm.iter().map(|&s| ulaw_encode(s)).collect() }
pub fn decode(u: &[u8]) -> Vec<i16> { u.iter().map(|&b| ulaw_decode(b)).collect() }

/* ------------------------------------------------------------------ WAV */

/// A WAV file of 16-bit PCM, mono.
pub fn wav(pcm: &[i16], rate: u32) -> Vec<u8> {
    let data = (pcm.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + data as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data.to_le_bytes());
    for s in pcm { out.extend_from_slice(&s.to_le_bytes()); }
    out
}

/// Reads a WAV file of 16-bit PCM (any rate, channels averaged to mono), as a speech runner answers. Its chunks are
/// walked, so a `LIST` before `data` is fine; anything else (float, 8-bit, compressed) is refused.
pub fn read_wav(b: &[u8]) -> Result<(Vec<i16>, u32), String> {
    if b.len() < 12 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" { return Err("not a WAV file".into()); }
    let (mut pos, mut fmt): (usize, Option<(u16, u16, u32, u16)>) = (12, None);
    while pos + 8 <= b.len() {
        let id = &b[pos..pos + 4];
        let n = u32::from_le_bytes(b[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let body = &b[pos + 8..(pos + 8).saturating_add(n).min(b.len())];
        if id == b"fmt " && body.len() >= 16 {
            fmt = Some((u16::from_le_bytes([body[0], body[1]]), u16::from_le_bytes([body[2], body[3]]), u32::from_le_bytes(body[4..8].try_into().unwrap()), u16::from_le_bytes([body[14], body[15]])));
        } else if id == b"data" {
            let (format, ch, rate, bits) = fmt.ok_or("no fmt before data")?;
            if !(format == 1 || format == 0xfffe) || bits != 16 || ch == 0 || ch > 8 || !(4000..=96000).contains(&rate) { return Err("only 16-bit PCM WAV is read".into()); }
            let ch = ch as usize;
            let samples: Vec<i16> = body.chunks_exact(2 * ch).map(|f| {
                let sum: i32 = f.chunks_exact(2).map(|s| i16::from_le_bytes([s[0], s[1]]) as i32).sum();
                (sum / ch as i32) as i16
            }).collect();
            return Ok((samples, rate));
        }
        pos = pos.saturating_add(8 + n + (n & 1));
    }
    Err("no data in the WAV file".into())
}

/* ------------------------------------------------------------------ resampling */

/// From one rate to another by linear interpolation, with a short moving average first when going down (a crude
/// low-pass, enough for speech going to a model or a phone-quality room).
pub fn resample(pcm: &[i16], from: u32, to: u32) -> Vec<i16> {
    if from == to || pcm.is_empty() { return pcm.to_vec(); }
    let src: Vec<f32> = if to < from {
        let k = ((from as f32 / to as f32).round() as usize).max(1);
        (0..pcm.len()).map(|i| { let lo = i.saturating_sub(k / 2); let hi = (i + k - k / 2).min(pcm.len()); pcm[lo..hi].iter().map(|&s| s as f32).sum::<f32>() / (hi - lo) as f32 }).collect()
    } else { pcm.iter().map(|&s| s as f32).collect() };
    let n = ((pcm.len() as u64 * to as u64) / from as u64) as usize;
    let step = from as f64 / to as f64;
    (0..n).map(|i| {
        let x = i as f64 * step;
        let j = x.floor() as usize;
        let f = (x - j as f64) as f32;
        let a = src[j.min(src.len() - 1)];
        let b = src[(j + 1).min(src.len() - 1)];
        (a + (b - a) * f).round().clamp(-32768.0, 32767.0) as i16
    }).collect()
}

/// Little-endian 16-bit PCM bytes, as the models send and take them.
pub fn pcm_from_le(b: &[u8]) -> Vec<i16> { b.chunks_exact(2).map(|s| i16::from_le_bytes([s[0], s[1]])).collect() }
pub fn pcm_to_le(p: &[i16]) -> Vec<u8> { p.iter().flat_map(|s| s.to_le_bytes()).collect() }

/* ------------------------------------------------------------------ the voice detector (local pipeline, LIVE.md §6) */

/// Energy over an adaptive noise floor, frame by frame: speech starts after `START` loud frames in a row and ends
/// after `END` quiet ones. A clip is at most `MAX_FRAMES` (then it is cut and sent as it is).
pub struct Vad { floor: f32, loud: usize, quiet: usize, pub speaking: bool, clip: Vec<i16> }
#[derive(Debug, PartialEq)]
pub enum VadEvent { Started, Ended(Vec<i16>) }
const START: usize = 3; // 60 ms
const END: usize = 30; // 600 ms
const MIN_SPEECH: usize = 15; // 300 ms: shorter is a cough
pub const MAX_FRAMES: usize = 50 * 20; // 20 s

pub fn rms(f: &[i16]) -> f32 { if f.is_empty() { 0.0 } else { (f.iter().map(|&s| (s as f32) * (s as f32)).sum::<f32>() / f.len() as f32).sqrt() } }

impl Default for Vad { fn default() -> Self { Vad { floor: 200.0, loud: 0, quiet: 0, speaking: false, clip: Vec::new() } } }

impl Vad {
    pub fn push(&mut self, frame: &[i16]) -> Option<VadEvent> {
        let e = rms(frame);
        let loud = e > (self.floor * 3.0).max(400.0);
        if !loud { self.floor = (self.floor * 0.95 + e * 0.05).clamp(50.0, 4000.0); }
        if self.speaking {
            self.clip.extend_from_slice(frame);
            self.quiet = if loud { 0 } else { self.quiet + 1 };
            if self.quiet >= END || self.clip.len() >= MAX_FRAMES * FRAME {
                self.speaking = false; self.loud = 0;
                let clip = std::mem::take(&mut self.clip);
                let spoken = (clip.len() / FRAME).saturating_sub(self.quiet);
                return (spoken >= MIN_SPEECH).then_some(VadEvent::Ended(clip));
            }
            None
        } else {
            self.loud = if loud { self.loud + 1 } else { 0 };
            if loud { self.clip.extend_from_slice(frame); } else { self.clip.clear(); }
            if self.loud >= START { self.speaking = true; self.quiet = 0; return Some(VadEvent::Started); }
            None
        }
    }
}

/// Adds frames together, held to 16 bits.
pub fn mix_into(acc: &mut [i32], f: &[i16]) { for (a, &s) in acc.iter_mut().zip(f) { *a += s as i32; } }
pub fn clamp(acc: &[i32]) -> Vec<i16> { acc.iter().map(|&a| a.clamp(-32768, 32767) as i16).collect() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulaw_matches_g711_reference_values_and_round_trips_closely() {
        // Reference points of G.711 µ-law: silence is 0xFF, the loudest positive 0x80, the loudest negative 0x00.
        assert_eq!(ulaw_encode(0), 0xff);
        assert_eq!(ulaw_encode(32767), 0x80);
        assert_eq!(ulaw_encode(-32768), 0x00);
        assert_eq!(ulaw_decode(0xff), 0);
        assert_eq!(ulaw_decode(0x80), 32124);
        assert_eq!(ulaw_decode(0x00), -32124);
        // Every code decodes and encodes back to itself (0x7f, negative zero, is the one exception: it reads as 0).
        for u in 0u8..=255 { if u != 0x7f { assert_eq!(ulaw_encode(ulaw_decode(u)), u, "{u:#x}"); } }
        // A sample comes back within the step of its segment (about 3 % of its size).
        for s in [-30000i16, -1000, -100, 5, 100, 1000, 12345, 30000] { let d = ulaw_decode(ulaw_encode(s)); assert!((d as i32 - s as i32).abs() <= (s as i32).abs() / 16 + 8, "{s} {d}"); }
    }

    #[test]
    fn wav_is_written_and_read_back_at_any_rate_and_channel_count() {
        let pcm: Vec<i16> = (0..400).map(|i| (i * 37 % 2000 - 1000) as i16).collect();
        let w = wav(&pcm, 8000);
        assert_eq!(&w[0..4], b"RIFF"); assert_eq!(w.len(), 44 + 800);
        assert_eq!(read_wav(&w).unwrap(), (pcm.clone(), 8000));
        // A stereo file at 24 kHz with a LIST chunk first: channels averaged.
        let mut st = Vec::new();
        st.extend_from_slice(b"RIFF\0\0\0\0WAVEfmt "); st.extend_from_slice(&16u32.to_le_bytes());
        st.extend_from_slice(&1u16.to_le_bytes()); st.extend_from_slice(&2u16.to_le_bytes()); st.extend_from_slice(&24000u32.to_le_bytes());
        st.extend_from_slice(&96000u32.to_le_bytes()); st.extend_from_slice(&4u16.to_le_bytes()); st.extend_from_slice(&16u16.to_le_bytes());
        st.extend_from_slice(b"LIST\x03\0\0\0abc\0"); st.extend_from_slice(b"data\x08\0\0\0");
        for s in [100i16, 300, -50, -150] { st.extend_from_slice(&s.to_le_bytes()); }
        assert_eq!(read_wav(&st).unwrap(), (vec![200, -100], 24000));
        assert!(read_wav(b"RIFF\0\0\0\0WAVEdata\0\0\0\0").is_err());
        assert!(read_wav(b"nope").is_err());
    }

    #[test]
    fn resampling_keeps_length_and_tone() {
        let tone: Vec<i16> = (0..8000).map(|i| ((i as f32 * 2.0 * std::f32::consts::PI * 300.0 / 8000.0).sin() * 10000.0) as i16).collect();
        let up = resample(&tone, 8000, 24000);
        assert_eq!(up.len(), 24000);
        let down = resample(&up, 24000, 8000);
        assert_eq!(down.len(), 8000);
        // The 300 Hz tone survives the round trip with most of its energy.
        let (a, b) = (rms(&tone[100..7900]), rms(&down[100..7900]));
        assert!(b > a * 0.85 && b < a * 1.1, "{a} {b}");
        assert_eq!(resample(&[1, 2, 3], 16000, 16000), vec![1, 2, 3]);
        assert_eq!(resample(&tone[..160], 8000, 16000).len(), 320);
    }

    #[test]
    fn the_voice_detector_cuts_speech_between_silences() {
        let quiet = vec![30i16; FRAME];
        let loud: Vec<i16> = (0..FRAME).map(|i| if i % 2 == 0 { 3000 } else { -3000 }).collect();
        let mut v = Vad::default();
        for _ in 0..20 { assert_eq!(v.push(&quiet), None); }
        let mut started = 0;
        for _ in 0..25 { if v.push(&loud) == Some(VadEvent::Started) { started += 1; } }
        assert_eq!(started, 1);
        let mut clip = None;
        for _ in 0..40 { if let Some(VadEvent::Ended(c)) = v.push(&quiet) { clip = Some(c); } }
        let clip = clip.expect("speech ended");
        assert!(clip.len() >= 25 * FRAME && clip.len() <= 60 * FRAME, "{}", clip.len());
        // A click (two loud frames) is not speech.
        let mut v = Vad::default();
        for _ in 0..10 { v.push(&quiet); }
        assert_eq!(v.push(&loud), None); assert_eq!(v.push(&loud), None); assert_eq!(v.push(&quiet), None);
        assert!(!v.speaking);
    }

    #[test]
    fn mixing_adds_and_clamps() {
        let mut acc = vec![0i32; 3];
        mix_into(&mut acc, &[30000, -30000, 5]); mix_into(&mut acc, &[30000, -30000, 5]);
        assert_eq!(clamp(&acc), vec![32767, -32768, 10]);
    }
}
