//! `pavilion-screen`: the capture side of a live stream, run **inside** a sandbox or a cloud computer (docs/STREAMS.md
//! step 2). It compares the screen where the pixels are, so only what changed leaves the sandbox: the node used to copy
//! the whole 4 MB screen out about 8 times a second to compare it on the host (step 1, still its fallback).
//!
//!   pavilion-screen [--file /tmp/.pavilion-screen/Xvfb_screen0] [--fps 8] [--quality 75] [--display 99] [--watch 99]
//!                   [--h264 /tmp/.pavilion-screen/libopenh264.so [--h264-helper PATH] [--video-fps 20]]
//!   pavilion-screen --still 480 [--file …] [--quality 70]
//!
//! Every 1/fps seconds it reads Xvfb's screen file (`-fbdir`, screen.rs), finds the 64×64 tiles that differ from the
//! last frame, and writes them to stdout as one message: a 4-byte big-endian length, then `pavilion_screen_core::pack`'s
//! bytes. A still screen writes nothing. A line `k` on stdin asks for every tile again (a viewer that lost its picture).
//!
//! `--watch N` reads the screen only when display `:N` says its pixels changed (the DAMAGE extension, on a second,
//! watch-only connection that puts nothing in), at most 1/fps a second, and every 5 s in case an event was lost. A
//! still screen then costs nothing. Without it, or when the display has no DAMAGE, it reads 1/fps times a second.
//!
//! `--display N` lets it take input too (docs/STREAMS.md step 6, Take control): every other line on stdin is a mouse or
//! key event for display `:N`, put in with XTEST (x11.rs, our own code against the X11 protocol). The node and the
//! cloud computer check each event before it comes here; without `--display` input lines are ignored. The display is
//! only connected to on the first event, so watching alone never opens it, and when stdin closes everything held
//! (keys, buttons) is let go.
//! With `--display`, a line `c` copies out: what's on the computer's clipboard (else its last selection) comes back as a
//! message of kind 2, `[2]` then the text in UTF-8 (at most 64 kB), or `[2][0]` then why it couldn't. At most one a
//! second. It comes only after the node or the cloud computer checked the request, as for every input line.
//! It ends when stdout closes (the node stopped the stream), or when the screen can't be read.
//!
//! `--h264 LIB [--h264-helper PATH]` (docs/STREAMS.md step 7): the screen may go as H.264 video, encoded by Cisco's
//! openh264 at LIB through `pavilion-h264` (h264.rs; PATH defaults to the one beside this program). Only the node
//! passes it, and only once the machine's owner had it download Cisco's library. A line `h264` on stdin turns video on
//! (the node says it only while every viewer decodes H.264) and `tiles` turns it off. Video is sent only when the screen
//! changed, as a kind-3 message (h264.rs), with a key frame first, on `k`, and at least every 4 s of frames; a still
//! screen sends nothing, and a short while after it stops changing one more frame sharpens the picture. When the
//! encoder can't start (a sandbox without glibc, say) or fails, or a frame is too big, it says why on stderr and goes
//! back to tiles for good, beginning with the whole screen. `tiles` goes back the same way, until the next `h264`.
//!
//! `--still W` writes one picture and exits: the screen shrunk to at most W pixels wide (and W×5/8 high), as a JPEG, raw
//! on stdout. It's an app's thumbnail (docs/STREAMS.md §4a). With `--crop X,Y,W,H` it's that rectangle of the screen
//! instead, at most W pixels either way: the spot a person commented on, for the agent to look at.
//!
//! It is plain and has no privileges: it reads one file and writes to its own output. The node treats what it writes as
//! untrusted (the agent in the sandbox could replace this program), checks each message's size and kind, and seals it.
mod h264;
mod x11;
use pavilion_screen_core::{changed, fit, jpeg, pack, parse_xwd, Picture};
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_FILE: u64 = 4096 * 4096 * 4 + 64 * 1024;

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}

fn main() {
    if std::env::args().any(|a| a == "--version") { println!("pavilion-screen {}", env!("CARGO_PKG_VERSION")); return; }
    let file = arg("--file").unwrap_or_else(|| "/tmp/.pavilion-screen/Xvfb_screen0".into());
    let fps: u64 = arg("--fps").and_then(|s| s.parse().ok()).unwrap_or(8).clamp(1, 30);
    let quality: u8 = arg("--quality").and_then(|s| s.parse().ok()).unwrap_or(75).clamp(10, 95);
    let every = Duration::from_millis(1000 / fps);
    if let Some(w) = arg("--still").and_then(|s| s.parse::<u32>().ok()) {
        // A --crop that isn't one fails: it never falls back to the whole screen.
        let crop = match arg("--crop") { None => None, Some(c) => match crop_of(&c) { Some(r) => Some(r), None => { eprintln!("pavilion-screen: --crop wants X,Y,W,H"); std::process::exit(2) } } };
        still(&file, w.clamp(32, 1280), quality, crop);
        return;
    }

    let display: Option<u32> = arg("--display").and_then(|s| s.trim_start_matches(':').parse().ok()).filter(|n| (0..=4096).contains(n));
    let again = Arc::new(AtomicBool::new(false));
    let want_video = Arc::new(AtomicBool::new(false));
    { let (again, want_video) = (again.clone(), want_video.clone()); std::thread::spawn(move || input(display, &again, &want_video)); }
    // H.264 (step 7): the library the node put here, and the program that loads it.
    let video_lib = arg("--h264");
    let helper = arg("--h264-helper").unwrap_or_else(|| std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("pavilion-h264").to_string_lossy().into_owned())).unwrap_or_default());
    let video_every = Duration::from_millis(1000 / arg("--video-fps").and_then(|s| s.parse().ok()).unwrap_or(20u64).clamp(1, 30));
    let (mut video, mut no_video, mut enc) = (false, video_lib.is_none(), None::<h264::Encoder>);
    let (mut last_key, mut sharpen) = (None::<Instant>, None::<Instant>);

    // --watch N: read the screen only when display :N says it changed (DAMAGE, x11.rs), not 1/fps times a second.
    // Without it, or when the display has no DAMAGE, the timer reads it as before.
    let mut watch = arg("--watch").and_then(|s| s.trim_start_matches(':').parse::<u32>().ok()).filter(|n| (0..=4096).contains(n))
        .and_then(|n| match x11::Watch::open(n) { Ok(w) => Some(w), Err(e) => { eprintln!("pavilion-screen: reading on a timer ({e})"); None } });

    let mut before: Option<Picture> = None;
    loop {
        let t = Instant::now();
        match std::fs::metadata(&file) {
            Ok(m) if m.len() <= MAX_FILE => {}
            Ok(_) => { eprintln!("pavilion-screen: {file} is too big"); std::process::exit(2) }
            Err(e) => { eprintln!("pavilion-screen: {file}: {e}"); std::process::exit(1) }
        }
        let bytes = match std::fs::read(&file) { Ok(b) => b, Err(e) => { eprintln!("pavilion-screen: {file}: {e}"); std::process::exit(1) } };
        let p = match parse_xwd(&bytes) { Ok(p) => p, Err(e) => { eprintln!("pavilion-screen: {e}"); std::process::exit(1) } };
        let whole = again.swap(false, Ordering::Relaxed);
        // Video on or off: on starts with a key frame, off with the whole screen as tiles.
        let wanted = want_video.load(Ordering::Relaxed) && !no_video;
        let switched = wanted != video;
        if switched { video = wanted; if !video { before = None; } }
        if video && enc.is_none() {
            match h264::Encoder::start(&helper, video_lib.as_deref().unwrap_or_default()) {
                Ok(e) => { eprintln!("pavilion-screen: H.264 with openh264 {}.{}.{}", e.version.0, e.version.1, e.version.2); enc = Some(e); }
                Err(e) => { eprintln!("pavilion-screen: tiles, not H.264 ({e})"); (no_video, video, before) = (true, false, None); }
            }
        }
        if video {
            let moved = before.as_ref().is_none_or(|b| (b.w, b.h) != (p.w, p.h) || b.rgb != p.rgb);
            let sharpen_now = sharpen.is_some_and(|s| Instant::now() >= s);
            if moved || whole || switched || sharpen_now {
                let key = whole || switched || last_key.is_none_or(|k| k.elapsed() >= KEY_EVERY);
                match enc.as_mut().map_or(Err("no encoder".into()), |e| e.encode(&p, key)) {
                    Ok(Some(msg)) => {
                        if !emit(&msg) { return; }
                        if msg[5] & 1 == 1 { last_key = Some(Instant::now()); }
                    }
                    Ok(None) => {}
                    // Back to tiles for good, from the whole screen, this very frame.
                    Err(e) => { eprintln!("pavilion-screen: tiles from now on, not H.264 ({e})"); (enc, no_video, video, before) = (None, true, false, None); }
                }
                sharpen = if moved { Some(Instant::now() + SHARPEN) } else { None };
            }
        }
        if !video {
            if whole { before = None; }
            let tiles = changed(&p, before.as_ref());
            if !tiles.is_empty() {
                let msg = pack(&p, &tiles, quality);
                if !emit(&msg) { return; } // the node went away
            }
        }
        before = Some(p);
        // Never more often than 1/fps; then, when watching, wait for a change, a request for the whole screen, or
        // SAFETY at most (a missed event costs one stale picture for a few seconds, never a frozen stream).
        if let Some(rest) = (if video { video_every } else { every }).checked_sub(t.elapsed()) { std::thread::sleep(rest); }
        if let Some(w) = watch.as_mut() {
            let since = Instant::now();
            let changed = loop {
                if again.load(Ordering::Relaxed) || since.elapsed() >= SAFETY { break Ok(false); }
                if want_video.load(Ordering::Relaxed) != video && !no_video { break Ok(false); }
                if video && sharpen.is_some_and(|s| Instant::now() >= s) { break Ok(false); }
                match w.wait(Duration::from_millis(200)) { Ok(true) => break Ok(true), Ok(false) => continue, Err(e) => break Err(e) }
            };
            match changed.and_then(|c| if c { w.rearm() } else { Ok(()) }) {
                Ok(()) => {}
                Err(e) => { eprintln!("pavilion-screen: reading on a timer ({e})"); watch = None; }
            }
        }
    }
}

/// When watching for changes, the screen is still read this often, in case an event was lost.
const SAFETY: Duration = Duration::from_secs(5);
/// Video: a key frame at least this often among the frames sent (a viewer who lost one waits at most this long).
const KEY_EVERY: Duration = Duration::from_secs(4);
/// Video: this long after the screen stopped changing, the same picture once more, so it sharpens.
const SHARPEN: Duration = Duration::from_millis(400);

/// One message out: its 4-byte length, then it, under one lock of stdout (the screen and the clipboard share it).
/// False when the node went away.
fn emit(msg: &[u8]) -> bool {
    let mut out = std::io::stdout().lock();
    out.write_all(&(msg.len() as u32).to_be_bytes()).and_then(|_| out.write_all(msg)).and_then(|_| out.flush()).is_ok()
}

/// stdin: `k` asks for a whole frame (a key frame, in video); `h264` and `tiles` turn video on and off; with a display,
/// the rest are input lines (x11.rs). A line that can't be done is said on stderr and skipped. At most 400 lines a
/// second are done, and one line is at most 64 bytes.
fn input(display: Option<u32>, again: &AtomicBool, want_video: &AtomicBool) {
    let mut conn: Option<x11::Conn> = None;
    let (mut window, mut count) = (Instant::now(), 0u32);
    let mut last_copy: Option<Instant> = None;
    let mut stdin = std::io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        match (&mut stdin).take(256).read_line(&mut line) { Ok(0) | Err(_) => break, Ok(_) => {} }
        let l = line.trim();
        if l == "k" { again.store(true, Ordering::Relaxed); continue; }
        if l == "h264" || l == "tiles" { want_video.store(l == "h264", Ordering::Relaxed); continue; }
        let Some(n) = display else { continue };
        // `c`: what's copied in the computer, out to the viewer (a message of kind 2: [2] then UTF-8). Only with a
        // display (Take control), after the same checks as every other event; at most one a second.
        if l == "c" {
            if last_copy.is_some_and(|t: Instant| t.elapsed() < Duration::from_secs(1)) { continue; }
            last_copy = Some(Instant::now());
            match x11::read_clipboard(n) {
                Ok(text) => { let mut m = vec![2u8]; m.extend_from_slice(text.as_bytes()); if !emit(&m) { break; } }
                Err(e) => { eprintln!("pavilion-screen: copy: {e}"); let mut m = vec![2u8]; m.extend_from_slice(format!("\u{0}{e}").as_bytes()); if !emit(&m) { break; } }
            }
            continue;
        }
        if l.is_empty() || l.len() > 64 { continue; }
        if window.elapsed() >= Duration::from_secs(1) { window = Instant::now(); count = 0; }
        count += 1;
        if count > 400 { continue; }
        let act = match x11::parse(l) { Ok(a) => a, Err(e) => { eprintln!("pavilion-screen: input: {e}"); continue } };
        if conn.is_none() {
            if act == x11::Act::ReleaseAll { continue; } // nothing was ever held
            match x11::Conn::open(n) { Ok(c) => conn = Some(c), Err(e) => { eprintln!("pavilion-screen: input: {e}"); continue } }
        }
        if let Err(e) = conn.as_mut().map_or(Ok(()), |c| c.apply(&act)) { eprintln!("pavilion-screen: input: {e}"); conn = None; }
    }
    if let Some(c) = conn.as_mut() { let _ = c.apply(&x11::Act::ReleaseAll); }
}

/// One thumbnail and out: read, shrink, encode, write. Exit 1 when the screen can't be read.
/// `--crop X,Y,W,H`: a rectangle of the screen, in its own pixels (a comment's spot, docs/STREAMS.md §4b).
fn crop_of(s: &str) -> Option<(u32, u32, u32, u32)> {
    let v: Vec<u32> = s.split(',').map(|x| x.trim().parse().ok()).collect::<Option<_>>()?;
    match v[..] { [x, y, w, h] if w > 0 && h > 0 && x < 4096 && y < 4096 && w <= 4096 && h <= 4096 => Some((x, y, w, h)), _ => None }
}

fn still(file: &str, max_w: u32, quality: u8, crop: Option<(u32, u32, u32, u32)>) {
    let bytes = match std::fs::metadata(file) {
        Ok(m) if m.len() <= MAX_FILE => match std::fs::read(file) { Ok(b) => b, Err(e) => { eprintln!("pavilion-screen: {file}: {e}"); std::process::exit(1) } },
        Ok(_) => { eprintln!("pavilion-screen: {file} is too big"); std::process::exit(2) }
        Err(e) => { eprintln!("pavilion-screen: {file}: {e}"); std::process::exit(1) }
    };
    let p = match parse_xwd(&bytes) { Ok(p) => p, Err(e) => { eprintln!("pavilion-screen: {e}"); std::process::exit(1) } };
    // A comment's spot: that rectangle of the screen (clipped to it), as large as `max_w` both ways; else the screen.
    let small = match crop {
        Some((x, y, w, h)) if x < p.w && y < p.h => fit(&pavilion_screen_core::crop(&p, x, y, w, h), max_w, max_w),
        Some(_) => { eprintln!("pavilion-screen: the spot is off the screen"); std::process::exit(1) }
        None => fit(&p, max_w, max_w * 5 / 8),
    };
    let _ = std::io::stdout().lock().write_all(&jpeg(&small, quality));
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_crop_is_four_numbers_on_a_screen() {
        assert_eq!(super::crop_of("900,60,300,300"), Some((900, 60, 300, 300)));
        assert_eq!(super::crop_of(" 1, 2 ,3,4"), Some((1, 2, 3, 4)));
        for bad in ["", "1,2,3", "1,2,3,4,5", "5000,1,1,1", "1,1,0,5", "a,b,c,d", "-1,0,5,5"] { assert_eq!(super::crop_of(bad), None, "{bad}"); }
    }
}
