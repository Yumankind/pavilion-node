//! Take control (docs/STREAMS.md step 6): mouse and keys put into a display with XTEST, written by us against the X11
//! protocol, no library. Only what injecting needs: the connection setup, QueryExtension("XTEST"), the keyboard map
//! (GetKeyboardMapping, and ChangeKeyboardMapping on a free key for a character the map lacks, as xdotool does), and
//! XTestFakeInput. Every request is fixed-size or bounded; nothing the server sends is trusted beyond its lengths.
//!
//! The lines it takes (from the node or the cloud computer, which checked them first; the viewer's input is untrusted):
//!   m X Y      move the pointer to X, Y (kept on the screen)
//!   d B / u B  press / release mouse button B (1 left, 2 middle, 3 right)
//!   w N / h N  scroll N steps down (N > 0) or up, or right / left, |N| ≤ 10
//!   t SYM      type one key by its X keysym (pressed and released, with Shift added or taken away as the map needs)
//!   kd SYM / ku SYM   hold / let go of a modifier (Shift, Control, Alt, Super, Meta) only
//!   r          let go of everything held (the hand went back, or the stream ended)
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION: u8 = 6;
const SHIFT_L: u32 = 0xffe1;
/// The modifiers a viewer may hold down: Shift, Control, Meta, Alt, Super (left and right of each).
pub const MODIFIERS: [u32; 10] = [0xffe1, 0xffe2, 0xffe3, 0xffe4, 0xffe7, 0xffe8, 0xffe9, 0xffea, 0xffeb, 0xffec];
const MAX_REPLY: usize = 1 << 20;

/// What the connection setup tells us.
#[derive(Debug, Clone, PartialEq)]
pub struct Setup { pub root: u32, pub width: u16, pub height: u16, pub min_kc: u8, pub max_kc: u8, /** The first id this client may give a resource (Damage, below). */ pub id_base: u32 }

/// The client's half of the setup: little-endian, X11.0, no authorization (Xvfb on its own Unix socket).
pub fn setup_request() -> [u8; 12] { [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0] }

/// Reads the server's answer to the setup: its first 8 bytes, then the rest (`len` × 4 bytes, from bytes 6..8).
pub fn parse_setup(head: &[u8], rest: &[u8]) -> Result<Setup, String> {
    if head.len() < 8 { return Err("a short setup answer".into()); }
    match head[0] {
        1 => {}
        0 => { let n = head[1] as usize; return Err(format!("the display refused: {}", String::from_utf8_lossy(&rest[..n.min(rest.len())]))); }
        _ => return Err("the display wants an authorization this program doesn't have".into()),
    }
    let u16_at = |i: usize| -> Result<u16, String> { rest.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| "a short setup answer".to_string()) };
    let u32_at = |i: usize| -> Result<u32, String> { rest.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or_else(|| "a short setup answer".to_string()) };
    let vendor = u16_at(16)? as usize;
    let screens = *rest.get(20).ok_or("a short setup answer")?;
    let formats = *rest.get(21).ok_or("a short setup answer")? as usize;
    let (min_kc, max_kc) = (*rest.get(26).ok_or("a short setup answer")?, *rest.get(27).ok_or("a short setup answer")?);
    if screens == 0 { return Err("the display has no screen".into()); }
    if min_kc < 8 || max_kc < min_kc { return Err("the display's keycodes make no sense".into()); }
    let s = 32 + (vendor + 3) / 4 * 4 + formats * 8;
    Ok(Setup { root: u32_at(s)?, width: u16_at(s + 20)?, height: u16_at(s + 22)?, min_kc, max_kc, id_base: u32_at(4)? })
}

fn padded(n: usize) -> usize { (n + 3) / 4 * 4 }

/// QueryExtension (98).
pub fn query_extension(name: &str) -> Vec<u8> {
    let n = name.len();
    let len = (8 + padded(n)) / 4;
    let mut r = vec![98, 0];
    r.extend_from_slice(&(len as u16).to_le_bytes());
    r.extend_from_slice(&(n as u16).to_le_bytes());
    r.extend_from_slice(&[0, 0]);
    r.extend_from_slice(name.as_bytes());
    r.resize(len * 4, 0);
    r
}

/// GetKeyboardMapping (101) for `count` keycodes from `first`.
pub fn get_keyboard_mapping(first: u8, count: u8) -> [u8; 8] { [101, 0, 2, 0, first, count, 0, 0] }

/// ChangeKeyboardMapping (100) of one keycode.
pub fn change_keyboard_mapping(kc: u8, syms: &[u32]) -> Vec<u8> {
    let m = syms.len();
    let mut r = vec![100, 1];
    r.extend_from_slice(&((2 + m) as u16).to_le_bytes());
    r.extend_from_slice(&[kc, m as u8, 0, 0]);
    for s in syms { r.extend_from_slice(&s.to_le_bytes()); }
    r
}

/// XTestFakeInput (the extension's request 2): one core event, 36 bytes.
pub fn fake_input(major: u8, kind: u8, detail: u8, root: u32, x: i16, y: i16) -> [u8; 36] {
    let mut r = [0u8; 36];
    r[0] = major; r[1] = 2; r[2] = 9;
    r[4] = kind; r[5] = detail;
    r[12..16].copy_from_slice(&root.to_le_bytes());
    r[24..26].copy_from_slice(&x.to_le_bytes());
    r[26..28].copy_from_slice(&y.to_le_bytes());
    r
}

/// The keyboard map: `per` keysyms for each keycode from `min`.
#[derive(Debug, Clone)]
pub struct Keymap { pub min: u8, pub per: usize, pub syms: Vec<u32> }
impl Keymap {
    pub fn sym(&self, kc: u8, col: usize) -> u32 {
        if kc < self.min || col >= self.per { return 0; }
        self.syms.get((kc - self.min) as usize * self.per + col).copied().unwrap_or(0)
    }
    fn count(&self) -> usize { if self.per == 0 { 0 } else { self.syms.len() / self.per } }
    /// The key that types `sym`, and whether Shift is needed (column 1). The plain column wins, then the lowest key.
    pub fn find(&self, sym: u32) -> Option<(u8, usize)> {
        if sym == 0 { return None; }
        for col in 0..self.per.min(2) {
            for i in 0..self.count() { let kc = self.min + i as u8; if self.sym(kc, col) == sym { return Some((kc, col)); } }
        }
        None
    }
    /// Keys with nothing on them: where a character the map lacks is put for a moment.
    pub fn spares(&self) -> Vec<u8> {
        (0..self.count()).map(|i| self.min + i as u8).filter(|&kc| (0..self.per).all(|c| self.sym(kc, c) == 0)).collect()
    }
}

/// Printable Latin-1, the function and cursor keys, Unicode characters. Never the 0xfe00 block (server actions such as
/// Terminate_Server and the pointer keys, which a free key would get from the server's compatibility map) nor vendor keysyms.
pub fn typable(s: i64) -> bool { (0x20..=0x7e).contains(&s) || (0xa0..=0xff).contains(&s) || (0xff08..=0xffff).contains(&s) || (0x0100_0100..=0x0110_ffff).contains(&s) }

/// One line, checked: what `Conn::apply` does with it.
#[derive(Debug, Clone, PartialEq)]
pub enum Act { Move(i32, i32), Button(u8, bool), Wheel(u8, u8), Tap(u32), Mod(u32, bool), ReleaseAll }

/// Reads one line (see the top of this file). Coordinates are clamped later, to the screen.
pub fn parse(line: &str) -> Result<Act, String> {
    let mut w = line.split_ascii_whitespace();
    let op = w.next().ok_or("an empty line")?;
    let mut num = || -> Result<i64, String> { w.next().ok_or("a number is missing")?.parse::<i64>().map_err(|_| "not a number".to_string()) };
    let act = match op {
        "m" => { let (x, y) = (num()?, num()?); if !(0..=65535).contains(&x) || !(0..=65535).contains(&y) { return Err("off the screen".into()); } Act::Move(x as i32, y as i32) }
        "d" | "u" => { let b = num()?; if !(1..=3).contains(&b) { return Err("buttons are 1 to 3".into()); } Act::Button(b as u8, op == "d") }
        "w" | "h" => {
            let n = num()?; if n == 0 || n.abs() > 10 { return Err("a scroll is 1 to 10 steps".into()); }
            let b = match (op, n > 0) { ("w", true) => 5, ("w", false) => 4, (_, true) => 7, _ => 6 };
            Act::Wheel(b, n.unsigned_abs() as u8)
        }
        "t" => { let s = num()?; if !typable(s) { return Err("not a keysym a viewer types".into()); } Act::Tap(s as u32) }
        "kd" | "ku" => { let s = num()?; if !MODIFIERS.contains(&(s as u32)) || s < 0 { return Err("only modifiers are held".into()); } Act::Mod(s as u32, op == "kd") }
        "r" => Act::ReleaseAll,
        _ => return Err("an unknown kind of input".into()),
    };
    Ok(act)
}

/// A connection to one display, ready to inject.
pub struct Conn {
    s: UnixStream,
    seq: u16,
    pub setup: Setup,
    xtest: u8,
    pub map: Keymap,
    spares: Vec<u8>,
    next_spare: usize,
    remapped: HashMap<u32, u8>,
    held: Vec<(u32, u8)>,
    buttons: [bool; 4],
}

impl Conn {
    /// Opens display `:n` on its Unix socket.
    pub fn open(n: u32) -> Result<Conn, String> {
        let s = UnixStream::connect(format!("/tmp/.X11-unix/X{n}")).map_err(|e| format!("display :{n}: {e}"))?;
        Conn::handshake(s)
    }
    /// The setup, XTEST and the keyboard map, read in order; then whatever else the server sends is read and dropped.
    pub fn handshake(mut s: UnixStream) -> Result<Conn, String> {
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(&setup_request()).map_err(|e| e.to_string())?;
        let mut head = [0u8; 8];
        s.read_exact(&mut head).map_err(|e| format!("the setup: {e}"))?;
        let len = u16::from_le_bytes([head[6], head[7]]) as usize * 4;
        if len > MAX_REPLY { return Err("the setup answer is too big".into()); }
        let mut rest = vec![0u8; len];
        s.read_exact(&mut rest).map_err(|e| format!("the setup: {e}"))?;
        let setup = parse_setup(&head, &rest)?;
        let mut c = Conn { s, seq: 0, setup, xtest: 0, map: Keymap { min: 8, per: 0, syms: vec![] }, spares: vec![], next_spare: 0, remapped: HashMap::new(), held: vec![], buttons: [false; 4] };
        let r = c.ask(&query_extension("XTEST"))?;
        if r[8] == 0 { return Err("the display has no XTEST".into()); }
        c.xtest = r[9];
        let (min, max) = (c.setup.min_kc, c.setup.max_kc);
        let r = c.ask(&get_keyboard_mapping(min, max - min + 1))?;
        let per = r[1] as usize;
        let syms: Vec<u32> = r[32..].chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect();
        if per == 0 || syms.len() < (max - min + 1) as usize * per { return Err("the keyboard map is short".into()); }
        c.map = Keymap { min, per, syms };
        c.spares = c.map.spares();
        // From here on the server only sends events (a keyboard map changed, …) and errors: read and dropped, so its
        // buffer never fills and blocks our requests.
        if let Ok(mut r) = c.s.try_clone() {
            r.set_read_timeout(None).ok();
            std::thread::spawn(move || { let mut b = [0u8; 4096]; while matches!(r.read(&mut b), Ok(n) if n > 0) {} });
        }
        Ok(c)
    }
    /// Sends a request that has a reply, and reads up to it: events are skipped; an error for it fails.
    fn ask(&mut self, req: &[u8]) -> Result<Vec<u8>, String> {
        self.send(req)?;
        let want = self.seq;
        loop {
            let mut p = vec![0u8; 32];
            self.s.read_exact(&mut p).map_err(|e| format!("the display: {e}"))?;
            let seq = u16::from_le_bytes([p[2], p[3]]);
            match p[0] {
                0 if seq == want => return Err(format!("the display answered with error {}", p[1])),
                1 | 35 => {
                    let extra = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize * 4;
                    if extra > MAX_REPLY { return Err("an answer too big".into()); }
                    p.resize(32 + extra, 0);
                    self.s.read_exact(&mut p[32..]).map_err(|e| format!("the display: {e}"))?;
                    if p[0] == 1 && seq == want { return Ok(p); }
                }
                _ => {}
            }
        }
    }
    fn send(&mut self, req: &[u8]) -> Result<(), String> {
        self.seq = self.seq.wrapping_add(1);
        self.s.write_all(req).map_err(|e| format!("the display: {e}"))
    }
    fn fake(&mut self, kind: u8, detail: u8, x: i16, y: i16) -> Result<(), String> {
        let r = fake_input(self.xtest, kind, detail, if kind == MOTION { self.setup.root } else { 0 }, x, y);
        self.send(&r)
    }
    fn key(&mut self, kc: u8, down: bool) -> Result<(), String> { self.fake(if down { KEY_PRESS } else { KEY_RELEASE }, kc, 0, 0) }
    /// The key for a keysym: on the map, or put on a free key for now (the same few free keys, in turn).
    fn key_for(&mut self, sym: u32) -> Result<(u8, usize), String> {
        if let Some(k) = self.map.find(sym) { return Ok(k); }
        if let Some(&kc) = self.remapped.get(&sym) { return Ok((kc, 0)); }
        if self.spares.is_empty() { return Err("the keyboard has no free key for that character".into()); }
        let kc = self.spares[self.next_spare % self.spares.len()];
        self.next_spare += 1;
        self.remapped.retain(|_, k| *k != kc);
        let syms = vec![sym; self.map.per.min(2)].into_iter().chain(std::iter::repeat(0)).take(self.map.per).collect::<Vec<_>>();
        self.send(&change_keyboard_mapping(kc, &syms))?;
        self.remapped.insert(sym, kc);
        // Programs learn of the change from the server (MappingNotify) before the key comes.
        std::thread::sleep(Duration::from_millis(20));
        Ok((kc, 0))
    }
    fn shift_held(&self) -> bool { self.held.iter().any(|(s, _)| *s == 0xffe1 || *s == 0xffe2) }
    /// Does one checked line.
    pub fn apply(&mut self, act: &Act) -> Result<(), String> {
        match *act {
            Act::Move(x, y) => {
                let x = x.min(self.setup.width.saturating_sub(1) as i32) as i16;
                let y = y.min(self.setup.height.saturating_sub(1) as i32) as i16;
                self.fake(MOTION, 0, x, y)
            }
            Act::Button(b, down) => {
                if self.buttons[b as usize] == down { return Ok(()); }
                self.buttons[b as usize] = down;
                self.fake(if down { BUTTON_PRESS } else { BUTTON_RELEASE }, b, 0, 0)
            }
            Act::Wheel(b, n) => { for _ in 0..n { self.fake(BUTTON_PRESS, b, 0, 0)?; self.fake(BUTTON_RELEASE, b, 0, 0)?; } Ok(()) }
            Act::Mod(sym, down) => {
                let held = self.held.iter().position(|(s, _)| *s == sym);
                match (down, held) {
                    (true, None) => { let (kc, _) = self.key_for(sym)?; self.key(kc, true)?; self.held.push((sym, kc)); Ok(()) }
                    (false, Some(i)) => { let (_, kc) = self.held.remove(i); self.key(kc, false) }
                    _ => Ok(()),
                }
            }
            Act::Tap(sym) => {
                let (kc, col) = self.key_for(sym)?;
                let up = self.map.sym(kc, 1);
                let shifts: Vec<u8> = self.held.iter().filter(|(s, _)| *s == 0xffe1 || *s == 0xffe2).map(|(_, k)| *k).collect();
                if col == 1 && !self.shift_held() {
                    let (sk, _) = self.key_for(SHIFT_L)?;
                    self.key(sk, true)?; self.key(kc, true)?; self.key(kc, false)?; self.key(sk, false)
                } else if col == 0 && !shifts.is_empty() && up != 0 && up != sym {
                    // Shift is held but this character is the key's plain one: let go of Shift for it, then hold it again.
                    for k in &shifts { self.key(*k, false)?; }
                    self.key(kc, true)?; self.key(kc, false)?;
                    for k in &shifts { self.key(*k, true)?; }
                    Ok(())
                } else { self.key(kc, true)?; self.key(kc, false) }
            }
            Act::ReleaseAll => {
                for (_, kc) in std::mem::take(&mut self.held) { self.key(kc, false)?; }
                for b in 1..=3u8 { if self.buttons[b as usize] { self.buttons[b as usize] = false; self.fake(BUTTON_RELEASE, b, 0, 0)?; } }
                Ok(())
            }
        }
    }
}

/// Closing ends the reader thread too (it holds a clone of the socket).
impl Drop for Conn { fn drop(&mut self) { let _ = self.s.shutdown(std::net::Shutdown::Both); } }

/* ---------------------------------------------------------------- watching for changes: the DAMAGE extension */

/// DamageQueryVersion (minor 0): the client speaks DAMAGE 1.1. Required before any other Damage request.
pub fn damage_query_version(major: u8) -> [u8; 12] { [major, 0, 3, 0, 1, 0, 0, 0, 1, 0, 0, 0] }
/// DamageCreate (minor 1) on a drawable at level NonEmpty (3): one event when damage appears, none again until it's
/// subtracted, so a busy screen can't flood us.
pub fn damage_create(major: u8, id: u32, drawable: u32) -> [u8; 16] {
    let mut r = [major, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0];
    r[4..8].copy_from_slice(&id.to_le_bytes()); r[8..12].copy_from_slice(&drawable.to_le_bytes());
    r
}
/// DamageSubtract (minor 3; 2 is DamageDestroy) with no repair region: clears all of it, so the next change sends a new
/// event.
pub fn damage_subtract(major: u8, id: u32) -> [u8; 16] {
    let mut r = [major, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    r[4..8].copy_from_slice(&id.to_le_bytes());
    r
}

/* ---------------------------------------------------------------- copying out: the clipboard (selections) */

/// InternAtom (16): an atom by name, made if it isn't there.
pub fn intern_atom(name: &str) -> Vec<u8> {
    let n = name.len(); let len = 2 + padded(n) / 4;
    let mut r = vec![16, 0];
    r.extend_from_slice(&(len as u16).to_le_bytes()); r.extend_from_slice(&(n as u16).to_le_bytes()); r.extend_from_slice(&[0, 0]);
    r.extend_from_slice(name.as_bytes()); r.resize(len * 4, 0);
    r
}
/// CreateWindow (1): a 1×1 InputOnly window, only to receive a selection on.
pub fn create_window(wid: u32, parent: u32) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = 1; r[2] = 8; // depth CopyFromParent (0), 8 × 4 bytes
    r[4..8].copy_from_slice(&wid.to_le_bytes()); r[8..12].copy_from_slice(&parent.to_le_bytes());
    r[16..18].copy_from_slice(&1u16.to_le_bytes()); r[18..20].copy_from_slice(&1u16.to_le_bytes()); // 1×1 at 0,0, border 0
    r[22..24].copy_from_slice(&2u16.to_le_bytes()); // class InputOnly; visual CopyFromParent; no values
    r
}
/// ConvertSelection (24): ask the selection's owner to put it, as `target`, in `property` on our window (CurrentTime).
pub fn convert_selection(wid: u32, selection: u32, target: u32, property: u32) -> [u8; 24] {
    let mut r = [24, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for (i, v) in [wid, selection, target, property].iter().enumerate() { r[4 + i * 4..8 + i * 4].copy_from_slice(&v.to_le_bytes()); }
    r
}
/// GetProperty (20) with delete: up to `max4` × 4 bytes of any type.
pub fn get_property(wid: u32, property: u32, max4: u32) -> [u8; 24] {
    let mut r = [20, 1, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    r[4..8].copy_from_slice(&wid.to_le_bytes()); r[8..12].copy_from_slice(&property.to_le_bytes());
    r[20..24].copy_from_slice(&max4.to_le_bytes());
    r
}
/// The most text copied out at once.
pub const MAX_CLIP: usize = 64 * 1024;
const PRIMARY: u32 = 1;
const STRING: u32 = 31;

/// The text on display `:n`'s clipboard (CLIPBOARD, else PRIMARY: what was last selected), as UTF-8 (else Latin-1),
/// at most `MAX_CLIP` bytes. Its own short connection: asks the owner, waits up to 2 s, reads, closes. Empty when nobody
/// holds a selection. A selection sent in pieces (INCR, for big ones) is refused as too big.
pub fn read_clipboard(n: u32) -> Result<String, String> {
    let mut l = Link::open(n)?;
    let atom = |l: &mut Link, name: &str| -> Result<u32, String> { let r = l.ask(&intern_atom(name))?; Ok(u32::from_le_bytes([r[8], r[9], r[10], r[11]])) };
    let (clipboard, utf8, prop, incr) = (atom(&mut l, "CLIPBOARD")?, atom(&mut l, "UTF8_STRING")?, atom(&mut l, "PAVILION_CLIP")?, atom(&mut l, "INCR")?);
    let wid = l.setup.id_base | 2;
    let root = l.setup.root;
    l.send(&create_window(wid, root))?;
    for sel in [clipboard, PRIMARY] {
        for target in [utf8, STRING] {
            l.send(&convert_selection(wid, sel, target, prop))?;
            let until = std::time::Instant::now() + Duration::from_secs(2);
            let got = loop {
                let left = until.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() { break None; }
                l.s.set_read_timeout(Some(left)).ok();
                match l.packet() {
                    Ok(p) if p[0] & 0x7f == 31 => break Some(u32::from_le_bytes([p[20], p[21], p[22], p[23]])), // SelectionNotify: the property, or None (0)
                    Ok(p) if p[0] == 0 => return Err(format!("the display answered with error {}", p[1])),
                    Ok(_) => continue,
                    Err(e) if e == TIMED_OUT => break None,
                    Err(e) => return Err(format!("the display: {e}")),
                }
            };
            l.s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let Some(p) = got.filter(|p| *p != 0) else { continue };
            let r = l.ask(&get_property(wid, p, (MAX_CLIP / 4) as u32))?;
            let kind = u32::from_le_bytes([r[8], r[9], r[10], r[11]]);
            if kind == incr { return Err("what was copied is too big to bring out".into()); }
            let (format, after, units) = (r[1], u32::from_le_bytes([r[12], r[13], r[14], r[15]]), u32::from_le_bytes([r[16], r[17], r[18], r[19]]) as usize);
            if format != 8 { continue; }
            let bytes = &r[32..(32 + units).min(r.len())];
            let mut text = if target == utf8 { String::from_utf8_lossy(bytes).into_owned() } else { bytes.iter().map(|&b| b as char).collect() };
            if after > 0 { text.push('…'); } // longer than MAX_CLIP: the start of it
            return Ok(text);
        }
    }
    Ok(String::new())
}

/// A plain connection: the setup, then requests and what comes back. Used by `Watch` and `read_clipboard`.
struct Link { s: UnixStream, seq: u16, setup: Setup }
impl Link {
    fn open(n: u32) -> Result<Link, String> {
        let mut s = UnixStream::connect(format!("/tmp/.X11-unix/X{n}")).map_err(|e| format!("display :{n}: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        s.write_all(&setup_request()).map_err(|e| e.to_string())?;
        let mut head = [0u8; 8];
        s.read_exact(&mut head).map_err(|e| format!("the setup: {e}"))?;
        let len = u16::from_le_bytes([head[6], head[7]]) as usize * 4;
        if len > MAX_REPLY { return Err("the setup answer is too big".into()); }
        let mut rest = vec![0u8; len];
        s.read_exact(&mut rest).map_err(|e| format!("the setup: {e}"))?;
        let setup = parse_setup(&head, &rest)?;
        Ok(Link { s, seq: 0, setup })
    }
    fn send(&mut self, req: &[u8]) -> Result<(), String> { self.seq = self.seq.wrapping_add(1); self.s.write_all(req).map_err(|e| format!("the display: {e}")) }
    /// A request with a reply: events before it are skipped; an error for it fails.
    fn ask(&mut self, req: &[u8]) -> Result<Vec<u8>, String> {
        self.send(req)?;
        let want = self.seq;
        loop {
            let p = self.packet()?;
            let seq = u16::from_le_bytes([p[2], p[3]]);
            if p[0] == 0 && seq == want { return Err(format!("the display answered with error {}", p[1])); }
            if p[0] == 1 && seq == want { return Ok(p); }
        }
    }
    /// One packet from the server: 32 bytes, plus a reply's or a generic event's own length.
    fn packet(&mut self) -> Result<Vec<u8>, String> {
        let mut p = vec![0u8; 32];
        self.s.read_exact(&mut p).map_err(|e| if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) { TIMED_OUT.to_string() } else { e.to_string() })?;
        if p[0] == 1 || p[0] & 0x7f == 35 {
            let extra = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize * 4;
            if extra > MAX_REPLY { return Err("an answer too big".into()); }
            p.resize(32 + extra, 0);
            self.s.read_exact(&mut p[32..]).map_err(|e| e.to_string())?;
        }
        Ok(p)
    }
}

/// A second, watch-only connection to a display (docs/STREAMS.md: the screen is read only when it changed). It never
/// puts anything in: it asks the server to say when the root window's pixels change (DAMAGE), and waits.
pub struct Watch { l: Link, major: u8, event: u8, damage: u32 }
const TIMED_OUT: &str = "timed out";

impl Watch {
    /// Opens display `:n` and asks for damage events on its root window. Err: no display, or no DAMAGE.
    pub fn open(n: u32) -> Result<Watch, String> {
        let l = Link::open(n)?;
        let damage = l.setup.id_base | 1;
        let mut w = Watch { l, major: 0, event: 0, damage };
        let r = w.l.ask(&query_extension("DAMAGE")).map_err(|e| format!("QueryExtension: {e}"))?;
        if r[8] == 0 { return Err("the display has no DAMAGE".into()); }
        (w.major, w.event) = (r[9], r[10]);
        w.l.ask(&damage_query_version(w.major)).map_err(|e| format!("DamageQueryVersion: {e}"))?;
        let root = w.l.setup.root;
        w.l.send(&damage_create(w.major, w.damage, root))?;
        Ok(w)
    }
    /// Waits up to `for_` for the screen to change. Ok(true): it changed (call `rearm` before reading it); Ok(false):
    /// nothing in that time; Err: the display went away or refused (the caller falls back to reading on a timer).
    pub fn wait(&mut self, for_: Duration) -> Result<bool, String> {
        self.l.s.set_read_timeout(Some(for_.max(Duration::from_millis(1)))).ok();
        let r = loop {
            match self.l.packet() {
                Ok(p) if p[0] & 0x7f == self.event => break Ok(true),
                Ok(p) if p[0] == 0 => break Err(format!("the display answered with error {} (request {}.{}, number {})", p[1], p[10], u16::from_le_bytes([p[8], p[9]]), u16::from_le_bytes([p[2], p[3]]))),
                Ok(_) => continue, // another event (none are asked for), or a reply we don't wait for
                Err(e) if e == TIMED_OUT => break Ok(false),
                Err(e) => break Err(format!("the display: {e}")),
            }
        };
        self.l.s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        r
    }
    /// Clears the damage, so the next change sends a new event. Called before the screen is read: a change made while
    /// it's being read is never missed.
    pub fn rearm(&mut self) -> Result<(), String> { let r = damage_subtract(self.major, self.damage); self.l.send(&r) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A display's setup answer: vendor "Xvfb", one format, one 1280×800 screen with root 0x123, keycodes 8..=255.
    fn setup_answer() -> Vec<u8> {
        let mut rest = vec![0u8; 32];
        rest[4..8].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // resource-id-base
        rest[16..18].copy_from_slice(&4u16.to_le_bytes()); // vendor length
        rest[20] = 1; rest[21] = 1; rest[26] = 8; rest[27] = 255;
        rest.extend_from_slice(b"Xvfb");
        rest.extend_from_slice(&[0u8; 8]); // one format
        let mut screen = vec![0u8; 40];
        screen[0..4].copy_from_slice(&0x123u32.to_le_bytes());
        screen[20..22].copy_from_slice(&1280u16.to_le_bytes());
        screen[22..24].copy_from_slice(&800u16.to_le_bytes());
        rest.extend_from_slice(&screen);
        let mut head = vec![1, 0, 11, 0, 0, 0];
        head.extend_from_slice(&((rest.len() / 4) as u16).to_le_bytes());
        head.extend_from_slice(&rest);
        head
    }

    #[test]
    fn the_setup_answer_is_read() {
        let a = setup_answer();
        assert_eq!(parse_setup(&a[..8], &a[8..]).unwrap(), Setup { root: 0x123, width: 1280, height: 800, min_kc: 8, max_kc: 255, id_base: 0x0020_0000 });
        let mut refused = vec![0u8, 3, 11, 0, 0, 0, 1, 0]; refused.extend_from_slice(b"no!\0");
        assert!(parse_setup(&refused[..8], &refused[8..]).unwrap_err().contains("no!"));
        assert!(parse_setup(&a[..8], &a[8..40]).is_err(), "short");
    }

    #[test]
    fn requests_have_the_protocols_shape() {
        let q = query_extension("XTEST");
        assert_eq!(q.len(), 16); assert_eq!(&q[..8], &[98, 0, 4, 0, 5, 0, 0, 0]); assert_eq!(&q[8..13], b"XTEST");
        let f = fake_input(132, MOTION, 0, 0x123, 640, 400);
        assert_eq!(f.len(), 36); assert_eq!(&f[..6], &[132, 2, 9, 0, 6, 0]);
        assert_eq!(&f[12..16], &0x123u32.to_le_bytes()); assert_eq!(&f[24..28], &[128, 2, 144, 1]);
        assert_eq!(get_keyboard_mapping(8, 248), [101, 0, 2, 0, 8, 248, 0, 0]);
        // DAMAGE: QueryVersion 1.1, Create at NonEmpty on the root, Subtract with no regions.
        assert_eq!(damage_query_version(143), [143, 0, 3, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        // Copying out: InternAtom, a 1×1 InputOnly window, ConvertSelection, GetProperty with delete.
        let a = intern_atom("CLIPBOARD");
        assert_eq!(&a[..8], &[16, 0, 5, 0, 9, 0, 0, 0]); assert_eq!(&a[8..17], b"CLIPBOARD"); assert_eq!(a.len(), 20);
        let w = create_window(0x0020_0002, 0x123);
        assert_eq!(&w[..4], &[1, 0, 8, 0]); assert_eq!(&w[4..8], &0x0020_0002u32.to_le_bytes()); assert_eq!(&w[8..12], &0x123u32.to_le_bytes());
        assert_eq!(&w[16..20], &[1, 0, 1, 0]); assert_eq!(&w[22..24], &[2, 0]); assert_eq!(&w[24..32], &[0; 8]);
        let c = convert_selection(0x0020_0002, 300, 301, 302);
        assert_eq!(&c[..4], &[24, 0, 6, 0]); assert_eq!(&c[8..12], &300u32.to_le_bytes()); assert_eq!(&c[20..24], &[0; 4]);
        let g = get_property(0x0020_0002, 302, 16384);
        assert_eq!(&g[..4], &[20, 1, 6, 0]); assert_eq!(&g[12..16], &[0; 4]); assert_eq!(&g[20..24], &16384u32.to_le_bytes());
        let d = damage_create(143, 0x0020_0001, 0x123);
        assert_eq!(&d[..4], &[143, 1, 4, 0]); assert_eq!(&d[4..8], &0x0020_0001u32.to_le_bytes()); assert_eq!(&d[8..12], &0x123u32.to_le_bytes()); assert_eq!(d[12], 3);
        assert_eq!(damage_subtract(143, 0x0020_0001), [143, 3, 4, 0, 1, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let c = change_keyboard_mapping(200, &[0x20ac, 0x20ac]);
        assert_eq!(&c[..8], &[100, 1, 4, 0, 200, 2, 0, 0]); assert_eq!(c.len(), 16);
    }

    #[test]
    fn lines_are_checked() {
        assert_eq!(parse("m 10 20"), Ok(Act::Move(10, 20)));
        assert_eq!(parse("d 1"), Ok(Act::Button(1, true)));
        assert_eq!(parse("w -3"), Ok(Act::Wheel(4, 3)));
        assert_eq!(parse("h 2"), Ok(Act::Wheel(7, 2)));
        assert_eq!(parse("t 97"), Ok(Act::Tap(97)));
        assert_eq!(parse("kd 65507"), Ok(Act::Mod(0xffe3, true)));
        assert_eq!(parse("r"), Ok(Act::ReleaseAll));
        for bad in ["", "x 1", "m -1 5", "m 1", "d 4", "w 0", "w 11", "t 5", "t 65237", "t 127", "kd 97", "ku -1", "m 1 99999999999"] { assert!(parse(bad).is_err(), "{bad}"); }
    }

    #[test]
    fn the_keymap_finds_keys_and_free_ones() {
        // keycode 8: nothing; 9: a/A; 10: 1/!; 11: Shift_L
        let m = Keymap { min: 8, per: 2, syms: vec![0, 0, 0x61, 0x41, 0x31, 0x21, SHIFT_L, 0] };
        assert_eq!(m.find(0x61), Some((9, 0)));
        assert_eq!(m.find(0x41), Some((9, 1)));
        assert_eq!(m.find(0x21), Some((10, 1)));
        assert_eq!(m.find(0x20ac), None);
        assert_eq!(m.spares(), vec![8]);
    }

    /// A pretend display on the other end of a socket pair: it answers the handshake, then keeps what it is sent.
    fn display() -> (Conn, std::thread::JoinHandle<Vec<u8>>) {
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = [0u8; 12]; b.read_exact(&mut s).unwrap(); assert_eq!(s[0], b'l');
            b.write_all(&setup_answer()).unwrap();
            let mut q = [0u8; 16]; b.read_exact(&mut q).unwrap(); assert_eq!(q[0], 98);
            let mut r = [0u8; 32]; r[0] = 1; r[2] = 1; r[8] = 1; r[9] = 140;
            // an event first, which must be skipped
            let mut ev = [0u8; 32]; ev[0] = 34; b.write_all(&ev).unwrap();
            b.write_all(&r).unwrap();
            let mut g = [0u8; 8]; b.read_exact(&mut g).unwrap(); assert_eq!(g[0], 101); assert_eq!(g[5], 248);
            let per = 2usize; let n = 248 * per;
            let mut syms = vec![0u32; n];
            syms[(38 - 8) * per] = 0x61; syms[(38 - 8) * per + 1] = 0x41; // a/A on keycode 38
            syms[(50 - 8) * per] = SHIFT_L; // Shift_L on 50
            syms[(37 - 8) * per] = 0xffe3; // Control_L on 37
            for kc in 9..255usize { if syms[(kc - 8) * per] == 0 && kc < 200 { syms[(kc - 8) * per] = 0x1000 + kc as u32; } }
            let mut m = vec![0u8; 32]; m[0] = 1; m[1] = per as u8; m[2] = 2; m[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            for s in &syms { m.extend_from_slice(&s.to_le_bytes()); }
            b.write_all(&m).unwrap();
            let mut rest = vec![]; let _ = b.read_to_end(&mut rest); rest
        });
        (Conn::handshake(a).unwrap(), t)
    }
    /// The requests in what the display kept, as (opcode, kind, detail, x, y).
    fn read(rest: &[u8]) -> Vec<(u8, u8, u8, i16, i16)> {
        let mut out = vec![]; let mut i = 0;
        while i + 4 <= rest.len() {
            let len = u16::from_le_bytes([rest[i + 2], rest[i + 3]]) as usize * 4;
            let r = &rest[i..i + len];
            out.push(if r[0] == 140 { (r[0], r[4], r[5], i16::from_le_bytes([r[24], r[25]]), i16::from_le_bytes([r[26], r[27]])) } else { (r[0], r[1], r[4], 0, 0) });
            i += len;
        }
        out
    }

    #[test]
    fn a_pretend_display_gets_the_events() {
        let (mut c, t) = display();
        assert_eq!((c.setup.width, c.xtest), (1280, 140));
        c.apply(&Act::Move(5000, 10)).unwrap(); // kept on the screen
        c.apply(&Act::Button(1, true)).unwrap(); c.apply(&Act::Button(1, true)).unwrap(); // once
        c.apply(&Act::Tap(0x41)).unwrap(); // 'A': Shift around it
        c.apply(&Act::Mod(0xffe3, true)).unwrap();
        c.apply(&Act::Tap(0x20ac)).unwrap(); // '€': not on the map, so put on the first key with nothing on it (8)
        c.apply(&Act::ReleaseAll).unwrap();
        drop(c);
        let got = read(&t.join().unwrap());
        assert_eq!(got[0], (140, MOTION, 0, 1279, 10));
        assert_eq!(got[1], (140, BUTTON_PRESS, 1, 0, 0));
        assert_eq!(&got[2..6], &[(140, KEY_PRESS, 50, 0, 0), (140, KEY_PRESS, 38, 0, 0), (140, KEY_RELEASE, 38, 0, 0), (140, KEY_RELEASE, 50, 0, 0)]);
        assert_eq!(got[6], (140, KEY_PRESS, 37, 0, 0));
        assert_eq!(got[7].0, 100, "the map changed for the euro sign");
        let spare = got[7].2;
        assert_eq!(spare, 8, "the first key with nothing on it");
        assert_eq!(&got[8..10], &[(140, KEY_PRESS, spare, 0, 0), (140, KEY_RELEASE, spare, 0, 0)]);
        assert_eq!(&got[10..12], &[(140, KEY_RELEASE, 37, 0, 0), (140, BUTTON_RELEASE, 1, 0, 0)], "everything held is let go");
    }
}
