//! The scrollback a terminal keeps: its last `cap` bytes of output (1 MiB by default), so a viewer who comes later, or
//! comes back, sees what was there. Kept only in this process's memory, never written to disk.
use std::collections::VecDeque;

pub struct Ring { buf: VecDeque<u8>, cap: usize, cut: bool }

impl Ring {
    pub fn new(cap: usize) -> Ring { Ring { buf: VecDeque::with_capacity(cap.min(64 * 1024)), cap, cut: false } }
    pub fn push(&mut self, b: &[u8]) {
        if b.len() >= self.cap {
            self.buf.clear();
            self.buf.extend(&b[b.len() - self.cap..]);
            self.cut = true;
            return;
        }
        let over = (self.buf.len() + b.len()).saturating_sub(self.cap);
        if over > 0 { self.buf.drain(..over); self.cut = true; }
        self.buf.extend(b);
    }
    #[cfg(test)]
    pub fn len(&self) -> usize { self.buf.len() }
    /// The last `max` bytes. When that isn't everything the shell ever wrote, it starts after the first newline in its
    /// first 4 KiB, so a replay never begins inside an escape sequence or a character.
    pub fn snapshot(&self, max: usize) -> Vec<u8> {
        let take = max.min(self.buf.len());
        let start = self.buf.len() - take;
        let mut v: Vec<u8> = self.buf.range(start..).copied().collect();
        if self.cut || start > 0 {
            if let Some(i) = v.iter().take(4096).position(|&c| c == b'\n') { v.drain(..=i); }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_the_last_bytes_and_starts_on_a_line() {
        let mut r = Ring::new(16);
        r.push(b"one\ntwo\n");
        assert_eq!(r.snapshot(100), b"one\ntwo\n");
        r.push(b"three\nfour\n"); // 19 bytes: the first 3 go
        assert_eq!(r.len(), 16);
        assert_eq!(r.snapshot(100), b"two\nthree\nfour\n"); // "\ntwo\n…": it starts after the first newline
        assert_eq!(r.snapshot(5), b""); // "four\n": cut inside, starts after its newline
        r.push(&[b'x'; 40]);
        assert_eq!(r.len(), 16);
    }
}
