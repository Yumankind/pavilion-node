//! Files and folders across the control connection (docs/MACHINES.md §13c), in a format of our own rather than tar, so
//! the reading side is small enough to check line by line. What comes out of a VM was made by a job: the node reads it
//! as untrusted (an iOS archive it will sign, screenshots it will keep).
//!
//!   "PVPK1\n", then entries: [kind: u8][path length: u16][path][mode: u32][size: u64][size bytes], all big-endian;
//!   kind 1 a folder (size 0), 2 a file, 3 a symbolic link (its bytes are the target); kind 0 ends the pack.
//!
//! Unpacking refuses: an absolute path, `.` or `..` or an empty part, a NUL, a path over 1024 bytes; anything that
//! already exists (no overwriting, no duplicates); a parent that is a link; a link whose target is absolute or has a
//! `..` in it (a link may only point at or below its own folder, so no chain of links can lead out: security review of
//! 1 Dec 2026 #1, where `a/up -> ..` then `b -> a/up/../x` escaped a check done on the text alone); any link at all when
//! the caller says so (`links: false`, an iOS archive's case); more bytes or entries than the caller allows (folders
//! made because a path needed them count too). Files get 0644, or 0755 when any execute bit was
//! set; never set-user-id or anything else from the pack.
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const MAGIC: &[u8; 6] = b"PVPK1\n";
pub const DIR: u8 = 1;
pub const FILE: u8 = 2;
pub const LINK: u8 = 3;
pub const MAX_PATH: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits { pub max_bytes: u64, pub max_entries: usize, /** Whether symbolic links may be in it at all. */ pub links: bool }

#[derive(Debug, Default, PartialEq)]
pub struct Unpacked { pub entries: usize, pub bytes: u64 }

fn entry(w: &mut impl Write, kind: u8, rel: &str, mode: u32, size: u64) -> io::Result<()> {
    if rel.len() > MAX_PATH { return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path over {MAX_PATH} bytes: {rel}"))); }
    w.write_all(&[kind])?;
    w.write_all(&(rel.len() as u16).to_be_bytes())?;
    w.write_all(rel.as_bytes())?;
    w.write_all(&mode.to_be_bytes())?;
    w.write_all(&size.to_be_bytes())
}

/// Packs a file (one entry, by its own name) or a folder's contents (its entries, by their paths inside it). Links are
/// kept as links; sockets, pipes and devices are left out.
pub fn pack(src: &Path, w: &mut impl Write) -> io::Result<()> {
    w.write_all(MAGIC)?;
    let md = fs::symlink_metadata(src)?;
    if md.is_dir() { walk(src, "", w)?; } else if md.is_file() {
        let name = src.file_name().and_then(|n| n.to_str()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a file name that isn't UTF-8"))?;
        file(src, name, &md, w)?;
    } else { return Err(io::Error::new(io::ErrorKind::InvalidInput, "neither a file nor a folder")); }
    w.write_all(&[0])
}

fn file(p: &Path, rel: &str, md: &fs::Metadata, w: &mut impl Write) -> io::Result<()> {
    entry(w, FILE, rel, md.permissions().mode() & 0o777, md.len())?;
    let n = io::copy(&mut fs::File::open(p)?.take(md.len()), w)?;
    if n != md.len() { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{rel} changed while it was packed"))); }
    Ok(())
}

fn walk(dir: &Path, prefix: &str, w: &mut impl Write) -> io::Result<()> {
    let mut names: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).map(|e| e.file_name()).collect();
    names.sort();
    for n in names {
        let Some(name) = n.to_str() else { continue };
        let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        let p = dir.join(name);
        let md = fs::symlink_metadata(&p)?;
        let ft = md.file_type();
        if ft.is_symlink() {
            let t = fs::read_link(&p)?;
            let t = t.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a link target that isn't UTF-8"))?;
            entry(w, LINK, &rel, 0o777, t.len() as u64)?;
            w.write_all(t.as_bytes())?;
        } else if ft.is_dir() {
            entry(w, DIR, &rel, 0o755, 0)?;
            walk(&p, &rel, w)?;
        } else if ft.is_file() {
            file(&p, &rel, &md, w)?;
        }
    }
    Ok(())
}

/// The parts of a relative path, or why it isn't one we accept.
pub fn safe_parts(rel: &str) -> Result<Vec<String>, String> {
    if rel.is_empty() || rel.len() > MAX_PATH || rel.contains('\0') || rel.starts_with('/') || rel.contains('\\') { return Err(format!("a path we don't accept: {rel:?}")); }
    let mut out = vec![];
    for c in rel.split('/') {
        if c.is_empty() || c == "." || c == ".." { return Err(format!("a path we don't accept: {rel:?}")); }
        out.push(c.to_string());
    }
    Ok(out)
}

/// Whether a link at `parts` (inside the folder) pointing at `target` stays inside the folder: relative, and never up
/// (no `..`), so it points at or below its own folder whatever the links along the way are.
pub fn link_inside(parts: &[String], target: &str) -> bool {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') || target.len() > MAX_PATH { return false; }
    if target.split('/').any(|c| c == "..") { return false; }
    let mut at: Vec<&str> = parts[..parts.len() - 1].iter().map(|s| s.as_str()).collect();
    for c in Path::new(target).components() {
        match c {
            Component::Normal(n) => match n.to_str() { Some(s) => at.push(s), None => return false },
            Component::CurDir => {}
            Component::ParentDir => { if at.pop().is_none() { return false; } }
            _ => return false,
        }
    }
    true
}

fn rd<const N: usize>(r: &mut impl Read) -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    r.read_exact(&mut b).map_err(|e| format!("the pack ended early: {e}"))?;
    Ok(b)
}

/// Unpacks into `root`, an existing empty folder. Nothing outside it is ever written.
pub fn unpack(r: &mut impl Read, root: &Path, lim: Limits) -> Result<Unpacked, String> {
    if rd::<6>(r)? != *MAGIC { return Err("not a pack".into()); }
    let root = root.to_path_buf();
    let mut got = Unpacked::default();
    loop {
        let [kind] = rd::<1>(r)?;
        if kind == 0 { return Ok(got); }
        if ![DIR, FILE, LINK].contains(&kind) { return Err(format!("an entry of unknown kind {kind}")); }
        let n = u16::from_be_bytes(rd::<2>(r)?) as usize;
        if n == 0 || n > MAX_PATH { return Err("an entry with a bad path length".into()); }
        let mut pb = vec![0u8; n];
        r.read_exact(&mut pb).map_err(|e| format!("the pack ended early: {e}"))?;
        let rel = String::from_utf8(pb).map_err(|_| "a path that isn't UTF-8".to_string())?;
        let parts = safe_parts(&rel)?;
        let mode = u32::from_be_bytes(rd::<4>(r)?);
        let size = u64::from_be_bytes(rd::<8>(r)?);
        got.entries += 1;
        got.bytes = got.bytes.saturating_add(size);
        if got.entries > lim.max_entries { return Err(format!("more than {} entries", lim.max_entries)); }
        if got.bytes > lim.max_bytes { return Err(format!("more than {} bytes", lim.max_bytes)); }
        // Every parent is a real folder made here (created now if the pack didn't list it), never a link.
        let mut at: PathBuf = root.clone();
        for p in &parts[..parts.len() - 1] {
            at.push(p);
            match fs::symlink_metadata(&at) {
                Ok(m) if m.file_type().is_dir() => {}
                Ok(_) => return Err(format!("{rel}: a parent isn't a folder")),
                Err(_) => {
                    got.entries += 1;
                    if got.entries > lim.max_entries { return Err(format!("more than {} entries", lim.max_entries)); }
                    fs::create_dir(&at).map_err(|e| format!("{rel}: {e}"))?; fs::set_permissions(&at, fs::Permissions::from_mode(0o755)).ok();
                }
            }
        }
        let dest = at.join(&parts[parts.len() - 1]);
        if fs::symlink_metadata(&dest).is_ok() { return Err(format!("{rel} is in the pack twice")); }
        match kind {
            DIR => {
                if size != 0 { return Err(format!("{rel}: a folder with bytes")); }
                fs::create_dir(&dest).map_err(|e| format!("{rel}: {e}"))?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o755)).ok();
            }
            FILE => {
                let perm = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
                let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(perm).open(&dest).map_err(|e| format!("{rel}: {e}"))?;
                let copied = io::copy(&mut r.take(size), &mut f).map_err(|e| format!("{rel}: {e}"))?;
                if copied != size { return Err(format!("{rel}: the pack ended early")); }
                fs::set_permissions(&dest, fs::Permissions::from_mode(perm)).ok();
            }
            _ => {
                if !lim.links { return Err(format!("{rel}: a link, and links aren't taken here")); }
                if size == 0 || size as usize > MAX_PATH { return Err(format!("{rel}: a link with a bad target")); }
                let mut t = vec![0u8; size as usize];
                r.read_exact(&mut t).map_err(|e| format!("the pack ended early: {e}"))?;
                let t = String::from_utf8(t).map_err(|_| format!("{rel}: a link target that isn't UTF-8"))?;
                if !link_inside(&parts, &t) { return Err(format!("{rel}: a link that leads outside ({t})")); }
                std::os::unix::fs::symlink(&t, &dest).map_err(|e| format!("{rel}: {e}"))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIM: Limits = Limits { max_bytes: 1 << 20, max_entries: 100, links: true };

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pvpk-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn raw(entries: &[(u8, &str, u32, &[u8])]) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        for (k, p, m, data) in entries { entry(&mut b, *k, p, *m, data.len() as u64).unwrap(); b.extend_from_slice(data); }
        b.push(0);
        b
    }

    #[test]
    fn round_trip_keeps_tree_links_and_exec_bits() {
        let src = tmp("src");
        fs::create_dir_all(src.join("App.app/Frameworks/K.framework")).unwrap();
        fs::write(src.join("App.app/App"), b"\xcf\xfa\xed\xfe binary").unwrap();
        fs::set_permissions(src.join("App.app/App"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::write(src.join("App.app/Info.plist"), b"<plist/>").unwrap();
        fs::write(src.join("App.app/Frameworks/K.framework/K"), b"k").unwrap();
        std::os::unix::fs::symlink("K.framework/K", src.join("App.app/Frameworks/KLink")).unwrap();
        let mut b = vec![];
        pack(&src, &mut b).unwrap();
        let dst = tmp("dst");
        let got = unpack(&mut &b[..], &dst, LIM).unwrap();
        assert_eq!(got.entries, 7);
        assert_eq!(fs::read(dst.join("App.app/App")).unwrap(), b"\xcf\xfa\xed\xfe binary");
        assert_eq!(fs::metadata(dst.join("App.app/App")).unwrap().permissions().mode() & 0o7777, 0o755, "set-user-id dropped");
        assert_eq!(fs::metadata(dst.join("App.app/Info.plist")).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read_link(dst.join("App.app/Frameworks/KLink")).unwrap(), PathBuf::from("K.framework/K"));
        // A single file packs as one entry by its own name.
        let mut one = vec![];
        pack(&src.join("App.app/Info.plist"), &mut one).unwrap();
        let d2 = tmp("one");
        unpack(&mut &one[..], &d2, LIM).unwrap();
        assert_eq!(fs::read(d2.join("Info.plist")).unwrap(), b"<plist/>");
    }

    #[test]
    fn refuses_paths_that_leave_or_overwrite() {
        for bad in ["/etc/passwd", "../x", "a/../../x", "a//b", "./a", "a/./b", "", "a\\b"] {
            let d = tmp("bad");
            let b = raw(&[(FILE, if bad.is_empty() { "x" } else { bad }, 0o644, b"x")]);
            if bad.is_empty() { continue; }
            assert!(unpack(&mut &b[..], &d, LIM).is_err(), "{bad} accepted");
            assert_eq!(fs::read_dir(&d).unwrap().count(), 0, "{bad} wrote something");
        }
        // The same path twice: the second never overwrites the first.
        let d = tmp("twice");
        let b = raw(&[(FILE, "a", 0o644, b"first"), (FILE, "a", 0o644, b"second")]);
        assert!(unpack(&mut &b[..], &d, LIM).unwrap_err().contains("twice"));
        assert_eq!(fs::read(d.join("a")).unwrap(), b"first");
    }

    #[test]
    fn refuses_links_out_and_writing_through_links() {
        let outside = tmp("outside");
        // A link out of the folder, relative or absolute.
        for t in ["../../outside", "/tmp", "a/../../x"] {
            let d = tmp("lnk");
            let b = raw(&[(LINK, "l", 0o777, t.as_bytes())]);
            assert!(unpack(&mut &b[..], &d, LIM).unwrap_err().contains("outside"), "{t}");
        }
        // A link inside the folder that is then used as a parent: refused, nothing written through it.
        let d = tmp("through");
        fs::create_dir(d.join("real")).unwrap();
        let b = raw(&[(DIR, "dir", 0o755, b""), (LINK, "l", 0o777, b"dir"), (FILE, "l/x", 0o644, b"x")]);
        assert!(unpack(&mut &b[..], &d, LIM).unwrap_err().contains("isn't a folder"));
        assert!(!d.join("dir/x").exists());
        // The chain from the review: a link up, then a link through it. `..` in any target is refused now.
        let d = tmp("chain");
        let b = raw(&[(DIR, "a", 0o755, b""), (LINK, "a/up", 0o777, b".."), (LINK, "b", 0o777, b"a/up/../x")]);
        assert!(unpack(&mut &b[..], &d, LIM).is_err());
        // No links at all where the caller says so.
        let d = tmp("nolinks");
        let b = raw(&[(LINK, "l", 0o777, b"x")]);
        assert!(unpack(&mut &b[..], &d, Limits { links: false, ..LIM }).unwrap_err().contains("links aren't taken"));
        // Folders a path needed count as entries.
        let d = tmp("implicit");
        let b = raw(&[(FILE, "a/b/c/d/e", 0o644, b"x")]);
        assert!(unpack(&mut &b[..], &d, Limits { max_entries: 3, ..LIM }).unwrap_err().contains("entries"));
        // A file at a path a link already holds: refused (no following the link).
        let d = tmp("over-link");
        let b = raw(&[(LINK, "l", 0o777, b"target"), (FILE, "l", 0o644, b"x")]);
        assert!(unpack(&mut &b[..], &d, LIM).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn limits_and_garbage() {
        let d = tmp("lim");
        let b = raw(&[(FILE, "a", 0o644, &[0u8; 600]), (FILE, "b", 0o644, &[0u8; 600])]);
        assert!(unpack(&mut &b[..], &d, Limits { max_bytes: 1000, max_entries: 10, links: true }).unwrap_err().contains("bytes"));
        let d = tmp("lim2");
        let b = raw(&[(DIR, "a", 0o755, b""), (DIR, "b", 0o755, b"")]);
        assert!(unpack(&mut &b[..], &d, Limits { max_bytes: 1000, max_entries: 1, links: true }).unwrap_err().contains("entries"));
        assert!(unpack(&mut &b"tar\0\0\0"[..], &tmp("g"), LIM).is_err());
        let mut cut = raw(&[(FILE, "a", 0o644, b"hello")]);
        cut.truncate(cut.len() - 4);
        assert!(unpack(&mut &cut[..], &tmp("cut"), LIM).is_err());
        let mut unknown = MAGIC.to_vec(); unknown.push(7);
        assert!(unpack(&mut &unknown[..], &tmp("k"), LIM).is_err());
    }
}
