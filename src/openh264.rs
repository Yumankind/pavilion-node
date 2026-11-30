//! Cisco's openh264, for H.264 streams of this machine's sandboxes (docs/STREAMS.md step 7, D4).
//!
//! How does a sandbox's busy screen play smoothly? It goes as video (H.264) instead of pictures, and the browser plays
//! it with its own decoder. Encoding H.264 takes a codec, and on Linux the one we use is Cisco's openh264: Cisco gives
//! its prebuilt library away and pays the H.264 patent royalties for it, but only under its terms
//! (node/licenses/openh264-BINARY_LICENSE.txt), which this module follows:
//!   1. **The owner's own computer downloads it, from Cisco.** It is never in our releases or images: `pavilion-node
//!      h264 on` fetches it from Cisco's own address and checks it against the SHA-256 Cisco published (pinned below).
//!   2. **The owner switches it on and off** (`pavilion-node h264 on|off`). It is off until they do.
//!   3. **Where they switch it, it says** "OpenH264 Video Codec provided by Cisco Systems, Inc."
//!   4. **The licence text** is shipped with the node (licenses/, `pavilion-node h264 license`) and printed when they
//!      switch it on. Its patent licence covers personal use and uses with no remuneration; the text says so, and the
//!      owner decides whether that fits theirs.
//!
//! The node never loads the library itself. stream.rs copies it into a sandbox with `pavilion-h264` (screen-h264/),
//! which loads it there, and checks every frame that comes back. Cloud computers don't use it: they run on Cloudflare,
//! which is not the end user's device that Cisco's licence asks for.
use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;

/// The words Cisco's licence asks for where the codec is switched on and off.
pub const NOTICE: &str = "OpenH264 Video Codec provided by Cisco Systems, Inc.";
/// Cisco's binary licence, as published at http://www.openh264.org/BINARY_LICENSE.txt (v1.0).
pub const LICENSE: &str = include_str!("../licenses/openh264-BINARY_LICENSE.txt");
const BASE: &str = "https://ciscobinary.openh264.org/";
/// The version pinned in BUILDS.
const VERSION: &str = "2.7.0";

/// One of Cisco's Linux builds: the sandbox's processor (`uname -m`), Cisco's file, and both SHA-256s (the .bz2 as
/// downloaded; the library, as Cisco publishes it in `<file>.signed.sha256.txt`).
pub struct Build { pub arch: &'static str, pub file: &'static str, pub bz2_sha256: &'static str, pub so_sha256: &'static str }
/// openh264 2.7.0 (22 Oct 2026), the hashes checked against Cisco's published ones on 30 Nov 2026.
pub static BUILDS: [Build; 2] = [
    Build { arch: "x86_64", file: "libopenh264-2.7.0-linux64.8.so", bz2_sha256: "44ad0dd2c5af2bac84d26f89f2eb4e268708b8739323d15d33837f7221ce4980", so_sha256: "1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3" },
    Build { arch: "aarch64", file: "libopenh264-2.7.0-linux-arm64.8.so", bz2_sha256: "74c7a1d02003d80daf2b4bc7bbb02f73e5548debd4c158b495e1f83d80ebd136", so_sha256: "9ac664b0154fd0868491c2a904397b8a05779874c0603b8b1f16ad15de1ffd82" },
];
/// Cisco's files are about 630 kB compressed and 1.7 MB as libraries.
const MAX_BZ2: usize = 4 << 20;
const MAX_SO: usize = 8 << 20;

fn dir() -> PathBuf { crate::state::dir().join("openh264") }
fn on_file() -> PathBuf { dir().join("on") }
/// Whether the owner switched it on.
pub fn enabled() -> bool { on_file().is_file() }
/// The build for a sandbox's processor (`uname -m`).
pub fn build_for(uname_m: &str) -> Option<&'static Build> {
    let a = match uname_m.trim() { "aarch64" | "arm64" => "aarch64", "x86_64" | "amd64" => "x86_64", _ => return None };
    BUILDS.iter().find(|b| b.arch == a)
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn sha(b: &[u8]) -> String { hex(&crate::signing::sha256(b)) }

/// The library for a sandbox's processor, read and checked again: None when it's off, missing, or not Cisco's file.
pub fn library(uname_m: &str) -> Option<Vec<u8>> {
    if !enabled() { return None; }
    let b = build_for(uname_m)?;
    let bytes = std::fs::read(dir().join(b.file)).ok().filter(|x| x.len() <= MAX_SO)?;
    if sha(&bytes) != b.so_sha256 { eprintln!("openh264: {} isn't Cisco's file any more; H.264 is off until `pavilion-node h264 on` again", b.file); return None; }
    Some(bytes)
}

/// Cisco's .bz2 as downloaded, checked and opened: the library's bytes, or why not.
pub fn unpack(b: &Build, bz2: &[u8]) -> Result<Vec<u8>> {
    if sha(bz2) != b.bz2_sha256 { bail!("{}.bz2 isn't the file Cisco published (its SHA-256 differs)", b.file); }
    let so = crate::bzip2::decode(bz2, MAX_SO).map_err(|e| anyhow!("{}.bz2: {e}", b.file))?;
    if sha(&so) != b.so_sha256 { bail!("{} isn't the library Cisco published (its SHA-256 differs)", b.file); }
    Ok(so)
}

async fn download(http: &reqwest::Client, b: &'static Build) -> Result<()> {
    use futures_util::StreamExt;
    let url = format!("{BASE}{}.bz2", b.file);
    let res = http.get(&url).send().await.with_context(|| format!("downloading {url}"))?;
    if !res.status().is_success() { bail!("{url}: {}", res.status()); }
    let mut body = Vec::new();
    let mut s = res.bytes_stream();
    while let Some(chunk) = s.next().await {
        body.extend_from_slice(&chunk.with_context(|| format!("downloading {url}"))?);
        if body.len() > MAX_BZ2 { bail!("{url} is bigger than Cisco's file"); }
    }
    let so = tokio::task::spawn_blocking(move || unpack(b, &body)).await??;
    std::fs::create_dir_all(dir())?;
    crate::state::write_private(&dir().join(b.file), &so)?;
    Ok(())
}

/// `pavilion-node h264 on|off|status|license`.
pub async fn cli(args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("on") => {
            println!("H.264 for this machine's sandbox streams.\n{NOTICE}\n");
            println!("Downloading Cisco's openh264 {VERSION} from {BASE} (its licence: `pavilion-node h264 license`)…");
            let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(120)).build()?;
            for b in BUILDS.iter() { download(&http, b).await?; println!("  {} ({}): checked against Cisco's SHA-256", b.file, b.arch); }
            std::fs::write(on_file(), format!("switched on by this computer's owner\n{NOTICE}\n"))?;
            println!("\nOn. Streams that start from now on are sent as H.264 while every viewer's browser plays it.");
            println!("{LICENSE}");
            println!("Switch it off with `pavilion-node h264 off`.");
            Ok(())
        }
        Some("off") => {
            let _ = std::fs::remove_file(on_file());
            for b in &BUILDS { let _ = std::fs::remove_file(dir().join(b.file)); }
            println!("Off: Cisco's library is removed, and streams that start from now on are sent as pictures (tiles).\n{NOTICE}");
            Ok(())
        }
        Some("status") | None => {
            println!("H.264 for sandbox streams: {}\n{NOTICE}", if enabled() { "on" } else { "off (`pavilion-node h264 on` downloads Cisco's openh264)" });
            for b in &BUILDS {
                let ok = std::fs::read(dir().join(b.file)).is_ok_and(|x| sha(&x) == b.so_sha256);
                println!("  {} ({}): {}", b.file, b.arch, if ok { "here, checked" } else { "not here" });
            }
            Ok(())
        }
        Some("license") => { println!("{LICENSE}"); Ok(()) }
        Some(other) => bail!("`pavilion-node h264 {other}`? It takes on, off, status or license"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_for_each_processor() {
        assert_eq!(build_for("aarch64\n").unwrap().file, "libopenh264-2.7.0-linux-arm64.8.so");
        assert_eq!(build_for("x86_64").unwrap().file, "libopenh264-2.7.0-linux64.8.so");
        assert!(build_for("riscv64").is_none());
        for b in &BUILDS { assert!(b.bz2_sha256.len() == 64 && b.so_sha256.len() == 64); }
    }

    /// Only Cisco's exact file is taken: anything else fails before it is opened.
    #[test]
    fn only_cisco_s_file_is_taken() {
        let e = unpack(&BUILDS[0], b"BZh9 not cisco").unwrap_err().to_string();
        assert!(e.contains("SHA-256"), "{e}");
    }

    /// The licence's notice is the exact sentence it asks for, and its whole text ships with the node.
    #[test]
    fn the_notice_and_the_licence() {
        assert_eq!(NOTICE, "OpenH264 Video Codec provided by Cisco Systems, Inc.");
        assert!(LICENSE.contains(&format!("\"{NOTICE}\"")) && LICENSE.contains("AVC/H.264 Patent Portfolio License Conditions") && LICENSE.contains("Copyright © 2014 Cisco Systems, Inc."));
    }
}
