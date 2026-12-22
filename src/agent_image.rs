//! The agent image, built on this computer when a person's first sign-in needs it (plan_box.rs), or with
//! `pavilion-node agent-image`. It is node/images/dev/Dockerfile as it was when this node was built, without Cloud
//! Pavilion's own packages: Debian, Node.js, Chromium and the providers' own tools, each from its maker. Nothing of this
//! computer goes in.
use crate::sandbox::{self, Runtime};
use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

pub const TAG: &str = "pavilion-dev:4";
const FILE: &str = include_str!("../images/dev/Dockerfile");
const OWN: &str = "COPY package.json pnpm-lock.yaml pnpm-workspace.yaml /opt/pavilion/gate-deps/";
/// What the build needs on the disk that holds the sandboxes, and what it leaves free.
const NEED_MIB: u64 = 10 * 1024;
const KEEP_MIB: u64 = 10 * 1024;

fn dockerfile() -> String { FILE.replace(OWN, "RUN mkdir -p /opt/pavilion/gate-deps") }

/// Builds it when it isn't here. `say` gets a short line per step.
pub async fn ensure(say: &(dyn Fn(&str) + Sync)) -> Result<()> {
    let rt = sandbox::detect()?;
    if sandbox::image_present(&rt, TAG).await { return Ok(()); }
    let s = crate::guard::sample();
    if s.disk_free_mib < NEED_MIB + KEEP_MIB { bail!("the agents' tools need {} GB free on {}; it has {} GB", (NEED_MIB + KEEP_MIB) / 1024, s.storage, s.disk_free_mib / 1024); }
    say("Getting the agents' tools ready. This happens once and takes a few minutes.");
    let dir = std::env::temp_dir().join(format!("pavilion-image-{}", format_args!("{:032x}", rand::random::<u128>())));
    let mut c = sandbox::runtime_command(rt.cli());
    c.args(["build", "-t", TAG]);
    // Apple's takes a folder; Podman (in WSL on Windows, which can't see this computer's folders) takes the file itself.
    if rt == Runtime::Apple {
        std::fs::create_dir(&dir)?;
        std::fs::write(dir.join("Dockerfile"), dockerfile())?;
        c.args(["--progress", "plain"]).arg(&dir);
    } else { c.arg("-"); }
    c.stdin(if rt == Runtime::Apple { std::process::Stdio::null() } else { std::process::Stdio::piped() }).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
    let done = tokio::time::timeout(std::time::Duration::from_secs(45 * 60), async {
        let mut child = c.spawn()?;
        if let Some(mut i) = child.stdin.take() { i.write_all(dockerfile().as_bytes()).await?; }
        let mut lines = tokio::io::BufReader::new(child.stderr.take().ok_or_else(|| anyhow!("no output from the build"))?).lines();
        let mut last = std::collections::VecDeque::new();
        while let Some(l) = lines.next_line().await? {
            if let Some(n) = step(&l) { say(&n); }
            if last.len() == 8 { last.pop_front(); }
            last.push_back(l.chars().take(300).collect::<String>());
        }
        if !child.wait().await?.success() { bail!("the agents' tools couldn't be built: {}", last.into_iter().collect::<Vec<_>>().join("\n")); }
        Ok(())
    }).await;
    let _ = std::fs::remove_dir_all(&dir);
    done.map_err(|_| anyhow!("building the agents' tools took over 45 minutes"))??;
    if !sandbox::image_present(&rt, TAG).await { bail!("the agents' tools were built, but the image isn't here"); }
    Ok(())
}
/// "Step 3 of 9" from a build's own line: `#7 [3/9] RUN …`, `#7 [linux/arm64 3/9] RUN …` or `STEP 3/9: RUN …`.
fn step(l: &str) -> Option<String> {
    let at = match l.strip_prefix("STEP ") { Some(r) => r.split(':').next()?, None if l.starts_with('#') => l.split_once('[')?.1.split(']').next()?.rsplit(' ').next()?, None => return None };
    let (n, of) = at.split_once('/')?;
    let num = |x: &str| (1..4).contains(&x.len()) && x.bytes().all(|b| b.is_ascii_digit());
    (num(n) && num(of)).then(|| format!("Step {n} of {of}"))
}

pub async fn cli() -> Result<()> {
    ensure(&|l| eprintln!("{l}")).await?;
    eprintln!("The agents' tools are ready ({TAG}).");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_file_needs_no_folder_and_pins_the_tools() {
        let d = dockerfile();
        assert!(FILE.contains(OWN) && !d.lines().any(|l| l.starts_with("COPY") || l.starts_with("ADD")));
        for v in ["CLAUDE_CODE_VERSION", "CODEX_VERSION"] { let l = d.lines().find(|l| l.starts_with(&format!("ARG {v}="))).unwrap(); assert!(l.as_bytes()[l.len() - 1].is_ascii_digit(), "pinned: {l}"); }
        assert_eq!(step("#7 [3/9] RUN apt-get"), Some("Step 3 of 9".into()));
        assert_eq!(step("#7 [linux/arm64 4/11] RUN x"), Some("Step 4 of 11".into()));
        assert_eq!(step("STEP 3/22: RUN x"), Some("Step 3 of 22".into()));
        assert_eq!(step("#7 12.1 Get:1 http://deb/x"), None);
    }

    /// Pi is in `pavilion-dev:5` alone: `:4`, which plan VMs run and nodes build by themselves, stays what it was, and
    /// what `:5` adds comes from npm's own registry with every package's checksum, running no install script.
    #[test]
    fn pi_is_an_image_of_its_own_on_top_of_this_one() {
        assert_eq!((TAG, crate::agent::PI_IMAGE), ("pavilion-dev:4", "pavilion-dev:5"));
        // The Android image is built from the one a computer has now, not from the one before it.
        for f in [include_str!("../images/android/build.sh"), include_str!("../images/android/Dockerfile")] { assert!(f.contains(TAG) && !f.contains("pavilion-dev:3")); }
        assert!(!include_str!("../images/android/build.sh").contains("df -g"), "Linux's df has no -g");
        assert!(!FILE.contains("pi-coding-agent") && FILE.contains("pavilion.image.version=\"4\""));
        let pi = include_str!("../images/pi/Dockerfile");
        assert!(pi.lines().any(|l| l == format!("FROM {TAG}")) && pi.contains("npm ci --omit=dev --ignore-scripts") && !pi.contains("npm install"));
        assert_eq!(pi.lines().filter(|l| l.starts_with("USER ")).last(), Some("USER agent"));
        let lock: serde_json::Value = serde_json::from_str(include_str!("../images/pi/package-lock.json")).unwrap();
        let (_, parts): (Vec<_>, Vec<_>) = lock["packages"].as_object().unwrap().iter().partition(|(k, _)| k.is_empty());
        assert!(parts.len() > 50);
        for (k, v) in parts { assert!(v["integrity"].as_str().is_some_and(|i| i.starts_with("sha512-")) && v["resolved"].as_str().is_some_and(|r| r.starts_with("https://registry.npmjs.org/")), "{k}"); }
        assert_eq!(lock["packages"][""]["dependencies"]["@earendil-works/pi-coding-agent"], "1.7.0");
        assert!(crate::ceiling::NODE_IMAGES.contains(&crate::agent::PI_IMAGE));
    }
}
