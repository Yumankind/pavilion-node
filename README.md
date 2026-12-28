<p align="center">
  <img src="assets/banner.webp" alt="pavilion-node: your own machine in your AI factory. A fresh sandbox for every job. Your secrets stay outside it." width="100%">
</p>

**Turn your own Mac or Linux machine into a node of your AI software factory.** Your agents get their work from
[Cloud Pavilion](https://cloudpavilion.net) and do it on your machine: a Mac on your desk, a Linux server, a GPU box.
Each job runs in a fresh sandbox, never on the machine itself, and the pavilion's secrets stay outside it. It is one Rust
program, with no Node.js on the host.

[![Latest release](https://img.shields.io/github/v/release/Yumankind/pavilion-node?label=release)](https://github.com/Yumankind/pavilion-node/releases)
[![ci](https://github.com/Yumankind/pavilion-node/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Yumankind/pavilion-node/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/github/license/Yumankind/pavilion-node?label=licence)](LICENSE)
![Runs on macOS and Linux](https://img.shields.io/badge/runs%20on-macOS%20%7C%20Linux-262f3b)

![A terminal: install pavilion-node, join a pavilion with a code, then pavilion-node top](assets/terminal.gif)

<sub>The words are the program's own. The names, folders, codes and figures are examples, and the last
screen is shortened.</sub>

> **Status: 0.7, still early.** Read this before you run it anywhere that matters, then [docs/DESIGN.md](docs/DESIGN.md).
>
> - **No outside security review yet.**
> - **Mac:** runs end to end on Apple silicon. An Intel Mac can join, but it runs no jobs.
> - **Linux:** works in our tests, which run inside Docker with Podman and gVisor. Podman as an ordinary user hasn't been
>   tried on a real server: sandboxes there may not reach their broker.
> - **Windows:** built, but never run on a real Windows PC ([windows/TESTING.md](windows/TESTING.md)).

## Start in three steps

You need a pavilion (make one at [cloudpavilion.net](https://cloudpavilion.net)) and a machine from
[What you need](#what-you-need).

**1. Install it.** On a Mac, download `pavilion-node-<version>-macos.dmg` from
[Releases](https://github.com/Yumankind/pavilion-node/releases), open it and double-click **Pavilion Node**. It installs
itself, asks for your code and adds its firewall rule. Or, in a terminal on macOS or Linux:

```bash
curl -fsSL https://cloudpavilion.net/install.sh | sh
```

If you used the terminal, run the `sudo` command the installer prints. It loads the firewall rule, once per machine. The
node runs no jobs without it.

**2. Join your pavilion.** In the console, open **Machines › Add a machine** and copy the command it gives you. The machine
shows 6 digits; type them in the console.

```bash
pavilion-node join XXXX-XXXX
```

**3. Check it, then give it work.** The node now runs in the background and starts again at every login. Give your pavilion a
task, and watch the job run here.

```bash
pavilion-node status      # which pavilion, which machine, and its limits
pavilion-node exposure    # can a sandbox reach anything on this computer?
pavilion-node top         # the work, live
```

Changed your mind? `pavilion-node pause` stops all of it, and only `pavilion-node resume`, on this machine, starts it again.

### What you need

| | Mac | Linux |
|---|---|---|
| System | macOS 14 or later | x86_64 or ARM64, any distribution (one static program) |
| To run jobs | Apple silicon, and Apple's [`container`](https://github.com/apple/container) (`brew install container`; it needs macOS 26) | Podman, with gVisor (`runsc`), or krun and `/dev/kvm` |
| Firewall rule | your password, once | nftables, and `sudo`, once |
| Free disk | 15 GB or more | 15 GB or more |

## What it does for you

- **Uses the computer you already have.** Code, builds and agent work run on your own hardware.
- **Works with your own AI plans and keys.** Sign in to Claude, Codex or Gemini here, or keep your own API key here. Both
  stay on this machine.
- **Lends devices and local models, if you say so.** Cameras, microphones, Bluetooth, devices on your network, and models
  for pictures, speech and music.
- **Never takes over the computer.** A guard checks memory and disk every 2 seconds, and stops jobs before the computer
  runs out.
- **Shows you what it is doing.** `pavilion-node top` in a terminal, or the Pavilion Monitor window on a Mac.

![Pavilion Monitor on a Mac: processor, memory, network and sandboxes, and the work running now](assets/monitor.webp)

<sub>The Pavilion Monitor window, with example data.</sub>

## How it keeps you safe

![How a job reaches the outside: the sandbox calls its broker, the broker signs the request, the Gate adds the secret and calls the API](assets/how-it-works.webp)

<sub>A drawing of the path in [docs/DESIGN.md](docs/DESIGN.md).</sub>

- **A sandbox per job.** A new small VM on a Mac; gVisor, or a small VM with krun, on Linux. It has fixed memory and CPUs, no
  folders of yours and no DNS, and it is removed afterwards. The steps of one task can share a warm sandbox for a while,
  never across projects.
- **Secrets stay in the pavilion.** Its Gate adds a secret to a request on the way out and removes it from the reply. The
  machine never holds it.
- **Your machine always calls out.** It opens no ports, and there is no SSH from the pavilion.
- **Only signed work.** Each job is signed by your pavilion's key. On a machine joined since 3 December 2026, a command also
  needs the signature of a person's own device.
- **You set the limit, on the machine.** A file that only an administrator can change, the *ceiling*, says what may run and
  which devices may be used. The cloud can never raise it.
- **It checks itself.** It starts a throwaway sandbox that tries to reach this computer's own services, and refuses jobs
  while anything answers.

What it does **not** protect you from is in [Limits to know](docs/DESIGN.md#limits-to-know).

Everything below is the detail: [install and verify](#install-in-detail) · [updates](#updates) ·
[what it does](#what-it-does-in-detail) · [commands](#commands) · [each system](#each-system) ·
[build and test](#building-and-testing)

## Install, in detail

**On a Mac, with the disk image** (from 0.4.0): it installs itself, asks for the code from **Machines › Add a machine**, and
adds its firewall rule.

**With the script,** on macOS and Linux: it downloads this release from GitHub and checks every file against the SHA-256
written into the script itself before installing anything. On a Mac it installs **Pavilion Node.app** (signed with Developer
ID and notarized by Apple) where a copy already is, else into `~/Applications`, and links `pavilion-node` into
`~/.local/bin`. On Linux it installs a static binary there. The script itself uses no `sudo`. Read it first if you like:
<https://cloudpavilion.net/install.sh>.

**By hand:** download a file from [Releases](https://github.com/Yumankind/pavilion-node/releases) yourself. Each release has
`SHA256SUMS` and `SHA256SUMS.minisig`, signed with the release key:

```
RWTFbaGv2Pk4rXnW5bojYI2r/IajDkh2vugycbtHAcvR2qBn8w7Nuy1A
```

```bash
minisign -Vm SHA256SUMS -P <the key above> && shasum -a 256 -c SHA256SUMS --ignore-missing
```

Then join it from your pavilion: **Machines › Add a machine** gives you the command, `pavilion-node join …`.

## Updates

`pavilion-node update --check` looks for a newer release. The node installs one by itself only if the machine's root-owned
ceiling says `updates: node-only` or higher, and then it waits 7 days after the release by default (`update_wait_days` in its
`config.json`, 2 to 90). `security-packages` and `all` also update the computer's own packages on Linux, while no work runs,
with a script an administrator installs (below). On a Mac and on Windows they update only the node.

Two keys, each able to do one thing:

- **The release key says what to install.** Each release has `release.json` (version, and each platform's file with its
  SHA-256 and size), signed by a key in [`release/release-keys.json`](release/release-keys.json). Today that is the minisign
  key above (`release.json.minisig`). A key inside the maintainer's YubiKey is planned to replace it (`release.json.sig`,
  ES256 or Ed25519; a PIN and a touch per signature), and the node can already check one.
- **The freshness key says it is still current.** `freshness.json` names that exact `release.json` (version and SHA-256) and
  lasts at most 90 days; the `freshness` workflow signs it again every month with the key in
  [`release/freshness.pub`](release/freshness.pub). On its own it can't make a machine install anything.

The node checks both, refuses anything older than what it has already seen, and checks the downloaded file's SHA-256 (and on a
Mac the app's Developer ID signature) before swapping it in. Check a release yourself with
`release/verify-release.sh release.json` (OpenSSL 3, minisign).

What changed in each release: [CHANGELOG.md](CHANGELOG.md).

### Package updates on Linux

With `updates: security-packages` or `updates: all` in `/etc/pavilion-node/ceiling`, a root-owned script installs the
distribution's own updates (apt, dnf, zypper) once a day while no work runs. Never the kernel, never a restart.

1. As the node's user, `pavilion-node update helper` writes the script.
2. Read it. Then run this as an administrator, with that user's path. Take it from the README of the version you run, in
   the public repository or the signed release, not from the computer itself. It copies the script where only root can
   write, checks the copy and runs only that copy:

```sh
sudo sh -c 'set -eu; d=$(mktemp -d /run/pavilion-install.XXXXXX); trap "rm -rf $d" EXIT
cat "$1" > "$d/updates.sh"
echo "e3a3c8a84811b64a98ae38c92606da8fdfafb5f3e89634ad0035fe2fd90bb0b4  $d/updates.sh" | sha256sum -c -
sh "$d/updates.sh" install' sh ~/.local/share/pavilion-node/updates.sh
```

`sudo sh /etc/pavilion-node/updates.sh remove` takes it off.

It has been tried only with stand-in package managers, never on a real Linux computer.

## What it does, in detail

- **Joins a pavilion** with a one-time code or link and a 6-digit code you confirm in the console. The machine checks the
  owner's own signature on that confirmation and pins the pavilion's and the owner's keys.
- **Reports an inventory:** OS, CPU, memory, GPU, sandbox runtimes, agent CLIs and local models. No serial numbers, MAC
  addresses or user names. `pavilion-node inventory` prints exactly what it sends.
- **Runs signed jobs.** Each one gets a new VM (macOS) or gVisor/krun sandbox (Linux) on its own host-only network, with fixed
  memory and CPUs, no host folders and no DNS. It's removed afterwards. The steps of one task can share a
  [warm sandbox](docs/DESIGN.md#warm-sandboxes).
- **Agent work on your own plans and keys.** `pavilion-node accounts add claude|codex|gemini <label>` signs a slot in on this
  machine; `pavilion-node accounts key anthropic|openai|google <label>` keeps your own API key as one (read from stdin). Both
  stay here. **Pavilion Accounts** (`pavilion-node accounts app`; macOS, Linux, Windows) shows each one's usage and lets you
  set the order your work uses them in. Agent jobs run in the worker image (`images/dev/build.sh` builds it).
- **A broker per job** is the sandbox's only way out. `http://<broker>/<SECRET>/<host>/<path>` goes to the Gate, signed by this
  machine's key; the Gate adds the secret and scrubs it from the reply.
- **Devices and media:** cameras, microphones, Bluetooth and local-network devices the owner allows in the local ceiling
  ([`macos/ceiling.example`](macos/ceiling.example)), and local models (`pavilion-node models`).
- **A resource guard** watches memory pressure, swap and free disk every 2 seconds, never overcommits memory, and stops jobs
  before the host runs out.
- **An exposure check** starts a throwaway sandbox and tries to reach this machine's own services. It refuses jobs while
  anything answers.

## Commands

```bash
pavilion-node join XXXX-XXXX     # the code from Machines › Add a machine; type the 6-digit code it shows.
                                 # It then runs in the background and starts again at every login (the service)
pavilion-node service status     # does it start by itself, and is it running? (install | uninstall)
pavilion-node run                # stay connected and take jobs, in this terminal (one run per computer)
pavilion-node status             # which pavilion, which machine, the guard and the ceiling
pavilion-node top                # what this computer does, live: VMs, work, guard, CPU, memory, drives, Gate
pavilion-node monitor            # macOS: the same in a window and the menu bar (Pavilion Monitor)
pavilion-node status --json      # the same as JSON; --follow prints one line every 2 s
pavilion-node inventory          # what this machine reports
pavilion-node exposure           # can a sandbox reach this machine's services?
pavilion-node storage /Volumes/VMs/pavilion   # keep VM data on an external APFS drive (macOS)
pavilion-node pavilions          # the pavilions this computer works for; `join` again adds one, `leave <pavilion>` takes it out
pavilion-node pause              # take no pavilion work at all (and stop running sandboxes) until…
pavilion-node resume             # …you say so, here; nothing the pavilion sends can undo a pause
pavilion-node version
```

**Watching it work (optional).** For a computer with a person at it. `top` and the Pavilion Monitor window open no port and
show no keys or job output. Most machines run unwatched and never need either. More in
[docs/DESIGN.md](docs/DESIGN.md#watching-it-work-top-and-pavilion-monitor).

**Load the firewall rule once per machine.** The node runs no jobs until a sandbox can reach nothing on this computer
(`pavilion-node exposure` checks, over IPv4 and IPv6); the installer prints the command.

**Which images may run.** Unless the ceiling file has an `images:` line, the node runs only its own images (Alpine for command
jobs, its worker images, and the images set in its `config.json`). Anything else, the owner lists in the ceiling's
`jobs: images:` (`images: any` allows every image).

## Each system

**macOS** (Apple silicon for jobs) needs Apple [`container`](https://github.com/apple/container), plus the firewall rule that
keeps sandboxes away from your Mac's own services:

```bash
sudo pf/install.sh            # loads pf/pavilion.conf and keeps it after restarts; `remove` undoes it
```

**Linux** needs Podman, with krun (and `/dev/kvm`) or gVisor's `runsc`. Plain runc/crun is refused for pavilion jobs. The
firewall rule is nftables: `sudo linux/firewall.sh` (the installer puts it in `~/.local/share/pavilion-node/firewall/`).
`test/linux/` runs the node inside Docker (privileged, with Podman and gVisor) for testing.

**Windows** (untested): WSL2 for job sandboxes, `windows/install.ps1` for the firewall rules, and the plan in
[windows/TESTING.md](windows/TESTING.md).

## Building and testing

```bash
cargo test
cargo build --release
macos/build-app.sh            # Pavilion Node.app, with the device helper (ad-hoc signed unless SIGN_IDENTITY is set)
```

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Found a security problem? See [SECURITY.md](SECURITY.md); please don't open a public issue.
