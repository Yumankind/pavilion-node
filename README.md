# pavilion-node

Your own machine in a [Cloud Pavilion](https://cloudpavilion.net): a Mac, a Linux server, a GPU box. Work from the
pavilion runs in a **fresh sandbox per job**, never on the machine itself. Secrets stay outside the sandbox: the
pavilion's Gate adds them on the way out, so the machine never holds them.

A single Rust binary; no Node.js on the host.

> **Status: 0.2, early.** It runs end to end on Apple Silicon Macs (Apple `container`) and on Linux with Podman and
> gVisor or krun. **Windows is built but has never run on a real Windows PC** ([windows/TESTING.md](windows/TESTING.md)).
> It hasn't had an outside security review yet. Read [docs/DESIGN.md](docs/DESIGN.md) before you run it anywhere that
> matters.

## Install

**On a Mac** (from 0.4.0): download `pavilion-node-<version>-macos.dmg` from
[Releases](https://github.com/Yumankind/pavilion-node/releases), open it and double-click **Pavilion Node**. It installs
itself, asks for the code from **Machines › Add a machine**, and adds its firewall rule.

In a terminal, macOS and Linux:

```bash
curl -fsSL https://cloudpavilion.net/install.sh | sh
```

The script downloads this release from GitHub and checks every file against the SHA-256 written into the script
itself before installing anything. On a Mac it installs **Pavilion Node.app** (signed with Developer ID and notarized
by Apple) where a copy already is, else into `~/Applications`, and links `pavilion-node` into `~/.local/bin`; on Linux it installs a static binary
there. No `sudo`. Read it first if you like: <https://cloudpavilion.net/install.sh>.

Or download a file from [Releases](https://github.com/Yumankind/pavilion-node/releases) yourself. Each release has
`SHA256SUMS` and `SHA256SUMS.minisig`, signed with the release key:

```
RWTFbaGv2Pk4rXnW5bojYI2r/IajDkh2vugycbtHAcvR2qBn8w7Nuy1A
```

```bash
minisign -Vm SHA256SUMS -P <the key above> && shasum -a 256 -c SHA256SUMS --ignore-missing
```

Then join it from your pavilion: **Machines › Add a machine** gives you the command, `pavilion-node join …`.

## Updates

`pavilion-node update --check` looks for a newer release; the node installs one by itself only if the machine's
root-owned ceiling says `updates: node-only` or higher. `security-packages` and `all` also update the computer's own
packages on Linux, while no work runs, with a script an administrator installs (below). On a Mac and on Windows they
update only the node. What each system does:
[docs/MACHINES.md §4b](../docs/MACHINES.md), point 7.

Two keys, each able to do one thing:

- **The release key says what to install.** Each release has `release.json` (version, and each platform's file with
  its SHA-256 and size), signed by a key in [`release/release-keys.json`](release/release-keys.json): the
  maintainer's YubiKey (`release.json.sig`, ES256 or Ed25519; a PIN and a touch per signature) or, until it is
  retired, the minisign key above (`release.json.minisig`).
- **The freshness key says it is still current.** `freshness.json` names that exact `release.json` (version and
  SHA-256) and lasts at most 90 days; the `freshness` workflow signs it again every month with the key in
  [`release/freshness.pub`](release/freshness.pub). On its own it can't make a machine install anything.

The node checks both, refuses anything older than what it has already seen, and checks the downloaded file's SHA-256
(and on a Mac the app's Developer ID signature) before swapping it in. Check a release yourself with
`release/verify-release.sh release.json` (OpenSSL 3, minisign).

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

## What it does

- **Joins a pavilion** with a one-time code or link and a 6-digit code you confirm in the console. The machine checks
  the owner's own signature on that confirmation and pins the pavilion's and the owner's keys.
- **Reports an inventory:** OS, CPU, memory, GPU, sandbox runtimes, agent CLIs and local models. No serial numbers,
  MAC addresses or user names. `pavilion-node inventory` prints exactly what it sends.
- **Runs signed jobs.** Each one gets a new VM (macOS) or gVisor/krun sandbox (Linux) on its own host-only network,
  with fixed memory and CPUs, no host folders and no DNS. It's removed afterwards.
- **Agent work on your own plans and keys.** `pavilion-node accounts add claude|codex|gemini <label>` signs a slot in on
  this machine; `pavilion-node accounts key anthropic|openai|google <label>` keeps your own API key as one (read from
  stdin). Both stay here. **Pavilion Accounts** (`pavilion-node accounts app`; macOS, Linux, Windows) shows each one's
  usage and lets you set the order your work uses them in ([docs/ACCOUNTS-APP.md](../docs/ACCOUNTS-APP.md)). Agent jobs
  run in the worker image (`images/dev/build.sh` builds it).
- **A broker per job** is the sandbox's only way out. `http://<broker>/<SECRET>/<host>/<path>` goes to the Gate,
  signed by this machine's key; the Gate adds the secret and scrubs it from the reply.
- **Devices and media:** cameras, microphones, Bluetooth and local-network devices the owner allows in the local
  ceiling (`macos/ceiling.example`), and local models (`pavilion-node models`).
- **A resource guard** watches memory pressure, swap and free disk every 2 seconds, never overcommits memory, and
  stops jobs before the host runs out.
- **An exposure check** starts a throwaway sandbox and tries to reach this machine's own services. It refuses jobs
  while anything answers.

## Use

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
pavilion-node pause              # take no pavilion work at all (and stop running sandboxes) until…
pavilion-node resume             # …you say so, here; nothing the pavilion sends can undo a pause
pavilion-node version
```

**Watching it work (optional).** For a computer with a person at it. `top` and the Pavilion Monitor window only read:
they open no port, show no keys or job output, and can't start or stop anything (`pause` does that). Most machines run
unwatched and never need either. More in [docs/DESIGN.md](docs/DESIGN.md#watching-it-work-top-and-pavilion-monitor).

**Load the firewall rule once per machine.** The node runs no jobs until a sandbox can reach nothing on this computer
(`pavilion-node exposure` checks, over IPv4 and IPv6); the installer prints the command. **Unless the ceiling
file has an `images:` line, the node runs only its own images** (Alpine for command jobs, its worker images, and the images set in its `config.json`);
anything else the owner lists in the ceiling's `jobs: images:` (`images: any` allows every image).

**macOS** (Apple Silicon for jobs) needs Apple [`container`](https://github.com/apple/container), plus the firewall
rule that keeps sandboxes away from your Mac's own services:

```bash
sudo pf/install.sh            # loads pf/pavilion.conf and keeps it after restarts; `remove` undoes it
```

**Linux** needs Podman, with krun (and `/dev/kvm`) or gVisor's `runsc`. Plain runc/crun is refused for pavilion jobs.
The firewall rule is nftables: `sudo linux/firewall.sh` (the installer puts it in `~/.local/share/pavilion-node/firewall/`).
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
