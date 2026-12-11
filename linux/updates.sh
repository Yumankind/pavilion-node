#!/bin/sh
# Cloud Pavilion: this computer's own packages, kept up to date when its ceiling says so (docs/MACHINES.md §4b point 7).
# pavilion-node isn't root and can't do this. An administrator installs this on purpose, with the command in the README
# ("Package updates on Linux"): it copies this file to a folder only root can write, checks the copy's published SHA-256
# and runs that copy with `install`. Run from anywhere the node's user could change it, `install` refuses.
#   /etc/pavilion-node/updates.sh     root's copy, started by an hourly systemd timer; `remove` takes it all off
#
# It takes nothing from pavilion-node, its user or the pavilion. It reads /etc/pavilion-node/ceiling itself:
#   updates: security-packages        the distribution's own security fixes (apt, dnf, zypper)
#   updates: all                      every package update
# and does nothing for anything else. Once a day, only while no pavilion work runs, with fixed commands and the sources
# this computer already has, signatures checked. Never the kernel or the boot loader, never a package removed, never a
# restart (it says when one is needed). Container programs wait while any container runs. A new level waits a day first.
# Once everything is downloaded it says `running`, and the node takes no new work; then it looks again whether anything
# runs, and only then installs. An install is never cut short: no time limit, and a shutdown waits for it (30 minutes).
# /var/lib/pavilion-updates (root's): `log`, and `result.json`, which pavilion-node reads.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
R=
export PATH LC_ALL=C
umask 022
DIR=$R/etc/pavilion-node S=$R/var/lib/pavilion-updates
LOG=$S/log UNITS=$R/etc/systemd/system
BOOT='linux-.*|kernel.*|raspberrypi-kernel.*|proxmox-kernel.*|pve-kernel.*|grub.*|shim.*|systemd-boot.*|u-boot.*|uboot.*|rpi-eeprom.*|flash-kernel.*|dracut.*|initramfs-tools.*|.*firmware.*|.*bootloader.*|.*microcode.*'
CONTAINERS='podman.*|crun.*|runc|conmon|containerd.*|docker.*|netavark|aardvark-dns|passt.*|slirp4netns|fuse-overlayfs|libkrun.*|krun.*|runsc|qemu.*'

root_only() { [ ! -L "$1" ] && case "$(stat -c '%u %a' "$1" 2>/dev/null)" in "0 "*[2367]?|"0 "*[2367]) return 1 ;; "0 "*) return 0 ;; *) return 1 ;; esac; }
# The file and every folder above it are root's alone.
root_path() { p=$1; case "$p" in /*) ;; *) return 1 ;; esac; while root_only "$p"; do [ "$p" != / ] || return 0; p=$(dirname "$p"); done; return 1; }
# The ceiling's `updates:`, as pavilion-node reads it (node/src/orders.rs `ceiling_line`): the first one at the left edge.
level() {
  [ -f "$DIR/ceiling" ] || { echo notify; return; }
  root_only "$DIR" && root_only "$DIR/ceiling" || { echo untrusted; return; }
  l=$(awk '{ sub(/\r$/, "") } NR == 1 { sub(/^\357\273\277/, "") } /^[ \t]/ || /^#/ { next }
    { i = index($0, " #"); if (i) $0 = substr($0, 1, i - 1); i = index($0, ":"); if (!i) next
      k = substr($0, 1, i - 1); v = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v)
      if (k == "updates") { print v; exit } }' "$DIR/ceiling")
  case "$l" in node-only|security-packages|all) echo "$l" ;; *) echo notify ;; esac
}
os() { sed -n 's/^ID=//p' "$R/etc/os-release" 2>/dev/null | tr -d "\"'" | head -1; }
like() { sed -n 's/^ID_LIKE=//p' "$R/etc/os-release" 2>/dev/null | tr -d "\"'" | head -1; }
# The distribution's own package manager, named by os-release; another one that happens to be installed is never used.
manager() {
  [ ! -e "$R/run/ostree-booted" ] || { echo none; return; }
  case " $(os) $(like) " in
    *" debian "*|*" ubuntu "*) set -- apt-get ;;
    *" fedora "*|*" rhel "*|*" centos "*) set -- dnf ;;
    *" suse "*|*" opensuse "*|*" sles "*|*" opensuse-"*) set -- zypper ;;
    *" arch "*|*" alpine "*) echo none; return ;;
    *) set -- apt-get dnf zypper ;;
  esac
  for m; do if command -v "$m" >/dev/null 2>&1; then echo "$m"; return; fi; done
  echo none
}
# Whether this distribution says which updates are security fixes. Where it doesn't, nothing is updated instead of everything.
cant() {
  case "$2" in
    none) echo "this distribution isn't supported: apt, dnf and zypper are"; return ;;
    zypper) case "$(os)" in opensuse-tumbleweed|opensuse-slowroll) echo "a rolling distribution is updated as a whole, by you"; return ;; esac ;;
    dnf) [ "$1" = all ] || case "$(os)" in fedora|rhel|almalinux|rocky|ol|amzn) ;; *) echo "this distribution doesn't say which updates are security fixes" ;; esac ;;
  esac
}
containers() { pgrep -f '(^|/)(conmon|containerd-shim[^ ]*|runsc[^ ]*) ' >/dev/null 2>&1; }
# Pavilion work: one of its sandboxes, or a program the node itself is running (five looks: it also asks short questions).
# A call between people has no program, so the node keeps a `sleep` running during one (live_calls.rs).
busy() {
  if pgrep -f '(^|/)conmon .*-n pav-' >/dev/null 2>&1; then return 0; fi
  for n in 1 2 3 4 5; do
    kids=; for p in $(pgrep -x pavilion-node || true); do kids=$kids$(pgrep -P "$p" || true); done
    [ -n "$kids" ] || return 1
    sleep 1
  done
  return 0
}

# result <state> [why]: what it did last stays beside it. Every word here is this script's own, or a checked package name.
result() {
  last=$(cat "$S/last" 2>/dev/null || true)
  printf '{"v":1,"state":"%s","why":"%s","level":"%s","at":%s,"from":%s,"held":%s,"last":%s}\n' "$1" "${2:-}" "$L" "$NOW" "${FROM:-0}" "$(cat "$S/held" 2>/dev/null || echo 0)" "${last:-null}" > "$S/result.new"
  mv -f "$S/result.new" "$S/result.json"
}
# Not now, and since when: pavilion-node warns after some days.
put_off() { [ -s "$S/held" ] || echo "$NOW" > "$S/held"; result busy "$1"; }
# Downloaded. The node reads `running` and takes no new work; then, is anything running? What came meanwhile goes first.
clear_to_install() {
  NOW=$(date +%s); result running; sleep 5
  if busy; then LATER="pavilion work is running"; return 1; fi
  if [ "$SKIP" = "$BOOT" ] && containers; then LATER="containers were started meanwhile"; return 1; fi
  trap : TERM # from here a shutdown waits: the shell goes on when the package manager is done
}
names() { grep -E '^[A-Za-z0-9][A-Za-z0-9.+:~_-]*$' "$1" | sort -u | head -20 | sed 's/.*/"&"/' | paste -s -d , -; }
installed() { if [ "$M" = apt-get ]; then dpkg-query -W -f '${binary:Package} ${Version}\n'; else rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n'; fi | sort; }
apt() { t=$1; shift; timeout $t apt-get -q -o "Dir::Etc::Preferences=$T/pref" -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"; }
# "Inst name [old] (new Label:release/suite [arch])" → name=new; for security only what comes from a security suite.
picked() {
  awk -v l="$L" '/^Inst / { if (l != "all" && $0 !~ /(Debian-Security|Ubuntu|UbuntuESM|UbuntuESMApps):[^ ,\/]*\/[a-z0-9-]*-security/) next
    n = $2; v = $0; if (!sub(/^[^(]*\(/, "", v)) next; sub(/[ )].*/, "", v)
    if (n ~ /^[a-z0-9][a-z0-9.+-]*(:[a-z0-9]+)?$/ && v ~ /^[0-9][0-9A-Za-z.+:~-]*$/ && v !~ /[+-]$/) print n "=" v }'
}

# Each returns 0 when done. What it leaves for a person goes to $T/left.
apt_run() {
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l APT_LISTCHANGES_FRONTEND=none
  # The security suite's own version is the one picked, also when the ordinary updates have a newer one.
  { cat "$R/etc/apt/preferences" 2>/dev/null || true; [ "$L" = all ] || printf '\n\nPackage: *\nPin: release a=*-security\nPin-Priority: 990\n'; } > "$T/pref"
  # Puts right what an earlier, interrupted run of anybody's left. Another package manager may hold the lock: five minutes.
  trap : TERM; n=0; until dpkg --force-confdef --force-confold --configure -a; do n=$((n + 1)); [ $n -lt 10 ] || { WHY="dpkg is in use, or was left half done and couldn't be put right"; return 1; }; sleep 30; done; trap - TERM
  timeout -k 60 900 apt-get -q -o DPkg::Lock::Timeout=120 update || { WHY="the package lists couldn't be fetched"; return 1; }
  if [ "$L" != all ] && ! apt-cache policy | grep -Eq 'l=Debian-Security|o=Ubuntu[A-Za-z]*,a=[a-z0-9-]*-security'; then WHY="this computer has no security source, so nothing says which updates are security fixes"; return 1; fi
  apt 900 -s upgrade > "$T/plan" || { WHY="the updates couldn't be planned"; return 1; }
  picked < "$T/plan" > "$T/all"
  grep -E "^($SKIP)(:[a-z0-9]+)?=" "$T/all" | sed 's/[:=].*//' > "$T/left" || true
  grep -Ev "^($SKIP)(:[a-z0-9]+)?=" "$T/all" > "$T/go" || return 0
  set -- $(cat "$T/go")
  apt 900 -s install --only-upgrade --no-remove "$@" > "$T/try" || { WHY="the updates don't fit together without removing a package"; return 1; }
  if grep -q '^Remv ' "$T/try" || grep -Eq "^Inst ($SKIP)(:[a-z0-9]+)? " "$T/try"; then WHY="they would change packages that are left for you"; return 1; fi
  apt '-k 60 2400' -y -d install --only-upgrade --no-remove "$@" || { WHY="the updates couldn't be downloaded"; return 1; }
  clear_to_install || return 1
  apt 0 -y --no-download install --only-upgrade --no-remove "$@" || { WHY="the updates failed"; return 1; }
}
dnf_run() {
  x=$(printf '%s' "$SKIP" | sed 's/\.\*/*/g; s/|/,/g')
  if [ "$L" = all ]; then set --; else set -- --security; fi
  timeout -k 60 3600 dnf -y --refresh "--setopt=*.gpgcheck=1" --setopt=best=False "--exclude=$x" upgrade --downloadonly "$@" || { WHY="the updates couldn't be downloaded"; return 1; }
  clear_to_install || return 1
  dnf -y "--setopt=*.gpgcheck=1" --setopt=best=False "--exclude=$x" upgrade "$@" || { WHY="the updates failed"; return 1; }
}
zypper_run() {
  if [ "$L" = all ]; then set --; else set -- --category security; fi
  zypp "timeout -k 60 3600" --download-only "$@" || { WHY="the updates couldn't be downloaded"; return 1; }
  clear_to_install || return 1
  zypp "" "$@" || { WHY="the updates failed"; return 1; }
}
zypp() {
  with=$1; shift
  for n in 1 2; do # 103: zypper updated itself first, and is asked again
    c=0; $with zypper --non-interactive patch --skip-interactive --no-recommends "$@" || c=$?
    case $c in 103) ;; 0|100|101|102) return 0 ;; *) return 1 ;; esac
  done
}
restart_needed() {
  [ -e "$R/run/reboot-required" ] && return 0
  case "$M" in dnf) dnf needs-restarting -r 2>/dev/null | grep -q 'Reboot is required' ;; zypper) c=0; zypper needs-rebooting >/dev/null 2>&1 || c=$?; [ $c = 102 ] ;; *) return 1 ;; esac
}

run() {
  mkdir -p "$S"
  exec 9> "$R/run/pavilion-updates.lock"
  flock -n 9 || { echo "already running"; return 0; }
  L=$(level) NOW=$(date +%s) WHY= FROM=0 LATER=
  # The lock is ours, so a run that still says `running` was cut short (the power went): said, and put right today.
  if grep -q '"state":"running"' "$S/result.json" 2>/dev/null; then
    printf '{"at":%s,"ok":false,"why":"it was cut short","count":0,"names":[],"left":[],"restart":false}' "$NOW" > "$S/last"; rm -f "$S/day"; result on
  fi
  case "$L" in security-packages|all) ;; untrusted) rm -f "$S/level" "$S/held"; result off "the ceiling isn't root's alone"; return 0 ;; *) rm -f "$S/level" "$S/held"; result off; return 0 ;; esac
  M=$(manager)
  why=$(cant "$L" "$M"); [ -z "$why" ] || { result none "$why"; return 0; }
  read -r was since 2>/dev/null < "$S/level" || { was= since=; }
  if [ "$was" != "$L" ] || [ "$since" -gt "$NOW" ]; then since=$NOW; echo "$L $NOW" > "$S/level"; rm -f "$S/day"; fi
  FROM=$((since + 86400))
  [ "$NOW" -ge "$FROM" ] || { result waiting; return 0; }
  day=$(cat "$S/day" 2>/dev/null || echo 0); if [ "$day" -le "$NOW" ] && [ $((NOW - day)) -lt 72000 ]; then return 0; fi
  if busy; then put_off "pavilion work is running"; return 0; fi
  SKIP=$BOOT
  if containers; then
    [ "$M" != zypper ] || { put_off "containers are running, and zypper can't leave their programs out"; return 0; }
    SKIP="$BOOT|$CONTAINERS"
  fi
  echo "$NOW" > "$S/day"
  T=$(mktemp -d "$R/run/pavilion-updates.XXXXXX"); trap 'rm -rf "$T"' EXIT
  : > "$T/left"; installed > "$T/before"
  if [ -f "$LOG" ]; then tail -c 500000 "$LOG" > "$T/log"; cat "$T/log" > "$LOG"; else (umask 077; : > "$LOG"); fi
  echo "== $(date -u +%Y-%m-%dT%H:%M:%SZ) updates: $L" >> "$LOG"
  ok=true; case "$M" in apt-get) apt_run ;; dnf) dnf_run ;; zypper) zypper_run ;; esac >> "$LOG" 2>&1 9>&- < /dev/null || ok=false
  if [ -n "$LATER" ]; then rm -f "$S/day"; put_off "$LATER"; return 0; fi # what is downloaded stays; again within two hours
  rm -f "$S/held"
  installed > "$T/after"; comm -13 "$T/before" "$T/after" | sed 's/ .*//' > "$T/new"
  if restart_needed; then re=true; else re=false; fi
  NOW=$(date +%s)
  printf '{"at":%s,"ok":%s,"why":"%s","count":%s,"names":[%s],"left":[%s],"restart":%s}' "$NOW" "$ok" "$WHY" "$(sort -u "$T/new" | grep -c . || true)" "$(names "$T/new")" "$(names "$T/left")" "$re" > "$S/last.new"
  mv -f "$S/last.new" "$S/last"
  result on
}

case "${1:-}" in
  run) [ "$(id -u)" = 0 ] || exit 1; run ;;
  install)
    [ "$(id -u)" = 0 ] || { echo "run with sudo: sudo sh $0 install"; exit 1; }
    [ -d "$UNITS" ] && command -v systemctl >/dev/null || { echo "This needs systemd. Nothing was installed."; exit 1; }
    root_path "$0" || { echo "Not from here: somebody besides root could change $0. Install it with the command in pavilion-node's README (Package updates on Linux), which checks it first. Nothing was installed."; exit 1; }
    L=$(level); why=$(cant "$L" "$(manager)")
    [ "$(manager)" != none ] || { echo "Not here: $why. Nothing was installed."; exit 1; }
    for d in "$DIR" "$S"; do install -d -m 0755 "$d"; root_only "$d" || { echo "$d must be root's, and writable only by root. Nothing was installed."; exit 1; }; done
    # A new file, renamed over: never through a link somebody left there.
    t=$(mktemp "$DIR/.updates.XXXXXX"); cat "$0" > "$t"; chmod 0755 "$t"; mv -f "$t" "$DIR/updates.sh"
    printf '[Unit]\nDescription=Cloud Pavilion: package updates this computer'\''s ceiling asks for\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nExecStart=/bin/sh /etc/pavilion-node/updates.sh run\nNice=10\nIOSchedulingClass=idle\nTimeoutStartSec=infinity\nKillMode=mixed\nTimeoutStopSec=30min\n' > "$UNITS/pavilion-updates.service"
    printf '[Unit]\nDescription=Cloud Pavilion: look for package updates\n\n[Timer]\nOnCalendar=hourly\nRandomizedDelaySec=45min\n\n[Install]\nWantedBy=timers.target\n' > "$UNITS/pavilion-updates.timer"
    systemctl daemon-reload; systemctl enable --now pavilion-updates.timer >/dev/null
    case "$L" in
      security-packages|all) if [ -n "$why" ]; then echo "Installed, but with updates: $L it does nothing here: $why."
        else echo "Installed. From tomorrow, once a day while no pavilion work runs, it installs $([ "$L" = all ] && echo "every package update" || echo "this distribution's security fixes"). Never the kernel or boot loader, never a restart."; fi ;;
      *) echo "Installed. It does nothing until $DIR/ceiling says updates: security-packages or updates: all." ;;
    esac
    echo "Log: /var/lib/pavilion-updates/log. To stop it: sudo sh /etc/pavilion-node/updates.sh remove" ;;
  remove)
    [ "$(id -u)" = 0 ] || { echo "run with sudo: sudo sh $0 remove"; exit 1; }
    systemctl disable --now pavilion-updates.timer >/dev/null 2>&1 || true # an update that is running finishes
    rm -f "$UNITS/pavilion-updates.timer" "$UNITS/pavilion-updates.service" "$DIR/updates.sh"; rm -rf "$S"
    systemctl daemon-reload 2>/dev/null || true
    echo "Removed. Packages are updated only by you, or by what this computer already had." ;;
  *) echo "usage: sudo sh updates.sh install | remove"; exit 2 ;;
esac
