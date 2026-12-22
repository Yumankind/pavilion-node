#!/bin/sh
# Cloud Pavilion: keep job sandboxes away from this Mac's own services (docs/MACHINES.md §12, finding 3).
# Loads node/pf/pavilion.conf into the packet filter, under Apple's own anchor (com.apple/*, which /etc/pf.conf already
# evaluates), turns the packet filter on, and adds a small launchd job so the rule comes back after a restart.
# It doesn't edit /etc/pf.conf.
#
#   sudo node/pf/install.sh            install and load
#   sudo node/pf/install.sh remove     unload and uninstall
#   sudo node/pf/install.sh live       also install the live-session helper (docs/LIVE.md §11b), for the user who ran sudo
#   sudo node/pf/install.sh live-remove
set -eu
# The system's own tools: run with sudo, the PATH may start with folders this user can write (Homebrew's).
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
[ "$(id -u)" = 0 ] || { echo "run with sudo: sudo $0 $*"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
ANCHOR_FILE=/etc/pf.anchors/cloudpavilion
PLIST=/Library/LaunchDaemons/com.cloudpavilion.pf.plist

HELPER=/Library/PrivilegedHelperTools/pavilion-live-pf
SUDOERS=/etc/sudoers.d/pavilion-live-pf
if [ "${1:-}" = live ]; then
  who=${SUDO_USER:-}
  case "$who" in ""|root|*[!a-zA-Z0-9._-]*) echo "run it with sudo from the account pavilion-node runs as"; exit 1 ;; esac
  # A sudoers rule without a password is only as safe as the file it names: the folder must be root's and no one else's
  # to write (not /usr/local, which Homebrew gives the user).
  dir=$(dirname "$HELPER")
  [ "$(stat -f '%Su %Lp' "$dir")" = "root 755" ] || { echo "$dir must be owned by root with mode 755"; exit 1; }
  install -m 0755 -o root -g wheel "$HERE/live-pf.sh" "$HELPER"
  tmp=$(mktemp)
  printf '%s ALL=(root) NOPASSWD: %s\n' "$who" "$HELPER" > "$tmp"
  visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; echo "the sudoers line didn't check"; exit 1; }
  install -m 0440 -o root -g wheel "$tmp" "$SUDOERS"; rm -f "$tmp"
  echo "Installed $HELPER; $who may run it, and only it, without a password. Reload the base rules too: sudo $0"
  exit 0
fi
if [ "${1:-}" = live-remove ]; then
  # The helper knows which rules it loaded: it takes them out before it goes itself.
  if [ -x "$HELPER" ]; then "$HELPER" flush-stale >/dev/null 2>&1 || true; fi
  rm -f "$SUDOERS" "$HELPER"
  for a in $(pfctl -a com.apple/pavilion -sA 2>/dev/null | grep 'pavilion/live/' || true); do pfctl -q -a "$a" -F all 2>/dev/null || true; done
  echo "Removed the live-session helper. Live sessions can't start on this machine until it's back."
  exit 0
fi

if [ "${1:-}" = remove ]; then
  launchctl bootout system "$PLIST" 2>/dev/null || true
  rm -f "$PLIST" "$ANCHOR_FILE"
  pfctl -a com.apple/pavilion -F rules 2>/dev/null || true
  echo "Removed. Job sandboxes can reach this Mac's services again; pavilion-node will refuse jobs until it's back."
  exit 0
fi

install -m 0644 -o root -g wheel "$HERE/pavilion.conf" "$ANCHOR_FILE"

# The main ruleset must contain Apple's anchor point, or rules under it are never evaluated.
if ! pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then pfctl -q -f /etc/pf.conf; fi
pfctl -q -a com.apple/pavilion -f "$ANCHOR_FILE"
pfctl -q -E 2>/dev/null || true

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.cloudpavilion.pf</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"' || pfctl -q -f /etc/pf.conf; pfctl -q -a com.apple/pavilion -f $ANCHOR_FILE; pfctl -q -E</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
chmod 0644 "$PLIST"; chown root:wheel "$PLIST"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

echo "Loaded. Rules now in place:"
pfctl -a com.apple/pavilion -sr
echo "Check from a sandbox:  pavilion-node exposure"
