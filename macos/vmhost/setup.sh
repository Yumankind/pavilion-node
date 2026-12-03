#!/bin/sh
# Prepares this macOS VM as a Cloud Pavilion Xcode image (docs/MACHINES.md §14b). Run ONCE, inside the VM's window that
# `pavilion-node macos-image prepare <name>` opened, in Terminal, as the admin account you made in Setup Assistant:
#
#   sh "/Volumes/My Shared Files/kit/setup.sh"
#
# It asks for that account's password once (sudo). What it does:
#   1. copies Xcode from the Mac (shared read-only as "Xcode.app"), accepts its licence, runs its first launch;
#   2. imports the iOS simulator the node downloaded beside this script (kit/platform/*.dmg), only if asked for:
#      builds need none (the iOS SDK is in Xcode), and the DMG is deleted once imported;
#   3. makes `agent`, a standard (not admin) account that jobs run as, with a random password nobody keeps, and logs
#      it in automatically at boot (the Simulator needs a logged-in session);
#   4. installs the guest program (root-owned, so jobs can't replace it on disk) and starts it at agent's login;
#   5. stops sleep, Spotlight indexing and automatic updates, which would only slow jobs down.
# The VM has no network: nothing here downloads anything. Then shut the VM down (Apple menu › Shut Down) and run
# `pavilion-node macos-image finish <name>` on the Mac.
set -eu
S="/Volumes/My Shared Files"
K="$S/kit"
say() { printf '\n== %s\n' "$*"; }
[ "$(id -u)" != 0 ] || { echo "Run this as the admin account, not as root."; exit 1; }
[ "$(id -un)" != agent ] || { echo "Run this as the admin account you made in Setup Assistant, not as agent."; exit 1; }
[ -d "$S/Xcode.app" ] || { echo "Xcode isn't shared into this VM: start it with pavilion-node macos-image prepare."; exit 1; }
sudo -v

say "1/5 Xcode"
if [ -f "$K/share-xcode" ]; then
  # macos_vm.share_xcode on (MACHINES §14b): this Mac's Xcode stays on the Mac, shared read-only into every VM.
  X="$S/Xcode.app"
else
  sudo rm -rf /Applications/Xcode.app
  sudo ditto "$S/Xcode.app" /Applications/Xcode.app
  sudo xattr -dr com.apple.quarantine /Applications/Xcode.app 2>/dev/null || true
  X=/Applications/Xcode.app
fi
sudo xcode-select -s "$X"
sudo xcodebuild -license accept
sudo xcodebuild -runFirstLaunch

say "2/5 the iOS platform and simulator"
found=0
for d in "$K"/platform/*.dmg; do
  [ -f "$d" ] || continue
  found=1
  sudo xcodebuild -importPlatform "$d"
done
[ "$found" = 0 ] || echo "(the node deletes the platform DMG on the Mac once the image is checked)"
[ "$found" = 1 ] || echo "No simulator in this image: builds and archives don't need one (prepare --simulator adds it)."

say "3/5 the job account (agent), logged in at boot"
if ! id agent >/dev/null 2>&1; then
  P=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24)
  sudo sysadminctl -addUser agent -fullName "Pavilion job" -password "$P"
  sudo sysadminctl -autologin set -userName agent -password "$P"
  P=""
fi
if dseditgroup -o checkmember -m agent admin >/dev/null 2>&1; then echo "agent must not be an admin: remove it from the admin group."; exit 1; fi

say "4/5 the guest program"
sudo mkdir -p /usr/local/libexec/pavilion
sudo cp "$K/pavilion-vmguest" /usr/local/libexec/pavilion/pavilion-vmguest
sudo chown -R root:wheel /usr/local/libexec/pavilion
sudo chmod 755 /usr/local/libexec/pavilion /usr/local/libexec/pavilion/pavilion-vmguest
sudo xattr -d com.apple.quarantine /usr/local/libexec/pavilion/pavilion-vmguest 2>/dev/null || true
sudo cp "$K/com.cloudpavilion.vmguest.plist" /Library/LaunchAgents/com.cloudpavilion.vmguest.plist
sudo chown root:wheel /Library/LaunchAgents/com.cloudpavilion.vmguest.plist
sudo chmod 644 /Library/LaunchAgents/com.cloudpavilion.vmguest.plist

say "5/5 no sleep, no indexing, no automatic updates"
sudo pmset -a sleep 0 displaysleep 0 disksleep 0 || true
sudo mdutil -a -i off >/dev/null 2>&1 || true
sudo softwareupdate --schedule off >/dev/null 2>&1 || true
sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool false || true
date -u +%Y-%m-%dT%H:%M:%SZ | sudo tee /usr/local/libexec/pavilion/image-ready >/dev/null

say "Done. Shut this VM down now (Apple menu › Shut Down), then on the Mac: pavilion-node macos-image finish <name>"
