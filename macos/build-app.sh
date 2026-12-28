#!/bin/bash
# Builds "Pavilion Node.app": the node plus its device helper and the monitor window (Contents/Helpers/Pavilion
# Monitor.app, docs/MACHINES.md §5d), in one signed bundle, so macOS gives camera, microphone,
# screen, Bluetooth, Local Network and location permission to "Pavilion Node" (docs/DEVICES.md §4, docs/MACHINES.md §5).
#
#   node/macos/build-app.sh                  build and sign (ad hoc) into $OUT (default: $CARGO_TARGET_DIR or node/target)
#   node/macos/build-app.sh --debug          a debug build of the node (faster)
#   node/macos/build-app.sh --install        also copy the app to ~/Applications
#   node/macos/build-app.sh --install-agent  also start it at login, as you (a LaunchAgent running `pavilion-node run`)
#
# For a release (scripts/release-node.sh): NODE_BIN=<a universal pavilion-node built elsewhere> skips cargo, UNIVERSAL=1
# builds the helper for both Apple Silicon and Intel, and VERSION=<x.y.z> goes into Info.plist.
#
# For tests only: SETUP_TEST=1 builds the window with its test switches and every app with a test identifier
# (com.cloudpavilion.test.…), so nothing on this Mac mistakes it for the installed node. Never signed with a Developer ID.
#
# Signing: ad hoc (`-`) unless SIGN_IDENTITY names a Developer ID (then with a secure timestamp, which notarization needs). macOS remembers permissions for an ad-hoc signed app
# by its exact build, so after a rebuild it asks again. A Developer ID keeps them across builds.
set -euo pipefail
cd "$(dirname "$0")/.."
NODE_DIR=$(pwd)
PROFILE=release; INSTALL=0; AGENT=0
for a in "$@"; do case "$a" in
  --debug) PROFILE=debug ;;
  --install) INSTALL=1 ;;
  --install-agent) INSTALL=1; AGENT=1 ;;
  *) echo "unknown option $a" >&2; exit 2 ;;
esac; done

TARGET_DIR=${CARGO_TARGET_DIR:-$NODE_DIR/target}
OUT=${OUT:-$TARGET_DIR/app}
SIGN=${SIGN_IDENTITY:--}
APP="$OUT/Pavilion Node.app"
mkdir -p "$OUT"
TEST=${SETUP_TEST:-0}
[ "$TEST" = 1 ] && [ "$SIGN" != - ] && { echo "a test build is never signed with a Developer ID" >&2; exit 2; }

if [ -n "${NODE_BIN:-}" ]; then
  echo "1/4 the node: $NODE_BIN"
  [ -x "$NODE_BIN" ] || { echo "NODE_BIN isn't an executable: $NODE_BIN" >&2; exit 1; }
else
  echo "1/4 the node ($PROFILE)"
  if [ "$PROFILE" = release ]; then cargo build --release -j "${JOBS:-4}"; else cargo build -j "${JOBS:-4}"; fi
  NODE_BIN="$TARGET_DIR/$PROFILE/pavilion-node"
fi

echo "2/4 the device helper, the monitor and the accounts window (Swift)"
CACHE="$OUT/swift-module-cache"; mkdir -p "$CACHE"
if [ "${UNIVERSAL:-0}" = 1 ]; then
  for arch in arm64 x86_64; do
    CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O -swift-version 5 -target "$arch-apple-macos14" -module-cache-path "$CACHE" \
      "$NODE_DIR"/macos/helper/*.swift -o "$OUT/pavilion-devices-$arch"
  done
  lipo -create -output "$OUT/pavilion-devices" "$OUT/pavilion-devices-arm64" "$OUT/pavilion-devices-x86_64"
  rm -f "$OUT/pavilion-devices-arm64" "$OUT/pavilion-devices-x86_64"
else
  CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O -swift-version 5 -target "$(uname -m)-apple-macos14" -module-cache-path "$CACHE" \
    "$NODE_DIR"/macos/helper/*.swift -o "$OUT/pavilion-devices"
fi

# The monitor (macos/monitor/MonitorApp.swift): its own small app inside this one, so the node's identity, and the
# permissions macOS gave it, stay exactly as they are. It only runs fixed commands of `pavilion-node`.
MON_ARCHS=$([ "${UNIVERSAL:-0}" = 1 ] && echo "arm64 x86_64" || uname -m)
for arch in $MON_ARCHS; do
  CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O -parse-as-library -swift-version 5 -target "$arch-apple-macos14" -module-cache-path "$CACHE" \
    "$NODE_DIR/macos/monitor/MonitorApp.swift" "$NODE_DIR/macos/monitor/StorageView.swift" "$NODE_DIR/macos/shared/AdminStep.swift" -o "$OUT/pavilion-monitor-$arch"
done
lipo -create -output "$OUT/pavilion-monitor" $(for a in $MON_ARCHS; do echo "$OUT/pavilion-monitor-$a"; done)
for a in $MON_ARCHS; do rm -f "$OUT/pavilion-monitor-$a"; done
# Pavilion Accounts (macos/accounts/AccountsApp.swift, docs/ACCOUNTS-APP.md): your own plans and API keys and their
# order, a window over `pavilion-node accounts … --json`. Its own small app too; it holds no credential.
for arch in $MON_ARCHS; do
  CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O -parse-as-library -swift-version 5 -target "$arch-apple-macos14" -module-cache-path "$CACHE" \
    "$NODE_DIR/macos/accounts/AccountsApp.swift" -o "$OUT/pavilion-accounts-$arch"
done
lipo -create -output "$OUT/pavilion-accounts" $(for a in $MON_ARCHS; do echo "$OUT/pavilion-accounts-$a"; done)
for a in $MON_ARCHS; do rm -f "$OUT/pavilion-accounts-$a"; done

# The window that installs and joins (macos/setup, docs/MAC-INSTALL.md): part of Pavilion Node itself, not an app of its
# own. The firewall installer and its rules go into the program as text, so what runs as root is never read from a file.
FW="$OUT/FirewallText.swift"
printf 'enum FirewallText {\n    static let install = "%s"\n    static let rules = "%s"\n}\n' "$(base64 -i "$NODE_DIR/pf/install.sh" | tr -d '\n')" "$(base64 -i "$NODE_DIR/pf/pavilion.conf" | tr -d '\n')" > "$FW"
for arch in $MON_ARCHS; do
  CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O $([ "$TEST" = 1 ] && echo "-D DEBUG") -parse-as-library -swift-version 5 -target "$arch-apple-macos14" -module-cache-path "$CACHE" \
    "$NODE_DIR"/macos/setup/*.swift "$NODE_DIR/macos/shared/AdminStep.swift" "$FW" -o "$OUT/pavilion-setup-$arch"
done
lipo -create -output "$OUT/pavilion-setup" $(for a in $MON_ARCHS; do echo "$OUT/pavilion-setup-$a"; done)
for a in $MON_ARCHS; do rm -f "$OUT/pavilion-setup-$a"; done

# The macOS VM runner (macos/vmhost, docs/MACHINES.md §13c): Apple silicon only (macOS guests need it), its own
# entitlement (com.apple.security.virtualization) and nothing else; and the guest program it runs inside each VM.
if [ "$(uname -m)" = arm64 ]; then
  CLANG_MODULE_CACHE_PATH="$CACHE" swiftc -O -swift-version 5 -target arm64-apple-macos14 -module-cache-path "$CACHE" \
    "$NODE_DIR/macos/vmhost/main.swift" -o "$OUT/pavilion-vmhost"
  if [ -n "${VMGUEST_BIN:-}" ]; then cp "$VMGUEST_BIN" "$OUT/pavilion-vmguest"
  else (cd "$NODE_DIR/vm-guest" && cargo build --release -j "${JOBS:-4}" --target-dir "$OUT/vmguest-target") && cp "$OUT/vmguest-target/release/pavilion-vmguest" "$OUT/pavilion-vmguest"; fi
fi

echo "3/4 the bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$NODE_DIR/macos/Info.plist" "$APP/Contents/Info.plist"
if [ -n "${VERSION:-}" ]; then
  plutil -replace CFBundleShortVersionString -string "$VERSION" "$APP/Contents/Info.plist"
  plutil -replace CFBundleVersion -string "$VERSION" "$APP/Contents/Info.plist"
fi
printf 'APPL????' > "$APP/Contents/PkgInfo"
cp "$NODE_BIN" "$APP/Contents/MacOS/pavilion-node"
cp "$OUT/pavilion-devices" "$APP/Contents/MacOS/pavilion-devices"
cp "$OUT/pavilion-setup" "$APP/Contents/MacOS/pavilion-setup"
[ -f "$OUT/pavilion-vmhost" ] && cp "$OUT/pavilion-vmhost" "$APP/Contents/MacOS/pavilion-vmhost"
[ -f "$OUT/pavilion-vmguest" ] && cp "$OUT/pavilion-vmguest" "$APP/Contents/MacOS/pavilion-vmguest"
MON="$APP/Contents/Helpers/Pavilion Monitor.app"
mkdir -p "$MON/Contents/MacOS"
cp "$NODE_DIR/macos/monitor/Info.plist" "$MON/Contents/Info.plist"
if [ -n "${VERSION:-}" ]; then plutil -replace CFBundleShortVersionString -string "$VERSION" "$MON/Contents/Info.plist"; plutil -replace CFBundleVersion -string "$VERSION" "$MON/Contents/Info.plist"; fi
printf 'APPL????' > "$MON/Contents/PkgInfo"
cp "$OUT/pavilion-monitor" "$MON/Contents/MacOS/pavilion-monitor"
ACC="$APP/Contents/Helpers/Pavilion Accounts.app"
mkdir -p "$ACC/Contents/MacOS"
cp "$NODE_DIR/macos/accounts/Info.plist" "$ACC/Contents/Info.plist"
if [ -n "${VERSION:-}" ]; then plutil -replace CFBundleShortVersionString -string "$VERSION" "$ACC/Contents/Info.plist"; plutil -replace CFBundleVersion -string "$VERSION" "$ACC/Contents/Info.plist"; fi
printf 'APPL????' > "$ACC/Contents/PkgInfo"
cp "$OUT/pavilion-accounts" "$ACC/Contents/MacOS/pavilion-accounts"
# The icons (macos/icons/built, committed): Assets.car for macOS 26 and later, AppIcon.icns for 14 and 15.
for x in "node|$APP" "monitor|$MON" "accounts|$ACC"; do mkdir -p "${x#*|}/Contents/Resources"; cp "$NODE_DIR/macos/icons/built/${x%%|*}"/* "${x#*|}/Contents/Resources/"; done
NID=com.cloudpavilion.node
if [ "$TEST" = 1 ]; then
  NID=com.cloudpavilion.test.node
  plutil -replace CFBundleIdentifier -string $NID "$APP/Contents/Info.plist"
  plutil -replace CFBundleIdentifier -string com.cloudpavilion.test.monitor "$MON/Contents/Info.plist"
  plutil -replace CFBundleIdentifier -string com.cloudpavilion.test.accounts "$ACC/Contents/Info.plist"
fi
# The firewall rule that keeps job VMs away from this Mac's services, so `pavilion-node exposure` can name it.
mkdir -p "$APP/Contents/Resources/pf" && cp "$NODE_DIR/pf/install.sh" "$NODE_DIR/pf/pavilion.conf" "$APP/Contents/Resources/pf/"
# The screen guest the node copies into its Linux sandboxes (screen-guest/, docs/STREAMS.md step 2): from GUEST_DIR (the
# release's CI builds), else built here when Rust has the musl targets, else left out (streams then compare on the Mac).
G="${GUEST_DIR:-}"
if [ -z "$G" ] && rustup target list --installed 2>/dev/null | grep -q aarch64-unknown-linux-musl; then G="$TARGET_DIR/guest"; "$NODE_DIR/screen-guest/build.sh" "$G" >/dev/null; fi
# Beside it pavilion-h264 (step 7: it loads Cisco's openh264 in a sandbox, once the owner downloads it), and Cisco's terms.
mkdir -p "$APP/Contents/Resources/licenses" && cp "$NODE_DIR/licenses/"* "$APP/Contents/Resources/licenses/"
if [ -n "$G" ]; then for a in aarch64 x86_64; do for p in pavilion-screen pavilion-h264; do [ -f "$G/$p-linux-$a" ] && cp "$G/$p-linux-$a" "$APP/Contents/Resources/"; done; done; else echo "note: no screen guest in the app (rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl)"; fi

echo "4/4 signing ($([ "$SIGN" = - ] && echo 'ad hoc' || echo "$SIGN"))"
ENT="$NODE_DIR/macos/node.entitlements"
TS=--timestamp=none; [ "$SIGN" = - ] || TS=--timestamp
# Nested code first: with a Developer ID, signing the bundle's main program checks everything inside the bundle, so
# the monitor app must already be signed (found releasing 0.3.0: "code object is not signed at all … Pavilion
# Monitor.app"). The monitor needs no entitlements: it reads the node's output and draws it.
codesign --force --options runtime $TS --sign "$SIGN" "$MON"
codesign --force --options runtime $TS --sign "$SIGN" "$ACC"
codesign --force --options runtime $TS --entitlements "$ENT" --sign "$SIGN" --identifier com.cloudpavilion.node.devices "$APP/Contents/MacOS/pavilion-devices"
# The window needs no entitlements either: it asks macOS for nothing but the password prompt of the firewall rule.
codesign --force --options runtime $TS --sign "$SIGN" --identifier $NID.setup "$APP/Contents/MacOS/pavilion-setup"
# The VM runner gets the virtualization entitlement and nothing else; the guest program runs in VMs and needs none.
if [ -f "$APP/Contents/MacOS/pavilion-vmhost" ]; then
  codesign --force --options runtime $TS --entitlements "$NODE_DIR/macos/vmhost/vmhost.entitlements" --sign "$SIGN" --identifier com.cloudpavilion.node.vmhost "$APP/Contents/MacOS/pavilion-vmhost"
  codesign --force --options runtime $TS --sign "$SIGN" --identifier com.cloudpavilion.node.vmguest "$APP/Contents/MacOS/pavilion-vmguest"
fi
codesign --force --options runtime $TS --entitlements "$ENT" --sign "$SIGN" --identifier $NID "$APP/Contents/MacOS/pavilion-node"
codesign --force --options runtime $TS --entitlements "$ENT" --sign "$SIGN" "$APP"
codesign --verify --strict --verbose=1 "$APP"
echo "Built $APP"

if [ "$INSTALL" = 1 ]; then
  DEST="$HOME/Applications/Pavilion Node.app"
  mkdir -p "$HOME/Applications"
  rm -rf "$DEST"
  ditto "$APP" "$DEST"
  echo "Installed $DEST"
  echo "Command line: \"$DEST/Contents/MacOS/pavilion-node\" devices status"
fi

if [ "$AGENT" = 1 ]; then
  # As the logged-in user (not root): macOS asks that user for permissions, and Apple container runs per user.
  PLIST="$HOME/Library/LaunchAgents/com.cloudpavilion.node.plist"
  LOGS="$HOME/Library/Logs/pavilion-node"; mkdir -p "$LOGS" "$HOME/Library/LaunchAgents"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.cloudpavilion.node</string>
  <key>ProgramArguments</key>
  <array><string>$DEST/Contents/MacOS/pavilion-node</string><string>run</string></array>
  <key>AssociatedBundleIdentifiers</key><string>com.cloudpavilion.node</string>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string></dict>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$LOGS/node.out.log</string>
  <key>StandardErrorPath</key><string>$LOGS/node.err.log</string>
</dict>
</plist>
EOF
  launchctl bootout "gui/$(id -u)/com.cloudpavilion.node" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  echo "Started at login: $PLIST (logs in $LOGS)"
fi
