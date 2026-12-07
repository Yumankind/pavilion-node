#!/bin/bash
# Makes built/ from the .svg files here: run it only when a drawing changes, then commit built/ (a release uses built/
# as it is and needs no tools for it). Needs Xcode 26 or later (actool reads the layered .icon).
#   built/<app>/AppIcon.icns   macOS 14 and 15 (and anything that reads CFBundleIconFile)
#   built/<app>/Assets.car     macOS 26 and later (CFBundleIconName): drawn by the system in its own shape, no grey frame
#   built/Volume.icns          the disk image's icon
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=${WORK:-$(mktemp -d)}; mkdir -p "$work"
swiftc -O -module-cache-path "$work/mc" "$here/draw.swift" -o "$work/draw"
"$work/draw" "$here" "$work"
for a in node monitor accounts; do
  o="$here/built/$a"; mkdir -p "$o"
  iconutil -c icns "$work/$a.iconset" -o "$o/AppIcon.icns"
  i="$work/$a/AppIcon.icon"; rm -rf "$i"; mkdir -p "$i/Assets" "$work/$a/out"
  cp "$here/$a.svg" "$i/Assets/glyph.svg"; cp "$here/layers.json" "$i/icon.json"
  xcrun actool "$i" --compile "$work/$a/out" --app-icon AppIcon --platform macosx --minimum-deployment-target 14.0 \
    --target-device mac --output-partial-info-plist "$work/$a/partial.plist" --errors --warnings --output-format human-readable-text
  cp "$work/$a/out/Assets.car" "$o/Assets.car"
done
iconutil -c icns "$work/volume.iconset" -o "$here/built/Volume.icns"
ls -l "$here"/built/*/* "$here/built/Volume.icns"
