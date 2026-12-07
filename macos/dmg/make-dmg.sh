#!/bin/bash
# The disk image people download: node/macos/dmg/make-dmg.sh <Pavilion Node.app> <out.dmg> [signing identity]
# The app, a link to Applications, the drawn background (background.tiff, made from background.swift by --draw and
# committed), the window's layout (layout.swift) and the volume's icon. Only Apple's own tools. With an identity the
# image is signed too; scripts/release-node.sh then has it notarized and staples it.
#   node/macos/dmg/make-dmg.sh --draw      draws background.tiff again after a change
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/pavilion-dmg.XXXXXX")
mnt=
trap '[ -z "$mnt" ] || hdiutil detach -quiet -force "$mnt" 2>/dev/null || true; rm -rf "$work"' EXIT
q() { "$@" >"$work/log" 2>&1 || { cat "$work/log" >&2; echo "make-dmg: ${*:1:2} failed" >&2; exit 1; }; }
if [ "${1:-}" = --draw ]; then swiftc -module-cache-path "$work/mc" "$here/background.swift" -o "$work/draw" && "$work/draw" "$here/background.tiff"; ls -l "$here/background.tiff"; exit; fi
app=$1; out=$2; id=${3:-}
swiftc -module-cache-path "$work/mc" "$here/layout.swift" -o "$work/layout"
mb=$(du -sm "$app" | cut -f1)
q hdiutil create -size $((mb + 40))m -fs APFS -volname "Pavilion Node" "$work/rw.dmg"
# Where macOS mounts it, so the picture's bookmark is made on a path like the one people's Macs have.
q hdiutil attach -nobrowse -noautoopen -owners off "$work/rw.dmg"
mnt=$(awk -F'\t' '$NF ~ /^\/Volumes\// {print $NF}' "$work/log" | tail -1)
[ -d "$mnt" ] && [ -z "$(ls "$mnt")" ] || { echo "make-dmg: no empty volume to fill" >&2; mnt=; exit 1; }
ditto --noqtn "$app" "$mnt/Pavilion Node.app"
ln -s /Applications "$mnt/Applications"
mkdir "$mnt/.background"; cp "$here/background.tiff" "$mnt/.background/"; cp "$here/../icons/built/Volume.icns" "$mnt/.VolumeIcon.icns"
touch "$mnt/.metadata_never_index"
"$work/layout" "$mnt"
chmod -R go-w "$mnt" 2>/dev/null || true
sync
for i in 1 2 3 4 5; do hdiutil detach -quiet "$mnt" && break; [ $i = 5 ] && { echo "make-dmg: couldn't close the image" >&2; exit 1; }; sleep 1; done
mnt=
rm -f "$out"
q hdiutil convert "$work/rw.dmg" -format ULMO -o "$out"
if [ -n "$id" ]; then codesign --force --timestamp --sign "$id" "$out"; fi
hdiutil verify -quiet "$out"
echo "make-dmg: $out ($(du -m "$out" | cut -f1) MB)"
