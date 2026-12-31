#!/bin/sh
# Says "this release is still the current one" for 90 days more: writes freshness.json for a release's release.json,
# signs it with the freshness key and puts both on the release (docs/NODE-RELEASE.md "Two keys"). A node updates only
# while a freshness.json for exactly that release.json is good, so this runs every month: from the public repository's
# `freshness` workflow (.github/workflows/freshness.yml), or by hand on the owner's Mac (Cloud Pavilion's
# scripts/sign-freshness.sh runs this file).
#
#   release/sign-freshness.sh [X.Y.Z]          that release (default: the latest); downloads its release.json and
#                                               signature, checks them, signs, uploads freshness.json(.minisig)
#   release/sign-freshness.sh --dir DIR        the release.json (and .sig or .minisig) already in DIR; writes the
#                                               freshness files there and uploads nothing
#
# The freshness key can't make a node install anything: it only vouches for a release.json the release key signed, so
# this checks that signature first (verify-release.sh). Its secret, base64 of the minisign key file (no password), comes
# from FRESHNESS_MINISIGN_SECRET (CI) or this Mac's login Keychain (service cloudpavilion, NODE_FRESHNESS_MINISIGN_SECRET),
# into a private temp file for the one signature, erased after. FRESHNESS_PUB names another public key (tests only).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
PUB=${PAVILION_NODE_REPO:-Yumankind/pavilion-node}
die() { printf 'sign-freshness: %s\n' "$*" >&2; exit 1; }
V=""; DIR=""
while [ $# -gt 0 ]; do
  case $1 in
    --dir) [ $# -ge 2 ] || die "--dir needs a folder"; DIR=$2; shift 2 ;;
    [0-9]*.[0-9]*.[0-9]*) V=$1; shift ;;
    "") shift ;;
    *) die "usage: release/sign-freshness.sh [X.Y.Z] [--dir DIR]" ;;
  esac
done
case "$V" in ""|[0-9]*.[0-9]*.[0-9]*) ;; *) die "not a version: $V" ;; esac
[ -z "$V" ] || printf '%s\n' "$V" | grep -Eq '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$' || die "not a version: $V"
command -v minisign >/dev/null || die "needs minisign (brew install minisign, or apt-get install minisign)"
fpub=${FRESHNESS_PUB:-$here/freshness.pub}

secret() {
  if [ -n "${FRESHNESS_MINISIGN_SECRET:-}" ]; then printf '%s' "$FRESHNESS_MINISIGN_SECRET"
  elif command -v security >/dev/null; then security find-generic-password -s cloudpavilion -a NODE_FRESHNESS_MINISIGN_SECRET -w
  else return 1; fi
}
secret >/dev/null 2>&1 || die "no freshness key: set FRESHNESS_MINISIGN_SECRET, or save NODE_FRESHNESS_MINISIGN_SECRET in the Keychain"

work=$(mktemp -d "${TMPDIR:-/tmp}/pavilion-freshness.XXXXXX"); chmod 700 "$work"
erase() { shred -u "$1" 2>/dev/null || rm -P "$1" 2>/dev/null || rm -f "$1"; }
trap '[ -f "$work/k" ] && erase "$work/k"; rm -rf "$work"' EXIT INT TERM

if [ -n "$DIR" ]; then
  [ -f "$DIR/release.json" ] || die "no release.json in $DIR"
  out=$DIR
else
  command -v gh >/dev/null || die "needs gh (GitHub's CLI)"
  [ -n "$V" ] || V=$(gh release view -R "$PUB" --json tagName --jq .tagName | sed 's/^v//')
  case "$V" in [0-9]*.[0-9]*.[0-9]*) ;; *) die "no latest release found" ;; esac
  out=$work/release; mkdir "$out"
  gh release download "v$V" -R "$PUB" -D "$out" -p release.json >/dev/null || die "release v$V has no release.json"
  for s in release.json.sig release.json.minisig release.json.pq.sig; do gh release download "v$V" -R "$PUB" -D "$out" -p "$s" >/dev/null 2>&1 || true; done
fi

"$here/verify-release.sh" "$out/release.json" || die "release.json doesn't verify with the release keys; nothing signed"
exp=$(python3 -I "$here/release_tool.py" freshness "$out/release.json" "${V:--}" 90 "$out/freshness.json") || die "couldn't write freshness.json"
rv=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_version"])' "$out/freshness.json")
(umask 077; secret | base64 -d > "$work/k")
minisign -S -s "$work/k" -m "$out/freshness.json" -t "pavilion-node $rv freshness until $exp" </dev/null >/dev/null
erase "$work/k"
minisign -Vq -p "$fpub" -m "$out/freshness.json" || die "the new freshness.json doesn't verify with $(basename "$fpub")"
python3 -I "$here/release_tool.py" check-freshness "$out/freshness.json" "$out/release.json" >/dev/null || die "the new freshness.json doesn't match release.json"
cat "$out/freshness.json"
if [ -n "$DIR" ]; then echo "sign-freshness: $DIR/freshness.json for $rv, good until $exp (not uploaded)"; exit 0; fi
gh release upload "v$V" -R "$PUB" --clobber "$out/freshness.json" "$out/freshness.json.minisig" >/dev/null
echo "sign-freshness: freshness.json for $V signed and uploaded, good until $exp; sign it again within 90 days (the workflow does monthly)"
