#!/bin/sh
# Checks pavilion-node's release metadata the way a node does before it updates (src/release_keys.rs): release.json is
# signed by a key in release-keys.json, either as release.json.sig (the owner's YubiKey: ES256 or Ed25519 in a small
# JSON envelope) or as release.json.minisig (the minisign release key, while it is still listed). Anyone can run it:
#
#   release/verify-release.sh DIR/release.json             either signature beside it will do
#   release/verify-release.sh --sig-only DIR/release.json  only the .sig envelope (yubikey-sign.sh checks its own)
#
# Needs python3, OpenSSL 3 for a .sig (macOS: brew install openssl@3) and minisign for a .minisig. RELEASE_KEYS names
# another key list (tests only: the node trusts only the list built into it).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
only_sig=0; [ "${1:-}" = "--sig-only" ] && { only_sig=1; shift; }
f=${1:-}; [ -f "$f" ] || { echo "usage: release/verify-release.sh [--sig-only] DIR/release.json" >&2; exit 2; }
keys=${RELEASE_KEYS:-$here/release-keys.json}
tool() { python3 -I "$here/release_tool.py" "$@"; }

# OpenSSL 3 or later (LibreSSL, macOS's own openssl, can't check Ed25519).
openssl3() {
  for o in ${OPENSSL:-} openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if command -v "$o" >/dev/null 2>&1 && "$o" version 2>/dev/null | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9])\.'; then printf '%s' "$o"; return 0; fi
  done
  echo "verify-release: needs OpenSSL 3 (brew install openssl@3)" >&2; return 1
}

check_sig() {
  w=$(mktemp -d "${TMPDIR:-/tmp}/pavilion-verify.XXXXXX")
  r=$(tool read-envelope "$f.sig" "$keys" "$w") || { rm -rf "$w"; return 1; }
  set -- $r
  o=$(openssl3) || { rm -rf "$w"; return 1; }
  case $1 in
    ES256) "$o" dgst -sha256 -verify "$w/pub.pem" -signature "$w/sig" "$f" >/dev/null 2>&1 ;;
    Ed25519) "$o" pkeyutl -verify -pubin -inkey "$w/pub.pem" -rawin -in "$f" -sigfile "$w/sig" >/dev/null 2>&1 ;;
  esac && ok=1 || ok=0
  rm -rf "$w"
  [ "$ok" = 1 ] || { echo "verify-release: release.json.sig doesn't match release.json (key $2)" >&2; return 1; }
  echo "verify-release: $(basename "$f") signed by release key $2 ($1)"
}

check_minisig() {
  command -v minisign >/dev/null || { echo "verify-release: needs minisign (brew install minisign)" >&2; return 1; }
  for k in $(tool minisign-keys "$keys"); do
    if minisign -Vq -P "$k" -m "$f" -x "$f.minisig" 2>/dev/null; then echo "verify-release: $(basename "$f") signed by the minisign release key (transition)"; return 0; fi
  done
  echo "verify-release: release.json.minisig isn't from a minisign key in $(basename "$keys")" >&2; return 1
}

if [ -f "$f.sig" ] && check_sig; then exit 0; fi
[ "$only_sig" = 1 ] && exit 1
if [ -f "$f.minisig" ] && check_minisig; then exit 0; fi
[ -f "$f.sig" ] || [ -f "$f.minisig" ] || echo "verify-release: no release.json.sig or release.json.minisig beside $f" >&2
exit 1
