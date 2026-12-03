#!/bin/sh
# Builds pavilion-term for Linux (arm64 and x86_64), static with musl, linked by Rust's own rust-lld: no C toolchain.
# Needs `rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl`. A cloud computer runs the x86_64 one:
# copy it to gate/container/pavilion-term.bin and its SHA-256 to gate/container/pavilion-term.sha256.
#   node/term-guest/build.sh [out dir]          (default: the target dir's `guest/`)
set -eu
cd "$(dirname "$0")"
T=$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
OUT=${1:-$T/guest}
mkdir -p "$OUT"
for a in aarch64 x86_64; do
  RUSTFLAGS="-C linker=rust-lld" cargo build --release --locked --target "$a-unknown-linux-musl"
  cp "$T/$a-unknown-linux-musl/release/pavilion-term" "$OUT/pavilion-term-linux-$a"
done
ls -l "$OUT"
