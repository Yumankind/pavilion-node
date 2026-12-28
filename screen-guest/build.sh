#!/bin/sh
# Builds pavilion-screen for Linux (arm64 and x86_64), static with musl, linked by Rust's own rust-lld: no C toolchain.
# Needs `rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl`. The node looks for the results next
# to its own executable (pavilion-screen-linux-<arch>), or, for a development build only, in PAVILION_SCREEN_GUEST_DIR.
#
# Beside it, pavilion-h264-linux-<arch> (../screen-h264, docs/STREAMS.md step 7): the small program that loads Cisco's
# openh264 inside a sandbox. It is dynamically linked against the sandbox's glibc, still with rust-lld alone: against
# stand-ins for libc.so.6 and libdl.so.2 built here (../screen-h264/stub), with the sandbox's own loader named.
#   node/screen-guest/build.sh [out dir]          (default: the target dir's `guest/`)
set -eu
cd "$(dirname "$0")"
T=$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
OUT=${1:-$T/guest}
mkdir -p "$OUT"
for a in aarch64 x86_64; do
  RUSTFLAGS="-C linker=rust-lld" cargo build --release --locked --target "$a-unknown-linux-musl"
  cp "$T/$a-unknown-linux-musl/release/pavilion-screen" "$OUT/pavilion-screen-linux-$a"
done

# pavilion-h264: the stand-ins first (objects from stub/stubs.rs, made shared libraries by rust-lld), then the program.
LLD="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
H="$(cd ../screen-h264 && pwd)"
for a in aarch64 x86_64; do
  S="$T/h264-stub/$a"; mkdir -p "$S"
  case $a in aarch64) LD_SO=/lib/ld-linux-aarch64.so.1;; x86_64) LD_SO=/lib64/ld-linux-x86-64.so.2;; esac
  rustc --edition 2021 --crate-type lib --emit obj -C panic=abort -C relocation-model=pic --target "$a-unknown-linux-musl" -o "$S/c.o" "$H/stub/stubs.rs"
  rustc --edition 2021 --crate-type lib --emit obj -C panic=abort -C relocation-model=pic --cfg dl --target "$a-unknown-linux-musl" -o "$S/dl.o" "$H/stub/stubs.rs"
  "$LLD" -flavor gnu -shared -soname libc.so.6 -o "$S/libc.so.6" "$S/c.o"
  "$LLD" -flavor gnu -shared -soname libdl.so.2 -o "$S/libdl.so.2" "$S/dl.o"
  (cd "$H" && CARGO_TARGET_DIR="$T/h264" RUSTFLAGS="-C linker=rust-lld -C link-self-contained=no -C target-feature=-crt-static -C relocation-model=pic \
    -C link-arg=--dynamic-linker=$LD_SO -C link-arg=$S/libc.so.6 -C link-arg=$S/libdl.so.2 -C link-arg=-znow -C link-arg=-zrelro \
    -C link-arg=--hash-style=both -C link-arg=--no-undefined" cargo build --release --locked --target "$a-unknown-linux-musl")
  cp "$T/h264/$a-unknown-linux-musl/release/pavilion-h264" "$OUT/pavilion-h264-linux-$a"
done
ls -l "$OUT"
