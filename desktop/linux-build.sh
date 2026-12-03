#!/bin/sh
# Builds Pavilion Accounts for Linux (GTK 4) in a Linux container on a Mac (Apple `container`), and draws its
# screenshots for the docs from the fixtures under Xvfb. Nothing is written to the boot disk: the image lives in
# container's app root, and the cargo target, crates and caches in $BUILD.
#
#   node/desktop/linux-build.sh            build, then the screenshots into docs/img/accounts-app/
#   node/desktop/linux-build.sh build      build only (cargo build; warnings shown)
#   node/desktop/linux-build.sh shell      a shell in the container, the source at /src
#
# BUILD (default /Volumes/PavilionModels/build/accounts-app/linux) holds target/ and cargo-home/.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DOCS=$(cd "$HERE/../../docs" && pwd)
BUILD=${BUILD:-/Volumes/PavilionModels/build/accounts-app/linux}
IMAGE=pavilion-gtk-build:1
mkdir -p "$BUILD/image" "$DOCS/img/accounts-app"

# Debian trixie: rustc 1.85, GTK 4.18, Xvfb, Inter for the pictures.
if ! container image inspect "$IMAGE" >/dev/null 2>&1; then
  cat > "$BUILD/image/Dockerfile" <<'EOF'
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends rustc cargo gcc libc6-dev libgtk-4-dev pkg-config xvfb xauth \
      fonts-inter fonts-dejavu-core adwaita-icon-theme ca-certificates \
 && rm -rf /var/lib/apt/lists/*
EOF
  container build -t "$IMAGE" --progress plain "$BUILD/image"
fi

MODE=${1:-all}
run() {
  container run --rm -m 4G -c 4 \
    -v "$HERE:/src" -v "$BUILD:/build" -v "$DOCS/img/accounts-app:/out" -w /src \
    -e CARGO_HOME=/build/cargo-home -e CARGO_TARGET_DIR=/build/target "$@"
}
case "$MODE" in
  shell) run -it "$IMAGE" bash; exit ;;
  build) run "$IMAGE" cargo build; exit ;;
  all) ;;
  *) echo "usage: $0 [all|build|shell]" >&2; exit 2 ;;
esac

run "$IMAGE" sh -ec '
cargo build
Xvfb :99 -screen 0 1600x1200x24 -nolisten tcp >/dev/null 2>&1 &
sleep 1
export DISPLAY=:99 GDK_BACKEND=x11 GSK_RENDERER=cairo GTK_A11Y=none NO_AT_BRIDGE=1 GSETTINGS_BACKEND=memory
bin=/build/target/debug/pavilion-accounts
f="--from testdata/local.json --order testdata/order.json"
$bin --snapshot /out/linux-560-light.png --width 560 --height 800 $f
$bin --snapshot /out/linux-560-dark.png  --width 560 --height 800 --dark $f
$bin --snapshot /out/linux-400-light.png --width 400 --height 760 $f
$bin --snapshot /out/linux-400-dark.png  --width 400 --height 760 --dark $f
$bin --snapshot /out/linux-add-plan-light.png --width 560 --height 800 --dialog plan $f
$bin --snapshot /out/linux-add-plan-dark.png  --width 560 --height 800 --dialog plan --dark $f
$bin --snapshot /out/linux-add-plan-form-light.png --width 560 --height 800 --dialog plan-form $f
$bin --snapshot /out/linux-add-key-light.png --width 560 --height 800 --dialog key $f
# Not signed in here: the same accounts, by provider, and Sign in.
sed "/^ \"person\": {/,/^ },/c\\ \"person\": null," testdata/local.json > /tmp/signed-out.json
$bin --snapshot /out/linux-400-not-signed-in-light.png --width 400 --height 760 --from /tmp/signed-out.json
'
