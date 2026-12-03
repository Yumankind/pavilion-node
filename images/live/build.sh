#!/bin/sh
# Builds the live agent's image (docs/LIVE.md §11b #6) on this machine, as `pavilion-live:1` by default, with Apple
# `container` on a Mac, else Docker or Podman. It never pushes: the node runs it from the local image store, and the
# owner names another tag in config.json → `live.image` only if they build one.
#
#   node/images/live/build.sh [tag]          default tag: pavilion-live:1
#
# The context is node/live-agent/ alone (its Cargo.toml, Cargo.lock and src/). Like node/images/dev/build.sh it checks
# the image store's disk first: the Rust build stage needs a few GB while it runs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ctx=$(cd "$here/../../live-agent" && pwd)
tag=${1:-pavilion-live:1}
NEED_GB=${NEED_GB:-4}
KEEP_GB=${KEEP_GB:-6}

if command -v container >/dev/null 2>&1 && container system status >/dev/null 2>&1; then
  tool=container
  store=$(container system status 2>/dev/null | sed -n 's/^paths\.appRoot[[:space:]]*//p')
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  tool=docker
  store=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /)
elif command -v podman >/dev/null 2>&1; then
  tool=podman
  store=$(podman info --format '{{.Store.GraphRoot}}')
else
  echo "build: needs Apple container (running), Docker (running) or Podman" >&2; exit 1
fi
[ -d "$store" ] || store=/
free_gb=$(df -Pk "$store" | awk 'NR==2 { print int($4 / 1048576) }')
echo "build: images are stored in $store, which has $free_gb GB free"
if [ "$free_gb" -lt $((NEED_GB + KEEP_GB)) ]; then
  echo "build: refusing. The build needs about $NEED_GB GB there and must leave $KEEP_GB GB free." >&2
  exit 1
fi

case "$tool" in
  container) container build --arch arm64 --tag "$tag" --file "$here/Dockerfile" "$ctx" ;;
  docker) docker build --tag "$tag" --file "$here/Dockerfile" "$ctx" ;;
  podman) podman build --tag "$tag" --file "$here/Dockerfile" "$ctx" ;;
esac
echo "build: $tag is ready (not pushed). It should refuse to start without its broker:"
echo "  $tool run --rm $tag sh -c 'exec pavilion-live-agent'   # says: PAVILION_LIVE is not set"
