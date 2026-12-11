#!/bin/sh
# Builds `pavilion-dev:5` (node/images/pi/Dockerfile: the agents' image plus Pi) with Apple `container` on a Mac, or
# Podman on Linux. It needs `pavilion-dev:4` here first (`pavilion-node agent-image`) and checks the image store's disk,
# like node/images/dev/build.sh.
#
#   node/images/pi/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tag=pavilion-dev:5
base=pavilion-dev:4
NEED_GB=${NEED_GB:-8}
KEEP_GB=${KEEP_GB:-10}

if command -v container >/dev/null 2>&1; then
  tool=container
  store=$(container system status 2>/dev/null | sed -n 's/^paths\.appRoot[[:space:]]*//p')
  [ -n "$store" ] || { echo "build: Apple container isn't running (container system start)" >&2; exit 1; }
elif command -v podman >/dev/null 2>&1; then
  tool=podman
  store=$(podman info --format '{{.Store.GraphRoot}}')
else
  echo "build: needs Apple container or Podman" >&2; exit 1
fi
# Never fetched: an image of this name from anywhere else isn't ours.
"$tool" image inspect "$base" >/dev/null 2>&1 || { echo "build: $base isn't on this computer yet: pavilion-node agent-image" >&2; exit 1; }
free_gb=$(df -Pk "$store" | awk 'NR==2 { print int($4 / 1048576) }')
echo "build: images are stored in $store, which has $free_gb GB free"
if [ "$free_gb" -lt $((NEED_GB + KEEP_GB)) ]; then
  echo "build: refusing. The build needs about $NEED_GB GB there and must leave $KEEP_GB GB free." >&2
  exit 1
fi

if [ "$tool" = container ]; then
  container build --arch arm64 --tag "$tag" --file "$here/Dockerfile" "$here"
else
  podman build --pull=never --tag "$tag" --file "$here/Dockerfile" "$here"
fi
echo "build: $tag is ready. Check it with:"
echo "  $tool run --rm $tag sh -c 'pi --version; claude --version; codex --version'"
