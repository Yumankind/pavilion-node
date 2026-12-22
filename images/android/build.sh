#!/bin/sh
# Builds pavilion-android:1 (docs/APP-BUILDS.md §2) FROM pavilion-dev:4 with Apple `container` (or podman), after
# checking there is room: the SDK, JDK and Gradle add about 2.5 GB unpacked to the image store.
#   ANDROID_SDK=<an SDK folder with cmdline-tools/latest and licenses>  node/images/android/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_SDK:-${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}}
tag=${TAG:-pavilion-android:1}
base=${BASE:-pavilion-dev:4}
[ -d "$sdk/cmdline-tools/latest/bin" ] || { echo "no Android command-line tools in $sdk (set ANDROID_SDK)" >&2; exit 1; }
[ -f "$sdk/licenses/android-sdk-license" ] || { echo "the Android SDK licence isn't accepted in $sdk: accept it there first (sdkmanager --licenses), as a person" >&2; exit 1; }
if command -v container >/dev/null 2>&1; then rt=container; root=$(container system status 2>/dev/null | awk '/appRoot/ {print $2}'); else rt=podman; root=${HOME}; fi
free_gb=$(df -Pk "${root:-/}" | awk 'NR==2 {print int($4/1048576)}') # -g is macOS only
if [ "${free_gb:-0}" -lt 14 ]; then echo "only ${free_gb} GB free where $rt keeps images (${root:-/}); need 14 (4 for the build, 10 left over)" >&2; exit 1; fi
# The context (about 200 MB of SDK tools) goes beside the image store, not on the boot disk, unless BUILD_TMP says where.
ctxbase=${BUILD_TMP:-$( [ -n "${root:-}" ] && [ -d "$root" ] && dirname "$root" || echo "${TMPDIR:-/tmp}")}
ctx=$(mktemp -d "$ctxbase/pavilion-android.XXXXXX"); trap 'rm -rf "$ctx"' EXIT
cp "$here/Dockerfile" "$here/pavilion-packages.gradle" "$here/pavilion-put-build" "$ctx/"
cp -R "$sdk/cmdline-tools/latest" "$ctx/cmdline-tools"
mkdir "$ctx/licenses" && cp "$sdk/licenses/android-sdk-license" "$ctx/licenses/"
"$rt" build --build-arg BASE="$base" -t "$tag" "$ctx"
echo "built $tag"
