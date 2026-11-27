#!/usr/bin/env bash
# Copies the protection service binary to where Tauri expects its sidecar:
#   src-tauri/binaries/sentry-core-<target-triple>[.exe]
set -euo pipefail
target="${1:?usage: stage-sidecar.sh <target-triple> [debug|release]}"
profile="${2:-release}"
ext=""
[[ "$target" == *windows* ]] && ext=".exe"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/target/$target/$profile/sentry-core$ext"
[ -f "$src" ] || src="$root/target/$profile/sentry-core$ext"
[ -f "$src" ] || { echo "sentry-core binary not found for $target ($profile)" >&2; exit 1; }
mkdir -p "$root/src-tauri/binaries"
cp "$src" "$root/src-tauri/binaries/sentry-core-$target$ext"
echo "staged $src -> src-tauri/binaries/sentry-core-$target$ext"
