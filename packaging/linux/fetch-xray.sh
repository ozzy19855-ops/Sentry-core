#!/usr/bin/env bash
set -euo pipefail

version=26.11.9
expected=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
destination="${1:-/usr/local/lib/sentry-core}"

die() { echo "error: $*" >&2; exit 1; }
[ "$(uname -m)" = x86_64 ] || die "this script installs the x86_64 build only"
for tool in curl unzip sha256sum install; do
    command -v "$tool" >/dev/null || die "$tool is required"
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --output "$work/xray.zip" \
    "https://github.com/XTLS/Xray-core/releases/download/v$version/Xray-linux-64.zip"
echo "$expected  $work/xray.zip" | sha256sum --check --status || die "checksum mismatch for Xray-linux-64.zip"

unzip -q "$work/xray.zip" xray -d "$work"
install -Dm755 "$work/xray" "$destination/xray"
echo "xray-core $version installed to $destination/xray"
