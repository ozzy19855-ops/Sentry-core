#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now sentry-core.service >/dev/null 2>&1 || true
fi
nft delete table inet sentry_core >/dev/null 2>&1 || true
exit 0
