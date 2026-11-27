#!/bin/sh
set -e
getent group sentry >/dev/null 2>&1 || groupadd --system sentry
# The installing administrator may control the service from the desktop app.
if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
    usermod -aG sentry "${SUDO_USER}" || true
fi
mkdir -p /etc/sentry-core /var/lib/sentry-core
chmod 0750 /etc/sentry-core
chmod 0700 /var/lib/sentry-core
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable sentry-core.service >/dev/null 2>&1 || true
    systemctl restart sentry-core.service || true
fi
exit 0
