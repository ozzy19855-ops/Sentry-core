#!/usr/bin/env bash
# Installs the SentryCore protection service on any systemd distribution
# (Debian/Ubuntu, Arch, Fedora/RHEL, openSUSE). Used for AppImage installs and manual setups.
#
#   sudo ./install.sh [path/to/sentry-core]      install or upgrade
#   sudo ./install.sh --uninstall                remove the service (keeps quarantine & config)
set -euo pipefail

PREFIX=/usr/local/bin
UNIT=/etc/systemd/system/sentry-core.service
SHARE=/usr/local/share/sentry-core
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root (sudo $0)"
command -v systemctl >/dev/null || die "systemd is required"

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now sentry-core.service 2>/dev/null || true
    nft delete table inet sentry_core 2>/dev/null || true
    rm -f "$UNIT" "$PREFIX/sentry-core" /usr/local/lib/sentry-core/xray
    systemctl daemon-reload
    echo "SentryCore service removed. Data kept in /var/lib/sentry-core and /etc/sentry-core."
    exit 0
fi

BIN="${1:-$HERE/sentry-core}"
[ -x "$BIN" ] || die "service binary not found at $BIN"

missing=()
command -v nft >/dev/null || missing+=(nftables)
command -v ip >/dev/null || missing+=(iproute2)
if [ ${#missing[@]} -gt 0 ]; then
    echo "installing dependencies: ${missing[*]}"
    if command -v apt-get >/dev/null; then apt-get install -y nftables iproute2
    elif command -v dnf >/dev/null; then dnf install -y nftables iproute
    elif command -v pacman >/dev/null; then pacman -S --needed --noconfirm nftables iproute2
    elif command -v zypper >/dev/null; then zypper --non-interactive install nftables iproute2
    else echo "warning: install ${missing[*]} manually for firewall and VPN features"; fi
fi

if [ -f /proc/sys/kernel/osrelease ] && ! grep -q fanotify /proc/kallsyms 2>/dev/null; then
    echo "note: fanotify symbols not visible; pre-execution blocking may fall back to post-write scanning"
fi

getent group sentry >/dev/null || groupadd --system sentry
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    usermod -aG sentry "$SUDO_USER"
    echo "added $SUDO_USER to group 'sentry' (log out and back in for the desktop app to connect)"
fi

systemctl stop sentry-core.service 2>/dev/null || true
install -Dm755 "$BIN" "$PREFIX/sentry-core"

mkdir -p "$SHARE/rules" "$SHARE/blocklists"
for f in rules/core.yar blocklists/default.txt; do
    [ -f "$HERE/$f" ] && install -Dm644 "$HERE/$f" "$SHARE/$f"
done
[ -f "$HERE/advisories.json" ] && install -Dm644 "$HERE/advisories.json" "$SHARE/advisories.json"
[ -f "$HERE/fetch-xray.sh" ] && install -Dm755 "$HERE/fetch-xray.sh" "$SHARE/fetch-xray.sh"

mkdir -p /etc/sentry-core /var/lib/sentry-core
chmod 0750 /etc/sentry-core
chmod 0700 /var/lib/sentry-core

sed "s#/usr/bin/sentry-core#$PREFIX/sentry-core#" > "$UNIT" <<'UNIT'
[Unit]
Description=SentryCore endpoint protection service
After=local-fs.target network-pre.target
Wants=network-pre.target

[Service]
Type=simple
ExecStart=/usr/bin/sentry-core run
ExecStopPost=-/bin/sh -c 'if [ "$$SERVICE_RESULT" = success ]; then nft delete table inet sentry_core 2>/dev/null; fi; true'
Restart=on-failure
RestartSec=2
Environment=SENTRY_LOG=info
CPUWeight=50
MemoryMax=512M
NoNewPrivileges=yes
ProtectSystem=true
ProtectKernelModules=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now sentry-core.service
sleep 1
if systemctl is-active --quiet sentry-core.service; then
    echo "SentryCore protection service is running."
    "$PREFIX/sentry-core" status >/dev/null 2>&1 && echo "IPC socket: /run/sentry-core.sock"
else
    die "service failed to start; see: journalctl -u sentry-core -e"
fi
