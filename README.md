# SentryCore

[![CI](https://github.com/ozzy19855-ops/Sentry-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ozzy19855-ops/Sentry-core/actions/workflows/ci.yml)

Offline-first endpoint security and privacy suite for **Windows 10/11** and **Linux**
(Debian/Ubuntu, Arch, Fedora/RHEL, openSUSE), written in Rust with a Tauri v2 desktop app.

No telemetry, no accounts, no cloud lookups. The only feature that touches the network is the
optional one-click Cloudflare WARP registration, and only when you press the button.

## Architecture

```
┌────────────────────────────┐      local IPC       ┌──────────────────────────────────────┐
│ SentryCore desktop (Tauri) │  ◄─────────────────► │ sentry-core service (root / SYSTEM)  │
│  unprivileged, user session│  Linux: /run/sentry-  │  real-time guard · scanner · canaries│
│  vault · shredder · cleaner│  core.sock (0660,     │  quarantine · WireGuard · DNS sinkhole│
│  clipboard guard · tray    │  group "sentry")      │  firewall · hardware guards · audits │
└────────────────────────────┘  Windows: ACL'd pipe  └──────────────────────────────────────┘
                                \\.\pipe\sentry-core
```

| Crate | Role |
|---|---|
| `crates/shared-ipc` | Request/response protocol, length-prefixed JSON framing, async client |
| `crates/platform-os` | Every OS API behind traits: `FileGuard`, `NetworkFirewall`, `VpnTunnel`, `ProcessMonitor`, `HardwareGuard`, `VaultStorage` — `linux/` and `win/` implementations |
| `crates/daemon` | The `sentry-core` service: engine, scanner, guards, network stack, CLI and self-test |
| `crates/user-tools` | Unprivileged tools: Argon2id/AES-GCM vault with TOTP, generator, shredder, browser cleaner, clipboard heuristics |
| `src-tauri` | Desktop shell: IPC passthrough, tray, clipboard listener, vault commands |
| `src/` | React + TypeScript UI |

Closing the window hides it to the tray; quitting the app never stops protection — the service
runs independently under systemd or the Windows Service Control Manager.

## Modules

**Stage 1 — antivirus engine**
- SHA-256 signature lists (MalwareBazaar `full_sha256.txt`, CSV) compiled to a sorted,
  memory-mapped database: millions of hashes cost almost no RSS.
- YARA via `yara-x`; one namespace per rule file, a broken file never disables the engine.
  Matching runs in short-lived `sentry-core yara-worker` child processes fed over a pipe: they
  exit after 2 minutes idle (`SENTRY_YARA_IDLE_SECS`), keeping the service small, and a parser
  fault on a hostile file can only kill a worker, never the service.
- `goblin` PE/ELF analysis: Shannon entropy of loaded sections (> 7.2 by default), entry points
  outside / in writable sections, packer section names, injection imports
  (`VirtualAllocEx`/`WriteProcessMemory`/`CreateRemoteThread`…), `ptrace`/`memfd_create`, `LD_PRELOAD`.
- Real-time guard: Linux `fanotify` `FAN_OPEN_EXEC_PERM` blocks flagged binaries **before they
  run** (verdict cache keyed by dev/inode/mtime), with `inotify` for writes/renames and automatic
  fallback. The gate can never freeze the system: every pending exec is answered "allow" within
  3 seconds whatever the scanners are doing, it allows when saturated, and executions by the
  service's own children (scan workers, `nft`, `ip`, and the ELF interpreter loaded for them) are
  approved on the reader thread so a scan can never wait on itself. Windows uses
  `ReadDirectoryChangesW` (via `notify`) and scans on write.
- Ransomware tripwires: hidden zero-byte decoys at the start/end of each user folder's listing,
  owned by the folder's user. On Linux `fanotify` attributes tampering to the exact PID; otherwise
  attribution falls back to open-handle holders, then the heaviest disk writer. Bulk renames to
  unknown extensions trigger the same response. The offender is terminated (`SIGKILL` /
  `TerminateProcess`) unless allow-listed.
- Shadow mode (log and alert only) and glob/path exclusions (`**/target/debug/**`,
  `**/node_modules/**`, …) for developer machines.
- Quarantine: permissions stripped (`chmod 000` / SYSTEM+Administrators-only DACL), contents sealed
  with AES-256-GCM (record id bound as AAD), original removed, metadata in SQLite; restore never
  overwrites.

**Stage 2 — network**
- Userspace WireGuard (`boringtun`) over `/dev/net/tun` (Linux, wg-quick-style fwmark policy
  routing) or Wintun (Windows, endpoint host route + split default routes).
- One-click Cloudflare WARP registration and drag-and-drop `.conf` import.
- DNS sinkhole on `127.0.0.1:53` (UDP + TCP): hosts, plain-domain and Adblock `||domain^` lists,
  subdomain matching, NXDOMAIN or `0.0.0.0` answers. VPN sessions point DNS at the sinkhole.
- Kill switch + per-application firewall: atomic `nftables` table `inet sentry_core` on Linux
  (per-UID and per-cgroup rules, no ufw/firewalld dependency); Windows Filtering Platform filters
  in a **dynamic session** — if the service dies, the OS removes them, so you are never stranded
  offline (systemd's `ExecStopPost` does the same on Linux).

**Stage 3 — host & privacy**
- Camera/microphone monitor: `/dev/video*` + capture PCM nodes via `inotify` wake-ups and
  `/proc/*/fd` attribution (Linux); CapabilityAccessManager consent store (Windows).
- USB guard: kernel uevents (Linux) / `WM_DEVICECHANGE` (Windows); new drives are auto-scanned,
  unexpected HID keyboards are flagged as possible BadUSB.
- Clipboard guard (user session): `AddClipboardFormatListener` on Windows, X11/Wayland sampling on
  Linux; detects wallet-address swaps and puts the original back; auto-clears passwords after 30 s.
- Process tree with CPU/RAM, live sockets with owning process (`GetExtendedTcpTable` /
  `/proc/net`), persistence audit (Run keys, services, scheduled tasks, startup folders / systemd,
  XDG autostart, cron, `ld.so.preload`, shell rc), installed-package audit against an offline
  advisory manifest (`advisories/manifest.json`).
- Zero-knowledge vault: Argon2id (64 MiB, t=3) → AES-256-GCM per record, titles included;
  RFC 6238 TOTP; idle auto-lock; clipboard auto-wipe.
- Shredder (random passes + zero pass, `fsync` per pass, rename ×3, unlink) and privacy cleaner
  (browser caches, cookies/storage, history, recents, thumbnails; DNS cache, crash reports,
  telemetry logs at system level).

## Measured (Linux, release build, 2 vCPU)

| | |
|---|---|
| Service idle RSS | 16.9 MB (1.8 MB heap) |
| After scanning 901 binaries / 672 MB | 17.4 MB once the scan completes |
| Idle CPU | 0.10 % |
| Cold exec through the gate (incl. YARA) | ~7–16 ms; cached ≈ 2 ms |
| On-demand scan throughput | ~80 MB/s on one scan thread |

The desktop window is a WebView and is separate from these figures; the service keeps running
when it is closed.

## Building

Prerequisites: Rust ≥ 1.87, Node 22. Linux also needs
`libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev`.

```sh
npm ci && npm run build
cargo build --release -p sentry-core
./packaging/stage-sidecar.sh x86_64-unknown-linux-gnu release   # or x86_64-pc-windows-msvc
# Windows only: pwsh ./packaging/windows/fetch-wintun.ps1
npm run tauri build
```

Checks: `cargo check --workspace`, `cargo test --workspace --exclude sentry-desktop`, and the
end-to-end harness:

```sh
sudo ./target/release/sentry-core selftest
```

which verifies YARA matching (including isolation of a broken rule file), hash-list lookups,
packed PE/ELF detection and a clean-PE negative, quarantine encrypt/remove/restore, the canary
kill path against a live writer process, and pre-execution blocking.

## Installing

Release builds are produced by `.github/workflows/release.yml` on every `v*` tag:

- **Windows**: NSIS `.exe` and `.msi`; both register the `SentryCore` service
  (`sentry-core.exe service install`) and remove it on uninstall.
- **Debian/Ubuntu, Fedora/RHEL, openSUSE**: `.deb` / `.rpm` install the systemd unit, create the
  `sentry` group and add the installing admin to it.
- **Any distribution (Arch, AppImage)**: run the AppImage and install the service once from
  `sentry-core-linux-x86_64.tar.gz` with `sudo ./install.sh`.

Members of the `sentry` group can control the service (change settings, terminate processes);
treat it like the `docker` group.

## Configuration

| | Linux | Windows |
|---|---|---|
| Settings | `/etc/sentry-core/config.toml` | `%ProgramData%\SentryCore\config\config.toml` |
| YARA rules | `/etc/sentry-core/rules/*.yar` | `…\config\rules` |
| Hash lists | `/etc/sentry-core/signatures/*.txt` | `…\config\signatures` |
| DNS blocklists | `/etc/sentry-core/blocklists/*.txt` | `…\config\blocklists` |
| Quarantine & data | `/var/lib/sentry-core` | `%ProgramData%\SentryCore` |

## Known limits

- Windows cannot veto a process launch from user mode without a signed kernel minifilter, so
  Windows scans on write/rename instead of pre-execution.
- The DNS sinkhole is used automatically for VPN sessions; outside the VPN, point the system
  resolver at `127.0.0.1`.
- Package auditing is version-based; distributions that backport fixes may be reported until the
  manifest is refined (findings say so).
- Overwrite-based shredding cannot guarantee erasure on SSDs or copy-on-write file systems;
  use full-disk encryption there.
- Linux cgroup firewall rules take effect once the target scope exists; rules for apps that are
  not running are deferred.

## License

MIT — see [LICENSE](LICENSE).
