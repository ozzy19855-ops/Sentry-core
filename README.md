SentryCore

Latest release

Lightweight antivirus and privacy protection for Windows 10/11 and Linux. Runs fully offline, with no ads, no accounts and no telemetry.

Download

Grab the latest version from Releases.

System	File to download
Windows 10/11	…_x64-setup.exe (or the .msi)
Ubuntu / Debian / Mint	…_amd64.deb
Fedora / openSUSE	….x86_64.rpm
Arch and other distros	….AppImage + sentry-core-linux-x86_64.tar.gz
Install

Windows: run the installer and accept the admin prompt. Protection starts straight away, including after restarts.

If Windows shows "Windows protected your PC", click More info → Run anyway. This appears because the app isn't code-signed yet.

Ubuntu / Debian: sudo apt install ./SentryCore_*_amd64.deb
Fedora: sudo dnf install ./SentryCore-*.x86_64.rpm · openSUSE: sudo zypper install ./SentryCore-*.x86_64.rpm
Arch / AppImage: extract the .tar.gz, run sudo ./install.sh once to set up protection, then open the AppImage.

On Linux, log out and back in once after installing so the app can connect to the protection service.

What it does
Real-time antivirus: scans downloads and new files as they appear, and on Linux blocks malicious programs before they run
Ransomware shield: hidden decoy files in your folders; anything that tampers with them is stopped instantly
Quarantine: threats are encrypted and locked away, and you can restore them if needed
VPN: free one-click Cloudflare WARP, any WireGuard or AmneziaWG .conf, or a VLESS + REALITY link, with a kill switch and leak protection
Ad & tracker blocker: blocks ad, tracking and malware domains for every app
App firewall: stop chosen apps from going online
Camera, mic & USB alerts: see when something uses your camera or microphone, or when a suspicious USB device is plugged in
Clipboard guard: catches crypto-address swapping and clears copied passwords after 30 seconds
Password vault: encrypted, offline, with built-in 2FA codes
Privacy tools: secure file shredder, browser and system cleaner, startup-item and outdated-software checks

Closing the window keeps SentryCore in the tray, and protection keeps running even if you quit the app.

VPN modes

Speed / Gaming: AmneziaWG (including the 2.0 and 3.x obfuscation parameters) or plain WireGuard over UDP. Drop a .conf file on the Network page.

Stealth: VLESS + REALITY with xtls-rprx-vision over TCP, for networks that block or throttle UDP. Paste a vless:// link on the Network page. This mode runs on xray-core, which is not bundled. Install it once.

Windows, from an administrator PowerShell:

powershell -ExecutionPolicy Bypass -File "C:\Program Files\SentryCore\fetch-xray.ps1"

Linux (needs curl and unzip), from the package install or the extracted .tar.gz:

sudo bash /usr/share/sentry-core/fetch-xray.sh

sudo bash ./fetch-xray.sh

Both scripts download one pinned xray-core release and verify its SHA-256 before installing it.

Kill switch: on by default. While the VPN is on, and after an unexpected drop, only the VPN server, loopback and DHCP are reachable until you disconnect. Local network access is off by default and can be turned on. After a reboot or power cut the block is applied again as soon as the service starts.

WebRTC shield: STUN/TURN on UDP 3478 and 19302 is blocked outside the tunnel while the VPN is on.

Time zone sync: on by default in Stealth mode. The system time zone follows the VPN server and is restored on disconnect. To find the region, SentryCore asks ipwho.is or ipapi.co through the tunnel. To skip that lookup, add "Timezone = Europe/Berlin" under [Interface] in a .conf, or "&tz=Europe/Berlin" to a vless:// link.

Developers: turn on Shadow mode (alert only) or add exclusions such as **/target/** and **/node_modules/** in Settings.

Uninstall

Windows: Settings → Apps → SentryCore → Uninstall. Linux: remove the package, or run sudo ./install.sh --uninstall for AppImage installs.

Building from source

Needs Rust 1.97+ and Node 22. See .github/workflows/release.yml for the exact build steps.

License

MIT. See LICENSE.

The interface bundles Geist and Geist Mono under the SIL Open Font License 1.1. See the licenses folder.
