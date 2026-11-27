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
VPN: free one-click Cloudflare WARP, or drop in any WireGuard .conf, with a kill switch
Ad & tracker blocker: blocks ad, tracking and malware domains for every app
App firewall: stop chosen apps from going online
Camera, mic & USB alerts: see when something uses your camera or microphone, or when a suspicious USB device is plugged in
Clipboard guard: catches crypto-address swapping and clears copied passwords after 30 seconds
Password vault: encrypted, offline, with built-in 2FA codes
Privacy tools: secure file shredder, browser and system cleaner, startup-item and outdated-software checks

Closing the window keeps SentryCore in the tray, and protection keeps running even if you quit the app.

Developers: turn on Shadow mode (alert only) or add exclusions such as **/target/** and **/node_modules/** in Settings.

Uninstall

Windows: Settings → Apps → SentryCore → Uninstall. Linux: remove the package, or run sudo ./install.sh --uninstall for AppImage installs.

Building from source

Needs Rust 1.87+ and Node 22. See .github/workflows/release.yml for the exact build steps.

License

MIT. See LICENSE.
