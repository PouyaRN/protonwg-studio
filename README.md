# ProtonWG Studio

Cross-platform desktop GUI & CLI utility for scanning reachable ProtonVPN servers and generating WireGuard (`.conf`) configurations with real `ICMP`, `TCP`, and `WireGuard UDP Handshake` verification.

![ProtonWG Studio Dashboard](docs/screenshots/dashboard.png)

## Features
- **Zero-Setup Pure-Python Auth**: Verifies Proton's `Ed25519` SRP modulus signature directly in Python (`cryptography`) — no `GnuPG` or `Git` installation required on Windows, macOS, or Linux.
- **OS Keyring Auto-Restore**: Stores Proton session tokens and API proxy settings securely in Windows Credential Manager, macOS Keychain, or Linux SecretService (with JSON fallback) and restores sessions automatically on launch.
- **Smart API Proxy**: Route only Proton API requests (login, server list, certificate registration) through an HTTP proxy (`Auto-Detect Proxy` & `Test API` built in), while server pings and UDP handshakes always run directly on your real internet.
- **Full Server Filters & WireGuard Options**: Filter by entry & exit country, max load slider, features (`P2P`, `Streaming`, `Secure-Core`, `Tor`, `IPv6`), custom TCP ports & ping timeout; configure `NetShield` (`Off`, `Malware`, `Ads + Malware`), `NAT-PMP`, `Moderate NAT`, `VPN Accelerator`, `Safe Mode`, `Persistent` expiry days vs `Session` certificates, default UDP port, filename prefix, cooldown, and `File per port` mode.
- **Resumable Queue (`.proton-job.json`)**: Pause/stop or recover interrupted generation runs across app restarts (compatible with the CLI `.proton-job.json` format).
- **Offline Assets, QR Code & Live UDP Re-test**: Fully offline UI assets (no CDN required), instant QR codes for mobile WireGuard import, ZIP export, and live UDP handshake re-testing.
- **Certificate Manager**: Inspect and revoke active persistent certificates directly from the app.
- **Dark & Light Themes**: Clean adaptive UI with built-in dark and light mode toggle.

## Download Prebuilt Binaries

Ready-to-run builds for **Windows (`x64`)**, **macOS (`arm64` & `x64`)**, and **Linux (`x64` & `arm64`)** are published automatically on the [GitHub Releases](https://github.com/PouyaRN/protonwg-studio/releases/latest) page:
- **Windows:** Download `ProtonWG-Studio-Windows-x64.exe` and double-click (click *More info → Run anyway* if SmartScreen prompts on first launch).
- **macOS:** Download the `arm64` (Apple Silicon) or `x64` (Intel) `.zip`, unzip, and run `xattr -cr ProtonWG-Studio.app` if Gatekeeper prompts on first launch.
- **Linux:** Download the `x64` or `arm64` `.tar.gz`, extract, and run `./ProtonWG-Studio` (or `./ProtonWG-Studio --web` if WebKitGTK is not installed).

> Free code signing for Windows releases is provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Quick Start (One-Click Setup)

### Windows (PowerShell)
```powershell
.\setup.ps1
.\.venv\Scripts\python.exe .\app.py
```

### macOS / Linux
```bash
chmod +x setup.sh && ./setup.sh
./.venv/bin/python ./app.py
```

To open in your default web browser instead of a native desktop window:

```powershell
.\.venv\Scripts\python.exe .\app.py --web
```

CLI mode (`proton-vpn-wireguard-downloader.py`) remains fully available alongside the GUI.

## Packaging Standalone Binaries

```bash
pip install pyinstaller
python build.py
```

Outputs are placed in `dist/`. GitHub Actions (`.github/workflows/build.yml`) automatically builds for Windows, macOS, and Linux.

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

Official Windows release binaries are built directly from this repository in a reproducible pipeline via GitHub Actions (`.github/workflows/build.yml`).

- **Committers & Reviewers:** `PouyaRN`, `PurrLinter`
- **Approvers:** `PouyaRN`

## Privacy Policy

ProtonWG Studio does **not** collect, log, or transmit any telemetry, analytics, or personal user data to the maintainers or any third-party servers.

- Authentication requests and WireGuard key registrations communicate solely with ProtonVPN's official APIs (or through an optional user-configured local HTTP proxy).
- Session credentials and preferences are stored strictly locally in your operating system keyring (`Windows Credential Manager`, `macOS Keychain`, or `Linux SecretService`).

## Credits & Authors

- **[PurrLinter](https://github.com/PurrLinter)** — Collaborator and author of the original [`proton-vpn-wireguard-downloader.py`](proton-vpn-wireguard-downloader.py) CLI script (shared with permission under GPL-3.0) and [`proton-wg`](https://github.com/PurrLinter/proton-wg), contributing the adaptive HTTP 429 cooldown and load-weighted server scoring design.
- **[PouyaRN](https://github.com/PouyaRN)** — Cross-platform desktop GUI (`ProtonWG Studio`), pure-Python Ed25519 PGP verification, OS Keyring integration, and packaging.
- **[Proton AG / ProtonVPN](https://github.com/ProtonVPN)** — Open-source `python-proton-core`, `python-proton-vpn-logger`, and `python-proton-vpn-api-core` libraries bundled in [`proton/`](proton/) (`GPL-3.0`).

## License

This project is free and open-source software licensed under the **GNU General Public License v3.0** — see the [LICENSE](LICENSE) file for details. Intended strictly for generating and managing WireGuard configurations for your own ProtonVPN account.
