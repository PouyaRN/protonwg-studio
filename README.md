# ProtonWG Studio

Generate WireGuard configurations for your Proton VPN account on Windows, macOS or Linux. Use the desktop app, open the same interface in a local browser, or run the Python CLI.

[Download the latest release](https://github.com/PouyaRN/protonwg-studio/releases/latest) · [Code signing policy](#code-signing-policy) · [Privacy policy](#privacy-policy) · [Narrow layout](docs/screenshots/narrow.png)

![Server scanner in dark mode with sample data](docs/screenshots/dashboard.png)

## Using the scanner in 1.4

The desktop app opens maximized. Double-click the title bar to restore or maximize the window. Drag its edges to resize it. In browser mode, use the browser's own window controls.

- Review [Scan settings](docs/screenshots/scan-settings.png) before starting. Choose any row to edit its filter. Sign in and select **Scan servers**.
- Open [Settings](docs/screenshots/settings-center.png) in the sidebar to change the theme, scan filters, WireGuard options or config files. **Done** applies changes to the current session. **Save settings** remembers them on this device. In a narrow window, use the back arrow to see all sections.
- Use the sun or moon in the toolbar to switch between [light](docs/screenshots/light-settings.png) and dark themes. On small screens the same control is available in the sidebar.
- Select **Stop scan** while loading the server list or checking addresses. **Rescan** starts over with your current filters. Partial results are discarded.
- Search by server name, IP or country above the results. The country count and best latency follow the visible results. Select servers, then choose **Generate configs** below the table.
- In a narrow window, use the menu for navigation and the sliders button for [WireGuard settings](docs/screenshots/settings.png). Use the arrow keys or type to find an option, press Enter to choose it and Escape to dismiss the list.
- Combine **Server types** to match any selected type. **Required features** must all be present. Normal servers exclude Secure Core and Tor. Entry and exit countries are separate filters.
- The scanner shows the first **15 matches** by default. Search, filters and sorting apply to the full scan before the [result limit](docs/screenshots/result-limit.png). For example, **15 of 23** means that eight more matches are available through **Show all**.
- Use the header checkbox to select the visible rows or **Select top 15** to select only the highest-ranked matches. Reducing the limit or choosing **Show fewer** clears selections outside that range. The limit counts servers. Generating multiple port variants can create more than one file per server.
- Select **Off** under reachability to list servers by load without pinging them. The optional UDP handshake during generation has its own switch.
- The desktop WireGuard panel also offers **Save settings & filters**. To reopen the panel, turn on **Show WireGuard panel** under **Settings → General**. Reset clears saved defaults without deleting configs. Scan again after expanding a filter to include more servers.
- **Skip covered servers** is optional. It matches local configs by endpoint IP and peer key and checks the serial against your account's persistent certificate list. A certificate must have more than seven days left. This keeps the old configuration even if you changed settings. Turn the option off to generate a fresh config. The app never automatically revokes old certificates.
- New persistent files include a UTC expiry comment. Studio uses the expiration returned by Proton when available and the requested expiration otherwise. Older files can show an unknown expiry. Check **Certificates** for the account's current records.

## Download prebuilt binaries

Choose the matching file on the [release page](https://github.com/PouyaRN/protonwg-studio/releases/latest). Compare the file's SHA-256 digest to `SHA256SUMS.txt` before opening it.

| Platform | File |
| --- | --- |
| Windows x64 | `ProtonWG-Studio-Windows-x64.exe` |
| macOS Apple Silicon | `ProtonWG-Studio-macOS-arm64.zip` |
| macOS Intel | `ProtonWG-Studio-macOS-x64.zip` |
| Linux x64 | `ProtonWG-Studio-Linux-x64` · [DEB](https://github.com/PouyaRN/protonwg-studio/releases/latest/download/ProtonWG-Studio-Linux-x64.deb) · [RPM](https://github.com/PouyaRN/protonwg-studio/releases/latest/download/ProtonWG-Studio-Linux-x64.rpm) |
| Linux arm64 | `ProtonWG-Studio-Linux-arm64` · [DEB](https://github.com/PouyaRN/protonwg-studio/releases/latest/download/ProtonWG-Studio-Linux-arm64.deb) · [RPM](https://github.com/PouyaRN/protonwg-studio/releases/latest/download/ProtonWG-Studio-Linux-arm64.rpm) |

**Windows users** should expect an untrusted publisher warning for builds with a self-signed test certificate. Check the [code signing policy](#code-signing-policy) and the specific release notes.

### Linux

Choose **one** download for your architecture. The examples use x64 (`x86_64`). Substitute `arm64` on `aarch64`. The standalone executable needs no extraction.

```bash
chmod +x ProtonWG-Studio-Linux-x64
./ProtonWG-Studio-Linux-x64
```

For a desktop launcher and the `protonwg-studio` command, install the package for your distribution from the download directory.

| Distribution | Install | Remove |
| --- | --- | --- |
| Debian / Ubuntu | `sudo apt install ./ProtonWG-Studio-Linux-x64.deb` | `sudo apt remove protonwg-studio` |
| Fedora | `sudo dnf install ./ProtonWG-Studio-Linux-x64.rpm` | `sudo dnf remove protonwg-studio` |

Run Studio as your regular user. The native window uses GTK 3 and WebKitGTK 4.1. Use `--web` for browser mode. Linux packages have SHA-256 checksums. SignPath signs the Windows executable only.

On Linux, Studio looks for the `proxy` field in `~/.config/proton-wg/config.json`. An absolute `XDG_CONFIG_HOME` replaces `~/.config`. For example, `{"proxy":"http://127.0.0.1:7890"}` routes Proton API requests through a local HTTP proxy. Studio reads only the proxy and leaves the file unchanged. It never imports another app's login.

In **Account & proxy**, **Apply** saves a Studio override and **Use direct** remembers your choice across restarts. Choose **Use proton-wg proxy** to follow the file again or **Reload proton-wg proxy** after editing it. If the configured proxy is invalid, automatic sign-in pauses until you fix the setting or explicitly choose a direct connection. In the CLI, `--proxy`, `PROTON_PROXY` and the script's proxy setting take precedence over this file. `HTTPS_PROXY` is the fallback.

## Quick start from source

On Windows, run these commands in PowerShell from the repository root.

```powershell
.\setup.ps1
.\.venv\Scripts\python.exe .\app.py
```

On macOS or Linux, run these commands in a shell.

```bash
chmod +x setup.sh && ./setup.sh
./.venv/bin/python ./app.py
```

Pass `--web` to open the app in your default browser. The server binds to the loopback interface. The narrow layout works in small windows and browser viewports. This release does not include a native phone app.

1. Open **Account & proxy** and sign in. If necessary, detect a local HTTP proxy, choose it, test it and select **Apply**.
2. Scan servers and select the rows you want. Ranking combines latency, answering ports and server load. The scan tests ICMP and/or TCP. UDP verification happens after certificate registration.
3. Choose WireGuard options such as NetShield, NAT-PMP, Moderate NAT, VPN Accelerator, safe mode, expiry and output format. Generate one file per server or one per port.
4. Pause and resume unfinished queues from the same output folder. Studio backs off after HTTP 429. The queue file is `.proton-job.json`.
5. Open **Configs & QR** to import a file on another device, repeat a UDP check or export a ZIP. Protect QR codes, the clipboard, ZIP archives and config files like passwords. Each can contain a private key.

### CLI

After activating the virtual environment, run `python proton-vpn-wireguard-downloader.py --help`. This example lists up to five matching servers and saves a list in `./configs`. It does not register certificates.

```bash
python proton-vpn-wireguard-downloader.py -l --country NL,SE --type normal,p2p --limit 5 -d ./configs
```

A later run without `-l` reuses the saved list in that folder unless you specify `--ignorelist`. Use `--renew-days 7` to treat files with a recorded expiry within seven days as due for renewal. Existing files stay in place. Use `--resume` to continue an unfinished queue or `--no-resume` to discard it. The CLI and desktop app share the queue format. The desktop preferences apply to the GUI only.

## Development and packaging

```bash
python -m unittest discover -s tests -v
python app.py --check
python -m pip install pyinstaller
python build.py
```

Generated bundles go into `dist/`. On Linux, run `bash scripts/package-linux.sh` after the build to produce the binary, DEB and RPM in `release/`. This uses `dpkg-deb`, `rpmbuild`, `rpm2cpio`, `cpio` and `desktop-file-validate`. It checks the architecture, version and installed files, then runs both extracted executables with `--check`.

The UI runs offline. After changing its source styles or utility classes, rebuild the checked-in CSS.

```bash
npx --yes tailwindcss@3.4.19 -i ui/styles.src.css -o ui/assets/styles.css --minify
```

To run the optional UI test, install `playwright-core` and its Chromium browser in your development environment. Run `node tests/ui-smoke.cjs`. Set `PW_BROWSER` to `webkit` or `firefox` for other installed engines. The test serves local files and mock responses only.

## Code signing policy

The [release workflow](.github/workflows/build.yml) builds from a version tag. The default SignPath policy is `test-signing`. It produces a **self-signed test certificate** for ProtonWG Studio. The pipeline checks the file signature, timestamp and pinned SHA-256 certificate fingerprint before publishing checksums. A successful test signature does not establish public trust in Windows.

For approved Foundation builds, free code signing is provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/). No Foundation certificate is claimed for test builds. See [Windows signing setup](docs/signing.md) and the [privacy policy](#privacy-policy).

- Committers and reviewers are [PouyaRN](https://github.com/PouyaRN) and [PurrLinter](https://github.com/PurrLinter).
- The release approver is [PouyaRN](https://github.com/PouyaRN).

## Privacy policy

Studio sends no analytics or telemetry to the maintainers. Sign-in, restoring a saved session, account details, server lists, API tests and certificate requests communicate with Proton. See [Proton VPN's privacy policy](https://protonvpn.com/privacy-policy). An optional HTTP proxy routes API requests. Proxy detection checks common local ports. Server reachability checks and WireGuard handshakes connect directly to the selected endpoints.

The desktop app verifies Proton's SRP modulus signature with Python and uses the operating system keyring when available. The fallback and CLI can store session information in local JSON files. Check the storage label in **Account & proxy**. Saved preferences exclude passwords, session tokens and private keys. Keep the output folder private, particularly when it is in a synced directory.

To uninstall, sign out, clear saved settings and proxy if desired, then remove the executable or source checkout and its virtual environment. Back up any configs you need first. Removing a local file does not revoke the certificate on Proton.

## Credits and license

- [PurrLinter](https://github.com/PurrLinter) wrote the [original CLI](proton-vpn-wireguard-downloader.py), shared with permission under GPL-3.0, and collaborated on the project. The [December update to proton-wg](https://github.com/PurrLinter/proton-wg/commit/67adc13cbc5c526ca63eec2bc25d8ee350301af8b2d6dbb3aad95f1fdaec5fd3) inspired Studio's independently implemented filter, preference and certificate improvements.
- [PouyaRN](https://github.com/PouyaRN) developed the desktop GUI, pure-Python Ed25519 verification, OS keyring integration and packaging.
- [Proton AG](https://github.com/ProtonVPN) maintains the GPL-licensed Proton libraries bundled in [proton/](proton/).

ProtonWG Studio is licensed under the [GNU General Public License v3.0](LICENSE). Use it with your own Proton VPN account.
