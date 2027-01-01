# Mac System Dashboard

A live system dashboard for macOS that runs in your browser. Plain Python 3 (standard library only), one HTML page, and two small C helpers. No third-party Python packages are required.

**[Download the macOS installer (ZIP)](https://github.com/jtpsinc/mac-system-dashboard/releases/latest/download/Mac-System-Dashboard.zip)** · [Installation instructions](#install) · [Release notes](https://github.com/jtpsinc/mac-system-dashboard/releases/latest)

![Mac System Dashboard showing CPU, memory and network activity with sample readings](docs/dashboard.png)

*Preview of the dashboard with simulated readings. Available sensors depend on your Mac.*

## What it shows

- **Live (1 s):** CPU per core, memory and pressure, GPU engines, network, disk activity
- **Sensors:** every SMC temperature, fan speed, power draw, live clock speeds
- **History:** 30 days of 4-minute averages (SQLite), internet latency, data usage per app
- **Hardware:** SSD SMART health and wear, drives, USB/Thunderbolt/audio devices, displays, Bluetooth
- **Battery backup (UPS):** load, runtime, mains voltage, battery age, self-test (USB HID UPSes such as APC Back-UPS)
- **Security check:** XProtect detections, FileVault/SIP/Gatekeeper/firewall, startup items and signatures, open ports, browser extensions, sudoers rules, failed logins
- **Network:** devices on your LAN, router/internet ping, packet loss, speed test
- **Housekeeping:** what's filling your disk, software updates, Time Machine status, crashes, apps whose memory keeps growing
- **Alerts:** macOS notifications for heat, low memory, full disk, power cuts, new devices, remote logins
- **Remote control (optional):** lock, sleep, restart, shut down, start Windows (Boot Camp), toggle SSH/Screen Sharing

Built and tested on an Intel Mac mini (2018) with macOS 15. Sensor names and some hardware sections are Intel/T2-specific; on Apple silicon some panels will be empty.

## Install

### Install from the ZIP

This installer is unsigned. Updating an existing installation was tested on an Intel Mac with macOS 15. New installs, uninstalling and rollback have been tested with simulated services only.

1. Make sure you have Apple’s Command Line Tools with Python 3.9 or later and `clang`. If needed, run `xcode-select --install` in Terminal and finish the setup.
2. [Download Mac-System-Dashboard.zip](https://github.com/jtpsinc/mac-system-dashboard/releases/latest/download/Mac-System-Dashboard.zip) and double-click the ZIP in Finder to extract it.
3. Open the **Mac System Dashboard** folder and double-click `Install.command`. Type `y` in Terminal and press Return. Use your regular Mac account without `sudo`.
4. The dashboard opens in your browser and starts automatically at login. Bookmark <http://127.0.0.1:8765> to reopen it.

Keep the extracted folder for `Uninstall.command`. Upgrades keep history and settings. [Network access](#from-other-devices) now requires a certificate and a new password.

### Install from source

```sh
git clone https://github.com/jtpsinc/mac-system-dashboard.git && cd mac-system-dashboard
sh install.sh
```

Then open <http://127.0.0.1:8765>. It starts automatically at login (a LaunchAgent called `local.sysdash`). Requires the Xcode Command Line Tools (`xcode-select --install`) for `python3` and `clang`.

Or run it in the foreground without installing:

```sh
python3 server.py
```

Your settings, history and the generated password are kept in `~/Library/Application Support/SystemDashboard/` (override with `SYSDASH_DATA`). Port: `PORT=8765`.

## From other devices

The dashboard on this Mac uses <http://127.0.0.1:8765>. That HTTP port only accepts local connections. Network access is off by default. Set `SYSDASH_LOCAL_ONLY=1` to keep it off regardless of the saved setting.

For access from another device on your home network, use HTTPS on port **8766**. Keep this port off the public internet.

1. Obtain a server certificate trusted by your devices for the Mac’s local name (such as `my-mac.local`) or its LAN IP address. The name or IP must be in the certificate’s subject alternative names.
2. In the data folder above, put the PEM certificate chain in `lan-cert.pem` and its matching unencrypted private key in `lan-key.pem`. Keep the key private. Run `chmod 600 "$HOME/Library/Application Support/SystemDashboard/lan-key.pem"` for the default folder.
3. Turn on HTTPS access in Settings on the Mac. If it was already on, switch it off and on to reload the files. Missing or unusable files leave only local access available.
4. Open the listed HTTPS address matching your certificate. Never bypass a certificate warning. Use any username and the dashboard password shown in Settings on the Mac.

Upgrading from a version that allowed HTTP network access replaces the old dashboard password once. Update saved logins and replace old HTTP bookmarks. The local installer and health check still use port 8765.

**Anyone with the password can control the Mac, not just look.** From another device they can lock it, put it to sleep, open Startup Disk settings (if it has Boot Camp), and start a speed test or network scan. If you did the optional remote control setup below, they can also restart it, shut it down, and turn SSH, Screen Sharing and Remote Management on or off.

Settings, the password, fan control, quitting apps, the UPS self-test, disk scans and the security re-check only work from the Mac itself.

## Optional admin features

Each of these needs one sudoers rule, limited to a single program. The page shows the exact command to paste into Terminal when you turn one on, and how to undo it:

| Feature | Rule file | Allows |
| --- | --- | --- |
| Live CPU/GPU clocks | `/etc/sudoers.d/sysdash-powermetrics` | `/usr/bin/powermetrics` |
| Fan control | `/etc/sudoers.d/sysdash-fan` | `/usr/local/libexec/sysdash-fan` (`fanctl.c`) |
| Restart, shut down, sharing switches | `/etc/sudoers.d/sysdash-remote` | `/usr/local/libexec/sysdash-remote` (`remotectl.sh`) |

## Uninstall

**ZIP installation** — Double-click `Uninstall.command` in the extracted folder, type `y` and press Return. This removes the dashboard and its login service while keeping your settings and history. If you enabled optional admin features, undo them in the dashboard first.

**Source installation** — Run one of these commands from the repository folder.

```sh
sh uninstall.sh          # keeps your history and settings
sh uninstall.sh --all    # removes them too
```

## Files

| File | What it does |
| --- | --- |
| `server.py` | HTTP server and live sampling |
| `features.py` | sensors, history database, alerts, settings, password |
| `extras.py` | network devices, UPS, disk usage, remote control, crashes |
| `security.py` | the security check |
| `index.html` | the whole front end |
| `helper.c` | read-only SMC sensors, NVMe SMART, UPS readings |
| `fanctl.c` | sets fan speed (root, optional) |
| `remotectl.sh` | restart/shutdown/sharing actions (root, optional) |
| `install.sh`, `uninstall.sh` | install from source, and remove it |
| `installer/` | the ZIP installer; `sh installer/build.sh` builds the ZIP from this repository |

## License

MIT
