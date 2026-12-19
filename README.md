# Mac System Dashboard

A live system dashboard for macOS that runs in your browser. Plain Python 3 (standard library only), one HTML page, and two small C helpers. No third-party Python packages are required.

**[Download the macOS installer (ZIP)](https://github.com/jtpsinc/mac-system-dashboard/releases/download/installer-31cde8d-preview.1/Mac-System-Dashboard.zip)** · [Installation instructions](#install) · [Prerelease notes](https://github.com/jtpsinc/mac-system-dashboard/releases/tag/installer-31cde8d-preview.1)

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

This installer is an unsigned preview. Setup and rollback have been tested with simulated services only. Testing on macOS is still pending.

1. Make sure you have Apple’s Command Line Tools with Python 3.9 or later and `clang`. If needed, run `xcode-select --install` in Terminal and finish the setup.
2. [Download Mac-System-Dashboard.zip](https://github.com/jtpsinc/mac-system-dashboard/releases/download/installer-31cde8d-preview.1/Mac-System-Dashboard.zip) and double-click the ZIP in Finder to extract it.
3. Open the **Mac System Dashboard** folder and double-click `Install.command`. Type `y` in Terminal and press Return. Use your regular Mac account without `sudo`.
4. The dashboard opens in your browser and starts automatically at login. Bookmark <http://127.0.0.1:8765> to reopen it.

Keep the extracted folder for `Uninstall.command`. Upgrades preserve your history and settings, including network access.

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

Fresh ZIP installations allow access only from the Mac itself. To connect from another device, enable local network access in the dashboard settings on the Mac. Fresh source installations enable local network access by default. Other devices must sign in with a random password the dashboard generates on first run (shown on the page when you open it on the Mac itself; any user name). Requests from the Mac itself never need it. Set `SYSDASH_LOCAL_ONLY=1` to listen on 127.0.0.1 only.

Settings, fan control, the security re-check and other changes are only allowed from the Mac itself.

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

## License

MIT
