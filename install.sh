#!/bin/sh
# Install the dashboard for the current user and start it at login.
# Usage: sh install.sh            (from inside this folder)
set -e
APP="$HOME/Library/Application Support/SystemDashboard/app"
PLIST="$HOME/Library/LaunchAgents/local.sysdash.plist"
SRC="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$APP" "$HOME/Library/LaunchAgents"
cp "$SRC"/server.py "$SRC"/features.py "$SRC"/extras.py "$SRC"/security.py \
   "$SRC"/index.html "$SRC"/helper.c "$SRC"/fanctl.c "$SRC"/remotectl.sh "$APP"/

# The sensor helper is also built automatically on first run; the fan tool is optional.
clang -O2 -o "$APP/sysdash-helper" "$APP/helper.c" -framework IOKit -framework CoreFoundation -framework AppKit
clang -O2 -o "$APP/sysdash-fan" "$APP/fanctl.c" -framework IOKit

LOG="$HOME/Library/Application Support/SystemDashboard/server.log"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.sysdash</string>
  <key>ProgramArguments</key>
  <array><string>/usr/bin/python3</string><string>$APP/server.py</string></array>
  <key>WorkingDirectory</key><string>$APP</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>/usr/bin:/bin:/usr/sbin:/sbin</string></dict>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF

# Stopping takes a moment; starting again before it has finished fails.
JOB="gui/$(id -u)/local.sysdash"
launchctl bootout "$JOB" 2>/dev/null || true
tries=0
while launchctl print "$JOB" >/dev/null 2>&1; do
  tries=$((tries + 1))
  [ "$tries" -le 50 ] || { echo "The previous dashboard is still running. Try again in a moment." >&2; exit 1; }
  sleep 0.2
done
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Dashboard installed. Open http://127.0.0.1:8765"
