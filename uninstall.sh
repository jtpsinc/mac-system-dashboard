#!/bin/sh
# Stop the dashboard and remove it. Your history and settings are kept unless you pass --all.
PLIST="$HOME/Library/LaunchAgents/local.sysdash.plist"
DIR="$HOME/Library/Application Support/SystemDashboard"

launchctl bootout "gui/$(id -u)/local.sysdash" 2>/dev/null
rm -f "$PLIST"
rm -rf "$DIR/app"
[ "$1" = "--all" ] && rm -rf "$DIR"

echo "Dashboard removed."
echo "If you turned on the optional admin features, also run:"
echo "  sudo rm -f /usr/local/libexec/sysdash-fan /usr/local/libexec/sysdash-remote /etc/sudoers.d/sysdash-fan /etc/sudoers.d/sysdash-remote /etc/sudoers.d/sysdash-powermetrics"
