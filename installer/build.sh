#!/bin/sh
# Build dist/Mac-System-Dashboard.zip from the files in this repository.
# Usage: sh installer/build.sh
set -eu
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TOP="$WORK/Mac System Dashboard"

mkdir -p "$TOP/Resources/source" "$REPO/dist"
for f in server.py features.py extras.py security.py index.html helper.c fanctl.c remotectl.sh LICENSE; do
  cp "$REPO/$f" "$TOP/Resources/source/$f"
done
cp "$REPO/installer/setup.py" "$TOP/Resources/"
cp "$REPO/installer/Install.command" "$REPO/installer/Uninstall.command" "$REPO/installer/Read Me.txt" "$TOP/"
chmod 755 "$TOP/Install.command" "$TOP/Uninstall.command"

rm -f "$REPO/dist/Mac-System-Dashboard.zip"
(cd "$WORK" && zip -q -r -X "$REPO/dist/Mac-System-Dashboard.zip" "Mac System Dashboard")
shasum -a 256 "$REPO/dist/Mac-System-Dashboard.zip"
