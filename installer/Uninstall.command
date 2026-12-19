#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
cd "$(dirname "$0")"
echo 'Mac System Dashboard'
echo 'Remove the dashboard and login service? History and settings will be kept.'
printf 'Type y to continue: '
read -r answer
case "$answer" in y|Y|yes|YES) ;; *) echo 'Cancelled.'; exit 0 ;; esac
if ! /usr/bin/xcrun --find clang >/dev/null 2>&1 || ! /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then
    echo 'Apple Command Line Tools with Python 3.9 or later are required.'
    echo 'Run xcode-select --install in Terminal, finish setup and reopen this file.'
    exit 1
fi
exec /usr/bin/python3 -I -B Resources/setup.py uninstall
