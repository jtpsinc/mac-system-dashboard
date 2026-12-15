#!/bin/sh
# sysdash-remote: the only root actions the dashboard's remote controls can take.
#   restart | shutdown
#   bootcamp        start Windows (Boot Camp) once, then restart; the start after that is macOS again
#   bootcamp test   set Windows for the next start, check it took, then undo it (no restart)
#   ssh on|off   screen on|off   ard on|off
PATH=/usr/bin:/bin:/usr/sbin:/sbin
KICK=/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart

svc() {   # $1 label  $2 plist  $3 on|off
  if [ "$3" = on ]; then
    launchctl enable "system/$1"
    launchctl bootstrap system "$2" 2>/dev/null
    launchctl print "system/$1" >/dev/null 2>&1 || { echo "Couldn't start $1" >&2; exit 1; }
  else
    launchctl bootout "system/$1" 2>/dev/null
    launchctl disable "system/$1"
  fi
}

windows_once() {   # point the next start (only) at the Boot Camp partition
  dev=$(diskutil list internal | awk '/Microsoft Basic Data/ && /BOOTCAMP/ {print $NF; exit}')
  [ -n "$dev" ] || { echo "No Boot Camp partition found." >&2; exit 1; }
  # macOS's NTFS driver mounts the partition where root can't look, and bless gives up on it.
  # Unmount it for a moment, name the partition itself, then mount it back the way it was.
  was=$(diskutil info "$dev" | sed -n 's/^ *Mounted: *//p')
  [ "$was" = Yes ] && diskutil unmount "$dev" >/dev/null 2>&1
  out=$(bless --device "/dev/$dev" --setBoot --nextonly 2>&1); rc=$?
  [ "$was" = Yes ] && diskutil mount readOnly "$dev" >/dev/null 2>&1
  [ $rc -eq 0 ] && return 0
  echo "macOS wouldn't set Windows as the next startup disk: $out" >&2; exit 1
}

case "$1 $2" in
  "bootcamp ")     windows_once && exec shutdown -r now ;;
  "bootcamp test") windows_once && nvram efi-boot-next >/dev/null 2>&1 && ok=1
                   nvram -d efi-boot-next 2>/dev/null
                   [ -n "$ok" ] && echo "ok: Windows can be set as the next startup disk" || { echo "Setting the next startup disk didn't take." >&2; exit 1; } ;;
  "restart ")  exec shutdown -r now ;;
  "shutdown ") exec shutdown -h now ;;
  "ssh on"|"ssh off")       svc com.openssh.sshd /System/Library/LaunchDaemons/ssh.plist "$2" ;;
  "screen on"|"screen off") svc com.apple.screensharing /System/Library/LaunchDaemons/com.apple.screensharing.plist "$2" ;;
  "ard on")  "$KICK" -activate -configure -access -on -privs -all -allowAccessFor -allUsers -restart -agent -quiet ;;
  "ard off") "$KICK" -deactivate -configure -access -off -quiet ;;
  *) echo "usage: sysdash-remote restart|shutdown|bootcamp [test]|ssh on|off|screen on|off|ard on|off" >&2; exit 2 ;;
esac
