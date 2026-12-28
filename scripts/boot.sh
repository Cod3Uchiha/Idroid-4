#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Boots iOS in the background and shows its screen in a browser, at http://localhost:8080:
#   scripts/boot.sh [ikernel options]   (scripts/setup.sh comes first)
#   scripts/boot.sh stop
#   scripts/boot.sh status              what runs, and the last of the log
# The log is boot.log beside root/ (scripts/device.sh). IDROID_PANEL_PORT and IDROID_WEB_PORT
# are the ports of the panel link and the browser's page.
set -e
cd "$(dirname "$0")/.."
. scripts/device.sh
PANEL=${IDROID_PANEL_PORT:-27042}
WEB=${IDROID_WEB_PORT:-8080}
LOG=$D/boot.log
VIEWER=$D/viewer.pid

stop() {
  dkill
  if [ -f "$VIEWER" ]; then
    pid=$(cat "$VIEWER")
    # (the number may be another program's by now)
    if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -q web-panel.py; then kill "$pid"; fi
    rm -f "$VIEWER"
  fi
}

case "$1" in
  stop) stop; exit ;;
  status)
    n=$(for p in $(ps -o pid= -u "$(id -u)"); do readlink "/proc/$p/exe" 2>/dev/null; done | grep -c "^$IK" || true)
    echo "$n iOS processes; memory available: $(awk '/MemAvailable/ {print int($2 / 1024)}' /proc/meminfo) MB"
    if [ -f "$LOG" ]; then tail -n 15 "$LOG"; fi
    exit ;;
esac

[ -e "$D/root/sbin/launchd" ] || { echo "no firmware in $D/root: scripts/setup.sh" >&2; exit 1; }
stop
dput build/x86_64/ikernel "$IK"
setsid "$IK" --root "$D/root" --panel-port "$PANEL" --translations "$D/translations" "$@" /sbin/launchd >"$LOG" 2>&1 </dev/null &
setsid python3 docker/web-panel.py --panel-port "$PANEL" --listen-host 127.0.0.1 --listen-port "$WEB" \
  >"$D/viewer.log" 2>&1 </dev/null &
echo $! >"$VIEWER"
sleep 3
if ! kill -0 "$(cat "$VIEWER")" 2>/dev/null; then tail -n 5 "$D/viewer.log" >&2; exit 1; fi
echo "iOS is starting: http://localhost:$WEB (the first boot takes some minutes)"
echo "log: $LOG; to end it: scripts/boot.sh stop"
