#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Boots iOS in the background and shows its screen in a browser, at http://localhost:8080:
#   scripts/boot.sh [ikernel options]   (scripts/setup.sh comes first)
#   scripts/boot.sh --sw [ikernel options]   drawn by the processor, also where there is a GPU host
#   scripts/boot.sh stop
#   scripts/boot.sh status              what runs, and the last of the log
# The log is boot.log beside root/ (scripts/device.sh). IDROID_PANEL_PORT and IDROID_WEB_PORT
# are the ports of the panel link and the browser's page.
#
# With build/gpu/host (scripts/build-gpu.sh host) and build/gpu/bundle (the Metal driver:
# gpu/README.md) iOS draws with Vulkan, through gpu-host, whose log is gpu-host.log beside root/.
# HOST_FLAGS are its options.
set -e
cd "$(dirname "$0")/.."
. scripts/device.sh
PANEL=${IDROID_PANEL_PORT:-27042}
WEB=${IDROID_WEB_PORT:-8080}
LOG=$D/boot.log
VIEWER=$D/viewer.pid
GPU=build/gpu/host
BUNDLE=build/gpu/bundle/reims-graphics.bundle
HOST=$D/gpu-host.pid

stop() {
  dkill
  if [ -f "$HOST" ]; then
    pid=$(cat "$HOST")
    if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -q gpu-host; then
      kill "$pid"  # it writes its pipelines first, 2.5 s at most
      i=0
      while [ -d "/proc/$pid" ] && [ $i -lt 40 ]; do sleep 0.1; i=$((i + 1)); done
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$HOST"
  fi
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
if [ "$1" = --sw ]; then
  shift
elif [ -x $GPU/gpu-host ] && [ -f $BUNDLE/reims-graphics ]; then
  IN=$D/root/System/Library/Extensions/reims-graphics.bundle
  if ! diff -rq $BUNDLE "$IN" >/dev/null 2>&1; then
    rm -rf "$IN"
    cp -R $BUNDLE "$IN"
  fi
  SOCKET=$D/gpu.sock
  mkdir -p "$D/gpu"
  HOME=$D/gpu setsid $GPU/gpu-host ${HOST_FLAGS--v} "$SOCKET" >"$D/gpu-host.log" 2>&1 </dev/null &
  echo $! >"$HOST"
  i=0
  until grep -q 'listening on' "$D/gpu-host.log"; do
    if [ $i -ge 200 ] || ! kill -0 "$(cat "$HOST")" 2>/dev/null; then
      echo "the GPU host did not start ($D/gpu-host.log; scripts/boot.sh --sw goes without):" >&2
      tail -n 15 "$D/gpu-host.log" >&2
      exit 1
    fi
    sleep 0.1
    i=$((i + 1))
  done
  # Core Animation without its offline pipelines, one of which reads the framebuffer it draws into
  # in a way that metal2vulkan refuses, and without images kept compressed as an iPhone's GPU has
  # them. SwiftUI's RenderBox on the processor: its shaders read what they draw into as well. Blurs
  # as render passes: as kernels they keep tiles in imageblocks, which Vulkan has not.
  set -- --gpu "$SOCKET" --gpu-not cameracaptured \
    --system-env CA_DISABLE_PRECOMPILED_PIPELINES=1 --system-env CA_DISABLE_COMPRESSED_CG_IMAGES=1 \
    --system-env RB_DISABLE_GPU=1 --system-env CA_DISABLE_COMPUTE_BLUR=1 \
    --system-env CA_DISABLE_BACKDROP_COMPUTE=1 --system-env CA_DISABLE_COMPUTE_COPY_BASE_MIP=1 \
    --system-env CA_DISABLE_COMPUTE_DOWNSAMPLE_BLUR=1 --system-env CA_VIBRANT_CLAMP_LIMIT=1 "$@"
fi
setsid "$IK" --root "$D/root" --panel-port "$PANEL" --translations "$D/translations" "$@" /sbin/launchd >"$LOG" 2>&1 </dev/null &
setsid python3 docker/web-panel.py --panel-port "$PANEL" --listen-host 127.0.0.1 --listen-port "$WEB" \
  >"$D/viewer.log" 2>&1 </dev/null &
echo $! >"$VIEWER"
sleep 3
if ! kill -0 "$(cat "$VIEWER")" 2>/dev/null; then tail -n 5 "$D/viewer.log" >&2; exit 1; fi
echo "iOS is starting: http://localhost:$WEB (the first boot takes some minutes)"
echo "log: $LOG; to end it: scripts/boot.sh stop"
