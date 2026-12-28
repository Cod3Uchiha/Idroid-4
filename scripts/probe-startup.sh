#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Run the APK's ikernel up to the first shared cache lookup, without firmware.
set -eu
cd "$(dirname "$0")/.."
IDROID_TARGET=app
. scripts/device.sh

# device.sh gets the library path from pm. Never interpolate a quote into dsh.
case "$IK" in
  /lib/arm64/libikernel.so|*"'"*) echo "Cannot locate the installed $PKG APK" >&2; exit 1 ;;
esac

dsh "ik='$IK'"'
set -eu
[ -x "$ik" ] || { echo "The packaged ikernel is unavailable" >&2; exit 1; }
command -v timeout >/dev/null || { echo "The device needs timeout" >&2; exit 1; }
mkdir -p cache
cd cache
work=$(mktemp -d ./ikernel-startup.XXXXXX)
cd "$work"
mkdir empty scratch
# path::set_root resolves /data/user/0 aliases before the loader logs a host path.
base=$(pwd -P)
status=0
timeout -s KILL 15 "$ik" --root "$base/empty" --scratch "$base/scratch" \
    --panel-port 0 /no-guest </dev/null >startup.log 2>&1 || status=$?

# fatal() also exits 134 on earlier failures. Require its final two lines.
cache=/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld
if [ "$status" -eq 134 ]; then
  case "$(tail -n 2 startup.log)" in
    "ikernel: fatal:
cache dir $cache"|"ikernel: fatal:
cache dir $base/empty$cache: No such file or directory")
      echo "ikernel reached the shared cache lookup in an empty root"
      exit 0 ;;
  esac
fi
echo "Startup probe failed (exit $status). Inspect cache/${work##*/}/startup.log locally." >&2
exit 1
'
