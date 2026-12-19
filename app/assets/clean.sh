#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Based on CVE-2026-98260 cleanup script by woshigenm <woshigenm@gmail.com>.
# Shunyung Wang, 2026.

# Optional cleanup from the UI.  Never kill a parked launcher: it holds
# zombies whose reaping panics the kernel.  A same-boot PARKED marker makes
# this script refuse even if the process name check misses the keeper.
set -u
D=$(cd "$(dirname "$0")" && pwd)
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$BOOT_ID" ] || BOOT_ID=unknown
PARKED="$D/PARKED"

if [ -f "$PARKED" ]; then
    if [ "$(cat "$PARKED")" = "$BOOT_ID" ]; then
        echo "[clean] parked launcher holds a stale timer zombie; refusing to clean or kill it"
        echo CLEAN_OK
        exit 0
    fi
    rm -f "$PARKED"
fi
if [ -n "$(pgrep -f "$D/magicroot" 2>&1)" ]; then
    echo "[clean] exploit process still present; not killing it"
    echo CLEAN_OK
    exit 0
fi
# Root My Galaxy SamTimer parks a libtimer.so holder; never remove its files
# while that holder is alive in this boot.
HOLDER=/data/local/tmp/w/rmg-umh-holder
if [ -f "$HOLDER" ]; then
    H_BOOT=$(awk '{print $1}' "$HOLDER" 2>/dev/null)
    H_PID=$(awk '{print $2}' "$HOLDER" 2>/dev/null)
    if [ "$H_BOOT" = "$BOOT_ID" ] && [ -n "$H_PID" ] && kill -0 "$H_PID" 2>/dev/null; then
        echo "[clean] timer holder pid=$H_PID is parked; not removing its files"
        echo CLEAN_OK
        exit 0
    fi
fi
rm -rf "$D"
echo CLEAN_OK
