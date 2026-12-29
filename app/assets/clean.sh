#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Based on CVE-2026-98260 cleanup script by woshigenm <woshigenm@gmail.com>.
# Shunyung Wang, 2026.

# Optional cleanup from the UI.  Never kill a parked launcher: it holds
# zombies whose reaping panics the kernel.  A same-boot PARKED marker makes
# this script refuse even if the process name check misses the keeper.
set -u
# The app streams this script through "sh -s" with CLEAN_WORK set; a manual
# run uses the directory that holds this script.
if [ -n "${CLEAN_WORK:-}" ]; then
    D=$CLEAN_WORK
else
    D=$(cd "$(dirname "$0")" && pwd)
fi
# D is passed to rm -rf below; only accept the deployed work dir tree.
case "$D" in
    /data/local/tmp/*) ;;
    *)
        echo "[clean] unexpected work dir: $D"
        exit 1
        ;;
esac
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
if [ -n "$(pgrep -f "$D/magicroot" 2>&1)" ] || \
   [ -n "$(pgrep -f "$D/s26u_99491" 2>&1)" ]; then
    echo "[clean] exploit process still present; not killing it"
    echo CLEAN_OK
    exit 0
fi
# Root My Galaxy SamTimer parks a libtimer.so holder; never remove its files
# while that holder is alive in this boot.
T=/data/local/tmp
W=$T/w
HOLDER=$W/rmg-umh-holder
if [ -f "$HOLDER" ]; then
    H_BOOT=$(awk '{print $1}' "$HOLDER" 2>/dev/null)
    H_PID=$(awk '{print $2}' "$HOLDER" 2>/dev/null)
    if [ "$H_BOOT" = "$BOOT_ID" ] && [ -n "$H_PID" ] && kill -0 "$H_PID" 2>/dev/null; then
        echo "[clean] timer holder pid=$H_PID is parked; not removing its files"
        echo CLEAN_OK
        exit 0
    fi
fi
if [ -n "$(pgrep -f "$W/libtimer.so" 2>&1)" ]; then
    echo "[clean] timer holder still running; not removing its files"
    echo CLEAN_OK
    exit 0
fi
# Remove everything the 98260/99491 root flow writes outside the app:
# payload staging (w/), ksud and stage-script copies, patched 99491 module,
# old-boot 99491 stage markers, hold marks, temp_su.sock and the snapshot log.
# Keep this boot's 99491 marker: it records the live module's manager/flavor
# so a same-boot rerun skips stage_install and mismatch detection still works.
STAGE_MARKER="$T/99491-stage-$BOOT_ID"
for _m in "$T/99491-stage-"*; do
    [ -e "$_m" ] || continue
    [ "$_m" = "$STAGE_MARKER" ] && continue
    rm -f "$_m"
done
rm -rf "$W" "$T/99491" "$T/cve99491" "$D"
rm -f "$T/ksud-s25u-kdp" "$T/.ksud-stage" "$T/ksud" "$T/ksu_stage.sh" \
      "$T/99491-ksu-patched.ko" "$T/99491-ksud" \
      "$T/hold.marks" "$T/temp_su.sock" /sdcard/timeroot.log
echo CLEAN_OK
