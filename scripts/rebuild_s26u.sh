#!/bin/bash
# Rebuild app/assets/s26u_99491 from the current 99491 sources.
# Author: Shunyung Wang.
#
# Usage: scripts/rebuild_s26u.sh [--out FILE]
# Env:   POC_DIR    path to poc/99491 (default ../../poc/99491 in the workspace)
#        KO_PATCH   path to ko_patch.c (default ../../app/native/ko_patch.c)
#        ANDROID_NDK_HOME / ANDROID_HOME as in build_apk.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
HERE=$(cd "$ROOT/.." && pwd)
WORKSPACE=$(cd "$HERE/.." && pwd)
POC_DIR=${POC_DIR:-$WORKSPACE/poc/99491}
KO_PATCH=${KO_PATCH:-$WORKSPACE/app/native/ko_patch.c}
OUT="$ROOT/app/assets/s26u_99491"

while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT=${2:-}; shift 2 ;;
        -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done

[ -d "$POC_DIR/src" ] || { echo "missing 99491 source: $POC_DIR/src" >&2; exit 1; }
[ -f "$KO_PATCH" ] || { echo "missing ko_patch.c: $KO_PATCH" >&2; exit 1; }
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}
NDK=${ANDROID_NDK_HOME:-$SDK/ndk/29.0.14206865}
HOST_TAG=${HOST_TAG:-windows-x86_64}
API=${API:-30}
CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang.cmd"
[ -x "$CC" ] || CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang"
[ -x "$CC" ] || { echo "NDK clang not found under $NDK" >&2; exit 1; }
STRIP="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/llvm-strip.exe"
[ -x "$STRIP" ] || STRIP="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/llvm-strip"
[ -x "$STRIP" ] || { echo "llvm-strip not found under $NDK" >&2; exit 1; }

BUILD="$ROOT/.build/s26u"
mkdir -p "$BUILD"
sed -e '1s/^/#define main ko_patch_cli\n/' "$KO_PATCH" > "$BUILD/ko_patch_s26u.c"

INCLUDES="-I $POC_DIR/src -I $(dirname "$KO_PATCH")"
echo "Building s26u_99491 ..."
"$CC" -O2 -g0 -fPIE -pie -static -pthread \
    $INCLUDES \
    "$POC_DIR/src/exp.c" "$POC_DIR/src/hold.c" "$POC_DIR/src/endgame_s26u.c" \
    "$BUILD/ko_patch_s26u.c" \
    -o "$BUILD/s26u_99491"
"$STRIP" "$BUILD/s26u_99491"
mkdir -p "$(dirname "$OUT")"
cp -f "$BUILD/s26u_99491" "$OUT"
echo "s26u_99491: $OUT"
echo "size: $(wc -c < "$OUT") bytes"
echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)"
