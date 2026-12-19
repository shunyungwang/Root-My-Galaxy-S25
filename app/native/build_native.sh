#!/bin/bash
# CVE-2026-98260 root tool — build app native library and launcher.
# Author: Shunyung Wang. Based on the MIT-licensed native build by woshigenm.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$APP/.." && pwd)
NDK=${ANDROID_NDK_HOME:-${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/AppData/Local/Android/Sdk}}/ndk/29.0.14206865}
API=${API:-30}
HOST_TAG=${HOST_TAG:-windows-x86_64}
CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang.cmd"
OUT=$APP/prebuilt/arm64
OBJ=$OUT/obj

if [ ! -x "$CC" ]; then
    CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang"
fi
[ -x "$CC" ] || { echo "clang not found under $NDK" >&2; exit 1; }
mkdir -p "$OBJ"

CFLAGS="-O2 -g0 -fPIC -pthread -Wall -Wextra -Wno-unused-parameter -I$ROOT/src"

echo "CC cve98260.c"
"$CC" $CFLAGS -c "$HERE/cve98260.c" -o "$OBJ/cve98260.o"

echo "LD libmagicroot.so"
"$CC" -shared -pthread -Wl,-soname,libmagicroot.so -Wl,-z,max-page-size=16384 \
    -o "$OUT/libmagicroot.so" "$OBJ/cve98260.o"

echo "CC magicroot"
"$CC" -O2 -g0 -fPIE -pie -pthread -Wall -Wextra \
    -Wl,-z,max-page-size=16384 \
    -o "$OUT/magicroot" "$HERE/launcher.c" "$OBJ/cve98260.o" -ldl

cp "$OUT/magicroot" "$APP/assets/magicroot"
chmod 755 "$OUT/magicroot" "$APP/assets/magicroot"
echo "built $OUT/libmagicroot.so and $OUT/magicroot"
