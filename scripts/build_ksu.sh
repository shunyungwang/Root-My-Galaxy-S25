#!/bin/bash
# Build the 99491 module and the 98260 paired ksud from a patched KernelSU tree.
# Author: Shunyung Wang.
#
# Usage:
#   scripts/build_ksu.sh module --src DIR --flavor ksuXYZ [--release REL]
#                               [--image IMG] [--out FILE] [--work DIR]
#   scripts/build_ksu.sh ksud   --src DIR --flavor ksuXYZ [--out FILE]
#
# module: builds android15-6.6 kernelsu.ko in the Docker DDK image, checks the
#         vermagic, and copies it to app/assets/99491_module_<flavor>.ko.
# ksud:   builds the Rust ksud for aarch64-linux-android and copies it to
#         app/assets/ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ASSETS="$ROOT/app/assets"
DEFAULT_RELEASE="6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k"
DEFAULT_IMAGE="ghcr.io/ylarod/ddk-min:android15-6.6-20260828"
KDIR_IN_IMAGE="/opt/ddk/kdir/android15-6.6"

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[ $# -ge 1 ] || usage
CMD=$1; shift

SRC=""; FLAVOR=""; RELEASE="$DEFAULT_RELEASE"; IMAGE="$DEFAULT_IMAGE"
OUT=""; WORK=""
while [ $# -gt 0 ]; do
    case "$1" in
        --src) SRC=${2:-}; shift 2 ;;
        --flavor) FLAVOR=${2:-}; shift 2 ;;
        --release) RELEASE=${2:-}; shift 2 ;;
        --image) IMAGE=${2:-}; shift 2 ;;
        --out) OUT=${2:-}; shift 2 ;;
        --work) WORK=${2:-}; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown option: $1" >&2; usage ;;
    esac
done
[ -n "$SRC" ] && [ -d "$SRC" ] || { echo "--src DIR is required" >&2; exit 1; }
[ -n "$FLAVOR" ] || { echo "--flavor NAME is required" >&2; exit 1; }

build_module() {
    OUT=${OUT:-$ASSETS/99491_module_$FLAVOR.ko}
    WORK=${WORK:-$ROOT/.build/ksu-$FLAVOR}
    command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }
    rm -rf "$WORK"
    mkdir -p "$WORK/src"
    tar -C "$SRC" --exclude=./target --exclude=./.git -cf - . |
        tar -C "$WORK/src" -xf -
    [ -d "$WORK/src/kernel" ] || { echo "source has no kernel/ directory: $SRC" >&2; exit 1; }
    WIN_WORK=$(cygpath -m "$WORK/src" 2>/dev/null || echo "$WORK/src")
    echo "Building module $FLAVOR ($RELEASE) in $IMAGE ..."
    MSYS_NO_PATHCONV=1 docker run --rm --privileged \
        -v "$WIN_WORK:/workspace" -w /workspace/kernel \
        -e "REL=$RELEASE" -e "KDIR=$KDIR_IN_IMAGE" \
        "$IMAGE" bash -lc '
set -e
KDIR=${KDIR:-/opt/ddk/kdir/android15-6.6}
sed -i "s|^#define UTS_RELEASE .*|#define UTS_RELEASE \"$REL\"|" \
    "$KDIR/include/generated/utsrelease.h"
echo "$REL" > "$KDIR/include/config/kernel.release"
export CONFIG_KSU=m
export CONFIG_KSU_SAMSUNG_KDP=y
export CONFIG_KSU_SAMSUNG_RKP=y
export CONFIG_KSU_SAMSUNG_DEFEX=y
export CC=clang
make clean >/dev/null 2>&1 || true
make -j"$(nproc)"
'
    KO="$WORK/src/kernel/kernelsu.ko"
    [ -f "$KO" ] || { echo "build produced no kernelsu.ko" >&2; exit 1; }
    if ! grep -aq "vermagic=$RELEASE " "$KO"; then
        echo "vermagic mismatch in $KO" >&2
        strings "$KO" | grep -m1 vermagic >&2 || true
        exit 1
    fi
    # Shipped modules are stripped of debug info (about 0.4 MB, not 5 MB).
    SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}
    NDK=${ANDROID_NDK_HOME:-$SDK/ndk/29.0.14206865}
    STRIP_HOST=${HOST_TAG:-windows-x86_64}
    STRIP="$NDK/toolchains/llvm/prebuilt/$STRIP_HOST/bin/llvm-strip.exe"
    [ -x "$STRIP" ] || STRIP="$NDK/toolchains/llvm/prebuilt/$STRIP_HOST/bin/llvm-strip"
    [ -x "$STRIP" ] || STRIP_HOST=linux-x86_64
    [ -x "$STRIP" ] || STRIP="$NDK/toolchains/llvm/prebuilt/$STRIP_HOST/bin/llvm-strip"
    [ -x "$STRIP" ] || { echo "llvm-strip not found under $NDK" >&2; exit 1; }
    "$STRIP" --strip-debug "$KO"
    mkdir -p "$(dirname "$OUT")"
    cp -f "$KO" "$OUT"
    echo "module: $OUT"
    echo "size: $(wc -c < "$OUT") bytes"
    echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)"
    echo "Add this hash to MODULE_SHA256_6_6_<FLAVOR> and the 6.6 whitelist in endgame_s26u.c."
}

build_ksud() {
    OUT=${OUT:-$ASSETS/ksud-$FLAVOR-pa3q-S9380ZHSFDZL1-kdp}
    command -v cargo >/dev/null 2>&1 || { echo "cargo not found" >&2; exit 1; }
    SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}
    NDK=${ANDROID_NDK_HOME:-$SDK/ndk/29.0.14206865}
    HOST_TAG=${HOST_TAG:-windows-x86_64}
    [ -d "$NDK/toolchains/llvm/prebuilt/$HOST_TAG" ] || HOST_TAG=linux-x86_64
    NDK_BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
    [ -d "$NDK_BIN" ] || { echo "NDK bin not found: $NDK_BIN" >&2; exit 1; }
    [ -f "$SRC/Cargo.toml" ] || { echo "not a KernelSU source tree: $SRC" >&2; exit 1; }
    echo "Building ksud ($FLAVOR) for aarch64-linux-android ..."
    (
        cd "$SRC"
        PATH="$NDK_BIN:$PATH" \
        LIBCLANG_PATH=$(cygpath -w "$NDK_BIN" 2>/dev/null || echo "$NDK_BIN") \
            cargo build --release --locked --target aarch64-linux-android -p ksud
    )
    BIN="$SRC/target/aarch64-linux-android/release/ksud"
    [ -f "$BIN" ] || { echo "build produced no ksud: $BIN" >&2; exit 1; }
    mkdir -p "$(dirname "$OUT")"
    cp -f "$BIN" "$OUT"
    chmod 755 "$OUT" 2>/dev/null || true
    echo "ksud: $OUT"
    echo "size: $(wc -c < "$OUT") bytes"
    echo "sha256: $(sha256sum "$OUT" | cut -d' ' -f1)"
}

case "$CMD" in
    module) build_module ;;
    ksud) build_ksud ;;
    *) usage ;;
esac
