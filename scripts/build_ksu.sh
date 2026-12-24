#!/bin/bash
# Build the 99491 module and the 98260 paired ksud from a patched KernelSU tree.
# Author: Shunyung Wang.
#
# Usage:
#   scripts/build_ksu.sh module --src DIR --flavor ksuXYZ [--profile ID]
#                               [--release REL] [--asset-id ID] [--register]
#                               [--image IMG] [--out FILE] [--work DIR]
#   scripts/build_ksu.sh ksud   --src DIR --flavor ksuXYZ [--profile ID]
#                               [--asset-id ID] [--register] [--out FILE]
#
# module: builds android15-6.6 kernelsu.ko in the Docker DDK image, checks the
#         vermagic, and writes the module file.  The kernel release comes from
#         the core profile.  With --register (or --asset-id) the module entry
#         and its sha256 are added or updated in app/assets/profiles/assets.json;
#         --asset-id selects the ID.  The 99491 exploit profile must reference
#         that asset ID in "modules".
# ksud:   builds the Rust ksud for aarch64-linux-android and writes the file.
#         With --asset-id (or --register) the ksud entry and sha256 are
#         updated in app/assets/profiles/assets.json; the 98260 profile's
#         "ksud" field references the asset ID.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ASSETS="$ROOT/app/assets"
GEN="$ROOT/scripts/gen_profiles.py"
DEFAULT_IMAGE="ghcr.io/ylarod/ddk-min:android15-6.6-20260828"
KDIR_IN_IMAGE="/opt/ddk/kdir/android15-6.6"
ONESU_FLAVOR="onesu"
ONESU_PACKAGE="one.su.kernelsu"
ONESU_CERT_SIZE="0x358"
ONESU_CERT_HASH="bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc"
ONESU_GIT_VERSION="2778"
ONESU_CHECK="$ROOT/scripts/onesu_module_check.py"

if [ -z "${PY:-}" ]; then
    for cand in python python3 py; do
        if command -v "$cand" >/dev/null 2>&1 && \
           "$cand" -c 'import sys' >/dev/null 2>&1; then
            PY="$cand"
            break
        fi
    done
fi
[ -n "${PY:-}" ] || { echo "python not found" >&2; exit 1; }

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[ $# -ge 1 ] || usage
case "$1" in -h|--help) usage ;; esac
CMD=$1; shift

SRC=""; FLAVOR=""; PROFILE=""; RELEASE=""; ASSET_ID=""; ASSET_ID_GIVEN=0
REGISTER=0; IMAGE="$DEFAULT_IMAGE"
OUT=""; WORK=""
while [ $# -gt 0 ]; do
    case "$1" in
        --src) SRC=${2:-}; shift 2 ;;
        --flavor) FLAVOR=${2:-}; shift 2 ;;
        --profile) PROFILE=${2:-}; shift 2 ;;
        --release) RELEASE=${2:-}; shift 2 ;;
        --asset-id) ASSET_ID=${2:-}; ASSET_ID_GIVEN=1; shift 2 ;;
        --register) REGISTER=1; shift ;;
        --image) IMAGE=${2:-}; shift 2 ;;
        --out) OUT=${2:-}; shift 2 ;;
        --work) WORK=${2:-}; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown option: $1" >&2; usage ;;
    esac
done
[ -n "$SRC" ] && [ -d "$SRC" ] || { echo "--src DIR is required" >&2; exit 1; }
[ -n "$FLAVOR" ] || { echo "--flavor NAME is required" >&2; exit 1; }
if [ -z "$PROFILE" ]; then
    PROFILE=$("$PY" "$GEN" --default-profile)
fi

WANT_REGISTER=0
if [ "$REGISTER" = 1 ] || [ "$ASSET_ID_GIVEN" = 1 ]; then
    WANT_REGISTER=1
fi

lower_profile() { printf '%s' "$PROFILE" | tr 'A-Z' 'a-z'; }

asset_path() {
    "$PY" "$GEN" --print-asset-path "$1" 2>/dev/null || true
}

asset_rel() {
    case "$1" in
        /*) abs=$1 ;;
        *) abs="$(pwd)/$1" ;;
    esac
    assets_abs=$(cd "$ASSETS" && pwd)
    rel=${abs#"$assets_abs"/}
    [ "$rel" != "$abs" ] || return 1
    printf '%s\n' "$rel"
}

register_asset() {
    aid=$1; kind=$2; file=$3; sha=$4
    rel=$(asset_rel "$file") || {
        echo "--register needs the output file inside $ASSETS: $file" >&2
        exit 1
    }
    "$PY" "$GEN" --register-asset "$aid" "$kind" "$rel" "$sha"
}

json_snippet() {
    aid=$1; kind=$2; rel=$3; sha=$4
    echo "    \"$aid\": {"
    echo "      \"kind\": \"$kind\","
    echo "      \"path\": \"$rel\","
    echo "      \"sha256\": \"$sha\""
    echo "    }"
}

build_module() {
    if [ -z "$RELEASE" ]; then
        RELEASE=$("$PY" "$GEN" --print-release "$PROFILE")
    fi
    if [ -z "$ASSET_ID" ]; then
        ASSET_ID="module_99491_${FLAVOR}_$(lower_profile)"
    fi
    if [ -z "$OUT" ]; then
        EXISTING=$(asset_path "$ASSET_ID")
        if [ -n "$EXISTING" ]; then
            OUT="$ASSETS/$EXISTING"
        else
            OUT="$ASSETS/99491_module_$FLAVOR.ko"
        fi
    fi
    WORK=${WORK:-$ROOT/.build/ksu-$FLAVOR}
    command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }
    rm -rf "$WORK"
    mkdir -p "$WORK/src"
    tar -C "$SRC" --exclude=./target --exclude=./.git -cf - . |
        tar -C "$WORK/src" -xf -
    [ -d "$WORK/src/kernel" ] || { echo "source has no kernel/ directory: $SRC" >&2; exit 1; }
    WIN_WORK=$(cygpath -m "$WORK/src" 2>/dev/null || echo "$WORK/src")
    MAKE_ARGS=()
    if [ "$FLAVOR" = "$ONESU_FLAVOR" ]; then
        MAKE_ARGS=(
            KSU_PACKAGE_NAME="$ONESU_PACKAGE"
            KSU_EXPECTED_SIZE="$ONESU_CERT_SIZE"
            KSU_EXPECTED_HASH="$ONESU_CERT_HASH"
            KSU_GIT_VERSION_VALID=1
            KSU_GIT_VERSION="$ONESU_GIT_VERSION"
        )
    else
        # Kbuild's fallback version is 32525, not the upstream tag version.
        SRC_GIT_VERSION=$(git -C "$SRC" rev-list --count HEAD 2>/dev/null || true)
        if [ -n "$SRC_GIT_VERSION" ]; then
            MAKE_ARGS+=(KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION="$SRC_GIT_VERSION")
        fi
    fi
    echo "Building module $FLAVOR ($RELEASE, profile $PROFILE) in $IMAGE ..."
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
make -j"$(nproc)" "$@"
' _ "${MAKE_ARGS[@]}"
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
    if [ "$FLAVOR" = "$ONESU_FLAVOR" ]; then
        "$PY" "$ONESU_CHECK" module "$KO" || {
            echo "OneSU module check failed; refusing to ship the module" >&2
            exit 1
        }
    fi
    mkdir -p "$(dirname "$OUT")"
    cp -f "$KO" "$OUT"
    SHA=$(sha256sum "$OUT" | cut -d' ' -f1)
    echo "module: $OUT"
    echo "size: $(wc -c < "$OUT") bytes"
    echo "sha256: $SHA"
    if [ "$WANT_REGISTER" = 1 ]; then
        register_asset "$ASSET_ID" module "$OUT" "$SHA"
        echo "Registered asset '$ASSET_ID'.  Reference it in the 99491 profile:"
        echo "    \"modules\": { \"$FLAVOR\": \"$ASSET_ID\", ... }"
        echo "Then rebuild s26u_99491 with scripts/rebuild_s26u.sh."
    else
        REL=$(asset_rel "$OUT") || {
            echo "output must be inside $ASSETS: $OUT" >&2
            exit 1
        }
        echo "Add this entry to app/assets/profiles/assets.json and reference '$ASSET_ID' in the 99491 profile modules:"
        json_snippet "$ASSET_ID" module "$REL" "$SHA"
        echo "Or rerun with --register.  Then rebuild s26u_99491 with scripts/rebuild_s26u.sh."
    fi
}

build_ksud() {
    if [ -z "$ASSET_ID" ]; then
        ASSET_ID="ksud_${FLAVOR}_$(lower_profile)"
    fi
    if [ -z "$OUT" ]; then
        EXISTING=$(asset_path "$ASSET_ID")
        if [ -n "$EXISTING" ]; then
            OUT="$ASSETS/$EXISTING"
        else
            OUT="$ASSETS/ksud-$FLAVOR-pa3q-$PROFILE-kdp"
        fi
    fi
    command -v cargo >/dev/null 2>&1 || { echo "cargo not found" >&2; exit 1; }
    SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}
    NDK=${ANDROID_NDK_HOME:-$SDK/ndk/29.0.14206865}
    HOST_TAG=${HOST_TAG:-windows-x86_64}
    [ -d "$NDK/toolchains/llvm/prebuilt/$HOST_TAG" ] || HOST_TAG=linux-x86_64
    NDK_BIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
    [ -d "$NDK_BIN" ] || { echo "NDK bin not found: $NDK_BIN" >&2; exit 1; }
    [ -f "$SRC/Cargo.toml" ] || { echo "not a KernelSU source tree: $SRC" >&2; exit 1; }
    if [ "$FLAVOR" = "$ONESU_FLAVOR" ]; then
        EMBEDDED_KO="$SRC/userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko"
        [ -f "$EMBEDDED_KO" ] || {
            echo "missing OneSU module to embed: $EMBEDDED_KO" >&2
            exit 1
        }
        "$PY" "$ONESU_CHECK" module "$EMBEDDED_KO" || {
            echo "refusing to build OneSU ksud with a wrong version or certificate" >&2
            exit 1
        }
    fi
    echo "Building ksud ($FLAVOR, profile $PROFILE) for aarch64-linux-android ..."
    (
        cd "$SRC"
        if [ "$FLAVOR" = "$ONESU_FLAVOR" ]; then
            export KSU_PACKAGE_NAME="$ONESU_PACKAGE"
        fi
        PATH="$NDK_BIN:$PATH" \
        LIBCLANG_PATH=$(cygpath -w "$NDK_BIN" 2>/dev/null || echo "$NDK_BIN") \
            cargo build --release --locked --target aarch64-linux-android -p ksud
    )
    BIN="$SRC/target/aarch64-linux-android/release/ksud"
    [ -f "$BIN" ] || { echo "build produced no ksud: $BIN" >&2; exit 1; }
    if [ "$FLAVOR" = "$ONESU_FLAVOR" ]; then
        "$PY" "$ONESU_CHECK" ksud "$BIN" || {
            echo "OneSU ksud embedded module check failed; refusing to ship ksud" >&2
            exit 1
        }
    fi
    mkdir -p "$(dirname "$OUT")"
    cp -f "$BIN" "$OUT"
    chmod 755 "$OUT" 2>/dev/null || true
    SHA=$(sha256sum "$OUT" | cut -d' ' -f1)
    echo "ksud: $OUT"
    echo "size: $(wc -c < "$OUT") bytes"
    echo "sha256: $SHA"
    if [ "$WANT_REGISTER" = 1 ]; then
        register_asset "$ASSET_ID" ksud "$OUT" "$SHA"
        echo "Registered asset '$ASSET_ID'.  Reference it in the 98260 profile:"
        echo "    \"ksud\": { \"$FLAVOR\": \"$ASSET_ID\", ... }"
        echo "Then regenerate with scripts/gen_profiles.py."
    else
        REL=$(asset_rel "$OUT") || {
            echo "output must be inside $ASSETS: $OUT" >&2
            exit 1
        }
        echo "Add this entry to app/assets/profiles/assets.json and reference '$ASSET_ID' in the 98260 profile ksud map:"
        json_snippet "$ASSET_ID" ksud "$REL" "$SHA"
        echo "Or rerun with --asset-id $ASSET_ID --register."
    fi
}

case "$CMD" in
    module) build_module ;;
    ksud) build_ksud ;;
    *) usage ;;
esac
