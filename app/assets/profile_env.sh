#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Shared profile environment loader for run.sh and run_99491.sh.
# Loaded with . "$D/profile_env.sh"; values come only from the .env files
# that the App deployed into "$D/profiles".

PROFILE_ID=""; KERNEL_RELEASE=""; VERIFIED_98260=""; VERIFIED_99491=""
PAYLOAD_98260=""; PAYLOAD_98260_SHA256=""
KSUD_98260_KSU=""; KSUD_98260_KSU_SHA256=""
KSUD_98260_KSU332=""; KSUD_98260_KSU332_SHA256=""
KSUD_98260_KSUN=""; KSUD_98260_KSUN_SHA256=""
KSUD_98260_RSKSU=""; KSUD_98260_RSKSU_SHA256=""
PROFILE_99491=""; PROFILE_99491_SHA256=""
SYMS_99491=""; SYMS_99491_SHA256=""
MODULE_99491_ONESU=""; MODULE_99491_ONESU_SHA256=""
MODULE_99491_KSU=""; MODULE_99491_KSU_SHA256=""
MODULE_99491_KSU332=""; MODULE_99491_KSU332_SHA256=""
MODULE_99491_KSUN=""; MODULE_99491_KSUN_SHA256=""
MODULE_99491_RSKSU=""; MODULE_99491_RSKSU_SHA256=""

safe_rel() {
    case "$1" in
        ''|/*|*..*|*\\*) return 1 ;;
    esac
    case "$1" in
        *[!A-Za-z0-9._/-]*) return 1 ;;
    esac
    return 0
}

load_profile_env() {
    envfile=$1
    while IFS='=' read -r k v || [ -n "$k" ]; do
        case "$k" in ''|'#'*) continue ;; esac
        case "$k" in
            PROFILE_ID|KERNEL_RELEASE|VERIFIED_98260|VERIFIED_99491|\
            PAYLOAD_98260|PAYLOAD_98260_SHA256|\
            KSUD_98260_KSU|KSUD_98260_KSU_SHA256|\
            KSUD_98260_KSU332|KSUD_98260_KSU332_SHA256|\
            KSUD_98260_KSUN|KSUD_98260_KSUN_SHA256|\
            KSUD_98260_RSKSU|KSUD_98260_RSKSU_SHA256|\
            PROFILE_99491|PROFILE_99491_SHA256|\
            SYMS_99491|SYMS_99491_SHA256|\
            MODULE_99491_ONESU|MODULE_99491_ONESU_SHA256|\
            MODULE_99491_KSU|MODULE_99491_KSU_SHA256|\
            MODULE_99491_KSU332|MODULE_99491_KSU332_SHA256|\
            MODULE_99491_KSUN|MODULE_99491_KSUN_SHA256|\
            MODULE_99491_RSKSU|MODULE_99491_RSKSU_SHA256) ;;
            *) echo "FAIL=unknown_profile_env_key ($k)"; exit 1 ;;
        esac
        case "$k" in
            *_SHA256)
                case "$v" in
                    '') ;;
                    *[!0-9a-f]*) echo "FAIL=bad_profile_env_value ($k)"; exit 1 ;;
                    *) [ ${#v} -eq 64 ] || { echo "FAIL=bad_profile_env_value ($k)"; exit 1; } ;;
                esac ;;
            VERIFIED_98260|VERIFIED_99491)
                case "$v" in
                    0|1) ;;
                    *) echo "FAIL=bad_profile_env_value ($k)"; exit 1 ;;
                esac ;;
            *)
                [ -n "$v" ] || { echo "FAIL=bad_profile_env_value ($k)"; exit 1; }
                case "$v" in *[!A-Za-z0-9._/-]*) echo "FAIL=bad_profile_env_value ($k)"; exit 1 ;; esac ;;
        esac
        case "$k" in
            PROFILE_ID) PROFILE_ID=$v ;;
            KERNEL_RELEASE) KERNEL_RELEASE=$v ;;
            VERIFIED_98260) VERIFIED_98260=$v ;;
            VERIFIED_99491) VERIFIED_99491=$v ;;
            PAYLOAD_98260) PAYLOAD_98260=$v ;;
            PAYLOAD_98260_SHA256) PAYLOAD_98260_SHA256=$v ;;
            KSUD_98260_KSU) KSUD_98260_KSU=$v ;;
            KSUD_98260_KSU_SHA256) KSUD_98260_KSU_SHA256=$v ;;
            KSUD_98260_KSU332) KSUD_98260_KSU332=$v ;;
            KSUD_98260_KSU332_SHA256) KSUD_98260_KSU332_SHA256=$v ;;
            KSUD_98260_KSUN) KSUD_98260_KSUN=$v ;;
            KSUD_98260_KSUN_SHA256) KSUD_98260_KSUN_SHA256=$v ;;
            KSUD_98260_RSKSU) KSUD_98260_RSKSU=$v ;;
            KSUD_98260_RSKSU_SHA256) KSUD_98260_RSKSU_SHA256=$v ;;
            PROFILE_99491) PROFILE_99491=$v ;;
            PROFILE_99491_SHA256) PROFILE_99491_SHA256=$v ;;
            SYMS_99491) SYMS_99491=$v ;;
            SYMS_99491_SHA256) SYMS_99491_SHA256=$v ;;
            MODULE_99491_ONESU) MODULE_99491_ONESU=$v ;;
            MODULE_99491_ONESU_SHA256) MODULE_99491_ONESU_SHA256=$v ;;
            MODULE_99491_KSU) MODULE_99491_KSU=$v ;;
            MODULE_99491_KSU_SHA256) MODULE_99491_KSU_SHA256=$v ;;
            MODULE_99491_KSU332) MODULE_99491_KSU332=$v ;;
            MODULE_99491_KSU332_SHA256) MODULE_99491_KSU332_SHA256=$v ;;
            MODULE_99491_KSUN) MODULE_99491_KSUN=$v ;;
            MODULE_99491_KSUN_SHA256) MODULE_99491_KSUN_SHA256=$v ;;
            MODULE_99491_RSKSU) MODULE_99491_RSKSU=$v ;;
            MODULE_99491_RSKSU_SHA256) MODULE_99491_RSKSU_SHA256=$v ;;
        esac
    done < "$envfile"
}

resolve_profile_env() {
    if [ -n "${CVE_PROFILE_ENV:-}" ]; then
        ENVFILE=$CVE_PROFILE_ENV
    else
        ENVFILE=""
        for cand in "$D"/profiles/*.env; do
            [ -f "$cand" ] || continue
            if [ -n "$ENVFILE" ]; then
                echo "FAIL=bad_profile_env (multiple .env files)"
                exit 1
            fi
            ENVFILE=$cand
        done
    fi
    if [ -z "$ENVFILE" ]; then
        echo "FAIL=missing_profile_env ($D/profiles/*.env)"
        exit 1
    fi
    case "$ENVFILE" in
        "$D"/*) ;;
        *) echo "FAIL=bad_profile_env (outside work directory)"; exit 1 ;;
    esac
    ENV_DIR=$(CDPATH= cd "$(dirname "$ENVFILE")" 2>/dev/null && pwd -P) || {
        echo "FAIL=bad_profile_env (directory)"; exit 1; }
    WORK_ENV_DIR=$(CDPATH= cd "$D/profiles" 2>/dev/null && pwd -P) || {
        echo "FAIL=bad_profile_env (missing profiles directory)"; exit 1; }
    if [ "$ENV_DIR" != "$WORK_ENV_DIR" ]; then
        echo "FAIL=bad_profile_env (outside profiles directory)"
        exit 1
    fi
    case "$ENVFILE" in
        *.env) ;;
        *) echo "FAIL=bad_profile_env (name)"; exit 1 ;;
    esac
    if [ ! -r "$ENVFILE" ]; then
        echo "FAIL=missing_profile_env ($ENVFILE)"
        exit 1
    fi
}

require_kernel_release() {
    RUNNING_KERNEL=$(uname -r)
    if [ -z "$KERNEL_RELEASE" ] || [ "$RUNNING_KERNEL" != "$KERNEL_RELEASE" ]; then
        echo "FAIL=unsupported_kernel (running=$RUNNING_KERNEL profile=${KERNEL_RELEASE:-none})"
        exit 1
    fi
}

verify_asset_hash() {
    rel=$1; want=$2; label=$3
    safe_rel "$rel" || { echo "FAIL=bad_asset_path ($label)"; exit 1; }
    [ -n "$want" ] || return 0
    got=$(sha256sum "$D/$rel" 2>/dev/null | awk '{print $1}')
    if [ "$got" != "$want" ]; then
        echo "FAIL=asset_hash_mismatch ($label)"
        exit 1
    fi
}

check_required_asset() {
    rel=$1; want=$2; label=$3
    if [ -z "$rel" ]; then
        echo "FAIL=missing_asset ($label)"
        exit 1
    fi
    safe_rel "$rel" || { echo "FAIL=bad_asset_path ($label)"; exit 1; }
    if [ ! -f "$D/$rel" ]; then
        echo "FAIL=missing_asset ($rel)"
        exit 1
    fi
    verify_asset_hash "$rel" "$want" "$label"
}
