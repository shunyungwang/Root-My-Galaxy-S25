#!/bin/bash
# Shell flow tests for Root My Galaxy using fake Android commands.
# Runs on Linux CI and Git Bash without a device or real root.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ASSETS="$ROOT/app/assets"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

REAL_CAT=$(command -v cat)
REAL_GREP=$(command -v grep)
REAL_UNAME=$(command -v uname)
REAL_SLEEP=$(command -v sleep)
export REAL_CAT REAL_GREP REAL_UNAME REAL_SLEEP

PY=${PY:-}
if [ -z "$PY" ]; then
    for cand in python python3 py; do
        if command -v "$cand" >/dev/null 2>&1 && \
           "$cand" -c 'import sys' >/dev/null 2>&1; then
            PY=$cand
            break
        fi
    done
fi
[ -n "$PY" ] || { echo "python not found" >&2; exit 1; }

REAL_ENV=$(ls "$ASSETS"/profiles/*.env | head -1)
KERNEL_RELEASE=$(sed -n 's/^KERNEL_RELEASE=//p' "$REAL_ENV")
MGR_LINE=$("$PY" -c 'import json,sys; m=json.load(open(sys.argv[1], encoding="utf-8"))["managers"][0]; print(m["packages"][0], m["version"]["name"], m["version"].get("code", ""), m["flavor"])' \
    "$ASSETS/profiles/managers.json")
read -r MGR_PKG MGR_VER MGR_VC MGR_FLAVOR <<< "$MGR_LINE"

BIN="$TMP/bin"
mkdir -p "$BIN"

cat > "$BIN/uname" <<'EOF'
#!/bin/bash
if [ "${1:-}" = "-r" ] && [ -n "${FAKE_UNAME_R:-}" ]; then
    printf '%s\n' "$FAKE_UNAME_R"
    exit 0
fi
exec "$REAL_UNAME" "$@"
EOF

cat > "$BIN/cat" <<'EOF'
#!/bin/bash
case "${1:-}" in
    /proc/sys/kernel/random/boot_id)
        if [ -n "${FAKE_BOOT_ID:-}" ]; then
            printf '%s\n' "$FAKE_BOOT_ID"
            exit 0
        fi ;;
    /proc/modules)
        if [ -n "${FAKE_MODULES_FILE:-}" ]; then
            exec "$REAL_CAT" "$FAKE_MODULES_FILE"
        fi ;;
    /proc/self/attr/current)
        printf '%s\n' "u:r:shell:s0"
        exit 0 ;;
esac
exec "$REAL_CAT" "$@"
EOF

cat > "$BIN/grep" <<'EOF'
#!/bin/bash
args=()
for a in "$@"; do
    if [ "$a" = "/proc/modules" ] && [ -n "${FAKE_MODULES_FILE:-}" ]; then
        a=$FAKE_MODULES_FILE
    fi
    args+=("$a")
done
exec "$REAL_GREP" "${args[@]}"
EOF

cat > "$BIN/pm" <<'EOF'
#!/bin/bash
if [ "${1:-}" = "path" ] && [ -n "${FAKE_INSTALLED_PKG:-}" ] && [ "${2:-}" = "$FAKE_INSTALLED_PKG" ]; then
    printf 'package:%s\n' "${FAKE_APK_PATH:-/tmp/fake.apk}"
    exit 0
fi
exit 1
EOF

cat > "$BIN/dumpsys" <<'EOF'
#!/bin/bash
if [ "${1:-}" = "package" ] && [ -n "${FAKE_INSTALLED_PKG:-}" ] && [ "${2:-}" = "$FAKE_INSTALLED_PKG" ]; then
    printf 'Packages:\n  Package [%s]:\n    userId=%s\n    versionName=%s\n    versionCode=%s minSdk=30\n' \
        "$2" "${FAKE_MANAGER_UID:-10123}" "${FAKE_MANAGER_VERSION:-0.0.0}" "${FAKE_MANAGER_VC:-1}"
fi
exit 0
EOF

cat > "$BIN/getenforce" <<'EOF'
#!/bin/sh
printf '%s\n' "Enforcing"
EOF

cat > "$BIN/sleep" <<'EOF'
#!/bin/sh
if [ "${FAKE_SLEEP_REAL:-0}" = "1" ]; then
    exec "$REAL_SLEEP" "$@"
fi
exit 0
EOF

cat > "$BIN/pidof" <<'EOF'
#!/bin/bash
if [ -n "${FAKE_PID_SEQ:-}" ]; then
    state="${FAKE_PID_STATE:-/tmp/rmg-pid-state}"
    n=1
    if [ -f "$state" ]; then
        read -r n < "$state"
        n=$((n + 1))
    fi
    printf '%s\n' "$n" > "$state"
    read -r -a pids <<< "$FAKE_PID_SEQ"
    idx=$((n - 1))
    if [ "$idx" -lt "${#pids[@]}" ]; then
        printf '%s\n' "${pids[$idx]}"
        exit 0
    fi
    exit 1
fi
if [ -n "${FAKE_PID_VALUE:-}" ]; then
    printf '%s\n' "$FAKE_PID_VALUE"
    exit 0
fi
exit 1
EOF

cat > "$BIN/am" <<'EOF'
#!/bin/sh
if [ -n "${FAKE_AM_LOG:-}" ]; then
    printf 'am %s\n' "$*" >> "$FAKE_AM_LOG"
fi
exit 0
EOF

chmod +x "$BIN"/*

ORIG_PATH=$PATH
TEST_PATH="$BIN:$ORIG_PATH"
PASS=0
FAILS=0

reset_fakes() {
    unset FAKE_UNAME_R FAKE_BOOT_ID FAKE_MODULES_FILE FAKE_INSTALLED_PKG \
          FAKE_APK_PATH FAKE_MANAGER_VERSION FAKE_MANAGER_VC FAKE_MANAGER_UID \
          FAKE_PID_VALUE FAKE_PID_SEQ FAKE_PID_STATE FAKE_AM_LOG FAKE_SLEEP_REAL \
          FAKE_PAYLOAD_MODE \
          CVE_EXPLOIT_MODE CVE_MANAGER_PKG CVE_PROFILE_ENV CVE_KSU_MANAGER \
          CVE_KSU_MANAGER_LIB CVE_KSU_MANAGER_APPID CVE99491_FLAVOR CVE_RECEIPT_FILE
    export FAKE_BOOT_ID="test-boot-id"
    FAKE_MODULES_FILE="$TMP/modules-empty"
    : > "$FAKE_MODULES_FILE"
    export FAKE_MODULES_FILE
}

make_work() {
    WORK=$(mktemp -d "$TMP/work.XXXXXX")
    cp "$ASSETS/run.sh" "$ASSETS/run_99491.sh" "$ASSETS/shell_common.sh" \
       "$ASSETS/profile_env.sh" "$ASSETS/managers.sh" "$WORK/"
    chmod +x "$WORK"/*.sh
}

install_profile() {
    mkdir -p "$WORK/profiles"
    cp "$REAL_ENV" "$WORK/profiles/test.env"
}

set_manager_fakes() {
    export FAKE_INSTALLED_PKG="$MGR_PKG"
    export FAKE_MANAGER_VERSION="${1:-$MGR_VER}"
    export FAKE_MANAGER_VC="${2:-${MGR_VC:-1}}"
    export FAKE_APK_PATH="$TMP/fake.apk"
}

make_fixture_work() {
    make_work
    mkdir -p "$WORK/profiles"
    sed -E 's/^([A-Z0-9_]+_SHA256)=.*/\1=/' "$REAL_ENV" \
        > "$WORK/profiles/test.env"
    while IFS='=' read -r k v; do
        case "$k" in
            ''|'#'*|*_SHA256|VERIFIED_*|PROFILE_ID|KERNEL_RELEASE) continue ;;
        esac
        [ -n "$v" ] || continue
        mkdir -p "$WORK/$(dirname "$v")"
        : > "$WORK/$v"
    done < "$WORK/profiles/test.env"
}

make_99491_work() {
    make_fixture_work
    printf '#!/bin/sh\nexit 42\n' > "$WORK/s26u_99491"
    chmod 755 "$WORK/s26u_99491"
    : > "$WORK/libksud.so"
}

# Rebase only the fixed /data/local/tmp and /sdcard prefixes in a temp copy.
rebase_run_sh() {
    mkdir -p "$WORK/data-local-tmp/w" "$WORK/sdcard"
    sed -e "s|/data/local/tmp|$WORK/data-local-tmp|g" \
        -e "s|/sdcard|$WORK/sdcard|g" \
        "$WORK/run.sh" > "$WORK/run_rebased.sh"
    chmod +x "$WORK/run_rebased.sh"
}

install_fake_launcher() {
    : > "$WORK/libmagicroot.so"
    cat > "$WORK/magicroot" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "payload" ] && [ "${FAKE_PAYLOAD_MODE:-}" = "park" ]; then
    printf 'sam timer setup failed\nparking without reap (zombie held)\n' > "$4"
    # Stay alive until run.sh observes the parking line.
    exec "$REAL_SLEEP" 2
fi
exit 0
EOF
    chmod 755 "$WORK/magicroot"
}

# Common setup for tests that reach the 98260 payload stage.
prepare_98260_run() {
    reset_fakes
    make_fixture_work
    rebase_run_sh
    install_fake_launcher
    export FAKE_UNAME_R="$KERNEL_RELEASE"
    set_manager_fakes
    export CVE_MANAGER_PKG="$MGR_PKG"
}

run_with_fakes() {
    set +e
    OUT=$(env PATH="$TEST_PATH" "$@" 2>&1)
    RC=$?
    set -e
}

fail() {
    FAILS=$((FAILS + 1))
    printf 'FAIL: %s\n' "$1" >&2
    if [ -n "${OUT:-}" ]; then
        printf '%s\n' "$OUT" | tail -20 >&2
    fi
}

pass() {
    PASS=$((PASS + 1))
    printf 'PASS: %s\n' "$1"
}

expect_case() {
    name=$1
    want_rc=$2
    want_text=$3
    if [ "$RC" -ne "$want_rc" ]; then
        fail "$name (rc=$RC expected=$want_rc)"
    elif [[ "$OUT" != *"$want_text"* ]]; then
        fail "$name (missing: $want_text)"
    else
        pass "$name"
    fi
}

# 1. Missing profile env fails closed.
reset_fakes
make_work
run_with_fakes sh "$WORK/run.sh"
expect_case "missing profile env" 1 "FAIL=missing_profile_env"

# 2. Kernel release mismatch is rejected before deploy/exploit steps.
reset_fakes
make_work
install_profile
export FAKE_UNAME_R="9.9.9-not-the-profile-kernel"
run_with_fakes sh "$WORK/run.sh"
expect_case "kernel release mismatch" 1 "FAIL=unsupported_kernel"

# 3. Installed manager with an unsupported version is rejected.
reset_fakes
make_work
install_profile
install_fake_launcher
export FAKE_UNAME_R="$KERNEL_RELEASE"
set_manager_fakes "0.0.0" "1"
export CVE_MANAGER_PKG="$MGR_PKG"
run_with_fakes sh "$WORK/run.sh"
expect_case "unsupported manager version" 1 "FAIL=unsupported_manager_version"

# 4. A same-boot PARKED marker blocks another 98260 attempt.
reset_fakes
make_work
install_profile
export FAKE_UNAME_R="$KERNEL_RELEASE"
printf '%s\n' "$FAKE_BOOT_ID" > "$WORK/PARKED"
run_with_fakes sh "$WORK/run.sh"
expect_case "parked marker same boot" 1 "FAIL=parked_zombie"

# 5. OneSU late-load wait times out and force-stops the manager.
reset_fakes
export FAKE_PID_VALUE="100"
export FAKE_AM_LOG="$TMP/am.log"
: > "$FAKE_AM_LOG"
run_with_fakes sh -c '. "$1/shell_common.sh"; wait_onesu_late_load "$2" 100' \
    _ "$ASSETS" "$MGR_PKG"
if [ "$RC" -ne 1 ]; then
    fail "late-load timeout (rc=$RC expected=1)"
elif [[ "$OUT" != *"OneSU late-load completion not observed"* ]]; then
    fail "late-load timeout (missing timeout message)"
elif ! grep -q "am force-stop $MGR_PKG" "$FAKE_AM_LOG"; then
    fail "late-load timeout (manager was not force-stopped)"
else
    pass "late-load timeout"
fi

# 6. OneSU late-load succeeds after the manager restarts with a stable pid.
reset_fakes
export FAKE_PID_SEQ="200 200 200"
export FAKE_PID_STATE="$TMP/pid-success.state"
rm -f "$FAKE_PID_STATE"
export FAKE_AM_LOG="$TMP/am-success.log"
: > "$FAKE_AM_LOG"
run_with_fakes sh -c '. "$1/shell_common.sh"; wait_onesu_late_load "$2" 100' \
    _ "$ASSETS" "$MGR_PKG"
if [ "$RC" -ne 0 ]; then
    fail "late-load success (rc=$RC expected=0)"
elif [[ "$OUT" != *"OneSU late-load complete"* ]]; then
    fail "late-load success (missing completion message)"
elif [ -s "$FAKE_AM_LOG" ]; then
    fail "late-load success (manager was force-stopped)"
else
    pass "late-load success"
fi

# 7. 99491 live module mismatch reports reboot_required (rc=42).
reset_fakes
make_99491_work
export FAKE_UNAME_R="$KERNEL_RELEASE"
set_manager_fakes
FAKE_MODULES_FILE="$TMP/modules-live"
printf 'kernelsu 12345 0 - Live 0x0000000000000000\n' > "$FAKE_MODULES_FILE"
export FAKE_MODULES_FILE
export CVE_KSU_MANAGER_LIB="$WORK/libksud.so"
export CVE_KSU_MANAGER_APPID="10123"
run_with_fakes sh "$WORK/run_99491.sh"
expect_case "reboot_required on live module mismatch" 42 "FAIL=reboot_required"

# 8. 98260 timer holder from this boot forces reboot_required.
prepare_98260_run
printf '%s %s\n' "$FAKE_BOOT_ID" "$$" \
    > "$WORK/data-local-tmp/w/rmg-umh-holder"
run_with_fakes sh "$WORK/run_rebased.sh"
expect_case "98260 timer holder reboot_required" 1 "FAIL=reboot_required"

# 9. Payload failure parking writes the same-boot PARKED marker and result.
prepare_98260_run
export FAKE_PAYLOAD_MODE="park"
run_with_fakes sh "$WORK/run_rebased.sh"
if [ "$RC" -ne 1 ]; then
    fail "payload failure writes parked (rc=$RC expected=1)"
elif [[ "$OUT" != *"payload failed and parked before loading kernelsu"* ]]; then
    fail "payload failure writes parked (missing parking message)"
elif [[ "$OUT" != *"FAIL=parked_zombie (payload failed before loading kernelsu"* ]]; then
    fail "payload failure writes parked (missing FAIL=parked_zombie)"
elif [ ! -f "$WORK/PARKED" ] || \
     [ "$(cat "$WORK/PARKED")" != "$FAKE_BOOT_ID" ]; then
    fail "payload failure writes parked (bad or missing PARKED marker)"
elif ! grep -q '^result=parked$' "$WORK/result.env" || \
     ! grep -q "^manager=$MGR_PKG$" "$WORK/result.env"; then
    fail "payload failure writes parked (bad result.env)"
else
    pass "payload failure writes parked"
fi

echo
if [ "$FAILS" -ne 0 ]; then
    echo "FAILED: $FAILS failed, $PASS passed"
    exit 1
fi
echo "PASSED: $PASS shell flow test(s)"
