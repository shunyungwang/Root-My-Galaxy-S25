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
if [ -n "${FAKE_MODULES_LIVE_AFTER:-}" ] && [ -n "${FAKE_MODULES_FILE:-}" ] && \
   [ -n "${FAKE_MODULES_LIVE_FILE:-}" ] && [ -n "${FAKE_MODULES_SLEEP_STATE:-}" ]; then
    n=0
    [ -f "$FAKE_MODULES_SLEEP_STATE" ] && read -r n < "$FAKE_MODULES_SLEEP_STATE"
    n=$((n + 1))
    printf '%s\n' "$n" > "$FAKE_MODULES_SLEEP_STATE"
    if [ "$n" -ge "$FAKE_MODULES_LIVE_AFTER" ]; then
        cp "$FAKE_MODULES_LIVE_FILE" "$FAKE_MODULES_FILE"
    fi
fi
if [ "${FAKE_SLEEP_REAL:-0}" = "1" ]; then
    exec "$REAL_SLEEP" "$@"
fi
exit 0
EOF

cat > "$BIN/su" <<'EOF'
#!/bin/sh
if [ -n "${FAKE_SU_OUT:-}" ]; then
    if [ -n "${FAKE_SU_STATE_LOG:-}" ] && [ -f "${FAKE_MODULES_FILE:-}" ]; then
        read -r line < "$FAKE_MODULES_FILE"
        printf '%s\n' "$line" >> "$FAKE_SU_STATE_LOG"
    fi
    printf '%s\n' "$FAKE_SU_OUT"
    exit "${FAKE_SU_RC:-0}"
fi
exit 1
EOF

cat > "$BIN/pgrep" <<'EOF'
#!/bin/sh
if [ -n "${FAKE_PGREP_OUT:-}" ]; then
    printf '%s\n' "$FAKE_PGREP_OUT"
    exit 0
fi
exit 1
EOF

chmod +x "$BIN"/*

ORIG_PATH=$PATH
TEST_PATH="$BIN:$ORIG_PATH"
PASS=0
FAILS=0

reset_fakes() {
    unset FAKE_UNAME_R FAKE_BOOT_ID FAKE_MODULES_FILE FAKE_INSTALLED_PKG \
          FAKE_APK_PATH FAKE_MANAGER_VERSION FAKE_MANAGER_VC FAKE_MANAGER_UID \
          FAKE_SLEEP_REAL \
          FAKE_PAYLOAD_MODE FAKE_PAYLOAD_EXTRA FAKE_SU_OUT FAKE_SU_RC FAKE_PGREP_OUT \
          FAKE_MODULES_LIVE_AFTER FAKE_MODULES_LIVE_FILE FAKE_MODULES_SLEEP_STATE \
          FAKE_SU_STATE_LOG \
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

# Rebase the fixed /data/local/tmp and /sdcard prefixes in clean.sh.
rebase_clean_sh() {
    mkdir -p "$WORK/data-local-tmp/w" "$WORK/sdcard"
    sed -e "s|/data/local/tmp|$WORK/data-local-tmp|g" \
        -e "s|/sdcard|$WORK/sdcard|g" \
        "$ASSETS/clean.sh" > "$WORK/clean_rebased.sh"
    chmod +x "$WORK/clean_rebased.sh"
}

install_fake_launcher() {
    : > "$WORK/libmagicroot.so"
    cat > "$WORK/magicroot" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "payload" ] && [ "${FAKE_PAYLOAD_MODE:-}" = "wait_live" ]; then
    : > "$4"
    i=0
    while [ "$i" -lt 100 ]; do
        grep -q ' Live ' "$FAKE_MODULES_FILE" 2>/dev/null && exit 0
        i=$((i + 1))
        "$REAL_SLEEP" 0.05
    done
    exit 1
fi
if [ "${1:-}" = "payload" ] && [ "${FAKE_PAYLOAD_MODE:-}" = "park" ]; then
    printf 'sam timer setup failed\nparking without reap (zombie held)\n' > "$4"
    if [ -n "${FAKE_PAYLOAD_EXTRA:-}" ]; then
        printf '%s\n' "$FAKE_PAYLOAD_EXTRA" >> "$4"
    fi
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

# 10. A live module with a working shell su reports done through the bounded probe.
reset_fakes
make_fixture_work
rebase_run_sh
install_fake_launcher
export FAKE_UNAME_R="$KERNEL_RELEASE"
set_manager_fakes
export CVE_MANAGER_PKG="$MGR_PKG"
FAKE_MODULES_FILE="$TMP/modules-live-98260"
printf 'kernelsu 12345 0 - Live 0x0000000000000000\n' > "$FAKE_MODULES_FILE"
export FAKE_MODULES_FILE
export FAKE_SU_OUT="uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0"
run_with_fakes sh "$WORK/run_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "live module su probe (rc=$RC expected=0)"
elif [[ "$OUT" != *"u:r:ksu:s0"* ]]; then
    fail "live module su probe (missing su output)"
elif ! grep -q '^result=done$' "$WORK/result.env"; then
    fail "live module su probe (bad result.env)"
else
    pass "live module su probe"
fi

# 10a. A module stuck in Loading must not report done.
reset_fakes
make_fixture_work
rebase_run_sh
install_fake_launcher
export FAKE_UNAME_R="$KERNEL_RELEASE"
set_manager_fakes
export CVE_MANAGER_PKG="$MGR_PKG"
FAKE_MODULES_FILE="$TMP/modules-loading-98260"
printf 'kernelsu 12345 0 - Loading 0x0000000000000000\n' > "$FAKE_MODULES_FILE"
export FAKE_MODULES_FILE
export FAKE_SU_OUT="uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0"
run_with_fakes sh "$WORK/run_rebased.sh"
if [ "$RC" -ne 1 ]; then
    fail "loading module is not done (rc=$RC expected=1)"
elif grep -q '^result=done$' "$WORK/result.env" || \
     ! grep -q '^result=fail$' "$WORK/result.env"; then
    fail "loading module is not done (bad result.env)"
elif [[ "$OUT" == *"su -c id:"* ]]; then
    fail "loading module is not done (su probe ran while Loading)"
else
    pass "loading module is not done"
fi

# 10b. A module that reaches Live completes only after the Live transition.
prepare_98260_run
export FAKE_PAYLOAD_MODE="wait_live"
export FAKE_MODULES_FILE="$TMP/modules-loading-to-live"
printf 'kernelsu 12345 0 - Loading 0x0000000000000000\n' > "$FAKE_MODULES_FILE"
FAKE_MODULES_LIVE_FILE="$TMP/modules-live-only"
printf 'kernelsu 12345 0 - Live 0x0000000000000000\n' > "$FAKE_MODULES_LIVE_FILE"
export FAKE_MODULES_LIVE_FILE
export FAKE_MODULES_LIVE_AFTER="5"
export FAKE_MODULES_SLEEP_STATE="$TMP/modules-live-after.state"
: > "$FAKE_MODULES_SLEEP_STATE"
export FAKE_SU_STATE_LOG="$TMP/su-state.log"
: > "$FAKE_SU_STATE_LOG"
export FAKE_SU_OUT="uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0"
run_with_fakes sh "$WORK/run_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "loading to live completion (rc=$RC expected=0)"
elif ! grep -q '^result=done$' "$WORK/result.env"; then
    fail "loading to live completion (bad result.env)"
elif [ ! -s "$FAKE_SU_STATE_LOG" ] || \
     grep -q ' Loading ' "$FAKE_SU_STATE_LOG" || \
     ! grep -q ' Live ' "$FAKE_SU_STATE_LOG"; then
    fail "loading to live completion (su probe did not wait for Live)"
else
    pass "loading to live completion"
fi

# 11. clean.sh removes the work dir and every root staging file.
reset_fakes
WORK=$(mktemp -d "$TMP/clean.XXXXXX")
rebase_clean_sh
CWORK="$WORK/data-local-tmp/cve98260"
mkdir -p "$CWORK/profiles" "$WORK/data-local-tmp/99491" \
    "$WORK/data-local-tmp/cve99491"
printf 'old-boot\n' > "$CWORK/PARKED"
touch "$CWORK/run.sh" \
      "$WORK/data-local-tmp/w/libtimer.so" \
      "$WORK/data-local-tmp/w/uhexec" \
      "$WORK/data-local-tmp/w/umh_action.sh" \
      "$WORK/data-local-tmp/w/umh-action.log" \
      "$WORK/data-local-tmp/w/rmg-umh-holder" \
      "$WORK/data-local-tmp/w/ksud" \
      "$WORK/data-local-tmp/ksud-s25u-kdp" \
      "$WORK/data-local-tmp/.ksud-stage" \
      "$WORK/data-local-tmp/ksud" \
      "$WORK/data-local-tmp/ksu_stage.sh" \
      "$WORK/data-local-tmp/99491-ksu-patched.ko" \
      "$WORK/data-local-tmp/99491-ksud" \
      "$WORK/data-local-tmp/99491-stage-oldboot1" \
      "$WORK/data-local-tmp/99491-stage-oldboot2" \
      "$WORK/data-local-tmp/99491/ksu_module.bin" \
      "$WORK/data-local-tmp/cve99491/profile.txt" \
      "$WORK/data-local-tmp/hold.marks" \
      "$WORK/data-local-tmp/temp_su.sock" \
      "$WORK/data-local-tmp/keep.txt" \
      "$WORK/sdcard/timeroot.log" \
      "$WORK/sdcard/keep.jpg"
printf 'v=1\n' > "$WORK/data-local-tmp/99491-stage-$FAKE_BOOT_ID"
run_with_fakes env CLEAN_WORK="$CWORK" sh "$WORK/clean_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "clean expanded scope (rc=$RC expected=0)"
elif [[ "$OUT" != *"CLEAN_OK"* ]]; then
    fail "clean expanded scope (missing CLEAN_OK)"
elif [ -e "$CWORK" ] || [ -e "$WORK/data-local-tmp/w" ] || \
     [ -e "$WORK/data-local-tmp/99491" ] || \
     [ -e "$WORK/data-local-tmp/cve99491" ] || \
     [ -e "$WORK/data-local-tmp/ksud-s25u-kdp" ] || \
     [ -e "$WORK/data-local-tmp/.ksud-stage" ] || \
     [ -e "$WORK/data-local-tmp/ksud" ] || \
     [ -e "$WORK/data-local-tmp/ksu_stage.sh" ] || \
     [ -e "$WORK/data-local-tmp/99491-ksu-patched.ko" ] || \
     [ -e "$WORK/data-local-tmp/99491-ksud" ] || \
     [ -e "$WORK/data-local-tmp/hold.marks" ] || \
     [ -e "$WORK/data-local-tmp/temp_su.sock" ] || \
     [ -e "$WORK/sdcard/timeroot.log" ]; then
    fail "clean expanded scope (staging file left behind)"
elif [ ! -f "$WORK/data-local-tmp/99491-stage-$FAKE_BOOT_ID" ] || \
     ! grep -q '^v=1$' "$WORK/data-local-tmp/99491-stage-$FAKE_BOOT_ID"; then
    fail "clean expanded scope (current-boot 99491 marker removed)"
elif [ -e "$WORK/data-local-tmp/99491-stage-oldboot1" ] || \
     [ -e "$WORK/data-local-tmp/99491-stage-oldboot2" ]; then
    fail "clean expanded scope (old-boot 99491 marker left behind)"
elif [ ! -f "$WORK/data-local-tmp/keep.txt" ] || \
     [ ! -f "$WORK/sdcard/keep.jpg" ]; then
    fail "clean expanded scope (unrelated file removed)"
else
    pass "clean removes staging files and keeps current-boot 99491 marker"
fi

# 12. clean.sh refuses while a same-boot timer holder is alive.
reset_fakes
WORK=$(mktemp -d "$TMP/clean.XXXXXX")
rebase_clean_sh
CWORK="$WORK/data-local-tmp/cve98260"
mkdir -p "$CWORK"
printf '%s %s\n' "$FAKE_BOOT_ID" "$$" \
    > "$WORK/data-local-tmp/w/rmg-umh-holder"
touch "$CWORK/run.sh" "$WORK/data-local-tmp/ksud-s25u-kdp" \
      "$WORK/sdcard/timeroot.log"
run_with_fakes env CLEAN_WORK="$CWORK" sh "$WORK/clean_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "clean holder guard (rc=$RC expected=0)"
elif [[ "$OUT" != *"timer holder pid=$$ is parked"* ]]; then
    fail "clean holder guard (missing holder refusal message)"
elif [ ! -f "$CWORK/run.sh" ] || \
     [ ! -f "$WORK/data-local-tmp/w/rmg-umh-holder" ] || \
     [ ! -f "$WORK/data-local-tmp/ksud-s25u-kdp" ] || \
     [ ! -f "$WORK/sdcard/timeroot.log" ]; then
    fail "clean holder guard (removed files while holder alive)"
else
    pass "clean refuses while timer holder is parked"
fi

# 13. clean.sh refuses on a same-boot PARKED marker.
reset_fakes
WORK=$(mktemp -d "$TMP/clean.XXXXXX")
rebase_clean_sh
CWORK="$WORK/data-local-tmp/cve98260"
mkdir -p "$CWORK"
printf '%s\n' "$FAKE_BOOT_ID" > "$CWORK/PARKED"
touch "$CWORK/run.sh" "$WORK/data-local-tmp/ksud-s25u-kdp"
run_with_fakes env CLEAN_WORK="$CWORK" sh "$WORK/clean_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "clean PARKED guard (rc=$RC expected=0)"
elif [[ "$OUT" != *"parked launcher holds a stale timer zombie"* ]]; then
    fail "clean PARKED guard (missing refusal message)"
elif [ ! -f "$CWORK/run.sh" ] || \
     [ ! -f "$CWORK/PARKED" ] || \
     [ ! -f "$WORK/data-local-tmp/ksud-s25u-kdp" ]; then
    fail "clean PARKED guard (removed files while parked)"
else
    pass "clean refuses on same-boot PARKED marker"
fi

# 14. clean.sh refuses while an exploit process is reported by pgrep.
reset_fakes
WORK=$(mktemp -d "$TMP/clean.XXXXXX")
rebase_clean_sh
CWORK="$WORK/data-local-tmp/cve98260"
mkdir -p "$CWORK"
touch "$CWORK/run.sh" "$WORK/data-local-tmp/ksud-s25u-kdp"
export FAKE_PGREP_OUT="4242"
run_with_fakes env CLEAN_WORK="$CWORK" sh "$WORK/clean_rebased.sh"
if [ "$RC" -ne 0 ]; then
    fail "clean live-process guard (rc=$RC expected=0)"
elif [[ "$OUT" != *"exploit process still present"* ]]; then
    fail "clean live-process guard (missing refusal message)"
elif [ ! -f "$CWORK/run.sh" ] || \
     [ ! -f "$WORK/data-local-tmp/ksud-s25u-kdp" ]; then
    fail "clean live-process guard (removed files while exploit runs)"
else
    pass "clean refuses while exploit process is present"
fi

# 15. clean.sh rejects a work dir outside the /data/local/tmp tree.
reset_fakes
WORK=$(mktemp -d "$TMP/clean.XXXXXX")
rebase_clean_sh
BADWORK="$WORK/other"
mkdir -p "$BADWORK"
touch "$BADWORK/keep.txt"
run_with_fakes env CLEAN_WORK="$BADWORK" sh "$WORK/clean_rebased.sh"
if [ "$RC" -ne 1 ]; then
    fail "clean bad work dir (rc=$RC expected=1)"
elif [[ "$OUT" != *"unexpected work dir"* ]]; then
    fail "clean bad work dir (missing refusal message)"
elif [ ! -f "$BADWORK/keep.txt" ]; then
    fail "clean bad work dir (removed files outside work tree)"
else
    pass "clean rejects unexpected work dir"
fi

# 16. redact_log masks the same identifier classes as Diagnostics.redact.
reset_fakes
REDACT_IN='header Bearer sk-live-123
password=hunter2 passwd: p2val pwd=ppval token: t0k3n secret = s3cr3t api_key=abc123 PASSWORD: Upper1
authorization: Basiczzz
serial=SN123456 serialNo: SN2val android_id=deadbeef imei=123456789012345 meid: M123val
contact user@example.com mac aa:bb:cc:dd:ee:ff ip 192.168.1.25
plain manager=com.example version=32778-6 kernel=6.6.127-android15'
set +e
OUT=$(printf '%s\n' "$REDACT_IN" | env PATH="$ORIG_PATH" sh -c '
    . "$1/shell_common.sh"
    redact_log
' _ "$ASSETS" 2>&1)
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
    fail "redact_log (rc=$RC expected=0)"
elif [[ "$OUT" != *"header Bearer <redacted>"* ]] || \
     [[ "$OUT" != *"password=<redacted>"* ]] || \
     [[ "$OUT" != *"passwd: <redacted>"* ]] || \
     [[ "$OUT" != *"pwd=<redacted>"* ]] || \
     [[ "$OUT" != *"token: <redacted>"* ]] || \
     [[ "$OUT" != *"secret = <redacted>"* ]] || \
     [[ "$OUT" != *"api_key=<redacted>"* ]] || \
     [[ "$OUT" != *"PASSWORD: <redacted>"* ]] || \
     [[ "$OUT" != *"authorization: <redacted>"* ]] || \
     [[ "$OUT" != *"serial=<redacted>"* ]] || \
     [[ "$OUT" != *"serialNo: <redacted>"* ]] || \
     [[ "$OUT" != *"android_id=<redacted>"* ]] || \
     [[ "$OUT" != *"imei=<redacted>"* ]] || \
     [[ "$OUT" != *"meid: <redacted>"* ]] || \
     [[ "$OUT" != *"contact <redacted-email>"* ]] || \
     [[ "$OUT" != *"mac <redacted-mac>"* ]] || \
     [[ "$OUT" != *"ip <redacted-ip>"* ]]; then
    fail "redact_log (missing redaction marker)"
elif printf '%s\n' "$OUT" | grep -qE 'sk-live-123|hunter2|p2val|ppval|t0k3n|s3cr3t|abc123|Upper1|Basiczzz|SN123456|SN2val|deadbeef|123456789012345|M123val|user@example\.com|aa:bb:cc:dd:ee:ff|192\.168\.1\.25'; then
    fail "redact_log (sensitive value left in output)"
elif ! printf '%s\n' "$OUT" | grep -qF 'plain manager=com.example version=32778-6 kernel=6.6.127-android15'; then
    fail "redact_log (non-sensitive line changed)"
else
    pass "redact_log masks diagnostics identifier classes"
fi

# 17. run.sh writes the /sdcard snapshot through redact_log.
prepare_98260_run
export FAKE_PAYLOAD_MODE="park"
export FAKE_PAYLOAD_EXTRA="header Bearer snap-token contact alice@example.com serial=SN999 mac aa:bb:cc:dd:ee:ff ip 10.1.2.3 token=tok999"
run_with_fakes sh "$WORK/run_rebased.sh"
SNAPSHOT="$WORK/sdcard/timeroot.log"
if [ "$RC" -ne 1 ]; then
    fail "snapshot log redaction (rc=$RC expected=1)"
elif [ ! -f "$SNAPSHOT" ]; then
    fail "snapshot log redaction (missing timeroot.log)"
elif ! grep -qF 'header Bearer <redacted>' "$SNAPSHOT" || \
     ! grep -qF 'contact <redacted-email>' "$SNAPSHOT" || \
     ! grep -qF 'serial=<redacted>' "$SNAPSHOT" || \
     ! grep -qF 'mac <redacted-mac>' "$SNAPSHOT" || \
     ! grep -qF 'ip <redacted-ip>' "$SNAPSHOT" || \
     ! grep -qF 'token=<redacted>' "$SNAPSHOT"; then
    fail "snapshot log redaction (redaction marker missing)"
elif grep -qE 'snap-token|alice@example\.com|SN999|aa:bb:cc:dd:ee:ff|10\.1\.2\.3|tok999' "$SNAPSHOT"; then
    fail "snapshot log redaction (sensitive value left in timeroot.log)"
elif ! grep -q "^boot_id=$FAKE_BOOT_ID$" "$SNAPSHOT"; then
    fail "snapshot log redaction (metadata line changed)"
else
    pass "snapshot log is redacted before writing timeroot.log"
fi

echo
if [ "$FAILS" -ne 0 ]; then
    echo "FAILED: $FAILS failed, $PASS passed"
    exit 1
fi
echo "PASSED: $PASS shell flow test(s)"
