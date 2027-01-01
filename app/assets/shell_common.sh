#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Shared shell helpers for run.sh and run_99491.sh: key=value result file,
# log redaction, Live-state wait and bounded process-exit wait.

RESULT_FILE=""

# result_init PATH: create the default failure result file for this run.
result_init() {
    RESULT_FILE=$1
    result_write fail ""
}

# result_write STATUS MANAGER: write the key=value result read by the App.
result_write() {
    {
        echo "result=$1"
        echo "manager=$2"
    } > "$RESULT_FILE" 2>/dev/null || true
}

# ksu_module_live: true only when /proc/modules lists kernelsu in Live state.
ksu_module_live() {
    grep -Eq '^kernelsu [^ ]+ [^ ]+ [^ ]+ Live( |$)' /proc/modules 2>/dev/null
}

# wait_ksu_live SECONDS: wait up to SECONDS for kernelsu to reach Live.
wait_ksu_live() {
    _wkl_left=${1:-5}
    while ! ksu_module_live; do
        [ "$_wkl_left" -gt 0 ] || return 1
        _wkl_left=$((_wkl_left - 1))
        sleep 1
    done
}

# wait_pid_exit PID TRIES: wait up to TRIES seconds for PID to exit.
wait_pid_exit() {
    _wpe_pid=$1
    _wpe_tries=${2:-5}
    _wpe_i=0
    while [ "$_wpe_i" -lt "$_wpe_tries" ] && kill -0 "$_wpe_pid" 2>/dev/null; do
        _wpe_i=$((_wpe_i + 1))
        sleep 1
    done
    return 0
}

# su_id_probe: run a bounded "su -c id" (3s when timeout exists) with stdin
# from /dev/null so an SU prompt cannot hang the runner.  Prints the command
# output and returns the su exit status.
su_id_probe() {
    if command -v timeout >/dev/null 2>&1; then
        timeout 3 su -c id </dev/null 2>&1
    else
        su -c id </dev/null 2>&1
    fi
}

# redact_log: read stdin and mask personal/device identifiers with the same
# categories as Diagnostics.redact (Bearer and credential values, serial/
# android_id/IMEI/MEID values, emails, MAC and IPv4 addresses).
redact_log() {
    sed -E \
        -e 's/(^|[^A-Za-z0-9_])[Bb][Ee][Aa][Rr][Ee][Rr][[:space:]]+[^[:space:]]+/\1Bearer <redacted>/g' \
        -e 's/(^|[^A-Za-z0-9_])([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Pp][Ww][Dd]|[Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Pp][Ii][_-]?[Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn])([[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1\2\3<redacted>/g' \
        -e 's/(^|[^A-Za-z0-9_])([Ss][Ee][Rr][Ii][Aa][Ll]|[Ss][Ee][Rr][Ii][Aa][Ll][Nn][Oo]|[Ss][Ee][Rr][Ii][Aa][Ll][Nn][Uu][Mm][Bb][Ee][Rr]|[Aa][Nn][Dd][Rr][Oo][Ii][Dd][_-]?[Ii][Dd]|[Ii][Mm][Ee][Ii]|[Mm][Ee][Ii][Dd])([[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1\2\3<redacted>/g' \
        -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<redacted-email>/g' \
        -e 's/(^|[^0-9A-Fa-f])([0-9A-Fa-f][0-9A-Fa-f]:){5}[0-9A-Fa-f][0-9A-Fa-f]/\1<redacted-mac>/g' \
        -e 's/(^|[^0-9])([0-9]{1,3}\.){3}[0-9]{1,3}/\1<redacted-ip>/g'
}
