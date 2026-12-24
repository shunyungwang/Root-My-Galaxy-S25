#!/system/bin/sh
# SPDX-License-Identifier: MIT
# Shared shell helpers for run.sh and run_99491.sh: key=value result file,
# OneSU late-load wait and bounded process-exit wait.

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

# first_pid_of NAME: print the first numeric pid of NAME, or 0.
first_pid_of() {
    _fpo_name=$1
    _fpo_pid=0
    for _fpo_candidate in $(pidof "$_fpo_name" 2>/dev/null); do
        case "$_fpo_candidate" in
            ''|*[!0-9]*) ;;
            *) _fpo_pid=$_fpo_candidate; break ;;
        esac
    done
    printf '%s\n' "$_fpo_pid"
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

# wait_onesu_late_load MANAGER [PID_BEFORE]: wait for the OneSU late-load
# manager restart and a stable pid.  Returns 1 (and stops the manager) when
# the restart is not observed within 60 seconds.
wait_onesu_late_load() {
    _wol_mgr=$1
    _wol_before=${2:-0}
    _wol_changed=0
    _wol_last=0
    _wol_stable=0
    _wol_i=0
    echo "[ksu] waiting for OneSU late-load to finish (manager pid=$_wol_before)"
    while [ "$_wol_i" -lt 60 ]; do
        _wol_now=$(first_pid_of "$_wol_mgr")
        if [ "$_wol_changed" = 0 ] && [ "$_wol_now" -gt 0 ] && \
           { [ "$_wol_before" -le 0 ] || [ "$_wol_now" != "$_wol_before" ]; }; then
            _wol_changed=1
            echo "[ksu] OneSU late-load restarted manager: pid $_wol_before -> $_wol_now"
        fi
        if [ "$_wol_changed" = 1 ] && [ "$_wol_now" -gt 0 ] && \
           [ "$_wol_now" = "$_wol_last" ]; then
            _wol_stable=$((_wol_stable + 1))
        else
            _wol_stable=0
        fi
        _wol_last=$_wol_now
        if [ "$_wol_stable" -ge 2 ]; then
            echo "[ksu] OneSU late-load complete: manager pid $_wol_now settled"
            return 0
        fi
        _wol_i=$((_wol_i + 1))
        sleep 1
    done
    echo "[ksu] OneSU late-load completion not observed; stopping manager before launch"
    am force-stop "$_wol_mgr" >/dev/null 2>&1 || true
    return 1
}
