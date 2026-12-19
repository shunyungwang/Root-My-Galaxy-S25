#!/system/bin/sh
# CVE-2026-99491 (Wacom HID UAF) runner for Root My Galaxy.
# Supports the same manager versions as 98260:
#   - OneSU v3.3.1 (me.weishu.kernelsu, samsung-v3.3.1 / versionCode 32795)
#   - KernelSU v3.3.1 / v3.3.2 (me.weishu.kernelsu)
#   - KernelSU-Next v3.4.2 (com.rifsxd.ksunext)
#   - BakaSU / ReSukiSU v4.2.0-rc3 (com.resukisu.resukisu / org.bakasu.bakasu)
# Each non-OneSU manager uses the Root My Galaxy S9380 kdp android15-6.6
# module built from that exact manager version.  Executed as shell (uid 2000)
# through Shizuku.
set -u
D=$(cd "$(dirname "$0")" && pwd)
cd "$D"
export TMPDIR="$D"
log() { echo "$*"; }

log "[*] CVE-2026-99491 (Wacom HID UAF)"
log "[*] uname=$(uname -r)"
log "[*] uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null || echo unknown)"

for f in s26u_99491 99491_ksu_module_6.6.bin \
        99491_module_ksu.ko 99491_module_ksu332.ko 99491_module_ksun.ko 99491_module_rsksu.ko \
        99491-profiles/S9380ZHSFDZL1.profile \
        99491-profiles/S9380ZHSFDZL1.ko-syms.txt; do
    if [ ! -f "$D/$f" ]; then
        log "FAIL=missing_asset ($f)"
        exit 1
    fi
done

# ---- manager gate (same supported set as 98260) ----
ALL_MANAGERS="me.weishu.kernelsu me.weishu.kernelsu.pr \
com.rifsxd.ksunext com.rifsxd.ksunext.pr \
com.resukisu.resukisu com.resukisu.resukisu.pr org.bakasu.bakasu"
REQ_MGR="${CVE_KSU_MANAGER:-${CVE_MANAGER_PKG:-auto}}"
REQ_FLAVOR="${CVE99491_FLAVOR:-auto}"
if [ -z "$REQ_MGR" ] || [ "$REQ_MGR" = "auto" ]; then
    CANDIDATES="$ALL_MANAGERS"
else
    case "$REQ_MGR" in
        me.weishu.kernelsu|com.rifsxd.ksunext)
            CANDIDATES="$REQ_MGR $REQ_MGR.pr" ;;
        com.resukisu.resukisu)
            CANDIDATES="$REQ_MGR $REQ_MGR.pr org.bakasu.bakasu" ;;
        *)
            CANDIDATES="$REQ_MGR" ;;
    esac
fi

is_onesu_ver() {
    case "$1" in
        samsung-v3.3.1*|*OneSU*|*onesu*) return 0 ;;
    esac
    [ "$2" = "32795" ]
}

MGR=""
MGR_FLAVOR=""
MGR_VER=""
MGR_VC=""
APK=""
PKGINFO=""
SELECTED=0
LAST_REASON=""
for p in $CANDIDATES; do
    a=$(pm path "$p" 2>&1 | sed -n 's/^package://p' | head -1)
    [ -n "$a" ] || continue
    info=$(dumpsys package "$p" 2>/dev/null)
    ver=$(printf '%s\n' "$info" | sed -n 's/.*versionName=//p' | head -1)
    vc=$(printf '%s\n' "$info" | sed -n 's/.*versionCode=\([0-9][0-9]*\).*/\1/p' | head -1)
    mv=$(printf '%s' "${ver:-}" | sed 's/^[vV]//')
    flavor=""
    case "$p" in
        me.weishu.kernelsu|me.weishu.kernelsu.pr)
            if is_onesu_ver "${ver:-}" "${vc:-}"; then
                flavor=onesu
            elif [ "$mv" = "3.3.1" ]; then
                flavor=ksu
            elif [ "$mv" = "3.3.2" ]; then
                flavor=ksu332
            fi ;;
        com.rifsxd.ksunext|com.rifsxd.ksunext.pr)
            if [ "$mv" = "3.4.2" ]; then flavor=ksun; fi ;;
        com.resukisu.resukisu|com.resukisu.resukisu.pr|org.bakasu.bakasu)
            if [ "$mv" = "4.2.0-rc3" ]; then flavor=rsksu; fi ;;
    esac
    if [ -z "$flavor" ]; then
        LAST_REASON="unsupported_version:$p:${ver:-unknown}:${vc:-unknown}"
        continue
    fi
    if [ "$REQ_FLAVOR" != "auto" ] && [ "$REQ_FLAVOR" != "$flavor" ]; then
        LAST_REASON="flavor_mismatch:requested=$REQ_FLAVOR:installed=$flavor:$p:${ver:-unknown}"
        continue
    fi
    MGR="$p"
    MGR_FLAVOR="$flavor"
    MGR_VER="${ver:-unknown}"
    MGR_VC="${vc:-unknown}"
    APK="$a"
    PKGINFO="$info"
    SELECTED=1
    break
done

if [ "$SELECTED" != 1 ]; then
    if [ -n "$LAST_REASON" ]; then
        log "[ksu] manager check: $LAST_REASON"
    fi
    if [ "$REQ_MGR" = "auto" ] || [ -z "$REQ_MGR" ]; then
        log "FAIL=no_supported_manager (install OneSU v3.3.1, KernelSU v3.3.1/v3.3.2, KernelSU-Next v3.4.2, or BakaSU/ReSukiSU v4.2.0-rc3)"
    else
        log "FAIL=unsupported_manager (need OneSU v3.3.1, KernelSU v3.3.1/v3.3.2, KernelSU-Next v3.4.2, or BakaSU/ReSukiSU v4.2.0-rc3 for $REQ_MGR)"
    fi
    exit 1
fi

case "$MGR_FLAVOR" in
    onesu) MODULE="$D/99491_ksu_module_6.6.bin" ;;
    ksu)   MODULE="$D/99491_module_ksu.ko" ;;
    ksu332) MODULE="$D/99491_module_ksu332.ko" ;;
    ksun)  MODULE="$D/99491_module_ksun.ko" ;;
    rsksu) MODULE="$D/99491_module_rsksu.ko" ;;
    *)
        log "FAIL=internal_flavor ($MGR_FLAVOR)"
        exit 1 ;;
esac
if [ ! -f "$MODULE" ]; then
    log "FAIL=missing_module ($MODULE)"
    exit 1
fi
log "[ksu] flavor=$MGR_FLAVOR manager=$MGR ver=$MGR_VER vc=$MGR_VC"

# ksud comes from the selected manager's libksud.so.
LIB="${CVE_KSU_MANAGER_LIB:-}"
if [ -z "$LIB" ] || [ ! -r "$LIB" ]; then
    LIB="${APK%/*}/lib/arm64/libksud.so"
    if [ ! -r "$LIB" ]; then
        LIB="${APK%/*}/lib/arm64-v8a/libksud.so"
    fi
fi
if [ ! -r "$LIB" ]; then
    log "FAIL=missing_manager_ksud ($MGR)"
    exit 1
fi
rm -f "$D/ksud.tmp"
if cp -f "$LIB" "$D/ksud.tmp" 2>/dev/null &&
   chmod 755 "$D/ksud.tmp" 2>/dev/null &&
   mv -f "$D/ksud.tmp" "$D/ksud" 2>/dev/null; then
    log "[*] ksud staged from $LIB"
else
    rm -f "$D/ksud.tmp"
    log "FAIL=stage_ksud"
    exit 1
fi
export CVE_KSU_MANAGER_LIB="$LIB"
export CVE_KSU_MANAGER="$MGR"
export CVE99491_MANAGER="$MGR"
if [ -z "${CVE_KSU_MANAGER_APPID:-}" ]; then
    AID=$(printf '%s\n' "$PKGINFO" | sed -n 's/.*userId=\([0-9][0-9]*\).*/\1/p' | head -1)
    if [ -z "$AID" ]; then
        AID=$(printf '%s\n' "$PKGINFO" | sed -n 's/.*appId=\([0-9][0-9]*\).*/\1/p' | head -1)
    fi
    if [ -n "$AID" ]; then export CVE_KSU_MANAGER_APPID="$AID"; fi
fi

PROFILE="$D/99491-profiles/S9380ZHSFDZL1.profile"
SYMS="$D/99491-profiles/S9380ZHSFDZL1.ko-syms.txt"
export CVE99491_PROFILE="$PROFILE"
export CVE99491_SYMS="$SYMS"
export CVE99491_MODULE="$MODULE"
export CVE99491_KSUD_STAGE="$D/ksud"
log "[*] profile file=$PROFILE"
log "[*] ko-syms file=$SYMS"
log "[*] module file=$MODULE"
if [ -n "${CVE98260_RELEASE:-}" ]; then
    export CVE99491_RELEASE="$CVE98260_RELEASE"
fi

chmod 755 "$D/s26u_99491" 2>/dev/null
if [ ! -x "$D/s26u_99491" ]; then
    log "FAIL=chmod_binary"
    exit 1
fi
"$D/s26u_99491" 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then
    log "FAIL=exploit_rc_$rc"
    exit "$rc"
fi
log "manager=$MGR"
echo DONE
exit 0
