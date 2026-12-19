#!/bin/bash
# Build the APK, update the README SHA-256 lines, and run all consistency checks.
# Author: Shunyung Wang.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

bash build_apk.sh
PY=${PY:-python}
command -v "$PY" >/dev/null 2>&1 || PY=python3
"$PY" scripts/sync_apk_sha.py
"$PY" scripts/check_consistency.py "$@"
