#!/bin/bash
# CVE-2026-98260 One-Click Root Tool — build script (Windows Git Bash).
# Author: Shunyung Wang. Based on the MIT-licensed build by woshigenm.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
APP="$ROOT/app"
DEPS=${DEPS:-$ROOT/deps}
BUILD=${BUILD:-$ROOT/.build/apk}
if [ -z "${SDK:-}" ]; then
    for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
             "$HOME/AppData/Local/Android/Sdk" "$HOME/Android/Sdk"; do
        if [ -n "$d" ] && [ -d "$d" ]; then SDK="$d"; break; fi
    done
fi
SDK=${SDK:-$HOME/Android/Sdk}
BUILD_TOOLS=${BUILD_TOOLS:-$SDK/build-tools/37.0.0}
ANDROID_JAR=${ANDROID_JAR:-$SDK/platforms/android-37.0/android.jar}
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
NDK=${ANDROID_NDK_HOME:-$SDK/ndk/29.0.14206865}
KEYSTORE=${KEYSTORE:-$ROOT/.build/shunyung.keystore}
KS_ALIAS=${KS_ALIAS:-shunyung}
KS_PASS=${KS_PASS:-android}
KEY_PASS=${KEY_PASS:-android}
VERSION_NAME=$(sed -n '1p' "$ROOT/VERSION" 2>/dev/null | tr -d '\r' || true)
[ -n "$VERSION_NAME" ] || { echo "missing versionName in VERSION" >&2; exit 1; }
OUT=${OUT:-$ROOT/dist/RootMyGalaxy-S25-v$VERSION_NAME.apk}

WIN_ANDROID_JAR=$(cygpath -m "$ANDROID_JAR")
WIN_DEPS=$(cygpath -m "$DEPS")
WIN_BUILD=$(cygpath -m "$BUILD")
WIN_APP=$(cygpath -m "$APP")

command -v javac >/dev/null 2>&1 || { echo "javac not found" >&2; exit 1; }
[ -x "$BUILD_TOOLS/aapt2.exe" ] || { echo "aapt2 missing" >&2; exit 1; }
[ -r "$ANDROID_JAR" ] || { echo "android.jar missing: $ANDROID_JAR" >&2; exit 1; }
[ -d "$DEPS/libs" ] || { echo "app deps missing: $DEPS/libs" >&2; exit 1; }
"$PY" "$ROOT/scripts/sync_version.py" --check

if [ ! -r "$KEYSTORE" ]; then
    echo "Generating signing keystore for Shunyung Wang..."
    mkdir -p "$(dirname "$KEYSTORE")"
    keytool -genkeypair -keystore "$KEYSTORE" -alias "$KS_ALIAS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "$KS_PASS" -keypass "$KEY_PASS" \
        -dname "CN=Shunyung Wang, OU=CVE-2026-98260, O=Shunyung, C=TW" >/dev/null
fi

ANDROID_NDK_HOME="$NDK" bash "$APP/native/build_native.sh"

rm -rf "$BUILD"
mkdir -p "$BUILD/classes" "$BUILD/dex" "$BUILD/gen" "$BUILD/stub-src/androidx/annotation" "$BUILD/stub-classes"
echo "Rebuilding s26u_99491 to verify binary ..."
ANDROID_NDK_HOME="$NDK" bash "$ROOT/scripts/rebuild_s26u.sh" --out "$BUILD/s26u_99491"
if [ ! -f "$APP/assets/s26u_99491" ] || \
   ! cmp -s "$BUILD/s26u_99491" "$APP/assets/s26u_99491"; then
    echo "Updating app/assets/s26u_99491 from sources"
    cp -f "$BUILD/s26u_99491" "$APP/assets/s26u_99491"
else
    echo "s26u_99491 is up to date with sources"
fi
cat > "$BUILD/stub-src/androidx/annotation/RestrictTo.java" <<'EOF'
package androidx.annotation;
import java.lang.annotation.*;
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.ANNOTATION_TYPE, ElementType.CONSTRUCTOR, ElementType.FIELD,
        ElementType.METHOD, ElementType.PACKAGE, ElementType.TYPE})
public @interface RestrictTo {
    Scope[] value();
    enum Scope { LIBRARY, LIBRARY_GROUP, LIBRARY_GROUP_PREFIX, SUBCLASSES, TESTS }
}
EOF
javac --release 17 -d "$BUILD/stub-classes" "$BUILD/stub-src/androidx/annotation/RestrictTo.java"

"$BUILD_TOOLS/aapt2.exe" compile --dir "$WIN_APP/res" -o "$WIN_BUILD/res.zip"
"$BUILD_TOOLS/aapt2.exe" link -o "$WIN_BUILD/base.apk" -I "$WIN_ANDROID_JAR" \
    --manifest "$WIN_APP/AndroidManifest.xml" \
    --min-sdk-version 30 --target-sdk-version 37 \
    --java "$WIN_BUILD/gen" \
    --auto-add-overlay \
    -R "$WIN_BUILD/res.zip"

javac --release 17 -encoding UTF-8 \
    -classpath "$WIN_ANDROID_JAR;$WIN_DEPS/libs/*;$WIN_BUILD/stub-classes" \
    -d "$WIN_BUILD/classes" $(find "$APP/src" -name '*.java' -print) \
    "$WIN_BUILD/gen/com/shunyung/rootmygalaxy/s25/R.java"
jar cf "$WIN_BUILD/app.jar" -C "$WIN_BUILD/classes" .

"$BUILD_TOOLS/d8.bat" --lib "$WIN_ANDROID_JAR" \
    --min-api 30 --output "$WIN_BUILD/dex" \
    "$WIN_BUILD/app.jar" \
    "$WIN_DEPS/libs/shizuku-api.jar" "$WIN_DEPS/libs/shizuku-aidl.jar" \
    "$WIN_DEPS/libs/shizuku-shared.jar" "$WIN_DEPS/libs/shizuku-provider.jar"

"$PY" "$ROOT/pack_apk.py" "$APP" "$BUILD"
"$BUILD_TOOLS/zipalign.exe" -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"
mkdir -p "$(dirname "$OUT")"
KS_PASS=$KS_PASS KEY_PASS=$KEY_PASS \
"$BUILD_TOOLS/apksigner.bat" sign --ks "$KEYSTORE" --ks-key-alias "$KS_ALIAS" \
    --ks-pass env:KS_PASS --key-pass env:KEY_PASS \
    --out "$OUT" "$BUILD/aligned.apk"
echo "APK: $OUT"
