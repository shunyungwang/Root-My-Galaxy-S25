#!/bin/bash
# Shared Android SDK, build-tools, platform and NDK detection.
# Source this file after ROOT is set in the calling build script.
#
# Version defaults are set by the ANDROID_*_VERSION variables below and can be
# overridden from the environment.
# Path overrides: SDK, BUILD_TOOLS, ANDROID_JAR, ANDROID_NDK_HOME.

ANDROID_BUILD_TOOLS_VERSION=${ANDROID_BUILD_TOOLS_VERSION:-37.0.0}
ANDROID_PLATFORM_VERSION=${ANDROID_PLATFORM_VERSION:-android-37.0}
ANDROID_NDK_VERSION=${ANDROID_NDK_VERSION:-29.0.14206865}

if [ -z "${SDK:-}" ]; then
    for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
             "$HOME/AppData/Local/Android/Sdk" "$HOME/Android/Sdk"; do
        if [ -n "$d" ] && [ -d "$d" ]; then SDK="$d"; break; fi
    done
fi
SDK=${SDK:-$HOME/Android/Sdk}
BUILD_TOOLS=${BUILD_TOOLS:-$SDK/build-tools/$ANDROID_BUILD_TOOLS_VERSION}
ANDROID_JAR=${ANDROID_JAR:-$SDK/platforms/$ANDROID_PLATFORM_VERSION/android.jar}
NDK=${ANDROID_NDK_HOME:-$SDK/ndk/$ANDROID_NDK_VERSION}
