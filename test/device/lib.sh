#!/usr/bin/env bash
# Shared helpers for CyberArmor device integration tests.
# Env overrides: APK, PKG, KS, KS_PASS, KS_ALIAS, ADB.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

APK="${APK:-$ROOT/no-production-apk/powrantv.apk}"
PKG="${PKG:-com.onecloud.powrantv}"
KS="${KS:-$ROOT/keys/cyberarmor.jks}"
KS_PASS="${KS_PASS:-changeit}"
KS_ALIAS="${KS_ALIAS:-cyberarmor}"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$SDK" && -f "$ROOT/local.properties" ]]; then
  SDK="$(grep -E '^sdk.dir=' "$ROOT/local.properties" | cut -d= -f2-)"
fi
ADB="${ADB:-$SDK/platform-tools/adb}"
CLI="$ROOT/packer-cli/build/install/cyberarmor/bin/cyberarmor"
STUB="$ROOT/shell-stub/build/classes.dex"
SO64="$ROOT/shell-native/build/arm64-v8a/libcyberarmor.so"
SO32="$ROOT/shell-native/build/armeabi-v7a/libcyberarmor.so"

require_artifacts() {
  [[ -x "$CLI"  ]] || { echo "build the CLI first: ./gradlew :packer-cli:installDist"; exit 1; }
  [[ -f "$STUB" ]] || { echo "build the stub first: ./shell-stub/build-stub.sh"; exit 1; }
  [[ -f "$SO64" ]] || { echo "build the shell first: ./shell-native/build-native.sh"; exit 1; }
  [[ -f "$APK"  ]] || { echo "input APK not found: $APK (set APK=...)"; exit 1; }
  "$ADB" get-state >/dev/null 2>&1 || { echo "no adb device (enable USB debugging)"; exit 1; }
}

# harden <output.apk> <extra cli flags...>
harden() {
  local out="$1"; shift
  "$CLI" -i "$APK" -o "$out" --stub-dex "$STUB" --shell-arm64 "$SO64" --shell-arm32 "$SO32" \
    --ks "$KS" --ks-pass "$KS_PASS" --ks-alias "$KS_ALIAS" "$@"
}

reinstall() { "$ADB" shell am force-stop "$PKG" >/dev/null 2>&1 || true
  "$ADB" uninstall "$PKG" >/dev/null 2>&1 || true; "$ADB" install -r -d "$1" >/dev/null; }

launch() { "$ADB" logcat -c >/dev/null 2>&1 || true
  "$ADB" shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1; }

is_running() { [[ -n "$("$ADB" shell pidof "$PKG" 2>/dev/null)" ]]; }
top_activity() { "$ADB" shell dumpsys activity activities 2>/dev/null | grep -iE "topResumedActivity" | head -1; }
guard_triggered() { "$ADB" logcat -d 2>/dev/null | grep -iE "guard triggered" | head -1; }
