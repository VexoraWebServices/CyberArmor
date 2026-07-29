#!/usr/bin/env bash
# End-to-end integration test: build a tiny app that CALLS CyberArmorStorage from its own code,
# harden it, install, launch, and confirm the app-code call works (proves API resolution through
# the merged classloader + D2 encryption). Requires an adb device and the built shell/stub.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PKG=com.cyberarmor.storagetest

SDK="${ANDROID_HOME:-$(grep -E '^sdk.dir=' "$ROOT/local.properties" | cut -d= -f2-)}"
BT="$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)"
PLAT="$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"
ADB="$SDK/platform-tools/adb"
KS="$ROOT/keys/cyberarmor.jks"
CLI="$ROOT/packer-cli/build/install/cyberarmor/bin/cyberarmor"
W="$HERE/build"; rm -rf "$W"; mkdir -p "$W/classes"

echo ">> compile (MainActivity + stub sources for resolution)"
javac -source 8 -target 8 -bootclasspath "$PLAT" -d "$W/classes" \
  $(find "$ROOT/shell-stub/src" -name '*.java') "$HERE/src/com/cyberarmor/storagetest/MainActivity.java" 2>/dev/null

echo ">> dex ONLY the app's MainActivity (CyberArmorStorage is provided by the shell at runtime)"
"$BT/d8" --min-api 24 --lib "$PLAT" --classpath "$W/classes" --output "$W" \
  "$W/classes/com/cyberarmor/storagetest/MainActivity.class"

echo ">> package + sign the test APK"
"$BT/aapt2" link -o "$W/base.apk" -I "$PLAT" --manifest "$HERE/AndroidManifest.xml" \
  --min-sdk-version 24 --target-sdk-version 34 >/dev/null
(cd "$W" && zip -q base.apk classes.dex)
"$BT/zipalign" -p -f 4 "$W/base.apk" "$W/storagetest.apk" >/dev/null
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:changeit --ks-key-alias cyberarmor "$W/storagetest.apk" >/dev/null

echo ">> harden with CyberArmor"
"$CLI" -i "$W/storagetest.apk" -o "$W/storagetest-hardened.apk" \
  --stub-dex "$ROOT/shell-stub/build/classes.dex" \
  --shell-arm64 "$ROOT/shell-native/build/arm64-v8a/libcyberarmor.so" \
  --shell-arm32 "$ROOT/shell-native/build/armeabi-v7a/libcyberarmor.so" \
  --ks "$KS" --ks-pass changeit --ks-alias cyberarmor >/dev/null

echo ">> install + launch"
"$ADB" uninstall $PKG >/dev/null 2>&1 || true
"$ADB" install -r -d "$W/storagetest-hardened.apk" >/dev/null
sleep 2; "$ADB" logcat -c
"$ADB" shell monkey -p $PKG -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
sleep 8

echo ">> result"
LINE="$("$ADB" logcat -d | grep -iE 'APP-CALL' | tail -1 || true)"
echo "  $LINE"
if echo "$LINE" | grep -q "readback=SECRET-42 pref=alice"; then
  echo "PASS: app code called CyberArmorStorage after hardening (D2 end-to-end)"; exit 0
else
  echo "FAIL: no successful APP-CALL"; exit 1
fi
