---
name: device-test
description: >
  Install a hardened (or original) APK on a connected Android device and validate it launches and
  behaves correctly. Use when the user asks to "test on device/phone", "install and run", "check
  it launches", "does the hardened app work", or to debug an on-device crash/ANR of a hardened APK.
---

# Test a hardened APK on a real device

## 1. Confirm the device
```bash
ADB=~/Android/Sdk/platform-tools/adb   # or $ANDROID_HOME/platform-tools/adb
$ADB get-state    # must print "device"
```
If empty/unauthorized: the user must enable **USB debugging** (MIUI also needs "Install via USB")
and accept the RSA prompt. Ask them to do it, then re-check — do not spin.

## 2. Install and launch
```bash
$ADB shell am force-stop <pkg>; $ADB uninstall <pkg> 2>/dev/null   # clean prior signature
$ADB install -r -d <hardened.apk>
$ADB logcat -c
$ADB shell monkey -p <pkg> -c android.intent.category.LAUNCHER 1
sleep 12
```

## 3. Judge the result correctly
- Running: `$ADB shell pidof <pkg>` — **but a live pid can still be an ANR**. Also check:
  - `$ADB shell dumpsys activity activities | grep topResumedActivity` (should be the app's activity)
  - `$ADB logcat -b crash -d | grep -iE "FATAL|ANR in <pkg>"` — read the REAL stack, not a summary
  - `$ADB logcat -d | grep -i "guard triggered"` — a guard false-positive killing the app
  - `$ADB exec-out screencap -p > /tmp/s.png` then view it. **FLAG_SECURE blacks out guarded builds**
    in screenshots — that is E7 working; to see the UI, harden with `--protection none`.
- To prove parity, screenshot the original app at the same screen; they should match.

## 4. If it fails
Bisect: re-harden with `--protection none` (pure packing). If that runs, add guards back until it
breaks — the last flag added is the culprit. Common causes: manifest AXML not resid-sorted (app
uses default Application), anti-ptrace ANR (must be ART-safe), fdsan double-close in native.
Fixing the pipeline is the **android-hardening-engineer** agent's job — report the localized cause.

Reference scripts: `test/device/harden-and-launch.sh`, `test/device/test-guards.sh`,
`test/device/test-assets.sh`.
