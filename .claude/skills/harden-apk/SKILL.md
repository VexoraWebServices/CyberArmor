---
name: harden-apk
description: >
  Harden an Android APK with CyberArmor — encrypt its DEX behind the native stub loader, apply
  runtime protections, and re-sign. Use when the user asks to "harden", "protect", "reinforce",
  "pack", or "obfuscate" an APK, or to produce a protected/release build with CyberArmor.
  Takes an input APK path and optional protection profile.
---

# Harden an APK with CyberArmor

Follow these steps. Project root is the CyberArmor repo. Never commit APKs, keystores, or build
output; git history carries no AI attribution.

## 1. Resolve inputs
- Input APK: from the user's request (ask only if absent).
- Profile: `default` (recommended) unless the user says `strict` (all guards) or `none` (packing
  only). Extra opt-ins the user may request → flags: `--anti-ptrace`, `--root-detection`,
  `--emulator-detection`, `--double-open`, `--accessibility`, `--log-suppress`,
  `--protect-asset "<glob>"` (repeatable).
- Output: `out/<name>-hardened.apk` unless told otherwise.

## 2. Ensure artifacts exist (build once if missing)
```bash
[ -f shell-native/build/arm64-v8a/libcyberarmor.so ] || ./shell-native/build-native.sh
[ -f shell-stub/build/classes.dex ]                 || ./shell-stub/build-stub.sh
[ -x packer-cli/build/install/cyberarmor/bin/cyberarmor ] || ./gradlew :packer-cli:installDist -q
[ -f keys/cyberarmor.jks ] || keytool -genkeypair -v -keystore keys/cyberarmor.jks \
  -storepass changeit -alias cyberarmor -keypass changeit -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=CyberArmor"
```
Use the user's real release keystore for production (ask for `--ks/--ks-pass/--ks-alias`); the
generated debug key is for testing only.

## 3. Harden
```bash
./packer-cli/build/install/cyberarmor/bin/cyberarmor \
  -i "<input.apk>" -o "out/<name>-hardened.apk" \
  --stub-dex shell-stub/build/classes.dex \
  --shell-arm64 shell-native/build/arm64-v8a/libcyberarmor.so \
  --shell-arm32 shell-native/build/armeabi-v7a/libcyberarmor.so \
  --protection <profile> [extra flags] \
  --ks keys/cyberarmor.jks --ks-pass changeit --ks-alias cyberarmor
```

## 4. Verify before reporting
Run `test/device/verify-structure.sh out/<name>-hardened.apk` (or manually: `apksigner verify`
passes; one `classes.dex`; `assets/cyberarmor.payload` present; manifest `application` is
`com.cyberarmor.stub.StubApp`). Report the output path, active protections, and signature result.
If the user wants a runtime check, hand off to the **device-test** skill.
