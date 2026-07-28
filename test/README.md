# Tests

Two layers, mapped to features in [`TEST-PLAN.md`](TEST-PLAN.md).

## Unit tests (CI-friendly, no device)

Build-time logic — DEX crypto, payload framing, cert fingerprint, zip repackaging, and the
binary-AXML manifest editor:

```bash
./gradlew :packer-core:test        # or: ./gradlew test
```

Sources: `packer-core/src/test/kotlin/com/cyberarmor/core/`.

## Device integration tests (`test/device/`)

Runtime protections need a real Android device with USB debugging enabled. Build the artifacts
and a keystore first (see the root README), then:

```bash
./gradlew :packer-cli:installDist
./shell-native/build-native.sh && ./shell-stub/build-stub.sh

test/device/harden-and-launch.sh default      # pack + guards boot cleanly to MainActivity
test/device/harden-and-launch.sh strict        # all guards (device must be non-rooted)
test/device/harden-and-launch.sh anti-ptrace    # ART-safe anti-ptrace, no ANR (25s)
test/device/verify-structure.sh                 # hardened-APK structure + signature checks
test/device/test-guards.sh                      # each opt-in guard individually + log-suppress
test/device/test-assets.sh "assets/*.json"      # transparent asset decryption
```

Overrides (env vars): `APK`, `PKG`, `KS`, `KS_PASS`, `KS_ALIAS`, `ANDROID_HOME`, `ADB`.
Example against another app:

```bash
APK=/path/app.apk PKG=com.example.app test/device/harden-and-launch.sh default
```

Each script exits non-zero on failure and prints `PASS:`/`FAIL:` per check.

> The default `APK`/`PKG` point at the sample IPTV app used during development; those sample
> APKs are not committed to the repo (proprietary) — set `APK`/`PKG` to your own.
