# CyberArmor

**An in-house Android APK hardening / reinforcement toolkit** — the same class of tool as
[360 Jiagu](https://jiagu.360.com/). It takes a built APK, pulls out and encrypts its DEX
behind a native stub loader, repoints the manifest at that loader, applies runtime
self-protection (RASP), and re-signs the result — so the shipped APK is resistant to
decompilation, repackaging, and runtime tampering.

Runtime-validated on a real device (Redmi, Android 14, arm64): a hardened app boots through the
stub, decrypts its DEX in memory, and runs identically to the original.

- **Feature status & roadmap:** [`FEATURES.md`](FEATURES.md)
- **360 Jiagu analysis & sample-APK audit:** [`JIAGU-ANALYSIS.md`](JIAGU-ANALYSIS.md)

---

## Table of contents

1. [Architecture](#architecture)
2. [Prerequisites](#prerequisites)
3. [Installation & setup](#installation--setup)
4. [Quick start](#quick-start)
5. [CLI reference](#cli-reference)
6. [Protection profiles](#protection-profiles)
7. [REST service](#rest-service)
8. [How it works](#how-it-works)
9. [Verifying on a device](#verifying-on-a-device)
10. [Limitations & caveats](#limitations--caveats)
11. [Legal](#legal)

---

## Architecture

The build-time packer is JVM (Kotlin). The on-device protection shell **must** be native — it
runs before the JVM app code, does anti-debug, decrypts the DEX in memory, and hooks the
runtime. So the project is polyglot by necessity.

| Module | Language | Runs | Role |
|--------|----------|------|------|
| `packer-core` | Kotlin | server | the hardening pipeline (library) — DEX crypto, binary-AXML manifest patch, zip repackage, sign |
| `packer-service` | Kotlin + **Spring Boot 4** | server | REST API: upload → harden → download |
| `packer-cli` | Kotlin + Clikt | server | command-line packer |
| `shell-native` | C++ / NDK | phone | `libcyberarmor.so` — anti-debug, anti-ptrace, RASP detectors, PLT hooker, transparent asset decryption |
| `shell-stub` | Java → DEX | phone | `StubApp` bootstrap loader + `CyberArmorAssets` API |

```
INPUT apk ─► extract DEX ─► AES-256-GCM encrypt ─► patch manifest (→ StubApp)
          ─► inject stub dex + native shell + payload ─► zipalign ─► apksigner ─► OUTPUT apk
```

---

## Prerequisites

| Tool | Version used | Notes |
|------|--------------|-------|
| JDK | 21 | Spring Boot 4 baseline; `JAVA_HOME` set |
| Android SDK build-tools | 36.1.0 | provides `zipalign`, `apksigner`, `d8`, `aapt2` |
| Android NDK | 27.x | builds the native shell |
| CMake + Ninja | 3.22 (bundled in SDK) | native build |
| Gradle | 8.14.3 (via wrapper) | `./gradlew` — do not use a system Gradle < 8.14 |

The Gradle wrapper pins Gradle 8.14.3 (Spring Boot 4 requires ≥ 8.14). No global Gradle needed.
The pipeline shells out only to SDK `zipalign`/`apksigner`/`d8`; **apktool is not required**
(manifest editing is done with a built-in binary-AXML editor, resources are never re-encoded).

---

## Installation & setup

### 1. Clone & point at your SDK

Create `local.properties` in the repo root:

```properties
sdk.dir=/home/<you>/Android/Sdk
cyberarmor.buildToolsVersion=36.1.0
cyberarmor.ndkVersion=27.1.12297006
```

(Alternatively export `ANDROID_HOME`. The build-tools/NDK versions auto-detect to the newest
installed if omitted.)

### 2. Build the on-device artifacts (native shell + stub)

```bash
./shell-native/build-native.sh     # -> shell-native/build/<abi>/libcyberarmor.so  (4 ABIs)
./shell-stub/build-stub.sh         # -> shell-stub/build/classes.dex
```

### 3. Build the JVM modules

```bash
./gradlew build                    # compiles + tests packer-core / service / cli
./gradlew :packer-cli:installDist  # produces the CLI launcher
```

### 4. Create a signing keystore (once)

A hardened APK is always re-signed, so you need a key you control:

```bash
keytool -genkeypair -v -keystore keys/cyberarmor.jks -storepass changeit \
  -alias cyberarmor -keypass changeit -keyalg RSA -keysize 2048 -validity 10000 \
  -dname "CN=CyberArmor"
```

> Use your real release key for production. Re-signing changes the app's signing identity —
> coordinate the key with whoever publishes the app.

---

## Quick start

Harden an APK with the recommended default protection profile:

```bash
./packer-cli/build/install/cyberarmor/bin/cyberarmor \
  -i app-release.apk \
  -o app-hardened.apk \
  --stub-dex   shell-stub/build/classes.dex \
  --shell-arm64 shell-native/build/arm64-v8a/libcyberarmor.so \
  --shell-arm32 shell-native/build/armeabi-v7a/libcyberarmor.so \
  --ks keys/cyberarmor.jks --ks-pass changeit --ks-alias cyberarmor
```

Output is a signed (v1+v2+v3), aligned, hardened APK ready to install.

---

## CLI reference

```
cyberarmor -i <input.apk> -o <output.apk> [options]
```

| Option | Description |
|--------|-------------|
| `-i, --input <file>` | **(required)** raw APK to harden |
| `-o, --output <file>` | **(required)** destination for the hardened APK |
| `--stub-dex <file>` | **(required)** compiled `StubApp` dex (`shell-stub/build/classes.dex`) |
| `--shell-arm64 <file>` | `libcyberarmor.so` for arm64-v8a |
| `--shell-arm32 <file>` | `libcyberarmor.so` for armeabi-v7a |
| `--ks <file>` | signing keystore (omit to leave unsigned — debug only) |
| `--ks-pass <pw>` | keystore password |
| `--ks-alias <alias>` | key alias |
| `--protection <profile>` | `default` (recommended) · `strict` · `none`. See below |
| `--protect-asset <glob>` | encrypt matching assets, transparently decrypted at runtime. Repeatable. e.g. `--protect-asset "assets/config/keys.json"` |
| `--anti-ptrace` | opt-in: block/detect ptrace (ART-safe; disables native crash tombstones) |
| `--root-detection` | opt-in: refuse to run on rooted/Magisk devices |
| `--emulator-detection` | opt-in: refuse to run on emulators |
| `--double-open` | opt-in: detect app-clone / dual-instance containers |
| `--accessibility` | opt-in: detect enabled accessibility-service automation |
| `--log-suppress` | opt-in: silence the app's logcat output (PLT hook) |
| `--keep-work` | keep intermediate build files under `work/cli` |

### Examples

Strictest profile + asset protection:

```bash
cyberarmor -i app.apk -o app-hardened.apk \
  --stub-dex shell-stub/build/classes.dex \
  --shell-arm64 shell-native/build/arm64-v8a/libcyberarmor.so \
  --shell-arm32 shell-native/build/armeabi-v7a/libcyberarmor.so \
  --protection strict \
  --protect-asset "assets/*.json" \
  --ks keys/cyberarmor.jks --ks-pass changeit --ks-alias cyberarmor
```

Packing only (no runtime guards), useful for debugging a launch:

```bash
cyberarmor -i app.apk -o app-packed.apk --protection none \
  --stub-dex shell-stub/build/classes.dex \
  --shell-arm64 shell-native/build/arm64-v8a/libcyberarmor.so \
  --ks keys/cyberarmor.jks --ks-pass changeit --ks-alias cyberarmor
```

---

## Protection profiles

| Guard | `none` | `default` | `strict` |
|-------|:---:|:---:|:---:|
| DEX encryption + in-memory load | ✓ | ✓ | ✓ |
| Re-signing (v1+v2+v3) | ✓ | ✓ | ✓ |
| Signature verification (anti-repackage) | | ✓ | ✓ |
| File-integrity verification | | ✓ | ✓ |
| Anti-debug (TracerPid) | | ✓ | ✓ |
| Anti-Frida / Xposed | | ✓ | ✓ |
| Screen-capture prevention (FLAG_SECURE) | | ✓ | ✓ |
| Anti-hijacking (obscured-touch) | | ✓ | ✓ |
| Anti-ptrace | | | ✓ |
| Root / emulator detection | | | ✓ |
| Double-open / accessibility detection | | | ✓ |
| Log suppression | | | ✓ |

Any `strict`-only guard can be added to `default` with its individual flag.
Asset protection is independent — add `--protect-asset` to any profile.

---

## REST service

The Spring Boot 4 service exposes the same pipeline over HTTP. Configure server-side artifact
paths in `packer-service/src/main/resources/application.yml` (`cyberarmor.stub-dex`,
`cyberarmor.native-shells`, `cyberarmor.signing`), then:

```bash
./gradlew :packer-service:bootRun
```

| Method | Endpoint | Purpose |
|--------|----------|---------|
| `POST` | `/api/harden` (multipart `apk`) | submit an APK → returns a job id (202) |
| `GET`  | `/api/harden/{id}` | job status + step report |
| `GET`  | `/api/harden/{id}/download` | download the hardened APK |

```bash
curl -F apk=@app-release.apk http://localhost:8080/api/harden       # -> {"id": "...", ...}
curl http://localhost:8080/api/harden/<id>                          # status
curl -OJ http://localhost:8080/api/harden/<id>/download             # hardened apk
```

---

## How it works

**Build time** (`packer-core`): read the original `classes*.dex` and binary `AndroidManifest.xml`
straight from the APK zip → AES-256-GCM encrypt the DEX into `assets/cyberarmor.payload` (data
key wrapped by a KEK the native shell holds) → surgically patch the manifest's
`application android:name` to `com.cyberarmor.stub.StubApp` (resource-id-sorted binary-AXML edit;
resources are never touched) → repackage the zip with the stub dex, native shells, payload and
guard metadata → `zipalign` → `apksigner`.

**Runtime** (`shell-stub` + `shell-native`): `StubApp.attachBaseContext` loads
`libcyberarmor.so`, runs the enabled guards, verifies the signing cert and payload hash,
decrypts the DEX with the KEK from native, and injects it into the app's classloader
(`InMemoryDexClassLoader` merged into the base `PathClassLoader`) so the original code — including
manifest-declared components — resolves normally. Protected assets are decrypted and served
transparently through a native hook of `AssetManager.nativeOpenAsset`.

---

## Verifying on a device

```bash
adb install -r -d app-hardened.apk
adb shell monkey -p <your.package> -c android.intent.category.LAUNCHER 1
adb logcat | grep -i CyberArmor        # guard/init messages (unless --log-suppress)
```

With `--protection default`/`strict`, `FLAG_SECURE` is on, so **screenshots of the app appear
black** — that is screen-capture prevention working, not a bug. Build with `--protection none`
if you need to screenshot the UI.

---

## Limitations & caveats

- **Transparent asset protection is ABI-coupled** to `libandroidfw` symbols
  (`Asset::createFromFd`, `AssetManager2::Open`) and validated on Android 14. It resolves
  symbols by name and no-ops safely if they're absent, but re-validate per major Android version.
- **`--anti-ptrace` disables native crash tombstones** (via `PR_SET_DUMPABLE(0)`). Leave it off
  if the app ships an NDK crash reporter.
- **The scaffold KEK is a placeholder** shared with the native shell. For production, bake a
  unique per-build KEK into a freshly compiled shell (see `shell-native/README.md`).
- The advanced VMP / Dex2C / string-encryption tier is not implemented — see `FEATURES.md`.

---

## Legal

Only harden APKs your organization owns or is explicitly authorized to repackage and re-sign.
Re-signing changes the app's identity and invalidates the original signature.
