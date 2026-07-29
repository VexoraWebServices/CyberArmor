# Architecture

CyberArmor is polyglot by necessity: the packer runs on a server (JVM/Kotlin), while the
on-device protection shell **must** be native — it runs before the JVM app code, does
anti-debug, decrypts the DEX in memory, and hooks the runtime.

## Module layout

| Module | Language | Runs | Role |
|--------|----------|------|------|
| `packer-core` | Kotlin | server | The hardening pipeline library — DEX crypto, binary-AXML manifest patch, zip repackage, sign |
| `packer-service` | Kotlin + Spring Boot 4 | server | REST API: upload → harden → download |
| `packer-cli` | Kotlin + Clikt | server | Command-line packer |
| `shell-native` | C++ / NDK | phone | `libcyberarmor.so` — anti-debug, anti-ptrace, RASP detectors, PLT hooker, transparent asset decryption |
| `shell-stub` | Java → DEX | phone | `StubApp` bootstrap loader + `CyberArmorAssets` API |

## Build-time vs runtime split

**Build time** is orchestrated by `HardeningPipeline.harden`
(`packer-core/src/main/kotlin/com/cyberarmor/core/HardeningPipeline.kt`):

```
INPUT apk ─► extract DEX + manifest ─► AES-256-GCM encrypt DEX ─► patch manifest (→ StubApp)
          ─► inject stub dex + native shells + payload + guard props
          ─► zipalign ─► apksigner ─► OUTPUT apk
```

Concretely, the pipeline:

1. `readApk` — pulls `classes*.dex` (in natural dex order) and binary `AndroidManifest.xml`
   straight from the input zip.
2. `DexPayload.pack` — AES-256-GCM encrypts the DEX container into `assets/cyberarmor.payload`.
3. `BinaryXml.setApplicationName` — surgically repoints `<application android:name>` to
   `com.cyberarmor.stub.StubApp` (resource-id-sorted binary-AXML edit; **resources are never
   re-encoded**, so apktool is not required).
4. Builds `assets/cyberarmor.properties` — the guard flags, fingerprint, payload SHA-256 and
   cert SHA-256 the runtime reads.
5. `ApkRepackager.repackage` — strips original dex, injects the stub dex, native shells
   (`lib/<abi>/libcyberarmor.so`), payload, properties and any encrypted assets.
6. `ApkSignerTool.align` then `.sign` — `zipalign -p` + `apksigner` (v1+v2+v3).

**Runtime** is `StubApp.attachBaseContext`
(`shell-stub/src/com/cyberarmor/stub/StubApp.java`):

1. `System.loadLibrary("cyberarmor")`; read `cyberarmor.properties`.
2. `runGuards` — run each enabled guard; any hard failure calls `tamper()` which kills the
   process **before decrypted code exists** (fail-closed).
3. Read the payload, optionally verify its SHA-256 (C3).
4. `decryptPayload` — fetch the KEK from native (`nativeKek`), unwrap the DEK, decrypt the DEX.
5. `injectDex` — wrap the decrypted DEX in an `InMemoryDexClassLoader` and splice its
   `dexElements` into the app's existing `PathClassLoader.pathList` so original code (including
   manifest-declared components) resolves normally.
6. `installProtectedAssets` — decrypt protected assets, register them with the native
   `AssetManager` hook.
7. `instantiateRealApp` — re-create the app's original `Application` via `ActivityThread`
   reflection so its lifecycle runs unchanged.
8. `onCreate` — apply `FLAG_SECURE` / obscured-touch filtering per guard flags.

## KEK / DEK design

CyberArmor uses envelope encryption so the raw data key never sits in the DEX:

- **DEK** (data-encrypting key): a fresh random 32-byte AES key per build (`AesGcm.newKey`).
  It encrypts the DEX container body, and (via a derived key) the protected assets.
- **KEK** (key-encrypting key): a 32-byte key held by the **native shell**. It wraps the DEK.
  The payload stores only `AES-GCM(KEK, DEK)`.

Payload layout (`DexPayload`, magic `CAP1`):

```
CAP1 | len+wrappedDek (AES-GCM under KEK) | len+body (AES-GCM under DEK)
  body plaintext = CADX | dexCount | (len+dexBytes)*
```

At runtime the stub calls `nativeKek()` to obtain the KEK, unwraps the DEK, then decrypts the
body. The **asset key** is derived as `SHA-256(DEK || "cyberarmor-assets")` on both sides
(`HardeningPipeline.deriveAssetKey` / `StubApp.decryptPayload`).

> **The KEK is unique per build and native-only.** `HardeningPipeline` generates a random KEK per
> run; `ShellPatcher` bakes it into a marker in `libcyberarmor.so`. The shell unwraps the DEX key
> with it (`nativeUnwrapDek`) so the master key never enters the DEX/Java. See
> [DEX encryption](features/dex-encryption.md).

## Related

- [DEX encryption (A1)](features/dex-encryption.md)
- [PLT/GOT hooking](plt-hooking.md)
- [Roadmap](roadmap.md)
