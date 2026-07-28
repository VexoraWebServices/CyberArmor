# DEX File Encryption (A1)

**Status:** ✅  ·  **Module(s):** `packer-core` + `shell-stub` + `shell-native`  ·  **Profile:** always on (every profile, including `none`)

## What it does

The app's original `classes*.dex` are removed from the APK, AES-256-GCM encrypted into a single
opaque payload asset, and hidden behind the native stub loader. A static analyst who unzips the
hardened APK sees only `assets/cyberarmor.payload` (ciphertext) and the CyberArmor stub dex — the
real bytecode is never on disk in plaintext. At launch the stub decrypts the DEX **in memory** and
injects it into the app classloader, so the original code runs identically.

## How it works

**Build time** — `HardeningPipeline.harden`:

- `readApk` pulls all `classes*.dex` in natural order (`classes.dex`, `classes2.dex`, …).
- A fresh random DEK is generated (`AesGcm.newKey`, 32 bytes).
- `DexPayload.pack(dexBlobs, dek, kek)` builds the envelope: the DEX are concatenated into a
  `CADX` container, the container is encrypted under the DEK, and the DEK is wrapped under the KEK.
  Final layout (magic `CAP1`): `wrappedDek || body`. See [architecture](../architecture.md) for the
  full byte layout.
- The repackager stores it as `assets/cyberarmor.payload` and drops the original dex entries.

**Runtime** — `StubApp.decryptPayload` / `injectDex`:

- `nativeKek()` returns the KEK from `libcyberarmor.so`; `aesGcmDecrypt` unwraps the DEK, then
  decrypts the `CADX` body into the list of DEX blobs.
- `injectDex` wraps them in an `InMemoryDexClassLoader` and splices its `dexElements` into the
  app's existing `PathClassLoader.pathList.dexElements` via reflection, so both the app code and
  manifest-declared components resolve from the decrypted DEX.

AES-GCM everywhere uses `IV(12) || ciphertext+tag` (`AesGcm` / stub `aesGcmDecrypt`).

## How to enable

Always on — DEX encryption is the core of the packer and cannot be disabled. `--protection none`
still encrypts and in-memory-loads the DEX; it only turns off the RASP guards.

## Verification

```bash
unzip -l app-hardened.apk | grep -E 'classes.*dex|cyberarmor.payload'
# expect: only the stub classes.dex; assets/cyberarmor.payload present; original app dex gone
adb logcat | grep -i CyberArmor      # bootstrap runs; app launches to its real MainActivity
```

Device-validated: the hardened app boots through the stub and runs its own code (ExoPlayer sample)
on Redmi, Android 14, arm64.

## Caveats / limitations

- **The scaffold KEK is a placeholder.** `DexPayload.DEFAULT_KEK` = `byte[i] = 0x41 + (i%26)` and
  is hardcoded to match the native `nativeKek()`. It is **not a secret as shipped** — anyone with
  the source can unwrap the DEK. Production must bake a unique per-build KEK into a freshly
  compiled shell (see `shell-native/README.md`).
- The DEX is decrypted into memory; a runtime attacker who can dump process memory after boot can
  still recover it (runtime dump-guard A12 and VMP tiers are roadmap — see [roadmap](../roadmap.md)).
- Decryption currently happens in Java (the stub), not native. Moving AES into the shell is on the
  roadmap.

## Related

- [Architecture — KEK/DEK design](../architecture.md)
- [File integrity (C3)](file-integrity.md)
- [Assets protection (D1)](assets-protection.md)
