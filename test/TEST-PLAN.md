# CyberArmor Test Plan

Each feature is covered by either a **unit test** (JVM, runs in CI via `./gradlew test`) or a
**device integration test** (requires an adb-connected Android device, run from `test/device/`).
Build-time logic is unit-tested; runtime protections are validated on-device.

## Unit tests (`packer-core/src/test/kotlin/...` — `./gradlew test`)

| Feature | Test | Asserts |
|---------|------|---------|
| A1 DEX encryption | `DexPayloadTest` | pack→unpack restores DEX; wrong KEK fails; container framing |
| A1/D1 crypto | `AesGcmTest` | AES-256-GCM round-trip; wrong key & corrupted ciphertext rejected; IV uniqueness |
| C2 signature verification | `CertFingerprintTest` | SHA-256 hex matches known vector & digest |
| C1/A1/D1 repackaging | `ApkRepackagerTest` | DEX/manifest swapped, signatures & build-metadata stripped, native libs STORED, `resources.arsc` byte-preserved, skipped assets removed |
| C1 manifest patch (AXML) | `BinaryXmlTest` | replace reports original; **insert keeps attributes resId-sorted** (the on-device regression) |

## Device integration tests (`test/device/`)

| Feature(s) | Script | Method |
|------------|--------|--------|
| A1 packing, StubApp bootstrap, DEX injection, re-signing | `harden-and-launch.sh <profile>` | harden → install → launch → assert process RUNNING at MainActivity, no crash/ANR |
| Output structure | `verify-structure.sh` | assert single stub `classes.dex`, `assets/cyberarmor.payload`, per-ABI `libcyberarmor.so`, `application=StubApp`, `apksigner verify` v1+v2+v3 |
| C1/C2/C3/E1/B4/E7/E6 (default profile) | `harden-and-launch.sh default` | guards active, app stable, no false kill |
| E2 root / E3 emulator / E4 double-open / E5 accessibility / E8 log-suppress | `test-guards.sh` | each opt-in guard added individually → app must still run on a real non-rooted device |
| B3 anti-ptrace (ART-safe) | `harden-and-launch.sh anti-ptrace` | app runs 25s+ with `--anti-ptrace`, no ANR |
| E8 log-suppression | `test-guards.sh` (log-suppress case) | app log-line count drops sharply vs baseline |
| D1 transparent assets | `test-assets.sh` | protect an asset the app reads via `AssetManager.open`; app runs (transparent decrypt), no `FileNotFoundException` |

## Manual / visual checks

- **E7 FLAG_SECURE:** `adb exec-out screencap` of a `default`/`strict` build is black (app window),
  while a `--protection none` build screenshots normally. See `docs/features/screen-capture-prevention.md`.
- **Parity with original:** screenshot the hardened app and the original at the same screen;
  they must render identically.

## Known negative results (documented, not bugs)

- `--anti-ptrace` disables native crash tombstones (`PR_SET_DUMPABLE(0)`).
- Transparent asset protection is ABI-coupled to Android 14 `libandroidfw`; re-validate per version.
