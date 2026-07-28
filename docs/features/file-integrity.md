# File Integrity Verification (C3)

**Status:** ✅  ·  **Module(s):** `shell-stub` + `packer-core`  ·  **Profile:** in `default` and `strict`

## What it does

Guarantees the encrypted DEX payload has not been swapped or modified between packing and launch.
The SHA-256 of the payload is computed at pack time and re-checked on-device before the DEX is
decrypted — if the ciphertext was altered, the process is killed before any code runs. Combined
with [signature verification](signature-verification.md), this pins both the app's identity and
the protected code.

## How it works

**Build time** — `HardeningPipeline.harden` computes `payloadSha = CertFingerprint.sha256Hex(payload)`
over the final `assets/cyberarmor.payload` bytes and writes it to `cyberarmor.properties` as
`guard.payloadSha256`.

**Runtime** — `StubApp.attachBaseContext` reads the payload asset, and when
`guard.fileIntegrityVerification=true` calls `verifyIntegrity(payload, expectedHex)`. That method
hashes the payload with `sha256Hex` and compares (case-insensitive) to the baked value; a mismatch
calls `tamper("payload-integrity")` → `killProcess`. The check runs **before** `decryptPayload`,
so a tampered payload never reaches the decrypt path.

AES-GCM would already fail to authenticate a corrupted payload, but this check fails fast and with
an explicit tamper signal rather than surfacing as a decrypt exception.

## How to enable

Enabled by `--protection default` and `--protection strict`
(`ProtectionOptions.fileIntegrityVerification = true`). Disabled under `--protection none`.

## Verification

```bash
adb logcat | grep -i CyberArmor        # clean boot: no "payload-integrity" warning
# Tamper test: unzip the hardened APK, flip a byte in assets/cyberarmor.payload,
# re-zip/re-sign, launch → "guard triggered: payload-integrity"; process dies.
```

## Caveats / limitations

- Covers the DEX payload asset. Protected assets (D1) rely on AES-GCM's own authentication tag
  rather than a separately-baked hash.
- If `guard.payloadSha256` is empty, the check is skipped.
- Verifies integrity, not confidentiality — that is handled by [DEX encryption (A1)](dex-encryption.md).

## Related

- [DEX encryption (A1)](dex-encryption.md)
- [Repackaging prevention (C1)](repackaging-prevention.md)
- [Signature verification (C2)](signature-verification.md)
