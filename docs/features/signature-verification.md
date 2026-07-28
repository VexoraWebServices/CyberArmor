# Signature Verification (C2)

**Status:** ✅  ·  **Module(s):** `shell-stub` + `packer-core` (`CertFingerprint`)  ·  **Profile:** in `default` and `strict`

## What it does

At every launch the app verifies that the certificate it is currently signed with is the exact
certificate CyberArmor re-signed it with. This is the runtime half of
[repackaging prevention](repackaging-prevention.md): an attacker who re-signs the app with a
different key is detected and the process is killed before original code executes.

## How it works

**Build time** — `CertFingerprint.sha256Hex(SigningConfig)`
(`packer-core/.../sign/CertFingerprint.kt`) loads the signing cert from the keystore (JKS or
PKCS12 auto-detected by extension) and computes the SHA-256 of its DER-encoded X.509 bytes. The
pipeline writes it to `cyberarmor.properties` as `guard.certSha256`, and sets
`guard.signatureVerification=true` only when both the flag is on **and** a cert hash exists.

**Runtime** — `StubApp.verifySignature` (`shell-stub/.../StubApp.java`), called from `runGuards`:

- Reads the live signers via `PackageManager` — `getApkContentsSigners()` from
  `GET_SIGNING_CERTIFICATES` on API ≥ 28, else the deprecated `GET_SIGNATURES` path.
- Hashes each `Signature` with `sha256Hex` and compares (case-insensitive) to the expected value.
- Any signer matches → return (pass). No match → `tamper("signature-mismatch")`. An exception
  while reading → `tamper("signature-error")`. `tamper` logs and calls `killProcess` + `exit`.

The same SHA-256 value is what Android exposes at runtime, so the pack-time and run-time hashes are
directly comparable.

## How to enable

Enabled by `--protection default` and `--protection strict`. Requires a signing config at pack
time (`--ks/--ks-pass/--ks-alias`); with no signing config the check is skipped (no baked hash).

## Verification

```bash
apksigner verify --print-certs app-hardened.apk    # note the SHA-256 of the cert
adb install -r app-hardened.apk && adb shell monkey -p <pkg> 1
adb logcat | grep -i CyberArmor                    # normal boot = no signature warning
# Re-sign with a different key and reinstall → "guard triggered: signature-mismatch"
```

## Caveats / limitations

- If the expected hash is empty (unsigned pipeline), verification is a no-op.
- Pins the signing certificate only — not the payload bytes (that is C3 file integrity).
- Fail-closed on `PackageManager` errors, which could in theory misfire on an exotic ROM; the
  guard has been validated stable on the reference device.

## Related

- [Repackaging prevention (C1)](repackaging-prevention.md)
- [File integrity (C3)](file-integrity.md)
