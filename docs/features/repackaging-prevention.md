# Repackaging Prevention (C1)

**Status:** ✅  ·  **Module(s):** `shell-stub` + `packer-core` signer  ·  **Profile:** in `default` and `strict` (via signature verification)

## What it does

Stops an attacker from decompiling, modifying, and re-signing the app with their own key. The
hardened APK is always re-signed with your key at pack time, and at runtime the stub checks that
the signing certificate actually present matches the one baked in at pack time. If someone strips
your signature and re-signs with theirs, the check fails and the process is killed before any
original code runs.

## How it works

Repackaging prevention is the combination of two mechanisms:

- **Re-signing** (`ApkSignerTool`, driven by `HardeningPipeline`): the repacked APK's original
  signature is invalidated, so the pipeline re-signs with your keystore (v1+v2+v3). The SHA-256 of
  your signing cert is computed at pack time (`CertFingerprint.sha256Hex(SigningConfig)`) and
  written to `cyberarmor.properties` as `guard.certSha256`.
- **Runtime enforcement** (`StubApp.verifySignature`): reads the live signing cert via
  `PackageManager` (`GET_SIGNING_CERTIFICATES` on API 28+, else `GET_SIGNATURES`), hashes each
  signer, and compares to `guard.certSha256`. No match → `tamper("signature-mismatch")` →
  `killProcess`. See [signature verification](signature-verification.md) for the detail.

Together with [file integrity (C3)](file-integrity.md) — which hashes the encrypted DEX payload —
both the signing identity and the protected code are pinned.

## How to enable

Included in `--protection default` and `--protection strict` (both enable
`signatureVerification`). Requires a signing config (`--ks/--ks-pass/--ks-alias`) at pack time; if
the APK is left unsigned, no `certSha256` is baked and the runtime check is skipped.

## Verification

```bash
apksigner verify --print-certs app-hardened.apk        # shows your re-signing cert
# Repackage attempt: unzip, re-sign with a different key, install, launch:
adb logcat | grep -i CyberArmor                        # "guard triggered: signature-mismatch"; process dies
```

## Caveats / limitations

- Enforcement depends on `signatureVerification` being on and a cert hash being baked — under
  `--protection none` there is no runtime check.
- Only the signing **certificate** is pinned. Content-level tampering of the encrypted payload is
  covered separately by [file integrity (C3)](file-integrity.md).
- If `PackageManager` throws while reading signatures, the stub fails closed
  (`tamper("signature-error")`).

## Related

- [Signature verification (C2)](signature-verification.md)
- [File integrity (C3)](file-integrity.md)
- [Unique fingerprint (C4)](unique-fingerprint.md)
