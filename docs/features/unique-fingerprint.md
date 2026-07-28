# Unique File Fingerprint (C4)

**Status:** ✅  ·  **Module(s):** `packer-core` + `shell-stub`  ·  **Profile:** always on (embedded on every build)

## What it does

Every hardened build is stamped with a unique random identifier. This lets you tell one packing
run's output from another — useful for tracing a leaked or repackaged binary back to a specific
build, correlating crash/telemetry reports, or watermarking distributions. The app can read its
own fingerprint at runtime.

## How it works

**Build time** — `HardeningPipeline.harden` generates `fingerprint = UUID.randomUUID().toString()`
per run and writes it to `cyberarmor.properties` as `cyberarmor.fingerprint`. Because it is a
fresh UUID, two builds of the same input APK produce different fingerprints. (The step report logs
the first 8 characters.)

**Runtime** — `StubApp.attachBaseContext` reads it into the static `sFingerprint`, exposed via:

```java
public static String fingerprint() { return sFingerprint; }
```

App code can call `com.cyberarmor.stub.StubApp.fingerprint()` to retrieve the value (empty string
if not initialized).

## How to enable

Always on — a UUID is embedded on every build regardless of profile. No flag required.

## Verification

```bash
unzip -p app-hardened.apk assets/cyberarmor.properties | grep cyberarmor.fingerprint
# two separate packing runs of the same input yield different values
```

At runtime, log or display `StubApp.fingerprint()` from app code and confirm it matches the
embedded value.

## Caveats / limitations

- The fingerprint lives in `cyberarmor.properties` in plaintext; it is an **identifier**, not a
  secret, and can be read or altered by anyone who unpacks the APK. It is not itself integrity-
  protected beyond the APK signature.
- It is random per build (UUID), not derived from the app contents, so it is a build tag rather
  than a content hash. For content integrity see [file integrity (C3)](file-integrity.md).

## Related

- [File integrity (C3)](file-integrity.md)
- [Architecture](../architecture.md)
