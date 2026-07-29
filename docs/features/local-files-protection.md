# Local Files Protection (D2)

**Status:** ✅ (device-verified) · **Module(s):** shell-stub · **Profile:** opt-in API (`CyberArmorStorage`)

## What it does
Provides encrypted data-at-rest for the app's own private storage, so tokens, credentials, and
cached data are unreadable if the device is rooted or the app's data is extracted via backup.
Values are stored AES-256-GCM encrypted under `filesDir/cyberarmor-secure/`. The encryption key is
derived from the app's per-build DEX key and lives only in the running hardened process — it is
never written to disk — so lifting the files into another app is useless.

This is deliberately an **API**, not transparent whole-directory encryption: transparently
intercepting file I/O corrupts SQLite databases and mmap'd files. Encrypt the specific sensitive
values through this API instead.

## How it works
`shell-stub/.../CyberArmorStorage.java` exposes:
- `writeFile(ctx, name, bytes)` / `readFile(ctx, name)` / `deleteFile(ctx, name)` — encrypted files
  (written atomically via a temp file + rename).
- `prefs(ctx, name)` → `Prefs` — a small encrypted key-value store (`putString/putInt/putBoolean`,
  `getString/…`, `apply()`), persisted as one encrypted blob.

The key is `SHA-256(DEK ‖ "cyberarmor-storage")` via `StubApp.storageKey()`, where the DEK is the
per-build DEX key unwrapped in native (see [DEX encryption](dex-encryption.md)). All crypto is
AES-256-GCM (`IV(12) ‖ ct ‖ tag`).

## How to enable
Call the API from your app. The class is provided at runtime by the shell (it ships in the stub
DEX and resolves through the app classloader); compile against it as a provided/`compileOnly`
dependency — build the jar with `shell-stub/build-jar.sh` (produces `cyberarmor-runtime.jar`) or
download it from the [GitHub release](https://github.com/VexoraWebServices/CyberArmor/releases):

```gradle
dependencies { compileOnly files("libs/cyberarmor-runtime.jar") }  // NOT implementation — provided at runtime
```

Example:

```java
CyberArmorStorage.writeFile(ctx, "token.bin", tokenBytes);
byte[] token = CyberArmorStorage.readFile(ctx, "token.bin");

CyberArmorStorage.Prefs p = CyberArmorStorage.prefs(ctx, "auth");
p.putString("session", session).apply();
String s = p.getString("session", null);
```

## Verification
Device-verified: a write/read round-trip and a prefs put/get both succeed, and the on-disk file
under `files/cyberarmor-secure/` is ciphertext (not the plaintext value):
```
adb shell run-as <pkg> cat files/cyberarmor-secure/<name>   # random bytes, not your data
```

## Caveats / limitations
- Opt-in — it protects the values you route through it, not arbitrary files the app already writes.
- The key is available in-process after boot, so a runtime attacker who dumps memory can recover it
  (same bound as the DEX itself). It defends against at-rest extraction, not a live instrumented process.
- Not a transparent SQLite/Room encryption layer (use SQLCipher for full DB encryption).

## Related
[DEX encryption](dex-encryption.md) · [Assets protection](assets-protection.md) ·
[SO protection](so-protection.md)
