# SO Protection & Anti-theft (B1 / B2)

**Status:** ✅ (device-verified) · **Module(s):** packer-core, shell-native, shell-stub · **Profile:** opt-in flag `--protect-so`

## What it does
Encrypts the app's own native libraries (`lib/<abi>/*.so`, excluding the injected
`libcyberarmor.so`) so the shipped APK contains only ciphertext where the `.so` files were. At
runtime the shell decrypts each library into an anonymous in-memory file and loads it from there,
so plaintext native code never touches disk and cannot be lifted for static analysis (IDA/Ghidra)
or reuse. The decryption key is bound to the signing certificate (B2 anti-theft), so a lifted or
re-signed `.so` will not decrypt in a different app.

## How it works
**Build time** — `HardeningPipeline.harden` (`readNativeLibs`) reads each app `.so` from the input
APK and AES-256-GCM-encrypts it with `deriveSoKey(dek, certSha)` =
`SHA-256(DEK ‖ "cyberarmor-so" ‖ certSha256)`. The ciphertext replaces the original at the same
`lib/<abi>/<name>` path (STORED), so the platform loader still finds a file. The protected
basenames are recorded in `guard.protectedSo`.

**Runtime** — `StubApp.installProtectedSo` (before any app code runs) derives the same SO key from
the unwrapped DEX key and the *runtime* signing-cert hash (`getRuntimeCertSha256`), reads each
ciphertext lib from the APK's own `lib/<primary-abi>/` entry, decrypts it, and hands the plaintext
to native via `nativeRegisterProtectedSo`. `nativeInstallSoHook` then PLT-hooks
`android_dlopen_ext` **inside `libnativeloader`** (the module `System.loadLibrary` routes through).
When the app loads a protected lib, `myDlopenExt` writes the decrypted bytes to a `memfd` and calls
the real `android_dlopen_ext` with `ANDROID_DLEXT_USE_LIBRARY_FD` (preserving the caller's
namespace). See [PLT hooking](../plt-hooking.md).

## How to enable
Add `--protect-so` to the CLI (works with any protection profile). All app `.so` files are
protected; the CyberArmor shell itself is excluded.

## Verification
Build: `unzip -p app-hardened.apk lib/arm64-v8a/<lib>.so | head -c4 | xxd` shows ciphertext (not
`.ELF`); `libcyberarmor.so` stays a real ELF; `assets/cyberarmor.properties` lists
`guard.protectedSo`. Runtime: `adb logcat | grep CyberArmor` shows
`SO hook installed …` and, when the lib loads, `SO decrypt-load: <lib>.so`, with no
`UnsatisfiedLinkError`. (Native libs often load lazily — trigger the code path that uses them.)

## Caveats / limitations
- **ABI-coupled** to `libandroidfw`/linker symbols (`android_dlopen_ext`) and validated on
  Android 14; the hook no-ops safely if the symbol isn't resolvable. Re-validate per major version.
- The on-disk `.so` must still *exist* (as ciphertext) so `ClassLoader.findLibrary` succeeds — its
  contents are never parsed as ELF (loading is redirected to the memfd).
- Relies on the [custom-Application swap](repackaging-prevention.md) and DEX injection being in
  place first. The SO key derives from the DEK, which is unwrapped in native from a per-build KEK
  (see [DEX encryption](dex-encryption.md)).

## Related
[DEX encryption](dex-encryption.md) · [Assets protection](assets-protection.md) ·
[PLT hooking](../plt-hooking.md) · [Signature verification](signature-verification.md)
