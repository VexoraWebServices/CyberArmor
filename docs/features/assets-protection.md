# Assets Files Protection (D1)

**Status:** ✅  ·  **Module(s):** `packer-core` + `shell-stub` + `shell-native`  ·  **Profile:** independent — `--protect-asset <glob>` (repeatable), any profile

## What it does

Encrypts selected asset files inside the APK so a static analyst who unzips it sees only
ciphertext. At runtime the assets are decrypted **transparently**: the app opens them by their
original name — via its own `AssetManager.open(...)` or the `CyberArmorAssets` helper — and gets
plaintext back, with no code changes required. Device-verified: an app opens an encrypted
`live.json` unmodified.

## How it works

**Build time** — `HardeningPipeline.harden`:

- `--protect-asset` globs are matched against APK-relative asset paths (`readAssets`; wildcards `*`
  and `?`, non-slash).
- Each match is AES-256-GCM encrypted (`AesGcm.encrypt`) under the **asset key** =
  `SHA-256(DEK || "cyberarmor-assets")` (`deriveAssetKey`), stored at
  `assets/cyberarmor/enc/<original-relative-path>`, and the **original plaintext entry is removed**.
- The protected names are listed in `cyberarmor.properties` as `guard.protectedAssets`.

**Runtime** — two cooperating paths:

1. **Transparent hook** — `StubApp.installProtectedAssets` decrypts each protected asset (the
   asset key is re-derived in `decryptPayload`) and hands the plaintext to native
   `nativeRegisterProtectedAsset`. Then `nativeInstallAssetHook`
   (`shell-native/src/cyberarmor_shell.cpp`) resolves `Asset::createFromFd` and
   `AssetManager::Open` from `libandroidfw.so` (by mangled symbol name via `dl_iterate_phdr` —
   see [PLT hooking](../plt-hooking.md)) and JNI-`RegisterNatives` replaces
   `AssetManager.nativeOpenAsset` with `myOpenAsset`. For a protected name, `myOpenAsset` writes
   the plaintext into a `memfd`, wraps it with `Asset::createFromFd`, and returns it; any other
   name delegates to the real `AssetManager2::Open`. So `ctx.getAssets().open("<name>")` returns
   plaintext.
2. **Explicit API** — `CyberArmorAssets.readBytes(ctx, "config/keys.json")` /
   `.open(...)` reads `assets/cyberarmor/enc/<name>` and AES-GCM decrypts it with `StubApp.sAssetKey`.

## How to enable

```bash
--protect-asset "assets/config/keys.json"    # exact
--protect-asset "assets/*.json"              # glob; repeatable across any profile
```

## Verification

```bash
unzip -l app-hardened.apk | grep cyberarmor/enc     # encrypted copies present
unzip -l app-hardened.apk | grep -v cyberarmor/enc  # original plaintext asset is gone
adb logcat | grep -i CyberArmor                     # "asset hook installed (transparent decryption)"
# App opens the asset by its original name and receives plaintext
```

## Caveats / limitations

- **ABI-coupled to Android 14.** The transparent hook depends on `libandroidfw` internals —
  mangled symbols `Asset::createFromFd` and `AssetManager2::Open`, the `Guarded<AssetManager2>`
  offset-0 layout, and the `unique_ptr<Asset>` sret ABI. It resolves symbols by name and **no-ops
  safely if they are absent** (`nativeInstallAssetHook` returns false), but **re-validate per major
  Android version**.
- If the hook fails to install, the transparent path is unavailable — use the explicit
  `CyberArmorAssets` API, which does not depend on `libandroidfw` internals.
- Confidentiality rests on the DEK-derived asset key, which is only as strong as the KEK — now a
  unique per-build key baked into the native shell (see [DEX encryption](dex-encryption.md)).

## Related

- [PLT/GOT hooking](../plt-hooking.md)
- [DEX encryption (A1)](dex-encryption.md)
- [Architecture — KEK/DEK design](../architecture.md)
