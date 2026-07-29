# CyberArmor Developer Documentation

CyberArmor is an in-house Android APK hardening / reinforcement toolkit — the same class of
tool as [360 Jiagu](https://jiagu.360.com/). It takes a built APK, extracts and AES-256-GCM
encrypts its DEX behind a native stub loader, repoints the manifest at that loader, applies
runtime self-protection (RASP), and re-signs the result.

The build-time packer is JVM (Kotlin: `packer-core`, `packer-cli`, `packer-service`). The
on-device shell is native (`shell-native` → `libcyberarmor.so`) plus a Java bootstrap
(`shell-stub` → `StubApp`). See [architecture](architecture.md) for the full split.

Runtime-validated on a real device (Redmi `rubypro`, Android 14, arm64): a hardened app boots
through the stub, decrypts its DEX in memory, and runs identically to the original.

## Protection profiles at a glance

- **`default`** (recommended): signature verification, file integrity, debug detection,
  anti-Frida/Xposed, FLAG_SECURE, anti-hijacking.
- **`strict`**: `default` plus anti-ptrace, root detection, emulator detection, double-open
  detection, accessibility detection, log suppression.
- **`none`**: DEX encryption + in-memory load + re-signing only, no runtime guards.

Any `strict`-only guard can be added to `default` with its individual `--flag`. Asset
protection (`--protect-asset`) is independent of the profile.

## Documentation index

### Foundations

| Doc | Description |
|-----|-------------|
| [Architecture](architecture.md) | Module layout, build-time vs runtime split, pipeline diagram, KEK/DEK design |
| [PLT/GOT hooking](plt-hooking.md) | The native ELF PLT hooker: symbol resolution via `dl_iterate_phdr`, used for log-suppression and asset interception |
| [Roadmap](roadmap.md) | Not-yet-implemented tier: string encryption, SO protection, VMP/Dex2C/QDEX, local files, memory-tamper prevention |

### Code protection (DEX)

| Doc | Description |
|-----|-------------|
| [DEX encryption (A1)](features/dex-encryption.md) | AES-256-GCM encrypt the original DEX; decrypt in memory and inject at boot |

### Native / SO protection

| Doc | Description |
|-----|-------------|
| [SO protection & anti-theft (B1/B2)](features/so-protection.md) | Encrypt the app's own `.so`; transparent in-memory load via `android_dlopen_ext` hook, cert-bound key (opt-in `--protect-so`) |
| [Anti-ptrace (B3)](features/anti-ptrace.md) | ART-safe: `PR_SET_DUMPABLE(0)` + off-main-thread TracerPid poller (opt-in) |
| [Anti reverse-engineering tools (B4)](features/anti-reverse-tools.md) | Detect Frida / Xposed / GDB by mapped libraries and files |

### Integrity & anti-tamper

| Doc | Description |
|-----|-------------|
| [Repackaging prevention (C1)](features/repackaging-prevention.md) | Re-sign + runtime cert enforcement so a repackaged APK refuses to run |
| [Signature verification (C2)](features/signature-verification.md) | Runtime signing-cert SHA-256 vs baked-in value |
| [File integrity (C3)](features/file-integrity.md) | SHA-256 of the encrypted DEX payload checked at boot |
| [Unique fingerprint (C4)](features/unique-fingerprint.md) | Per-build UUID embedded and exposed via `StubApp.fingerprint()` |

### Assets, resources & files

| Doc | Description |
|-----|-------------|
| [Assets protection (D1)](features/assets-protection.md) | Transparent asset decryption via a native `nativeOpenAsset` hook + `CyberArmorAssets` API |
| [Local files protection (D2)](features/local-files-protection.md) | `CyberArmorStorage`: AES-256-GCM encrypted files + preferences, key bound to the per-build DEX key |

### Runtime environment (RASP)

| Doc | Description |
|-----|-------------|
| [Debugging detection (E1)](features/debugging-detection.md) | ptrace / TracerPid check at boot |
| [Root detection (E2)](features/root-detection.md) | su / Magisk paths, mounts, build props (opt-in) |
| [Emulator detection (E3)](features/emulator-detection.md) | QEMU/goldfish/ranchu fingerprints (opt-in) |
| [Double-open detection (E4)](features/double-open-detection.md) | App-clone / dual-instance container check (opt-in) |
| [Accessibility prevention (E5)](features/accessibility-prevention.md) | Detect enabled accessibility-service automation (opt-in) |
| [Anti-hijacking (E6)](features/anti-hijacking.md) | `filterTouchesWhenObscured` against tapjacking/overlay |
| [Screen-capture prevention (E7)](features/screen-capture-prevention.md) | `FLAG_SECURE` on all windows |
| [Log-leak prevention (E8)](features/log-leak-prevention.md) | PLT hook of `__android_log_*` (device-verified 959→93 lines, opt-in) |
