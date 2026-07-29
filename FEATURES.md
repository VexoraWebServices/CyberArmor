# CyberArmor — Feature Roadmap & Tracker

Full 360-Jiagu feature parity target. Status legend:
✅ done · 🟡 partial · 🔨 in progress · ⬜ planned · 🧊 long-term R&D

> **Runtime-validated on device** (Redmi `rubypro`, Android 14, arm64): the core packer
> (DEX encrypt → StubApp bootstrap → in-memory DEX injection → re-sign) launches the real app
> to MainActivity with its own code (ExoPlayer) running. The DEFAULT guard profile
> (signature, integrity, debug, Frida, FLAG_SECURE, anti-hijack) runs stably with no false
> kills. **Anti-ptrace (B3) is opt-in** — a naive PTRACE watcher ANRs ART, so it needs a
> better implementation before it can be a default.
>
> Two device-critical fixes landed during validation:
>  1. AXML: inserted `android:name` must be sorted by resource id or PackageManager ignores it.
>  2. Guard order: check debugger BEFORE installing the anti-ptrace watcher (else self-detect).
>
> **Opt-in guard results (Redmi, Android 14), each tested individually + combined:**
> E2 root, E3 emulator, E4 double-open, E5 accessibility — all PASS (no false-positive on a
> real non-rooted device; combined run also stable). E8 log-suppression — ineffective for Java
> logging, downgraded to partial (needs native `__android_log_print` hooking).
>
> **B3 anti-ptrace REWORKED to ART-safe** and re-validated (28s stable, MainActivity, no ANR):
> old version forked a child that PTRACE_ATTACHed the app and swallowed ART's signals → ANR.
> New version never ptraces itself — `PR_SET_DUMPABLE(0)` blocks non-root attach, and a detached
> poller thread watches TracerPid off the main thread. Still opt-in because `dumpable=0`
> suppresses native crash tombstones (matters if the app ships an NDK crash reporter).

Support/service items (Online service, Email support, VIP after-sale, Solution consultation)
are business offerings, not code — tracked at the bottom. "Command Line Protection Support"
is the `packer-cli` module (✅).

---

## A. Code protection — DEX

| # | Feature | Status | Module | Notes |
|---|---------|--------|--------|-------|
| A1 | **DEX File Encryption** | ✅ | packer-core + native + stub | AES-256-GCM payload, in-memory load. **Per-build KEK** baked into the shell (`ShellPatcher`), unwrapped in native (`nativeUnwrapDek`, `ca_crypto.h`) — master key never in DEX/Java. Device-verified on a 74 MB / 21-DEX app |
| A2 | **String Encryption** | ⬜ | packer-core (DEX transform) | rewrite const-string → decrypt call |
| A3 | **Dex VMP Protection** | 🧊 | packer-core + native VM | method bytecode → custom VM |
| A4 | **Lifecycle Methods VMP** | 🧊 | packer-core + native VM | protect onCreate/onResume/… |
| A5 | **Registered Classes VMP** | 🧊 | packer-core + native VM | manifest-declared components |
| A6 | **Dex2C Protection** | 🧊 | packer-core | methods → native C |
| A7 | **QDEX VMP** | 🧊 | native VM | quick-dex custom VM tier |
| A8 | **Dex Shadow** | 🧊 | packer-core | split/relocate real dex |
| A9 | **Full VMP Protection** | 🧊 | — | whole-app VMP |
| A10 | **Customized VMP Protection** | 🧊 | — | per-method opt-in VMP |
| A11 | **Customized Dex Protection** | 🟡 | packer-core | per-dex include/exclude (config hook) |
| A12 | **Dex Dumping Detection/Prevention** | 🟡 | native + stub | in-memory load + anti-debug; runtime dump-guard ⬜ |

## B. Native / SO protection

| # | Feature | Status | Module | Notes |
|---|---------|--------|--------|-------|
| B1 | **SO Protection** | ✅ | packer-core + native | encrypt app `.so`; native `android_dlopen_ext` hook (in libnativeloader) loads plaintext from a memfd via `ANDROID_DLEXT_USE_LIBRARY_FD`. Device-verified: `SO decrypt-load: librtmp-jni.so`, loads with no UnsatisfiedLinkError |
| B2 | **SO Anti-theft** | ✅ | packer-core + stub | SO key = SHA-256(DEK‖"cyberarmor-so"‖runtime-certSha256) — a lifted or re-signed `.so` won't decrypt |
| B3 | **Anti-Ptrace Injection** | ✅ | shell-native | ART-safe: `PR_SET_DUMPABLE(0)` + off-main-thread TracerPid poller (opt-in; disables native tombstones) |
| B4 | **Anti Reverse Engineering Tools** | ✅ | shell-native | Frida/Xposed/GDB detection |

## C. Integrity & anti-tamper

| # | Feature | Status | Module | Notes |
|---|---------|--------|--------|-------|
| — | **Custom-Application swap** (infra) | ✅ | stub | `StubApp` re-creates the app's real Application and swaps every ActivityThread/LoadedApk reference **in onCreate** (after makeApplication finalizes) so `getApplication()` resolves — required for Hilt/Dagger apps. Device-verified on CSM (Hilt) |
| C1 | **Repackaging Prevention** | ✅ | stub + signer | re-sign + runtime cert enforcement |
| C2 | **Signature Verification** | ✅ | stub | runtime cert SHA-256 vs baked-in |
| C3 | **File Integrity Verification** | ✅ | stub | SHA-256 of payload checked at boot |
| C4 | **Unique File Fingerprint** | ✅ | packer-core | per-build UUID embedded + `StubApp.fingerprint()` |
| C5 | **Memory Tampering Prevention** | 🧊 | native | code-section checksums at runtime |

## D. Assets, resources & files

| # | Feature | Status | Module | Notes |
|---|---------|--------|--------|-------|
| D1 | **Assets Files Protection** | ✅ | packer-core + stub + native | **transparent**: encrypt globbed assets; native hook of `AssetManager.nativeOpenAsset` serves decrypted bytes via memfd + `Asset::createFromFd`, else delegates to `AssetManager2::Open`. Device-verified: app opens encrypted `live.json` unmodified |
| D2 | **Local Files Protection** | ✅ | stub API | `CyberArmorStorage`: AES-256-GCM encrypted files + key-value prefs under `filesDir/cyberarmor-secure/`; key derived from the per-build DEX key (bound to the app). Opt-in API (safe — no SQLite/mmap corruption). Device-verified: on-disk ciphertext, round-trip PASS |

## E. Runtime environment (RASP)

| # | Feature | Status | Module | Notes |
|---|---------|--------|--------|-------|
| E1 | **Debugging Detection** | ✅ | native + stub | ptrace + TracerPid |
| E2 | **Magisk Detection** | ✅ | native | su/Magisk paths, mounts, props (opt-in) |
| E3 | **Terminal Environment Detection** | ✅ | native | emulator/sandbox fingerprints (opt-in) |
| E4 | **Double Open Detection** | ✅ | stub | dataDir/sourceDir clone check (opt-in) |
| E5 | **Accessibility Service Prevention** | 🟡 | stub | detect+log enabled a11y services (opt-in); allowlist/kill policy ⬜ |
| E6 | **Anti Hijacking** | ✅ | stub | filterTouchesWhenObscured (tapjacking/overlay) |
| E7 | **Screen Capture Prevention** | ✅ | stub | FLAG_SECURE on all windows |
| E8 | **Log Leaking Prevention** | ✅ | native + stub | PLT/GOT hook of `__android_log_print`/`_write`/`_buf_write` — device-verified 959→93 log lines |

## F. Delivery / service tier

| Feature | Status | Notes |
|---------|--------|-------|
| Command Line Protection Support | ✅ | `packer-cli` |
| Online service (REST) | ✅ | `packer-service` (Spring Boot 4) |
| Email support / VIP after-sale / Solution consultation | n/a | business process, not code |

---

## Build order (executed)

1. **Phase 1 — Packer MVP:** A1, C1 (re-sign), zip/AXML pipeline. ✅
2. **Phase 2 — RASP + integrity core:** C2, C3, C4, E1, E2, E3, E7, B3, B4,
   plus C1 runtime enforcement. ✅
3. **Phase 3 — Assets & runtime guards (this batch):** D1, E4, E5, E6, E8. ✅
4. **Phase 3b — heavy obfuscation (next, needs device testing):**
   A2 String Encryption (DEX-instruction rewrite), B1/B2 SO Protection (native loader hook),
   D2 Local Files Protection. ✅
5. **Phase 4 — VMP tier (long R&D):** A3–A10, A12 dump-guard, C5. 🧊
