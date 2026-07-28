# CyberArmor — APK Hardening Tool: 360 Jiagu Feature Analysis & APK Audit

> Goal: build an in-house Android APK hardening/reinforcement tool for the company,
> functionally equivalent to **360 Jiagu (360加固保 / jiagu.360.com)**. This document
> (1) catalogs the reference product's features, and (2) analyzes the two APK folders
> in this repo, which turn out to be a **before/after reference pair**.

---

## 1. What 360 Jiagu is

360 Jiagu ("加固" = *reinforce/harden*) is an Android app **packer / reinforcement**
service. You upload a built APK/AAB; it wraps the app in a protective shell and returns
a hardened APK. The original code is never left in plaintext on disk — a native "stub"
loader decrypts and runs it in memory at launch.

Reference: <https://jiagu.360.com/#/global/index>

### 1.1 Feature catalog (what our tool must eventually match)

| # | Feature | What it does | Priority |
|---|---------|--------------|----------|
| F1 | **DEX encryption / shell (packing)** | Original `classes*.dex` are encrypted and hidden; a native stub loads/decrypts them in memory only — never written to disk in plaintext. | **P0 (core)** |
| F2 | **DEX VM / code virtualization** | Key methods compiled to a custom bytecode run by a private VM (double-VM in Jiagu), so decompilers can't recover logic. | P2 (advanced) |
| F3 | **SO (native `.so`) protection** | LLVM-based obfuscation + encryption of native libraries so IDA/Ghidra can't analyze them. | P1 |
| F4 | **Anti-debugging / anti-dynamic-analysis** | Detect/block `ptrace`, JDWP debuggers, Frida/Xposed hooks, memory dumping. | P1 |
| F5 | **Anti-tampering / anti-repackaging** | Extract signing-cert fingerprint at build time; verify at runtime; abort if the APK was re-signed/modified. | **P0** |
| F6 | **Root / emulator / VM detection** | Refuse to run (or degrade) on rooted devices, emulators, sandboxes. | P1 |
| F7 | **RASP (Runtime App Self-Protection)** | Protect process memory, block code injection, cheat tools, hijacking of behavior. | P1 |
| F8 | **Data / string / resource encryption** | Encrypt strings, assets, and resources; decrypt on demand. | P2 |
| F9 | **Anti-hijack / anti-screenshot / overlay & keyboard protection** | Detect activity hijacking, screen capture, malicious overlays. | P3 |
| F10 | **SSL pinning / anti-MITM** | Enforce cert pinning to block traffic interception. | P2 |
| F11 | **Signature (v2/v3) re-signing** | After repacking, re-sign so the APK installs. | **P0** |
| F12 | **Multi-channel packaging** | Stamp a channel ID into many output copies for distribution tracking. | P3 |
| F13 | **Zero-size-increase / broad compatibility** | Jiagu markets minimal size growth and support across Android 2.1+ and custom ROMs. | Goal |

**Minimum viable hardener (MVP) = F1 + F5 + F11.** That alone reproduces the structure
of the "pre-producted" reference APK below.

---

## 2. The two folders in this repo

Both folders contain IPTV / streaming Android apps (they ship `librtmp-jni.so` for RTMP
streaming). Critically, they represent the **input** and the **desired output** of the
hardening process:

| Folder | Role | State |
|--------|------|-------|
| `no-production-apk/` | **Inputs** — apps to be hardened | Raw, **unprotected** (multiple plaintext DEX, no packer) |
| `pre-producted-apk/` | **Reference output** — an already-hardened app | **Hardened with 360 Jiagu** (single stub DEX + `libjiagu*.so`) |

So the task is literally: **make a tool that turns a `no-production-apk` into something
shaped like the `pre-producted-apk`.**

### 2.1 Per-APK breakdown

| APK | Package | Version | Size | DEX files | Native libs | Signing | Protection |
|-----|---------|---------|------|-----------|-------------|---------|-----------|
| `no-production-apk/CSM CHANNEL.apk` | `com.ipcloud.tamiltv` | 1.0.0 | 29 MB | **21** DEX (`classes.dex` = 43 MB) | `librtmp-jni.so` (4 ABIs) | v2/v3 only (no v1) | ❌ none |
| `no-production-apk/powrantv.apk` | `com.onecloud.powrantv` | 1.1 | 8.9 MB | 6 DEX | none | v1 (JAR) | ❌ none |
| `no-production-apk/Thogaitv BoxApp.apk` | `com.ipcloud.boxapp` | 1.0 | 11 MB | 5 DEX | none | v1 (JAR) | ❌ none |
| `pre-producted-apk/Hello-IPTV-V6.0.0.apk` | `com.hello.iptv` | 6.0.0 | 13 MB | **1** (`classes.dex` = stub loader) | `librtmp-jni.so` + **`assets/libjiagu*.so`** | v1 + v2/v3 | ✅ **360 Jiagu** |

### 2.2 Evidence the reference is 360-Jiagu-hardened

The hardened `Hello-IPTV` APK shows the unmistakable 360 Jiagu fingerprint:

- **`assets/libjiagu.so`, `libjiagu_a64.so`, `libjiagu_x64.so`, `libjiagu_x86.so`** —
  the 360 Jiagu native shell/loaders, one per ABI, placed in `assets/` (not `lib/`).
- **`AndroidManifest.xml` `application android:name = "com.stub.StubApp"`** — Jiagu
  replaces the real `Application` class with its bootstrap stub. `StubApp` decrypts the
  original DEX in memory, then hands control to the app's real `Application`.
- **A single `classes.dex`** where the raw app had many — the real code has been pulled
  out, encrypted, and hidden; the visible `classes.dex` is just the shell.

### 2.3 Notes / gotchas observed in the inputs

- **`CSM CHANNEL.apk` is huge and unusual**: `classes.dex` alone is 43 MB and it has 21
  DEX files (several over the 64K-method-friendly size). This looks like a bundled
  runtime (e.g. embedded web/JS or large generated code). A packer must handle
  **multi-DEX at scale** and very large DEX, not just a single `classes.dex`.
- **`CSM CHANNEL.apk` has no v1 (JAR) signature** — only the v2/v3 APK Signing Block.
  Any repack step invalidates that block, so **re-signing (F11) is mandatory**.
- **`powrantv` / `Thogaitv` are v1-signed** — repacking invalidates `META-INF/*.SF/.RSA`;
  they must be re-signed too (ideally upgraded to v2/v3).
- IPTV apps stream via RTMP (`librtmp-jni.so`); protecting the native layer (F3) matters
  because stream URLs/keys often live in native code.

---

## 3. Proposed CyberArmor pipeline (how to reproduce the reference)

```
INPUT apk (no-production)
   │
   ├─ 1. Parse & unzip            → read AndroidManifest, list classes*.dex, libs, assets
   ├─ 2. Extract original DEX     → pull out all classes*.dex
   ├─ 3. Encrypt DEX payload      → AES-encrypt, store as an asset (e.g. assets/encrypted.dat)
   ├─ 4. Inject stub loader       → add native shell .so (per ABI) + stub classes.dex
   ├─ 5. Rewrite AndroidManifest  → set application android:name = <StubApp>,
   │                                 stash the real Application class name in metadata
   ├─ 6. Bake anti-tamper data    → embed expected signing-cert hash for runtime check (F5)
   ├─ 7. Repackage (zip + align)  → zipalign
   └─ 8. Re-sign (F11)            → apksigner, v2/v3 (+ v1 for old devices)
   │
OUTPUT apk (hardened, shaped like pre-producted)
```

**Runtime flow inside the hardened app:** `StubApp.attachBaseContext()` → native shell
runs anti-debug/anti-tamper checks (F4/F5/F6) → decrypts DEX payload in memory →
`InMemoryDexClassLoader` loads it → delegates to the app's real `Application`.

### 3.1 Suggested tooling for the build

| Step | Candidate tooling |
|------|-------------------|
| Unpack / repack | `apktool` (present), or raw `zip`/`unzip` (present) |
| Manifest edit | `apktool` decode→edit→build, or binary-XML patching |
| Native stub | C/C++ with NDK (`ptrace` anti-debug, AES decrypt, JNI `InMemoryDexClassLoader`) |
| DEX crypto | AES-256-GCM; key split between Java stub and native |
| Align | `zipalign` — **⚠ MISSING on this machine, install `android-sdk-build-tools`** |
| Sign | `apksigner` — **⚠ MISSING, install build-tools**; `keytool`/`java` present |
| Inspect | `aapt`/`aapt2` (present), `jadx` — **⚠ MISSING, optional for verification** |

### 3.2 Environment gaps to fix before building

Present: `apktool`, `aapt`, `aapt2`, `keytool`, `java`, `unzip`.
**Install:** `zipalign`, `apksigner` (Android build-tools), and optionally `jadx` and
`dex2jar` for verifying that hardened output no longer exposes original classes.

---

## 4. Recommended build order (roadmap)

1. **Phase 1 — MVP packer (F1+F5+F11):** DEX extract → AES encrypt → stub loader →
   manifest rewrite → re-sign. Target: produce a hardened `powrantv.apk` (simplest, v1,
   no native libs) that still installs and runs.
2. **Phase 2 — robustness:** multi-DEX + very large DEX support (validate against
   `CSM CHANNEL.apk`), v2/v3 signing, anti-debug (F4), root/emulator checks (F6).
3. **Phase 3 — native protection (F3):** obfuscate/encrypt `librtmp-jni.so`, protect
   stream keys.
4. **Phase 4 — advanced:** string/resource encryption (F8), RASP (F7), SSL pinning
   (F10), code virtualization (F2), multi-channel packaging (F12).

> ⚠️ **Legal/authorization note:** only harden APKs your company owns or is authorized to
> repackage and re-sign. Re-signing changes the app's identity; coordinate the signing key
> with whoever publishes these apps.

---

*Sources:* [jiagu.360.com](https://jiagu.360.com/) ·
[360 Jiagu global](https://jiagu.360.com/#/global/index) ·
feature descriptions cross-checked against public packer research and the observed
`libjiagu*.so` / `com.stub.StubApp` fingerprint in the reference APK.
