# Roadmap — not-yet-implemented tiers

This page describes protections that are **planned but not implemented**, and why each is harder
than what already ships. Status legend from `FEATURES.md`: ⬜ planned · 🧊 long-term R&D.
For what works today, see the [documentation index](README.md).

## Near-term (⬜ planned)

### A2 — String Encryption

**Module:** `packer-core` (DEX transform). Encrypt string constants in the DEX and rewrite each
`const-string` reference to a call into a runtime decrypt routine.

**Why it's harder:** unlike A1 (which treats the whole DEX as an opaque blob), this requires
editing DEX **instructions** — rewriting the bytecode, patching the string/method id tables, and
fixing up offsets while keeping the DEX verifiable by ART. It is surgery inside the DEX format, not
a wrapper around it.

### B1 — SO Protection

**Module:** `shell-native`. Encrypt/pack the app's own `.so` libraries and decrypt them on load.

**Why it's harder:** it means intercepting the dynamic linker's load path (a custom loader or
linker hook) to map and relocate a decrypted image in memory. The linker/ELF-loading internals are
version-sensitive and far more invasive than the GOT patching the [PLT hooker](plt-hooking.md)
does today.

### B2 — SO Anti-theft

**Module:** `shell-native`. Bind a protected `.so` to the app's signature/package so it cannot be
lifted and reused in another app.

**Why it's harder:** requires a trustworthy in-process identity check woven into the SO load path
(building on B1), plus care to avoid the check itself being patched out — a chicken-and-egg
integrity problem.

### D2 — Local Files Protection

**Module:** runtime lib. Transparently encrypt the app's private files and SharedPreferences.

**Why it's harder:** D1 protects **read-only, pack-time** assets. D2 must handle **read/write** at
runtime — transparent encryption on a live I/O path (streams, random access, SharedPreferences
internals) with acceptable performance and no corruption, which is a much broader interception
surface.

## Long-term R&D (🧊)

### A3–A10 — VMP / Dex2C / QDEX tiers

The heavy code-transformation tier:

- **A3 Dex VMP** — convert method bytecode to a custom virtual-machine instruction set executed by
  a native VM.
- **A4 Lifecycle Methods VMP** — VMP specifically for `onCreate`/`onResume`/… .
- **A5 Registered Classes VMP** — VMP for manifest-declared components.
- **A6 Dex2C** — compile selected methods to native C.
- **A7 QDEX VMP** — a "quick-dex" custom-VM tier.
- **A8 Dex Shadow** — split/relocate the real dex.
- **A9 Full VMP** — whole-app VMP.
- **A10 Customized VMP** — per-method opt-in VMP.

**Why it's hard:** these require building and shipping a **custom bytecode VM** (or a Dex2C
compiler) plus the toolchain to translate Dalvik bytecode into it — a large, correctness-critical,
performance-sensitive effort that must faithfully reproduce ART semantics (exceptions, reflection,
GC interaction) for every transformed method.

### A12 — Runtime Dex Dumping Prevention

Partially covered today by in-memory load + anti-debug; the remaining piece is an active runtime
**dump-guard** that stops an attacker from dumping the decrypted DEX out of process memory after
boot. Hard because the DEX must be resident for ART to run it, so this becomes a continuous
memory-protection/obfuscation problem rather than a one-time transform.

### C5 — Memory Tampering Prevention

**Module:** `shell-native`. Checksum the app's code sections at runtime and detect in-memory
patches.

**Why it's harder:** it needs reliable identification of code regions to hash, a protected place to
store the reference checksums, and periodic verification that itself resists being patched out —
all while avoiding false positives from legitimate runtime code changes (JIT, relocations).

## Related

- [Architecture](architecture.md)
- [DEX encryption (A1)](features/dex-encryption.md) — the shipped code-protection baseline
- [Assets protection (D1)](features/assets-protection.md) — the pack-time analog of D2
- [PLT/GOT hooking](plt-hooking.md) — the interception primitive B1/B2 would build on
