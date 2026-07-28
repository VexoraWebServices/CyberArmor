# PLT/GOT hooking (native)

**Module:** `shell-native/src/cyberarmor_shell.cpp`

CyberArmor ships a minimal ELF PLT/GOT hooker used by two features: **E8 log suppression** and
**D1 transparent asset interception**. It rewrites Global Offset Table (GOT) slots in loaded
modules so that a call to a named imported symbol lands on a replacement function in
`libcyberarmor.so`.

## Why PLT/GOT instead of inline hooking

When a shared object calls an imported function (e.g. `__android_log_print` in liblog), the call
goes through that module's PLT to a GOT slot holding the resolved address. Overwriting the GOT
slot redirects every subsequent call from that module — no instruction patching, no trampolines,
no per-architecture code-cave logic beyond flipping page permissions.

## How symbols are resolved and patched

The hooker walks every loaded module with `dl_iterate_phdr` (`phdrCb` → `hookModule`). For each
module it:

1. Finds the `PT_DYNAMIC` segment and reads `DT_STRTAB`, `DT_SYMTAB`, `DT_JMPREL`,
   `DT_PLTRELSZ`, `DT_PLTREL`. A `resolve()` helper handles the relative-vs-absolute base-address
   quirk (`p < dlpi_addr ? dlpi_addr + p : p`).
2. Iterates the PLT relocation table (`ElfW(Rela)` or `ElfW(Rel)` depending on `DT_PLTREL`),
   looking up each relocation's symbol name in the string table.
3. On a name match (`tryHook`), calls `patchSlot`, which `mprotect`s the containing page
   `PROT_READ|PROT_WRITE` and writes the replacement pointer into the GOT slot at
   `dlpi_addr + r_offset`.

`libcyberarmor.so` and the dynamic linker are skipped (`phdrCb`) so the shell never hooks itself.
The code is compiled for both arm64 (`ELF64_R_SYM`) and arm (`ELF32_R_SYM`) via the `CA_R_SYM`
macro.

## Use 1: log suppression (E8)

`nativeSuppressLogs` (`Java_com_cyberarmor_stub_StubApp_nativeSuppressLogs`) installs three
no-op replacements over the GOT:

- `__android_log_print` → `logPrintNoop`
- `__android_log_write` → `logWriteNoop`
- `__android_log_buf_write` → `logBufWriteNoop`

Java `Log.*` funnels through these liblog symbols in `libandroid_runtime`, so patching their GOT
slots drops the messages. Device-verified: **959 → 93 log lines**. See
[log-leak prevention](features/log-leak-prevention.md).

## Use 2: transparent asset interception (D1)

Asset protection reuses the same `dl_iterate_phdr` machinery for **symbol resolution** rather
than GOT patching. `findSymCb` / `symFrom` scan a target module's `.dynsym` (bounded by the range
between `DT_SYMTAB` and `DT_STRTAB`) to find exported C++ symbols by their mangled name — used to
locate `android::Asset::createFromFd` and `android::AssetManager::Open` in `libandroidfw.so`.
Apps cannot `dlopen` system libs across the linker namespace, but the library is already in the
process, so its dynamic symbols are read directly.

The actual method interception for D1 uses JNI `RegisterNatives` on
`AssetManager.nativeOpenAsset` (not a GOT patch). See [assets protection](features/assets-protection.md).

## Caveats / limitations

- Only hooks **imported** symbols routed through the PLT/GOT. Calls a module makes to its own
  internal (non-imported) functions are not affected.
- A module loaded **after** the hook runs keeps the original GOT entry — hooking is a one-shot
  sweep of currently-mapped modules at call time.
- GOT patching depends on standard `PT_DYNAMIC` / PLT-relocation layout; a stripped or unusual
  module without those dynamic tags is skipped (`if (!strtab || !symtab || !jmprel …) return`).

## Related

- [Log-leak prevention (E8)](features/log-leak-prevention.md)
- [Assets protection (D1)](features/assets-protection.md)
- [Architecture](architecture.md)
