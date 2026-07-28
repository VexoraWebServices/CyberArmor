# Terminal Environment / Emulator Detection (E3)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** opt-in (`--emulator-detection`); included in `strict`. **Default OFF.**

## What it does

Refuses to run inside an emulator / sandbox. Analysts frequently run target apps under the Android
emulator (QEMU/goldfish/ranchu) or other virtualized environments to instrument them safely; a
strict deployment can fail closed on those. Off by default because emulator use is legitimate for
development and some cloud-device farms.

## How it works

**Native** — `isEmulator` (`shell-native/src/cyberarmor_shell.cpp`), exported as
`nativeIsEmulator`, checks:

- **QEMU device/files** — `/dev/qemu_pipe`, `/dev/socket/qemud`,
  `/system/lib/libc_malloc_debug_qemu.so`, `/sys/qemu_trace`, `/system/bin/qemu-props`.
- **Kernel prop** — `ro.kernel.qemu == 1`.
- **Product fingerprints** — `ro.product.model` containing `sdk` / `Emulator` / `Android SDK`;
  `ro.product.brand` / `ro.product.device` / `ro.build.fingerprint` containing `generic`.
- **Hardware** — `ro.hardware` containing `goldfish` or `ranchu`.

**Runtime** — `StubApp.runGuards`:

```java
if (flag(g, "guard.emulatorDetection") && nativeIsEmulator()) tamper("emulator");
```

Detection → `tamper("emulator")` → `killProcess`.

## How to enable

```bash
--emulator-detection    # add to any profile
--protection strict     # includes it
```

## Verification

```bash
adb logcat | grep -i CyberArmor    # real device: no "emulator" trigger (validated no false positive)
# On the Android emulator: launch → "guard triggered: emulator"; process dies
```

Device-validated on the reference Redmi: PASS, no false positive.

## Caveats / limitations

- **Opt-in** — it blocks your own emulator-based testing; build with `default` (or `none`) for QA.
- Fingerprint based; hardened/anti-detection emulators that spoof props and hide QEMU artifacts can
  evade it.
- One-shot check at boot.

## Related

- [Root detection (E2)](root-detection.md)
- [Double-open detection (E4)](double-open-detection.md)
