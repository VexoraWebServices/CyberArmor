# Anti Reverse-Engineering Tools (B4)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** in `default` and `strict`

## What it does

Detects the presence of common dynamic-instrumentation and hooking frameworks — **Frida**,
**Xposed**, Substrate/Riru, and GDB-style tooling — that attackers use to hook methods, dump
memory, and bypass protections at runtime. If any is detected at launch, the app is killed before
original code runs.

## How it works

**Native** — `reverseToolPresent` (`shell-native/src/cyberarmor_shell.cpp`), exported as
`nativeIsReverseToolPresent`:

- **Mapped libraries** — scans `/proc/self/maps` (`procMapsContains`) for known signatures:
  `frida`, `frida-agent`, `frida-gadget`, `gum-js-loop`, `gmain`, `xposed`, `XposedBridge`,
  `substrate`, `libriru`.
- **Frida server file** — checks for `/data/local/tmp/frida-server`.
- **Xposed framework files** — `/system/framework/XposedBridge.jar`,
  `/system/lib/libxposed_art.so`, `/system/bin/app_process_xposed`.

**Runtime** — `StubApp.runGuards`:

```java
if (flag(g, "guard.antiReverseTools") && nativeIsReverseToolPresent()) tamper("reverse-tool");
```

Detection → `tamper("reverse-tool")` → `killProcess`.

## How to enable

Enabled by `--protection default` and `--protection strict`
(`ProtectionOptions.antiReverseTools = true`). Off under `--protection none`.

## Verification

```bash
adb logcat | grep -i CyberArmor          # clean device: no "reverse-tool" trigger
# Start frida-server (or inject a gadget) and launch:
adb shell su -c "/data/local/tmp/frida-server &"
# → "guard triggered: reverse-tool"; process dies
```

## Caveats / limitations

- Signature/path based. A renamed Frida gadget, a stealth build that hides its maps entries, or a
  relocated Xposed variant can evade the current name list.
- One-shot check at boot; instrumentation attached later is not re-scanned by this guard (though a
  gadget's library typically shows up in `/proc/self/maps` at load time).
- Complementary to, not a replacement for, [anti-ptrace (B3)](anti-ptrace.md) and
  [debug detection (E1)](debugging-detection.md).

## Related

- [Debugging detection (E1)](debugging-detection.md)
- [Anti-ptrace (B3)](anti-ptrace.md)
- [Root detection (E2)](root-detection.md)
