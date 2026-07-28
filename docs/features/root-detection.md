# Root / Magisk Detection (E2)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** opt-in (`--root-detection`); included in `strict`. **Default OFF.**

## What it does

Refuses to run on a rooted or Magisk device. Root gives an attacker the privileges needed to
ptrace regardless of `dumpable`, dump memory, and load hooking frameworks, so a strict deployment
can choose to fail closed on rooted devices. Off by default because it rejects legitimate users on
rooted phones.

## How it works

**Native** — `isRooted` (`shell-native/src/cyberarmor_shell.cpp`), exported as `nativeIsRooted`,
checks several signals:

- **su / Magisk paths** — `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/su/bin/su`,
  `/data/local/xbin/su`, `/data/local/bin/su`, `/system/sd/xbin/su`,
  `/system/app/Superuser.apk`, `/data/adb/magisk`, `/sbin/.magisk`, `/data/adb/modules`,
  `/cache/.disable_magisk`.
- **Build tags** — `ro.build.tags` containing `test-keys`.
- **Mounts** — any line in `/proc/self/mounts` containing `magisk`.

**Runtime** — `StubApp.runGuards`:

```java
if (flag(g, "guard.rootDetection") && nativeIsRooted()) tamper("root");
```

Detection → `tamper("root")` → `killProcess`.

## How to enable

```bash
--root-detection       # add to any profile
--protection strict    # includes it
```

## Verification

```bash
adb logcat | grep -i CyberArmor    # non-rooted device: no "root" trigger (validated no false positive)
# On a Magisk device: launch → "guard triggered: root"; process dies
```

Device-validated on the reference Redmi (non-rooted): PASS, no false positive.

## Caveats / limitations

- **Opt-in for a reason** — it will reject legitimate users who root their own device.
- Path/prop/mount based; Magisk Hide / DenyList and other root-cloaking can defeat it. It is a
  deterrent, not a guarantee.
- One-shot check at boot.

## Related

- [Emulator detection (E3)](emulator-detection.md)
- [Anti-ptrace (B3)](anti-ptrace.md)
- [Anti reverse-engineering tools (B4)](anti-reverse-tools.md)
