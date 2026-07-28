# Log Leaking Prevention (E8)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** opt-in (`--log-suppress`); included in `strict`. **Default OFF.**

## What it does

Silences the app's logcat output at runtime. Apps routinely log tokens, URLs, request/response
bodies, and internal state; on a device an attacker can read all of it with `adb logcat`. This
guard drops the app's log messages so they never reach logcat. Device-verified reduction:
**959 → 93 log lines**.

## How it works

Java `Log.*` funnels through the native liblog functions `__android_log_print`,
`__android_log_write`, and `__android_log_buf_write` (reached via `libandroid_runtime`).
`nativeSuppressLogs` (`shell-native/src/cyberarmor_shell.cpp`) uses the
[PLT/GOT hooker](../plt-hooking.md) to overwrite those symbols' GOT slots in every loaded module
with no-op replacements:

```cpp
{"__android_log_print",     &logPrintNoop},
{"__android_log_write",     &logWriteNoop},
{"__android_log_buf_write", &logBufWriteNoop},
```

Each replacement simply returns 0, so the message is discarded before it is written.

**Runtime ordering** — `StubApp.attachBaseContext` calls `nativeSuppressLogs()` **after** the
guard decisions are made (which themselves log), so guard/tamper diagnostics are not lost:

```java
if (flag(g, "guard.logSuppression")) nativeSuppressLogs();
```

This is why the device count settles at ~93 lines rather than zero — early bootstrap/guard logs
precede the hook, and only libraries mapped at hook time are patched.

## How to enable

```bash
--log-suppress         # add to any profile
--protection strict    # includes it
```

## Verification

```bash
adb logcat -c && adb shell monkey -p <pkg> 1
adb logcat -d | wc -l          # far fewer lines than an unsuppressed build (device: 959 → 93)
```

## Caveats / limitations

- **One-shot GOT sweep.** Only modules mapped when `nativeSuppressLogs` runs are patched; a
  library loaded afterward keeps the original liblog GOT entry and can still log. See
  [PLT/GOT hooking](../plt-hooking.md).
- Suppresses the standard liblog path. Code that writes to logcat by another route (direct
  `/dev/log*` writes, custom native logging) is unaffected.
- An earlier Java-only attempt was ineffective; the working implementation is the native PLT hook
  documented here.

## Related

- [PLT/GOT hooking](../plt-hooking.md)
- [Screen-capture prevention (E7)](screen-capture-prevention.md)
