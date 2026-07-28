# Debugging Detection (E1)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** in `default` and `strict`

## What it does

Detects whether a debugger or tracer is attached to the app at launch. If one is, the app is
running under analysis (e.g. a native debugger, `strace`, or another process that has
`PTRACE_ATTACH`ed) and the stub kills the process before decrypting and running the original code.

## How it works

**Native** — `tracerPidNonZero` (`shell-native/src/cyberarmor_shell.cpp`) reads `/proc/self/status`
and parses the `TracerPid:` line; a non-zero tracer PID means a debugger/tracer is attached.
`beingDebugged` wraps it and is exported as `nativeAntiDebug`.

**Runtime ordering** — `StubApp.runGuards` calls `nativeAntiDebug()` **first**, while `TracerPid`
is still clean:

```java
if (flag(g, "guard.debuggingDetection") && nativeAntiDebug()) tamper("debugger"); // E1
if (flag(g, "guard.antiPtrace")) nativeInstallAntiPtrace();                        // B3
```

This order is deliberate and was a device-validation fix: the [anti-ptrace](anti-ptrace.md)
watcher would itself show up as a tracer, so the debugger check must run before it is installed to
avoid self-detection. On detection, `tamper("debugger")` kills the process.

## How to enable

Enabled by `--protection default` and `--protection strict`
(`ProtectionOptions.debuggingDetection = true`). Off under `--protection none`.

## Verification

```bash
adb logcat | grep -i CyberArmor       # normal launch: no "debugger" trigger
# Attach a debugger/tracer before or during launch:
adb shell su -c "strace -p <pid>"     # → "guard triggered: debugger"; process dies
```

## Caveats / limitations

- This is a **one-shot check at boot** (a snapshot of `TracerPid`). Continuous monitoring for a
  debugger that attaches *later* is the job of the opt-in [anti-ptrace poller](anti-ptrace.md).
- Detects only tracers visible via `TracerPid`. It does not by itself defeat JDWP/Java-level
  debugging flags or advanced anti-anti-debug tricks.

## Related

- [Anti-ptrace (B3)](anti-ptrace.md)
- [Anti reverse-engineering tools (B4)](anti-reverse-tools.md)
