# Anti-Ptrace Injection (B3)

**Status:** ✅  ·  **Module(s):** `shell-native` + `shell-stub`  ·  **Profile:** opt-in (`--anti-ptrace`); included in `strict`. **Default OFF.**

## What it does

Blocks another process from `PTRACE_ATTACH`ing to the app (the mechanism debuggers and many
dynamic-analysis tools use to read/modify memory), and continuously watches for a tracer that
attaches after launch — terminating the process if one does. It is **ART-safe**: unlike a naive
anti-ptrace that ptraces its own process, this design never disturbs the Android runtime.

## How it works

`nativeInstallAntiPtrace` (`shell-native/src/cyberarmor_shell.cpp`) does two things, both **off the
main thread** so the ART runtime is never blocked:

1. **Prevention** — `prctl(PR_SET_DUMPABLE, 0)`. With `dumpable=0`, a non-root process cannot
   `ptrace` the app or read `/proc/<pid>/mem`.
2. **Detection** — a detached poller thread (`antiPtracePoller`, named `ca-apt`) checks
   `tracerPidNonZero()` once per second; if a tracer appears, it logs and `kill(getpid(), SIGKILL)`.

The stub installs it in `runGuards` **after** the E1 debugger check, so the poller's own presence
never trips debug detection:

```java
if (flag(g, "guard.debuggingDetection") && nativeAntiDebug()) tamper("debugger");
if (flag(g, "guard.antiPtrace")) nativeInstallAntiPtrace();
```

### Why the ART-safe rewrite

The original implementation forked a child that `PTRACE_ATTACH`ed the app. That swallows ART's own
signals — GC thread suspension, `SIGQUIT` stack dumps, implicit null-check `SIGSEGV` — and hangs
the runtime (ANR). The reworked version never ptraces itself; `PR_SET_DUMPABLE(0)` does the
blocking and the poller does the detecting, both without a self-trace. Re-validated stable (28s,
MainActivity, no ANR) on the reference device.

## How to enable

```bash
--anti-ptrace          # add to any profile
--protection strict    # includes it
```

## Verification

```bash
adb logcat | grep -i CyberArmor       # "anti-ptrace installed (dumpable=0 + TracerPid poller)"
adb shell su -c "strace -p <pid>"     # attach fails (dumpable=0) or "debugger attached at runtime; terminating"
```

## Caveats / limitations

- **Disables native crash tombstones.** `PR_SET_DUMPABLE(0)` suppresses the kernel core-dump /
  tombstone path — leave this guard **off** if the app ships an NDK crash reporter that relies on
  tombstones. This is why it is opt-in and not in `default`.
- `dumpable=0` does not stop a **root** attacker, who can still ptrace regardless.
- The poller reacts within its 1-second interval, not instantaneously.

## Related

- [Debugging detection (E1)](debugging-detection.md)
- [Anti reverse-engineering tools (B4)](anti-reverse-tools.md)
