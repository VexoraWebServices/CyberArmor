# Double Open Detection (E4)

**Status:** ✅  ·  **Module(s):** `shell-stub`  ·  **Profile:** opt-in (`--double-open`); included in `strict`. **Default OFF.**

## What it does

Detects when the app is running inside an **app-clone / dual-instance container** (the "dual
apps", "parallel space", "app cloner" class of tools). These containers run the target app under a
foreign data or APK path so two instances can coexist — a common vector for account farming,
tampering, and running the app in an attacker-controlled sandbox. On detection the process is
killed.

## How it works

**Runtime** — `StubApp.isDoubleOpen` (`shell-stub/.../StubApp.java`), called from `runGuards`:

```java
String pkg = ctx.getPackageName();
String dataDir   = ctx.getApplicationInfo().dataDir;
String sourceDir = ctx.getApplicationInfo().sourceDir;
if (dataDir != null && !dataDir.contains("/" + pkg)) return true;
if (sourceDir != null && sourceDir.contains("/data/data/") && !sourceDir.contains(pkg)) return true;
```

Legitimately, the app's `dataDir` is `/data/data/<pkg>` or `/data/user/<n>/<pkg>` and its
`sourceDir` contains the package name. Clone containers relocate the app under a different
package's data path, so the package name is missing from those paths. Either mismatch →
`tamper("double-open")` → `killProcess`.

## How to enable

```bash
--double-open          # add to any profile
--protection strict    # includes it
```

## Verification

```bash
adb logcat | grep -i CyberArmor    # normal install: no "double-open" trigger (validated no false positive)
# Install into a dual-app / clone container and launch → "guard triggered: double-open"; process dies
```

Device-validated on the reference Redmi: PASS, no false positive.

## Caveats / limitations

- **Opt-in** — heuristic on `dataDir` / `sourceDir`; unusual-but-legitimate multi-user or
  work-profile setups should be tested before enabling in production.
- Path-based; a container that faithfully mirrors the real package path could evade it.
- The check is wrapped in a try/catch that treats any failure as "not cloned" (fails open for
  this specific heuristic).

## Related

- [Emulator detection (E3)](emulator-detection.md)
- [Accessibility prevention (E5)](accessibility-prevention.md)
