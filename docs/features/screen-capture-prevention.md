# Screen Capture Prevention (E7)

**Status:** ✅  ·  **Module(s):** `shell-stub`  ·  **Profile:** in `default` and `strict`

## What it does

Blocks screenshots and screen recording of the app, and keeps its content off non-secure external
displays. This protects sensitive on-screen data (credentials, tokens, personal info) from being
captured by the user, by malware with capture capability, or by a screen recorder.

## How it works

**Runtime** — `StubApp.applyWindowGuards` (`shell-stub/.../StubApp.java`) registers an
`ActivityLifecycleCallbacks` and, in `onActivityCreated`, sets `FLAG_SECURE` on each window:

```java
a.getWindow().setFlags(
        WindowManager.LayoutParams.FLAG_SECURE,
        WindowManager.LayoutParams.FLAG_SECURE);
```

`FLAG_SECURE` instructs the framework to treat the window's contents as secure: screenshots and
screen recordings of it come out **black**, and the content is not mirrored to non-secure
displays. The `screenCapturePrevention` flag is read in `attachBaseContext`; the callback is
installed in `onCreate`, applied to every activity as it is created.

## How to enable

Enabled by `--protection default` and `--protection strict`
(`ProtectionOptions.screenCapturePrevention = true`). Off under `--protection none`.

## Verification

```bash
adb install -r app-hardened.apk && adb shell monkey -p <pkg> 1
adb shell screencap /sdcard/shot.png    # capture of the app appears BLACK — FLAG_SECURE working
```

As the project README notes: with `default`/`strict`, screenshots of the app appear black — that
is the guard working, not a bug. Build with `--protection none` if you need to screenshot the UI.

## Caveats / limitations

- **Interferes with legitimate screenshots** — QA, support, and demos will get black frames. Use
  `--protection none` for those builds.
- Applied per-activity via lifecycle callbacks; non-activity windows need their own `FLAG_SECURE`.
- A rooted attacker with framebuffer access can still bypass `FLAG_SECURE`; it stops the standard
  capture paths, not privileged ones.

## Related

- [Anti-hijacking (E6)](anti-hijacking.md)
- [Log-leak prevention (E8)](log-leak-prevention.md)
