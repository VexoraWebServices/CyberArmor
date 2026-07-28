# Anti Hijacking (E6)

**Status:** ✅  ·  **Module(s):** `shell-stub`  ·  **Profile:** in `default` and `strict` (safe default)

## What it does

Defends against **tapjacking / overlay** attacks. A malicious app can draw a transparent or
decoy overlay on top of the target's UI so the user unknowingly taps through it — approving a
prompt, granting a permission, or confirming a payment. This guard makes every activity window
ignore touches that arrive while another window is obscuring it.

## How it works

**Runtime** — `StubApp.applyWindowGuards` (`shell-stub/.../StubApp.java`) registers an
`ActivityLifecycleCallbacks` and, in `onActivityCreated`, sets on the decor view:

```java
a.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
```

`filterTouchesWhenObscured` tells the framework to **discard touch events** whenever the window is
covered by another window (an overlay), so the tap never reaches the app's UI. It is applied to
every activity as it is created. The `antiHijacking` flag is read in `attachBaseContext` and the
callback is installed in `onCreate` alongside the FLAG_SECURE handling.

## How to enable

Enabled by `--protection default` and `--protection strict`
(`ProtectionOptions.antiHijacking = true`, a safe default). Off under `--protection none`.

## Verification

```bash
# With an overlay app active (e.g. a "screen filter" drawn over the app),
# taps on protected activities are dropped rather than delivered.
```

Runtime-validated as part of the `default` profile boot on the reference device (stable, no false
kills).

## Caveats / limitations

- Protects touch input only — it does not stop the overlay from being drawn, only from harvesting
  taps.
- Applied at activity creation via lifecycle callbacks; windows that are not standard activities
  (some dialogs/system-alert flows) may need their own handling.
- Does not detect *which* app is drawing the overlay — it is a mitigation, not a detector.

## Related

- [Screen-capture prevention (E7)](screen-capture-prevention.md)
- [Accessibility prevention (E5)](accessibility-prevention.md)
