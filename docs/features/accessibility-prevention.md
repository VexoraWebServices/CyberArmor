# Accessibility Service Prevention (E5)

**Status:** 🟡  ·  **Module(s):** `shell-stub`  ·  **Profile:** opt-in (`--accessibility`); included in `strict`. **Default OFF.**

## What it does

Detects when accessibility services are enabled on the device. Accessibility is a powerful
automation vector — malware and bots use `AccessibilityService` to read screen contents and
synthesize taps/gestures, driving the app without a human. This guard **detects and logs** the
active services so a deployment can decide how to respond.

## How it works

**Runtime** — `StubApp.detectAccessibility` (`shell-stub/.../StubApp.java`), called from
`runGuards`:

```java
String enabled = Settings.Secure.getString(
        ctx.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
if (!TextUtils.isEmpty(enabled)) {
    android.util.Log.w("CyberArmor", "accessibility services active: " + enabled);
}
```

It reads the system list of enabled accessibility services and logs them if any are present. This
is **detection + log only** — unlike other guards it does not currently call `tamper()`.

## How to enable

```bash
--accessibility        # add to any profile
--protection strict    # includes it
```

## Verification

```bash
# Enable any accessibility service in Settings, then launch:
adb logcat | grep -i CyberArmor    # "accessibility services active: <component list>"
```

Device-validated on the reference Redmi: PASS (no false positive; logs when a service is active).

## Caveats / limitations

- **Partial (🟡).** Detection + logging only. There is **no allowlist or kill policy yet** — the
  code comment notes a strict deployment could escalate to `tamper()` via an allowlist, but that
  policy is not implemented. As shipped, enabling this flag will not block a device with
  accessibility on.
- Legitimate assistive-tech users have accessibility services enabled, so any future kill policy
  must be allowlist-driven to avoid excluding them.
- Snapshot at boot; services enabled later are not re-checked.

## Related

- [Double-open detection (E4)](double-open-detection.md)
- [Anti-hijacking (E6)](anti-hijacking.md)
- [Roadmap](../roadmap.md)
