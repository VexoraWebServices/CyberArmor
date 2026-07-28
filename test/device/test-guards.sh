#!/usr/bin/env bash
# Add each opt-in guard individually on top of the default profile and assert the app still
# launches on a real (non-rooted, physical) device — i.e. the guard doesn't false-positive.
# Also checks that --log-suppress actually reduces log volume.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_artifacts

OUT="$ROOT/out/test-guard.apk"
overall=0

test_one() {
  local name="$1"; shift
  harden "$OUT" "$@" >/dev/null
  reinstall "$OUT"; launch; sleep 9
  local trig; trig="$(guard_triggered || true)"
  if is_running && [[ -z "$trig" ]]; then echo "PASS: $name (running, no false trigger)"
  else echo "FAIL: $name (${trig:-not running})"; overall=1; fi
}

test_one "E2 root-detection"     --root-detection
test_one "E3 emulator-detection" --emulator-detection
test_one "E4 double-open"        --double-open
test_one "E5 accessibility"      --accessibility
test_one "combined opt-ins"      --root-detection --emulator-detection --double-open --accessibility

echo ">> E8 log-suppression volume check"
harden "$OUT" >/dev/null;               reinstall "$OUT"; launch; sleep 9
P="$("$ADB" shell pidof "$PKG" | tr ' ' '\n' | head -1)"; OFF="$("$ADB" logcat -d | grep -c " $P " || true)"
harden "$OUT" --log-suppress >/dev/null; reinstall "$OUT"; launch; sleep 9
P="$("$ADB" shell pidof "$PKG" | tr ' ' '\n' | head -1)"; ON="$("$ADB" logcat -d | grep -c " $P " || true)"
echo "log lines: baseline=$OFF suppressed=$ON"
if (( ON * 2 < OFF )); then echo "PASS: log-suppression reduced volume"; else echo "FAIL: no meaningful reduction"; overall=1; fi

exit $overall
