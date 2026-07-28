#!/usr/bin/env bash
# Harden the input APK with a profile, install, launch, and assert it runs without a guard-kill.
# Usage: ./harden-and-launch.sh [none|default|strict|anti-ptrace]   (default: default)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_artifacts

PROFILE="${1:-default}"
OUT="$ROOT/out/test-$PROFILE.apk"
WAIT=14

case "$PROFILE" in
  none|default|strict) FLAGS=(--protection "$PROFILE") ;;
  anti-ptrace)         FLAGS=(--protection default --anti-ptrace); WAIT=26 ;;
  *) echo "unknown profile: $PROFILE"; exit 2 ;;
esac

echo ">> hardening ($PROFILE)"; harden "$OUT" "${FLAGS[@]}" | grep -E "guard:|sign:" || true
echo ">> install + launch"; reinstall "$OUT"; launch
echo ">> waiting ${WAIT}s"; sleep "$WAIT"

FAIL=0
if is_running; then echo "PASS: process running"; else echo "FAIL: process not running"; FAIL=1; fi
top_activity
TRIG="$(guard_triggered || true)"; [[ -n "$TRIG" ]] && { echo "FAIL: $TRIG"; FAIL=1; }
"$ADB" logcat -b crash -d 2>/dev/null | grep -iE "FATAL|ANR in $PKG" | head -3 && FAIL=1 || echo "PASS: no crash/ANR"
exit $FAIL
