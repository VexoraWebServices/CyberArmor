#!/usr/bin/env bash
# D1: encrypt an asset the app reads through its own AssetManager.open(), then verify the app
# still runs (transparent decryption) with no FileNotFoundException for that asset.
# Usage: ./test-assets.sh [glob]   (default: "assets/*.json")
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_artifacts

GLOB="${1:-assets/*.json}"
OUT="$ROOT/out/test-assets.apk"

echo ">> hardening with --protect-asset \"$GLOB\""
harden "$OUT" --protect-asset "$GLOB" | grep -E "protect-assets|sign:" || true

echo ">> assert the matched asset is encrypted (moved under cyberarmor/enc/)"
if unzip -l "$OUT" | grep -q "assets/cyberarmor/enc/"; then echo "PASS: encrypted copy present"; else echo "FAIL: nothing encrypted"; exit 1; fi

reinstall "$OUT"; launch; sleep 13
fail=0
if is_running; then echo "PASS: app running with encrypted asset"; else echo "FAIL: app not running"; fail=1; fi
top_activity
if "$ADB" logcat -b crash -d 2>/dev/null | grep -iE "FileNotFoundException|FATAL" | head -3; then
  echo "FAIL: asset access broke"; fail=1
else
  echo "PASS: no FileNotFoundException — transparent decryption works"
fi
exit $fail
