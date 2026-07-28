#!/usr/bin/env bash
# Verify a hardened APK has the expected 360-Jiagu-style structure and valid signatures.
# Usage: ./verify-structure.sh [hardened.apk]   (defaults to hardening the input first)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

APKOUT="${1:-}"
if [[ -z "$APKOUT" ]]; then
  require_artifacts
  APKOUT="$ROOT/out/test-structure.apk"
  harden "$APKOUT" --protection default >/dev/null
fi

BT="$(ls -d "$SDK"/build-tools/*/ | sort -V | tail -1)"
fail=0
check() { if eval "$2"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi; }

check "single stub classes.dex"        "[[ \$(unzip -l '$APKOUT' | grep -cE 'classes[0-9]*\.dex') -eq 1 ]]"
check "encrypted DEX payload present"  "unzip -l '$APKOUT' | grep -q 'assets/cyberarmor.payload'"
check "guard metadata present"         "unzip -l '$APKOUT' | grep -q 'assets/cyberarmor.properties'"
check "native shell injected (arm64)"  "unzip -l '$APKOUT' | grep -q 'lib/arm64-v8a/libcyberarmor.so'"
check "manifest application=StubApp"   "aapt dump xmltree '$APKOUT' AndroidManifest.xml 2>/dev/null | grep -q 'com.cyberarmor.stub.StubApp'"
check "no plaintext original dex leak" "! unzip -p '$APKOUT' assets/cyberarmor.payload | head -c4 | grep -q 'dex'"
check "apksigner verifies (v2/v3)"     "'$BT/apksigner' verify '$APKOUT' >/dev/null 2>&1"

exit $fail
