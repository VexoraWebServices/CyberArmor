#!/usr/bin/env bash
# Build cyberarmor-runtime.jar — the compile-time API for apps that use CyberArmor's runtime
# helpers (CyberArmorStorage, CyberArmorAssets). Add it to your app as a *compileOnly* /
# 'provided' dependency: it lets your code compile, and the real implementation is supplied at
# runtime by the injected shell. Do NOT bundle it in the app.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$SDK" && -f "$ROOT/local.properties" ]]; then
  SDK="$(grep -E '^sdk.dir=' "$ROOT/local.properties" | cut -d= -f2-)"
fi
PLAT="$(ls -d "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"

OUT="$HERE/build"; rm -rf "$OUT/jar-classes"; mkdir -p "$OUT/jar-classes"
echo ">> javac"
javac -source 8 -target 8 -bootclasspath "$PLAT" -d "$OUT/jar-classes" \
  $(find "$HERE/src" -name '*.java') 2>/dev/null
echo ">> jar"
(cd "$OUT/jar-classes" && jar cf "$OUT/cyberarmor-runtime.jar" com)
echo "   -> $OUT/cyberarmor-runtime.jar"
