# shell-native — libcyberarmor.so

Native protection shell loaded on-device by `com.cyberarmor.stub.StubApp`.

Build: `./build-native.sh` → `build/<abi>/libcyberarmor.so` (arm64-v8a, armeabi-v7a, x86_64, x86).

MVP exports:
- `nativeAntiDebug()` — ptrace + `/proc/self/status` TracerPid check.
- `nativeKek()` — returns the key-encrypting-key (KEK) so the DEK never sits in DEX.

Roadmap: per-build KEK baking, move AES decrypt into native, anti-Frida/Xposed,
APK signing-cert verification (anti-tamper), root/emulator detection, LLVM obfuscation.
The current KEK is a placeholder matching `DexPayload.DEFAULT_KEK` — not a real secret.
