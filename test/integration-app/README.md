# Integration app — D2 end-to-end

A minimal app that **calls `CyberArmorStorage` from its own code** (`MainActivity`). It proves the
real production path that a self-test inside the shell cannot: after hardening, the app's Activity
lives in the encrypted/injected DEX and must resolve `com.cyberarmor.stub.CyberArmorStorage`
(provided by the shell) through the merged classloader, then round-trip encrypted data.

This is also the test that first exposed the `InternalError: register dex file with multiple class
loaders` injection bug — the IPTV sample apps didn't trip it, a real consumer app did.

## Integration pattern
The app compiles against `CyberArmorStorage` but does **not** ship it — `build.sh` dexes only
`MainActivity`, so `CyberArmorStorage` is provided at runtime by the shell. In a real app, add the
`CyberArmorStorage` source (or a provided/`compileOnly` jar) to your build; do not bundle it.

## Run
```bash
./gradlew :packer-cli:installDist
./shell-native/build-native.sh && ./shell-stub/build-stub.sh
test/integration-app/build.sh          # PASS = "APP-CALL readback=SECRET-42 pref=alice"
```

The on-disk data is ciphertext:
```bash
adb shell run-as com.cyberarmor.storagetest cat files/cyberarmor-secure/token.bin | xxd  # not "SECRET-42"
```
