# shell-stub — StubApp bootstrap (classes.dex)

The tiny Application the hardened manifest boots into. Build: `./build-stub.sh` → `build/classes.dex`.

Boot path: load libcyberarmor.so → anti-debug → read `assets/cyberarmor.payload` →
get KEK from native, unwrap DEK, AES-GCM decrypt DEX → inject DEX into the app classloader
→ re-create the app's original Application via ActivityThread reflection.

TODO for production: API<26 (DexClassLoader) fallback, content-provider re-init,
multi-process handling.
