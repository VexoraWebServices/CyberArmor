package com.cyberarmor.core

import java.io.File

/**
 * Signing material for the re-signing step. A repacked APK's original signature is always
 * invalidated, so the hardened output must be re-signed before it will install.
 */
data class SigningConfig(
    val keystore: File,
    val keystorePassword: String,
    val keyAlias: String,
    val keyPassword: String = keystorePassword,
    /** v1 (JAR) signing — needed for devices below Android 7. */
    val v1Enabled: Boolean = true,
    /** v2 signing (APK Signature Scheme v2) — Android 7+. */
    val v2Enabled: Boolean = true,
    /** v3 signing (key rotation) — Android 9+. */
    val v3Enabled: Boolean = true,
)

/**
 * Runtime self-protection toggles (RASP). Each maps to a 360-Jiagu feature and is baked into
 * the hardened APK's guard metadata, which the native shell + stub enforce at launch.
 *
 * `kill*` flags mean "terminate the process on detection". Root/emulator default OFF because
 * they cause false positives on legitimate devices; enable per deployment.
 */
data class ProtectionOptions(
    val signatureVerification: Boolean = true,   // C2
    val fileIntegrityVerification: Boolean = true, // C3 (implies repackaging prevention C1)
    val debuggingDetection: Boolean = true,      // E1
    val antiReverseTools: Boolean = true,        // B4 (Frida/Xposed)
    val screenCapturePrevention: Boolean = true, // E7
    val antiHijacking: Boolean = true,           // E6 (filterTouchesWhenObscured) — safe default
    // ---- opt-in (may reject legitimate environments or destabilize some apps) ----
    val antiPtrace: Boolean = false,             // B3 — PTRACE watcher; can ANR ART, test per app
    val rootDetection: Boolean = false,          // E2
    val emulatorDetection: Boolean = false,      // E3
    val doubleOpenDetection: Boolean = false,    // E4 (clone/dual-instance)
    val accessibilityDetection: Boolean = false, // E5 (detect a11y automation)
    val logSuppression: Boolean = false,         // E8 (silence logcat)
) {
    companion object {
        /** Security-critical guards on; opt-in/environment guards off (compatibility-safe). */
        val DEFAULT = ProtectionOptions()

        /** Everything on — strictest, may reject rooted/emulated/instrumented devices. */
        val STRICT = ProtectionOptions(
            antiPtrace = true, rootDetection = true, emulatorDetection = true,
            doubleOpenDetection = true, accessibilityDetection = true, logSuppression = true,
        )

        /** No runtime guards — packing/encryption only. */
        val NONE = ProtectionOptions(
            signatureVerification = false, fileIntegrityVerification = false,
            debuggingDetection = false, antiPtrace = false, antiReverseTools = false,
            screenCapturePrevention = false, antiHijacking = false,
        )
    }
}

/**
 * Inputs to a single hardening run.
 *
 * @property inputApk     the raw, unprotected APK to harden
 * @property outputApk    where the hardened APK is written
 * @property stubDex      the compiled StubApp bootstrap (classes.dex from shell-stub/)
 * @property nativeShells map of ABI -> libcyberarmor.so, injected under assets/ per-ABI
 * @property stubApplicationClass fully-qualified stub Application the manifest points to
 * @property signing      optional; if null the output is left unsigned (debug pipelines only)
 * @property protection   runtime self-protection toggles baked into the guard metadata
 */
data class HardeningConfig(
    val inputApk: File,
    val outputApk: File,
    val stubDex: File? = null,
    val nativeShells: Map<String, File> = emptyMap(),
    val stubApplicationClass: String = "com.cyberarmor.stub.StubApp",
    val signing: SigningConfig? = null,
    val protection: ProtectionOptions = ProtectionOptions.DEFAULT,
    /**
     * D1 Assets Files Protection: glob patterns against the APK-relative asset path
     * (for example "assets/config" followed by a wildcard and ".json"). Matching entries are
     * AES-encrypted at pack time and decrypted at runtime via CyberArmorAssets.
     * Empty = protect nothing. Wildcards: `*` (non-slash run) and `?` (one non-slash).
     */
    val protectedAssetGlobs: List<String> = emptyList(),
    /**
     * B1/B2 SO Protection: encrypt the app's own native libraries under lib/ (every `.so`
     * except the injected `libcyberarmor.so`). The on-disk copy becomes ciphertext; the shell
     * decrypts each lib to an anonymous fd and loads it via `android_dlopen_ext` when the app
     * calls `System.loadLibrary`. The SO key is bound to the signing certificate (anti-theft),
     * so a lifted `.so` is useless in a differently-signed app.
     */
    val protectNativeLibs: Boolean = false,
    /** Directory for intermediate artifacts; a temp dir is used when null. */
    val workDir: File? = null,
    val keepWorkDir: Boolean = false,
)
