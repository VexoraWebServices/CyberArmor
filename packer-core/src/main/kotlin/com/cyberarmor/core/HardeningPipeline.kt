package com.cyberarmor.core

import com.cyberarmor.core.axml.BinaryXml
import com.cyberarmor.core.crypto.AesGcm
import com.cyberarmor.core.crypto.DexPayload
import com.cyberarmor.core.crypto.ShellPatcher
import com.cyberarmor.core.sign.ApkSignerTool
import com.cyberarmor.core.sign.CertFingerprint
import com.cyberarmor.core.steps.ApkRepackager
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipFile

/**
 * Orchestrates the CyberArmor hardening pipeline. Mirrors the transformation observed in the
 * 360-Jiagu reference APK: original DEX pulled out, encrypted, and hidden behind a native
 * stub loader; manifest repointed at that stub; output re-aligned and re-signed.
 *
 * ```
 *   read dex + manifest -> encrypt payload -> patch manifest (binary AXML, surgical) ->
 *   repackage (raw zip, resources untouched) -> zipalign -> re-sign
 * ```
 *
 * No resource re-encoding happens, so apps with aapt2-only resources repackage cleanly.
 */
class HardeningPipeline(
    private val sdk: AndroidSdk = AndroidSdk.locate(),
) {
    private val repackager = ApkRepackager()
    private val signer = ApkSignerTool(sdk)

    fun harden(config: HardeningConfig): HardeningResult {
        require(config.inputApk.isFile) { "input APK not found: ${config.inputApk}" }
        val stubDex = config.stubDex
            ?: error("stubDex is required. Build it with shell-stub/build-stub.sh.")
        require(stubDex.isFile) { "stub dex not found: $stubDex" }

        val steps = mutableListOf<StepReport>()
        val work = config.workDir ?: Files.createTempDirectory("cyberarmor-").toFile()
        work.mkdirs()

        try {
            // 1. Read the original DEX and manifest straight out of the APK zip.
            val (dexBlobs, manifestBytes) = readApk(config.inputApk)
            require(dexBlobs.isNotEmpty()) { "no classes*.dex in ${config.inputApk.name}" }
            steps += StepReport(
                "read",
                "${dexBlobs.size} dex, ${dexBlobs.sumOf { it.size }} bytes",
            )

            // 2. Encrypt the DEX into the payload container. A fresh random KEK per build is baked
            // into the shell (below); the DEK is wrapped with it.
            val kek = AesGcm.newKey()
            val dek = AesGcm.newKey()
            val payload = DexPayload.pack(dexBlobs, dek, kek)
            steps += StepReport("encrypt", "AES-256-GCM, per-build KEK, payload=${payload.size} bytes")

            // 2b. D1 Assets Files Protection: encrypt matching assets with a DEK-derived key.
            val assetKey = deriveAssetKey(dek)
            val protectedAssets = if (config.protectedAssetGlobs.isEmpty()) emptyMap()
            else readAssets(config.inputApk, config.protectedAssetGlobs)
            val encAssets = LinkedHashMap<String, ByteArray>() // output entry -> ciphertext
            val assetSkip = HashSet<String>()                  // original entries to drop
            val protectedNames = ArrayList<String>()           // asset-relative names
            protectedAssets.forEach { (entry, bytes) ->
                val rel = entry.removePrefix("assets/")
                encAssets["assets/cyberarmor/enc/$rel"] = AesGcm.encrypt(assetKey, bytes)
                assetSkip += entry
                protectedNames += rel
            }
            if (protectedNames.isNotEmpty()) {
                steps += StepReport("protect-assets", "${protectedNames.size} asset(s) encrypted")
            }

            // 2c. B1/B2 SO Protection: encrypt the app's own native libs with a cert-bound key.
            // The on-disk ciphertext stays at lib/<abi>/<name> (so the loader still finds a file);
            // the shell decrypts it to an anonymous fd via the android_dlopen_ext hook at load time.
            val certSha = config.signing?.let { CertFingerprint.sha256Hex(it) } // C2 (also SO binding)
            val soKey = deriveSoKey(dek, certSha)
            val soStored = LinkedHashMap<String, ByteArray>() // lib/<abi>/<name> -> ciphertext
            val soNames = LinkedHashSet<String>()             // protected lib basenames
            if (config.protectNativeLibs) {
                readNativeLibs(config.inputApk).forEach { (entry, bytes) ->
                    soStored[entry] = AesGcm.encrypt(soKey, bytes)
                    soNames += entry.substringAfterLast('/')
                }
                if (soNames.isNotEmpty()) {
                    steps += StepReport("protect-so", "${soStored.size} lib(s), ${soNames.size} unique: ${soNames.joinToString(",")}")
                }
            }

            // 3. Patch the manifest (binary AXML) to boot into the stub.
            val patched = BinaryXml.setApplicationName(manifestBytes, config.stubApplicationClass)
            steps += StepReport(
                "patch-manifest",
                "application -> ${config.stubApplicationClass} " +
                    "(was ${patched.originalApplicationClass ?: "<default>"})",
            )

            // 4. Bootstrap + guard metadata the stub/native shell read at runtime.
            val p = config.protection
            val fingerprint = UUID.randomUUID().toString() // C4 unique file fingerprint
            val payloadSha = CertFingerprint.sha256Hex(payload) // C3 integrity
            val propsBytes = buildString {
                appendLine("cyberarmor.version=1")
                appendLine("cyberarmor.originalApplication=${patched.originalApplicationClass ?: ""}")
                appendLine("cyberarmor.dexCount=${dexBlobs.size}")
                appendLine("cyberarmor.payload=cyberarmor.payload")
                appendLine("cyberarmor.fingerprint=$fingerprint")
                appendLine("guard.payloadSha256=$payloadSha")
                certSha?.let { appendLine("guard.certSha256=$it") }
                appendLine("guard.signatureVerification=${p.signatureVerification && certSha != null}")
                appendLine("guard.fileIntegrityVerification=${p.fileIntegrityVerification}")
                appendLine("guard.debuggingDetection=${p.debuggingDetection}")
                appendLine("guard.antiPtrace=${p.antiPtrace}")
                appendLine("guard.antiReverseTools=${p.antiReverseTools}")
                appendLine("guard.screenCapturePrevention=${p.screenCapturePrevention}")
                appendLine("guard.antiHijacking=${p.antiHijacking}")
                appendLine("guard.rootDetection=${p.rootDetection}")
                appendLine("guard.emulatorDetection=${p.emulatorDetection}")
                appendLine("guard.doubleOpenDetection=${p.doubleOpenDetection}")
                appendLine("guard.accessibilityDetection=${p.accessibilityDetection}")
                appendLine("guard.logSuppression=${p.logSuppression}")
                appendLine("guard.protectedAssets=${protectedNames.joinToString(",")}")
                appendLine("guard.protectedSo=${soNames.joinToString(",")}")
            }.toByteArray()
            steps += StepReport(
                "guard",
                "fingerprint=${fingerprint.take(8)}… " +
                    "sig=${p.signatureVerification && certSha != null} integ=${p.fileIntegrityVerification} " +
                    "debug=${p.debuggingDetection} ptrace=${p.antiPtrace} frida=${p.antiReverseTools} " +
                    "root=${p.rootDetection} emu=${p.emulatorDetection} flagsecure=${p.screenCapturePrevention} " +
                    "hijack=${p.antiHijacking} dblopen=${p.doubleOpenDetection} a11y=${p.accessibilityDetection} " +
                    "logsuppress=${p.logSuppression}",
            )

            // 5. Repackage: strip original dex, inject stub + payload + native shells + enc assets.
            val deflated = buildMap {
                put("assets/cyberarmor.payload", payload)
                put("assets/cyberarmor.properties", propsBytes)
                putAll(encAssets)
            }
            val stored = config.nativeShells.mapKeys { (abi, _) -> "lib/$abi/libcyberarmor.so" }
                .mapValues { (_, so) -> ShellPatcher.patch(so.readBytes(), kek) } + // bake per-build KEK
                soStored // encrypted app libs replace originals

            val unsigned = work.resolve("hardened-unsigned.apk")
            repackager.repackage(
                input = config.inputApk,
                output = unsigned,
                patchedManifest = patched.bytes,
                stubDex = stubDex,
                storedEntries = stored,
                deflatedEntries = deflated,
                skipEntries = assetSkip,
            )
            steps += StepReport(
                "repackage",
                "stub dex + ${config.nativeShells.size} shell(s): ${config.nativeShells.keys.joinToString(",")}",
            )

            // 6. Align.
            val aligned = work.resolve("hardened-aligned.apk")
            signer.align(unsigned, aligned)
            steps += StepReport("zipalign", "4-byte aligned (-p for .so)")

            // 7. Sign (or leave aligned as the output).
            config.outputApk.parentFile?.mkdirs()
            aligned.copyTo(config.outputApk, overwrite = true)
            val signed = config.signing != null
            if (config.signing != null) {
                signer.sign(config.outputApk, config.signing)
                steps += StepReport(
                    "sign",
                    signer.verify(config.outputApk).lineSequence().firstOrNull() ?: "signed",
                )
            } else {
                steps += StepReport("sign", "SKIPPED (no signing config) — output will not install")
            }

            return HardeningResult(
                outputApk = config.outputApk,
                originalApplicationClass = patched.originalApplicationClass,
                encryptedDexCount = dexBlobs.size,
                payloadBytes = payload.size.toLong(),
                signed = signed,
                steps = steps,
            )
        } finally {
            if (!config.keepWorkDir && config.workDir == null) work.deleteRecursively()
        }
    }

    private fun readApk(apk: File): Pair<List<ByteArray>, ByteArray> {
        val dexRegex = Regex("classes\\d*\\.dex")
        val dex = sortedMapOf<String, ByteArray>()
        var manifest: ByteArray? = null
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                when {
                    dexRegex.matches(e.name) ->
                        dex[e.name] = zip.getInputStream(e).use { it.readBytes() }
                    e.name == "AndroidManifest.xml" ->
                        manifest = zip.getInputStream(e).use { it.readBytes() }
                }
            }
        }
        requireNotNull(manifest) { "no AndroidManifest.xml in ${apk.name}" }
        // Sort classes.dex first, then classes2, classes3, ... (natural dex order).
        val ordered = dex.entries.sortedBy { dexIndex(it.key) }.map { it.value }
        return ordered to manifest!!
    }

    private fun dexIndex(name: String): Int =
        Regex("classes(\\d*)\\.dex").find(name)?.groupValues?.get(1)
            ?.let { if (it.isEmpty()) 1 else it.toInt() } ?: Int.MAX_VALUE

    /** Reads APK asset entries matching any of [globs] (patterns are APK-relative paths). */
    private fun readAssets(apk: File, globs: List<String>): Map<String, ByteArray> {
        val matchers = globs.map { globToRegex(it) }
        val out = LinkedHashMap<String, ByteArray>()
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (e.isDirectory) continue
                if (e.name.startsWith("assets/") && matchers.any { it.matches(e.name) }) {
                    out[e.name] = zip.getInputStream(e).use { it.readBytes() }
                }
            }
        }
        return out
    }

    private fun globToRegex(glob: String): Regex {
        val sb = StringBuilder()
        for (c in glob) when (c) {
            '*' -> sb.append("[^/]*")
            '?' -> sb.append("[^/]")
            '.' -> sb.append("\\.")
            else -> sb.append(Regex.escape(c.toString()))
        }
        return Regex(sb.toString())
    }

    /** Asset key = SHA-256(DEK || "cyberarmor-assets"); the stub derives the same after unwrap. */
    private fun deriveAssetKey(dek: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256")
            .digest(dek + "cyberarmor-assets".toByteArray(Charsets.US_ASCII))

    /**
     * SO key = SHA-256(DEK || "cyberarmor-so" || certSha256). Binding to the signing cert makes a
     * lifted `.so` useless in a differently-signed app (B2 anti-theft). The stub derives the same
     * using the runtime cert hash — a re-signed (repackaged) app produces a different key.
     */
    private fun deriveSoKey(dek: ByteArray, certSha: String?): ByteArray =
        MessageDigest.getInstance("SHA-256")
            .digest(dek + "cyberarmor-so".toByteArray(Charsets.US_ASCII) +
                (certSha ?: "").toByteArray(Charsets.US_ASCII))

    /** Reads the app's own native libs under lib/ (every .so except the CyberArmor shell). */
    private fun readNativeLibs(apk: File): Map<String, ByteArray> {
        val re = Regex("lib/[^/]+/.+\\.so")
        val out = LinkedHashMap<String, ByteArray>()
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (!e.isDirectory && re.matches(e.name) &&
                    e.name.substringAfterLast('/') != "libcyberarmor.so"
                ) {
                    out[e.name] = zip.getInputStream(e).use { it.readBytes() }
                }
            }
        }
        return out
    }
}
