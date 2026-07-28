package com.cyberarmor.core

import com.cyberarmor.core.steps.ApkRepackager
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

/**
 * Repackaging (used by C1/A1/D1): swap DEX + manifest, inject stub/shell/payload/enc-assets,
 * strip stale signatures, and — critically — preserve `resources.arsc` byte-for-byte
 * (the reason the pipeline avoids apktool/aapt2).
 */
class ApkRepackagerTest {

    private fun writeZip(f: File, entries: List<Triple<String, ByteArray, Int>>) {
        ZipOutputStream(f.outputStream()).use { out ->
            for ((name, bytes, method) in entries) {
                val e = ZipEntry(name).apply { setMethod(method) }
                if (method == ZipEntry.STORED) {
                    val crc = java.util.zip.CRC32().apply { update(bytes) }
                    e.size = bytes.size.toLong(); e.compressedSize = bytes.size.toLong(); e.crc = crc.value
                }
                out.putNextEntry(e); out.write(bytes); out.closeEntry()
            }
        }
    }

    private fun ZipFile.bytesOf(name: String): ByteArray? =
        getEntry(name)?.let { getInputStream(it).use { s -> s.readBytes() } }

    @Test
    fun `repackage swaps dex, patches manifest, strips signatures, preserves resources`(@TempDir dir: File) {
        val arsc = ByteArray(64) { it.toByteArray0() }
        val input = dir.resolve("in.apk")
        writeZip(
            input,
            listOf(
                Triple("AndroidManifest.xml", "OLD-MANIFEST".toByteArray(), ZipEntry.DEFLATED),
                Triple("classes.dex", "orig-dex-1".toByteArray(), ZipEntry.DEFLATED),
                Triple("classes2.dex", "orig-dex-2".toByteArray(), ZipEntry.DEFLATED),
                Triple("resources.arsc", arsc, ZipEntry.STORED),
                Triple("META-INF/MANIFEST.MF", "manifest".toByteArray(), ZipEntry.DEFLATED),
                Triple("META-INF/CERT.RSA", "sig".toByteArray(), ZipEntry.STORED),
                Triple("META-INF/androidx.core_core.version", "1.0".toByteArray(), ZipEntry.DEFLATED),
                Triple("assets/live.json", "{\"x\":1}".toByteArray(), ZipEntry.DEFLATED),
                Triple("res/a.png", "png".toByteArray(), ZipEntry.DEFLATED),
            ),
        )
        val stub = dir.resolve("classes.dex").apply { writeBytes("STUB-DEX".toByteArray()) }
        val out = dir.resolve("out.apk")

        ApkRepackager().repackage(
            input = input,
            output = out,
            patchedManifest = "NEW-MANIFEST".toByteArray(),
            stubDex = stub,
            storedEntries = mapOf("lib/arm64-v8a/libcyberarmor.so" to "SO".toByteArray()),
            deflatedEntries = mapOf(
                "assets/cyberarmor.payload" to "PAYLOAD".toByteArray(),
                "assets/cyberarmor/enc/live.json" to "CIPHER".toByteArray(),
            ),
            skipEntries = setOf("assets/live.json"),
        )

        ZipFile(out).use { z ->
            assertContentEquals("NEW-MANIFEST".toByteArray(), z.bytesOf("AndroidManifest.xml"))
            assertContentEquals("STUB-DEX".toByteArray(), z.bytesOf("classes.dex"))
            assertNull(z.getEntry("classes2.dex"), "original extra dex must be dropped")
            assertContentEquals(arsc, z.bytesOf("resources.arsc"), "resources must be byte-identical")
            assertEquals(ZipEntry.STORED, z.getEntry("resources.arsc").method)
            assertNull(z.getEntry("META-INF/MANIFEST.MF"))
            assertNull(z.getEntry("META-INF/CERT.RSA"), "stale signature must be stripped")
            assertNull(z.getEntry("META-INF/androidx.core_core.version"), "build metadata stripped")
            assertNull(z.getEntry("assets/live.json"), "skipped original asset must be absent")
            assertContentEquals("CIPHER".toByteArray(), z.bytesOf("assets/cyberarmor/enc/live.json"))
            assertContentEquals("PAYLOAD".toByteArray(), z.bytesOf("assets/cyberarmor.payload"))
            val so = z.getEntry("lib/arm64-v8a/libcyberarmor.so")
            assertNotNull(so); assertEquals(ZipEntry.STORED, so.method, "native libs must be STORED for zipalign -p")
            assertContentEquals("png".toByteArray(), z.bytesOf("res/a.png"), "unrelated entries preserved")
        }
    }

    private fun Int.toByteArray0(): Byte = (this and 0xFF).toByte()
}
