package com.cyberarmor.core

import com.cyberarmor.core.axml.BinaryXml
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

/**
 * C1/manifest-patch: the binary-AXML editor must set/insert `application android:name`.
 * The INSERT path must keep attributes sorted by resource id — otherwise Android's runtime
 * parser silently ignores the attribute (this is exactly the bug that made a hardened app
 * fall back to the default Application on-device).
 */
class BinaryXmlTest {

    private val ANDROID_URI = "http://schemas.android.com/apk/res/android"
    private val STUB = "com.cyberarmor.stub.StubApp"

    @Test
    fun `replaces an existing application name and reports the original`() {
        val m = Axml.manifest(existingAppClass = "com.example.App")
        val r = BinaryXml.setApplicationName(m, STUB)
        assertEquals("com.example.App", r.originalApplicationClass)
        // Round-trip: patching again must now find our stub as the existing value.
        val r2 = BinaryXml.setApplicationName(r.bytes, "x.Y")
        assertEquals(STUB, r2.originalApplicationClass)
    }

    @Test
    fun `inserts application name when absent, in resource-id-sorted order`() {
        val m = Axml.manifest(existingAppClass = null) // only android:theme present
        val r = BinaryXml.setApplicationName(m, STUB)
        assertNull(r.originalApplicationClass, "no original app class")

        // The inserted android:name (resId 0x01010003) must sort AFTER android:theme (0x01010000).
        val order = Axml.applicationAttrResIds(r.bytes)
        assertEquals(listOf(0x01010000, 0x01010003), order, "attributes must be resId-ascending")

        // And it must be findable as an existing attribute on a second pass.
        assertEquals(STUB, BinaryXml.setApplicationName(r.bytes, "z.Z").originalApplicationClass)
    }

    // ---- minimal binary-XML (AXML) builder/reader for the test -----------------

    private object Axml {
        // Fixed string pool: 0=theme, 1=name, 2=application, 3=android-uri, [4=appClass]
        private const val URI = "http://schemas.android.com/apk/res/android"
        private val RESMAP = intArrayOf(0x01010000, 0x01010003) // theme, name

        fun manifest(existingAppClass: String?): ByteArray {
            val strings = mutableListOf("theme", "name", "application", URI)
            existingAppClass?.let { strings.add(it) }

            val pool = stringPool(strings)
            val resmap = chunk(0x0180, ByteArrayOutputStream().also { b ->
                le(b).also { for (id in RESMAP) it.putInt(id) }
            }.toByteArray(), headerSize = 8)

            val attrs = ByteArrayOutputStream()
            // android:theme reference
            attr(attrs, ns = 3, name = 0, raw = -1, dataType = 0x01, data = 0x7f010000)
            // android:name string (only when present)
            if (existingAppClass != null) attr(attrs, ns = 3, name = 1, raw = 4, dataType = 0x03, data = 4)
            val attrCount = if (existingAppClass != null) 2 else 1

            val elemBody = ByteArrayOutputStream()
            le(elemBody).apply {
                putInt(1)            // lineNumber
                putInt(-1)           // comment
                putInt(-1)           // ns
                putInt(2)            // name = "application"
                putShort(0x14)       // attributeStart
                putShort(0x14)       // attributeSize
                putShort(attrCount.toShort())
                putShort(0); putShort(0); putShort(0) // id/class/style
            }
            elemBody.write(attrs.toByteArray())
            val startElem = chunk(0x0102, elemBody.toByteArray(), headerSize = 16)

            val endBody = ByteArrayOutputStream()
            le(endBody).apply { putInt(1); putInt(-1); putInt(-1); putInt(2) }
            val endElem = chunk(0x0103, endBody.toByteArray(), headerSize = 16)

            val body = pool + resmap + startElem + endElem
            val total = 8 + body.size
            val out = ByteArrayOutputStream()
            le(out).apply { putShort(0x0003); putShort(8); putInt(total) }
            out.write(body)
            return out.toByteArray()
        }

        /** Parse the output: return the application element's attribute resIds in order. */
        fun applicationAttrResIds(m: ByteArray): List<Int> {
            val buf = ByteBuffer.wrap(m).order(ByteOrder.LITTLE_ENDIAN)
            val poolSize = buf.getInt(12)
            var pos = 8 + poolSize
            while (pos + 8 <= m.size) {
                val type = buf.getShort(pos).toInt() and 0xFFFF
                val size = buf.getInt(pos + 4)
                if (type == 0x0102 && buf.getInt(pos + 20) == 2) { // start element "application"
                    val count = buf.getShort(pos + 28).toInt() and 0xFFFF
                    val start = pos + 36
                    return (0 until count).map {
                        val nameIdx = buf.getInt(start + it * 20 + 4)
                        RESMAP.getOrElse(nameIdx) { 0 }
                    }
                }
                pos += size
            }
            error("no application element")
        }

        private fun attr(o: ByteArrayOutputStream, ns: Int, name: Int, raw: Int, dataType: Int, data: Int) {
            le(o).apply {
                putInt(ns); putInt(name); putInt(raw)
                putShort(8); put(0); put(dataType); putInt(data)
            }
        }

        private fun stringPool(strings: List<String>): ByteArray {
            val offsets = ByteArrayOutputStream()
            val data = ByteArrayOutputStream()
            for (s in strings) {
                le(offsets).putInt(data.size())
                le(data).apply {
                    putShort(s.length.toShort())
                    for (c in s) putShort(c.code.toShort())
                    putShort(0)
                }
            }
            while (data.size() % 4 != 0) data.write(0)
            val stringsStart = 28 + strings.size * 4
            val bodyOut = ByteArrayOutputStream()
            le(bodyOut).apply {
                putInt(strings.size) // stringCount
                putInt(0)            // styleCount
                putInt(0)            // flags = UTF-16
                putInt(stringsStart)
                putInt(0)            // stylesStart
            }
            bodyOut.write(offsets.toByteArray()); bodyOut.write(data.toByteArray())
            return chunk(0x0001, bodyOut.toByteArray(), headerSize = 28)
        }

        /** Wrap [body] (which starts right after the 8-byte ResChunk_header) in a chunk. */
        private fun chunk(type: Int, body: ByteArray, headerSize: Int): ByteArray {
            val size = 8 + body.size
            val out = ByteArrayOutputStream()
            le(out).apply { putShort(type.toShort()); putShort(headerSize.toShort()); putInt(size) }
            out.write(body)
            return out.toByteArray()
        }

        private fun le(o: ByteArrayOutputStream) = LeWriter(o)
    }

    /** Tiny little-endian writer over a ByteArrayOutputStream. */
    private class LeWriter(private val o: ByteArrayOutputStream) {
        fun putShort(v: Short): LeWriter { o.write(v.toInt() and 0xFF); o.write((v.toInt() shr 8) and 0xFF); return this }
        fun put(v: Int): LeWriter { o.write(v and 0xFF); return this }
        fun putInt(v: Int): LeWriter {
            o.write(v and 0xFF); o.write((v shr 8) and 0xFF); o.write((v shr 16) and 0xFF); o.write((v shr 24) and 0xFF); return this
        }
    }

    init { assertTrue(ANDROID_URI.isNotEmpty()) }
}
