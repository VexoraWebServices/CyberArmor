package com.cyberarmor.core.axml

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal surgical editor for Android binary XML (AXML), used to repoint an APK's
 * `<application android:name>` at the CyberArmor stub loader **without touching resources**.
 *
 * Only two edits are supported, which is all the packer needs:
 *  - replace the value of an existing `application` `android:name`
 *  - insert `android:name` when the app declares no custom Application class
 *
 * Both work by appending one string to the pool (indices stay stable) and editing the
 * `application` start-element in place. Styles are not supported (manifests never carry them).
 *
 * Reference: AOSP `ResourceTypes.h` (ResChunk_header, ResStringPool_header, ResXMLTree_node).
 */
object BinaryXml {

    private const val TYPE_XML = 0x0003
    private const val TYPE_STRING_POOL = 0x0001
    private const val TYPE_RESOURCE_MAP = 0x0180
    private const val TYPE_START_ELEMENT = 0x0102
    private const val UTF8_FLAG = 0x0100
    private const val ATTR_TYPE_STRING = 0x03
    private const val ANDROID_URI = "http://schemas.android.com/apk/res/android"

    data class Result(val bytes: ByteArray, val originalApplicationClass: String?)

    fun setApplicationName(manifest: ByteArray, stubClass: String): Result {
        val buf = ByteBuffer.wrap(manifest).order(ByteOrder.LITTLE_ENDIAN)

        require(buf.getShort(0).toInt() and 0xFFFF == TYPE_XML) { "not a binary XML file" }
        // --- string pool ---
        val poolOff = 8
        require(buf.getShort(poolOff).toInt() and 0xFFFF == TYPE_STRING_POOL) { "expected string pool" }
        val poolSize = buf.getInt(poolOff + 4)
        val stringCount = buf.getInt(poolOff + 8)
        val styleCount = buf.getInt(poolOff + 12)
        val flags = buf.getInt(poolOff + 16)
        val stringsStart = buf.getInt(poolOff + 20)
        require(styleCount == 0) { "styled string pools are not supported" }
        val utf8 = flags and UTF8_FLAG != 0

        val strings = readStrings(buf, poolOff, stringCount, stringsStart, utf8)
        val nameIdx = strings.indexOf("name")
        require(nameIdx >= 0) { "no \"name\" string in pool; unusual manifest" }
        val androidUriIdx = strings.indexOf(ANDROID_URI)

        // Append the stub class name; its index is the old count.
        val stubIdx = stringCount
        val newPool = appendString(buf, poolOff, poolSize, stringCount, stringsStart, utf8, stubClass)

        // Tail = everything after the original pool (resource map + nodes), copied verbatim
        // then edited. Offsets are relative to tail start.
        val tailStart = poolOff + poolSize
        val tail = manifest.copyOfRange(tailStart, manifest.size)
        val edit = editApplication(tail, strings, nameIdx, androidUriIdx, stubIdx)

        // Reassemble: XML header (8) + new pool + edited tail.
        val total = 8 + newPool.size + edit.tail.size
        val out = ByteArrayOutputStream(total)
        val header = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
        header.putShort(TYPE_XML.toShort()); header.putShort(8); header.putInt(total)
        out.write(header.array())
        out.write(newPool)
        out.write(edit.tail)
        return Result(out.toByteArray(), edit.originalClass)
    }

    private data class TailEdit(val tail: ByteArray, val originalClass: String?)

    private fun editApplication(
        tail: ByteArray,
        strings: List<String>,
        nameIdx: Int,
        androidUriIdx: Int,
        stubIdx: Int,
    ): TailEdit {
        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        val resMap = readResourceMap(buf, tail.size)
        var pos = 0
        while (pos + 8 <= tail.size) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val size = buf.getInt(pos + 4)
            require(size > 0) { "zero-size chunk at $pos" }
            if (type == TYPE_START_ELEMENT) {
                val name = buf.getInt(pos + 20)
                if (strings.getOrNull(name) == "application") {
                    return patchElement(tail, pos, strings, nameIdx, androidUriIdx, stubIdx, resMap)
                }
            }
            pos += size
        }
        error("no <application> element found in manifest")
    }

    /** The XML resource-map chunk: resource id for the first N string-pool entries (0 if none). */
    private fun readResourceMap(buf: ByteBuffer, tailSize: Int): IntArray {
        var pos = 0
        while (pos + 8 <= tailSize) {
            val type = buf.getShort(pos).toInt() and 0xFFFF
            val size = buf.getInt(pos + 4)
            if (size <= 0) break
            if (type == TYPE_RESOURCE_MAP) {
                val count = (size - 8) / 4
                return IntArray(count) { buf.getInt(pos + 8 + it * 4) }
            }
            if (type == TYPE_START_ELEMENT) break // resource map always precedes elements
            pos += size
        }
        return IntArray(0)
    }

    private fun patchElement(
        tail: ByteArray,
        elem: Int,
        strings: List<String>,
        nameIdx: Int,
        androidUriIdx: Int,
        stubIdx: Int,
        resMap: IntArray,
    ): TailEdit {
        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        val attrCount = buf.getShort(elem + 28).toInt() and 0xFFFF
        val attrsStart = elem + 36 // node(16) + ext to first attr (attributeStart = 0x14)

        // Look for an existing android:name attribute -> replace value in place (no reorder).
        for (i in 0 until attrCount) {
            val a = attrsStart + i * 20
            val ns = buf.getInt(a)
            val nm = buf.getInt(a + 4)
            if (nm == nameIdx && ns == androidUriIdx) {
                val original = strings.getOrNull(buf.getInt(a + 16)) // typed data string ref
                buf.putInt(a + 8, stubIdx)
                buf.putInt(a + 16, stubIdx)
                return TailEdit(tail, original)
            }
        }

        // Insert android:name. Android's runtime parser binary-searches attributes by resource
        // id, so the array MUST stay sorted by resId ascending (resId 0 sorts last). Inserting
        // at the wrong spot makes PackageManager silently ignore the attribute.
        require(androidUriIdx >= 0) { "android namespace URI missing; cannot insert android:name" }
        val newResId = resMap.getOrElse(nameIdx) { 0 }
        var insIdx = attrCount
        for (i in 0 until attrCount) {
            val attrNameIdx = buf.getInt(attrsStart + i * 20 + 4)
            val resId = resMap.getOrElse(attrNameIdx) { 0 }
            val sortsAfterNew = (resId == 0) || (java.lang.Integer.compareUnsigned(resId, newResId) > 0)
            if (sortsAfterNew) { insIdx = i; break }
        }
        val insertAt = attrsStart + insIdx * 20

        val attr = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
        attr.putInt(androidUriIdx)     // ns
        attr.putInt(nameIdx)           // name
        attr.putInt(stubIdx)           // rawValue
        attr.putShort(8)               // typed size
        attr.put(0)                    // res0
        attr.put(ATTR_TYPE_STRING.toByte())
        attr.putInt(stubIdx)           // data

        val out = ByteArray(tail.size + 20)
        System.arraycopy(tail, 0, out, 0, insertAt)
        System.arraycopy(attr.array(), 0, out, insertAt, 20)
        System.arraycopy(tail, insertAt, out, insertAt + 20, tail.size - insertAt)

        val ob = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        ob.putInt(elem + 4, buf.getInt(elem + 4) + 20)               // element chunkSize += 20
        ob.putShort(elem + 28, (attrCount + 1).toShort())            // attributeCount += 1
        // Shift the 1-based id/class/style indices if the insertion landed at/before them.
        for (off in intArrayOf(30, 32, 34)) {
            val si = buf.getShort(elem + off).toInt() and 0xFFFF
            if (si != 0 && si > insIdx) ob.putShort(elem + off, (si + 1).toShort())
        }
        return TailEdit(out, null)
    }

    // ---- string pool helpers ------------------------------------------------

    private fun readStrings(
        buf: ByteBuffer,
        poolOff: Int,
        count: Int,
        stringsStart: Int,
        utf8: Boolean,
    ): List<String> {
        val offsetsBase = poolOff + 28
        val dataBase = poolOff + stringsStart
        return (0 until count).map { i ->
            val off = buf.getInt(offsetsBase + i * 4)
            decodeString(buf, dataBase + off, utf8)
        }
    }

    private fun decodeString(buf: ByteBuffer, at: Int, utf8: Boolean): String {
        return if (utf8) {
            var p = at
            // Skip UTF-16 length, then read byte length (both may use a high-bit continuation).
            p = skipLen8(buf, p)
            val (byteLen, p2) = readLen8(buf, p)
            val bytes = ByteArray(byteLen)
            for (j in 0 until byteLen) bytes[j] = buf.get(p2 + j)
            String(bytes, Charsets.UTF_8)
        } else {
            var len = buf.getShort(at).toInt() and 0xFFFF
            var p = at + 2
            if (len and 0x8000 != 0) {
                len = ((len and 0x7FFF) shl 16) or (buf.getShort(p).toInt() and 0xFFFF)
                p += 2
            }
            val chars = CharArray(len)
            for (j in 0 until len) chars[j] = buf.getShort(p + j * 2).toInt().toChar()
            String(chars)
        }
    }

    private fun skipLen8(buf: ByteBuffer, p: Int): Int {
        val v = buf.get(p).toInt() and 0xFF
        return if (v and 0x80 != 0) p + 2 else p + 1
    }

    private fun readLen8(buf: ByteBuffer, p: Int): Pair<Int, Int> {
        val v = buf.get(p).toInt() and 0xFF
        return if (v and 0x80 != 0) {
            val v2 = buf.get(p + 1).toInt() and 0xFF
            Pair(((v and 0x7F) shl 8) or v2, p + 2)
        } else {
            Pair(v, p + 1)
        }
    }

    /** Rebuild the string pool chunk with [newString] appended at the end. */
    private fun appendString(
        buf: ByteBuffer,
        poolOff: Int,
        poolSize: Int,
        count: Int,
        stringsStart: Int,
        utf8: Boolean,
        newString: String,
    ): ByteArray {
        val oldOffsetsBase = poolOff + 28
        val oldDataBase = poolOff + stringsStart
        val oldDataLen = poolSize - stringsStart

        val encoded = if (utf8) encodeUtf8(newString) else encodeUtf16(newString)

        val newCount = count + 1
        val newStringsStart = 28 + newCount * 4
        var dataLen = oldDataLen + encoded.size
        val pad = (4 - (newStringsStart + dataLen) % 4) % 4
        dataLen += pad
        val newPoolSize = newStringsStart + dataLen

        val out = ByteBuffer.allocate(newPoolSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(TYPE_STRING_POOL.toShort())
        out.putShort(28)
        out.putInt(newPoolSize)
        out.putInt(newCount)
        out.putInt(0)                       // styleCount
        out.putInt(buf.getInt(poolOff + 16)) // flags
        out.putInt(newStringsStart)         // stringsStart
        out.putInt(0)                       // stylesStart

        // Existing offsets unchanged (relative to data start); new one points past old data.
        for (i in 0 until count) out.putInt(buf.getInt(oldOffsetsBase + i * 4))
        out.putInt(oldDataLen)

        // Old string data verbatim, then the new string, then padding.
        for (i in 0 until oldDataLen) out.put(buf.get(oldDataBase + i))
        out.put(encoded)
        repeat(pad) { out.put(0) }
        return out.array()
    }

    private fun encodeUtf16(s: String): ByteArray {
        val out = ByteBuffer.allocate(2 + s.length * 2 + 2).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(s.length.toShort())
        for (c in s) out.putShort(c.code.toShort())
        out.putShort(0)
        return out.array()
    }

    private fun encodeUtf8(s: String): ByteArray {
        val bytes = s.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(s.length and 0xFF)   // UTF-16 length (chars); assumes < 128 for scaffold names
        out.write(bytes.size and 0xFF) // byte length
        out.write(bytes)
        out.write(0)
        return out.toByteArray()
    }
}
