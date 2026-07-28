package com.cyberarmor.core

import com.cyberarmor.core.crypto.AesGcm
import com.cyberarmor.core.crypto.DexPayload
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Test

class DexPayloadTest {

    @Test
    fun `pack then unpack restores the original dex blobs`() {
        val dexes = listOf(
            "classes.dex".toByteArray() + ByteArray(1000) { it.toByte() },
            "classes2.dex".toByteArray() + ByteArray(37) { (it * 7).toByte() },
        )
        val dek = AesGcm.newKey()
        val kek = DexPayload.DEFAULT_KEK

        val payload = DexPayload.pack(dexes, dek, kek)
        val restored = DexPayload.unpack(payload, kek)

        assertEquals(2, restored.size)
        assertContentEquals(dexes[0], restored[0])
        assertContentEquals(dexes[1], restored[1])
    }

    @Test
    fun `wrong KEK fails to unwrap`() {
        val payload = DexPayload.pack(listOf(ByteArray(16)), AesGcm.newKey(), DexPayload.DEFAULT_KEK)
        val wrongKek = ByteArray(32) { 0x7 }
        assertFailsWith<Exception> { DexPayload.unpack(payload, wrongKek) }
    }

    @Test
    fun `aes gcm round trips`() {
        val key = AesGcm.newKey()
        val msg = "hello cyberarmor".toByteArray()
        assertContentEquals(msg, AesGcm.decrypt(key, AesGcm.encrypt(key, msg)))
    }
}
