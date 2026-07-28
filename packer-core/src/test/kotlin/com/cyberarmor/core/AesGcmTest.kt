package com.cyberarmor.core

import com.cyberarmor.core.crypto.AesGcm
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test

/** A1/D1 crypto primitive: AES-256-GCM round-trip and tamper-evidence. */
class AesGcmTest {

    @Test
    fun `round trip restores plaintext`() {
        val key = AesGcm.newKey()
        val msg = "the quick brown fox".toByteArray()
        assertContentEquals(msg, AesGcm.decrypt(key, AesGcm.encrypt(key, msg)))
    }

    @Test
    fun `keys are 256-bit and random`() {
        val a = AesGcm.newKey()
        val b = AesGcm.newKey()
        assertTrue(a.size == 32 && b.size == 32)
        assertTrue(!a.contentEquals(b), "two fresh keys must differ")
    }

    @Test
    fun `wrong key fails the GCM tag`() {
        val ct = AesGcm.encrypt(AesGcm.newKey(), "secret".toByteArray())
        assertFailsWith<Exception> { AesGcm.decrypt(AesGcm.newKey(), ct) }
    }

    @Test
    fun `corrupted ciphertext is rejected`() {
        val key = AesGcm.newKey()
        val ct = AesGcm.encrypt(key, "secret".toByteArray())
        ct[ct.size - 1] = (ct[ct.size - 1] + 1).toByte() // flip a tag byte
        assertFailsWith<Exception> { AesGcm.decrypt(key, ct) }
    }

    @Test
    fun `iv is prepended so each encryption differs`() {
        val key = AesGcm.newKey()
        val msg = "same".toByteArray()
        assertTrue(!AesGcm.encrypt(key, msg).contentEquals(AesGcm.encrypt(key, msg)))
    }
}
