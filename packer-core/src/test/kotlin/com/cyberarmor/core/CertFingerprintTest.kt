package com.cyberarmor.core

import com.cyberarmor.core.sign.CertFingerprint
import java.security.MessageDigest
import kotlin.test.assertEquals
import org.junit.jupiter.api.Test

/** C2 signature verification: the cert hash the packer bakes in must equal the runtime hash. */
class CertFingerprintTest {

    @Test
    fun `sha256Hex matches a known vector`() {
        // SHA-256("") = e3b0c442...
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            CertFingerprint.sha256Hex(ByteArray(0)),
        )
    }

    @Test
    fun `sha256Hex is lowercase hex of the digest`() {
        val bytes = "cyberarmor".toByteArray()
        val expected = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        assertEquals(expected, CertFingerprint.sha256Hex(bytes))
        assertEquals(64, CertFingerprint.sha256Hex(bytes).length)
    }
}
