package com.cyberarmor.core.crypto

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * Encrypted container for the original DEX files.
 *
 * On-disk layout of the final payload asset (`assets/cyberarmor.payload`):
 * ```
 *   magic   : 4 bytes  = "CAP1"
 *   wrapDek : int len + bytes   -> DEK (data key) wrapped with the KEK via AES-GCM
 *   body    : int len + bytes   -> AES-GCM(DEK) over the plaintext DEX container below
 * ```
 * Plaintext DEX container (before encryption):
 * ```
 *   magic   : 4 bytes  = "CADX"
 *   count   : int
 *   repeat  : int len + dex bytes
 * ```
 *
 * KEK (key-encrypting-key) lives in the native shell so the raw DEK never sits in the DEX.
 * SECURITY NOTE: the default KEK here is a placeholder for the scaffold. Production must bake
 * a unique KEK into a freshly compiled shell per build (see shell-native/README).
 */
object DexPayload {
    private val PAYLOAD_MAGIC = "CAP1".toByteArray(Charsets.US_ASCII)
    private val CONTAINER_MAGIC = "CADX".toByteArray(Charsets.US_ASCII)

    fun pack(dexBlobs: List<ByteArray>, dek: ByteArray, kek: ByteArray): ByteArray {
        val container = ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use { d ->
                d.write(CONTAINER_MAGIC)
                d.writeInt(dexBlobs.size)
                for (dex in dexBlobs) {
                    d.writeInt(dex.size)
                    d.write(dex)
                }
            }
        }.toByteArray()

        val wrappedDek = AesGcm.encrypt(kek, dek)
        val body = AesGcm.encrypt(dek, container)

        return ByteArrayOutputStream().also { bos ->
            DataOutputStream(bos).use { d ->
                d.write(PAYLOAD_MAGIC)
                d.writeInt(wrappedDek.size); d.write(wrappedDek)
                d.writeInt(body.size); d.write(body)
            }
        }.toByteArray()
    }

    /** Reference decrypt path (also documents exactly what the on-device stub must do). */
    fun unpack(payload: ByteArray, kek: ByteArray): List<ByteArray> {
        DataInputStream(payload.inputStream()).use { d ->
            val magic = ByteArray(4).also(d::readFully)
            require(magic.contentEquals(PAYLOAD_MAGIC)) { "bad payload magic" }
            val wrappedDek = ByteArray(d.readInt()).also(d::readFully)
            val body = ByteArray(d.readInt()).also(d::readFully)

            val dek = AesGcm.decrypt(kek, wrappedDek)
            val container = AesGcm.decrypt(dek, body)

            DataInputStream(container.inputStream()).use { c ->
                val cmagic = ByteArray(4).also(c::readFully)
                require(cmagic.contentEquals(CONTAINER_MAGIC)) { "bad container magic" }
                val count = c.readInt()
                return (0 until count).map { ByteArray(c.readInt()).also(c::readFully) }
            }
        }
    }

    /**
     * Fixed reference KEK used only by unit tests for deterministic round-trips. Production uses a
     * fresh random KEK per build ([HardeningPipeline] generates it and [ShellPatcher] bakes it into
     * the native shell); this constant is never used to harden a real APK.
     */
    val DEFAULT_KEK: ByteArray = ByteArray(32) { (0x41 + (it % 26)).toByte() }
}
