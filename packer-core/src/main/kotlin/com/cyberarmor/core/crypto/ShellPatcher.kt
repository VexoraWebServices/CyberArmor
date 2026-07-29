package com.cyberarmor.core.crypto

/**
 * Bakes a per-build KEK into the native shell `.so` by overwriting a placeholder next to a magic
 * marker. The shell declares `g_kekBlob = [16-byte magic][32-byte KEK]`; we locate the marker and
 * replace the 32 bytes that follow. This gives every hardened APK a unique master key without
 * recompiling the NDK shell per build, and the KEK never appears in the DEX/Java.
 */
object ShellPatcher {

    // Must match g_kekBlob[0..15] in shell-native/src/cyberarmor_shell.cpp.
    private val MAGIC = byteArrayOf(
        0xCA.toByte(), 0x1B, 0x0B, 0x1E, 0x5E, 0xC0.toByte(), 0xDE.toByte(), 0x4B,
        0x45, 0x4B, 0x21, 0x76, 0x31, 0x00, 0xA5.toByte(), 0x5A,
    )
    const val KEK_LEN = 32

    /** Returns a copy of [soBytes] with the KEK placeholder replaced by [kek]. */
    fun patch(soBytes: ByteArray, kek: ByteArray): ByteArray {
        require(kek.size == KEK_LEN) { "KEK must be $KEK_LEN bytes" }
        val at = indexOf(soBytes, MAGIC)
        require(at >= 0) {
            "KEK marker not found in libcyberarmor.so — rebuild the shell (shell-native/build-native.sh)"
        }
        val out = soBytes.copyOf()
        System.arraycopy(kek, 0, out, at + MAGIC.size, KEK_LEN)
        return out
    }

    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
