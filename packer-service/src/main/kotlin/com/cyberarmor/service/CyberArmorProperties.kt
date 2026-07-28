package com.cyberarmor.service

import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * Server-side hardening configuration (application.yml under `cyberarmor.*`).
 *
 * @property stubDex        path to the compiled StubApp classes.dex (from shell-stub/)
 * @property nativeShells   ABI -> libcyberarmor.so path (from shell-native/)
 * @property workRoot       base directory for per-job working + output files
 * @property signing        default signing material applied to every job
 */
@ConfigurationProperties(prefix = "cyberarmor")
data class CyberArmorProperties(
    val stubDex: String? = null,
    val nativeShells: Map<String, String> = emptyMap(),
    val workRoot: String = "work/service",
    val signing: Signing = Signing(),
) {
    data class Signing(
        val enabled: Boolean = false,
        val keystore: String? = null,
        val keystorePassword: String? = null,
        val keyAlias: String? = null,
        val keyPassword: String? = null,
    )
}
