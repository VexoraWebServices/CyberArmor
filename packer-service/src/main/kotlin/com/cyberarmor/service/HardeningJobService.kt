package com.cyberarmor.service

import com.cyberarmor.core.AndroidSdk
import com.cyberarmor.core.HardeningConfig
import com.cyberarmor.core.HardeningPipeline
import com.cyberarmor.core.SigningConfig
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service

enum class JobState { QUEUED, RUNNING, DONE, FAILED }

data class JobStatus(
    val id: String,
    val state: JobState,
    val inputName: String,
    val message: String? = null,
    val originalApplicationClass: String? = null,
    val encryptedDexCount: Int? = null,
    val payloadBytes: Long? = null,
    val signed: Boolean? = null,
    val steps: List<String> = emptyList(),
)

@Service
class HardeningJobService(private val props: CyberArmorProperties) {

    private val log = LoggerFactory.getLogger(javaClass)
    private val executor = Executors.newFixedThreadPool(
        maxOf(2, Runtime.getRuntime().availableProcessors() - 1),
    )
    private val jobs = ConcurrentHashMap<String, JobStatus>()
    private val outputs = ConcurrentHashMap<String, File>()

    private val pipeline by lazy { HardeningPipeline(AndroidSdk.locate()) }

    fun submit(inputApk: File, originalName: String): String {
        val id = UUID.randomUUID().toString()
        jobs[id] = JobStatus(id, JobState.QUEUED, originalName)
        executor.submit { run(id, inputApk, originalName) }
        return id
    }

    fun status(id: String): JobStatus? = jobs[id]

    fun output(id: String): File? = outputs[id]

    private fun run(id: String, inputApk: File, originalName: String) {
        jobs[id] = jobs.getValue(id).copy(state = JobState.RUNNING)
        try {
            val workRoot = File(props.workRoot, id).apply { mkdirs() }
            val output = workRoot.resolve("hardened-$originalName")

            val result = pipeline.harden(
                HardeningConfig(
                    inputApk = inputApk,
                    outputApk = output,
                    stubDex = props.stubDex?.let(::File)
                        ?: error("cyberarmor.stub-dex not configured"),
                    nativeShells = props.nativeShells.mapValues { File(it.value) },
                    signing = signingConfig(),
                    workDir = workRoot.resolve("build"),
                ),
            )

            outputs[id] = result.outputApk
            jobs[id] = jobs.getValue(id).copy(
                state = JobState.DONE,
                originalApplicationClass = result.originalApplicationClass,
                encryptedDexCount = result.encryptedDexCount,
                payloadBytes = result.payloadBytes,
                signed = result.signed,
                steps = result.steps.map { "${it.name}: ${it.detail}" },
            )
        } catch (e: Exception) {
            log.error("hardening job {} failed", id, e)
            jobs[id] = jobs.getValue(id).copy(state = JobState.FAILED, message = e.message)
        }
    }

    private fun signingConfig(): SigningConfig? {
        val s = props.signing
        if (!s.enabled) return null
        return SigningConfig(
            keystore = File(requireNotNull(s.keystore) { "signing.keystore required" }),
            keystorePassword = requireNotNull(s.keystorePassword) { "signing.keystore-password required" },
            keyAlias = requireNotNull(s.keyAlias) { "signing.key-alias required" },
            keyPassword = s.keyPassword ?: s.keystorePassword!!,
        )
    }
}
