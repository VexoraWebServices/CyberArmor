package com.cyberarmor.service

import java.io.File
import java.nio.file.Files
import org.springframework.core.io.FileSystemResource
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.multipart.MultipartFile
import org.springframework.web.server.ResponseStatusException

@RestController
@RequestMapping("/api/harden")
class HardeningController(private val jobs: HardeningJobService) {

    /** Upload a raw APK; returns a job id (202 Accepted). */
    @PostMapping(consumes = [MediaType.MULTIPART_FORM_DATA_VALUE])
    fun submit(@RequestParam("apk") apk: MultipartFile): ResponseEntity<JobStatus> {
        if (apk.isEmpty) throw ResponseStatusException(HttpStatus.BAD_REQUEST, "empty apk")
        val name = (apk.originalFilename ?: "input.apk").substringAfterLast('/')
        val tmp = Files.createTempFile("cyberarmor-in-", ".apk").toFile()
        apk.inputStream.use { input -> tmp.outputStream().use(input::copyTo) }

        val id = jobs.submit(tmp, name)
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(jobs.status(id))
    }

    @GetMapping("/{id}")
    fun status(@PathVariable id: String): JobStatus =
        jobs.status(id) ?: throw ResponseStatusException(HttpStatus.NOT_FOUND, "unknown job")

    @GetMapping("/{id}/download")
    fun download(@PathVariable id: String): ResponseEntity<FileSystemResource> {
        val status = jobs.status(id)
            ?: throw ResponseStatusException(HttpStatus.NOT_FOUND, "unknown job")
        if (status.state != JobState.DONE) {
            throw ResponseStatusException(HttpStatus.CONFLICT, "job not done: ${status.state}")
        }
        val file: File = jobs.output(id)
            ?: throw ResponseStatusException(HttpStatus.NOT_FOUND, "no output")
        return ResponseEntity.ok()
            .header("Content-Disposition", "attachment; filename=\"${file.name}\"")
            .contentType(MediaType.APPLICATION_OCTET_STREAM)
            .body(FileSystemResource(file))
    }
}
