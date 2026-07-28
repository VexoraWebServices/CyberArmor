package com.cyberarmor.core.steps

import java.io.File

/**
 * Edits the (apktool-decoded, text) AndroidManifest.xml so the app boots into the stub
 * loader instead of its real Application class.
 *
 *  - If `<application android:name="X">` exists, X is captured and replaced with the stub.
 *  - If absent, `android:name="stub"` is inserted (the real app used the default Application).
 *
 * The captured original class is returned so it can be recorded for the stub to hand control
 * back to at runtime.
 */
class ManifestPatcher {

    data class Patched(val originalApplicationClass: String?)

    private val appTagRegex = Regex("<application\\b[^>]*", RegexOption.DOT_MATCHES_ALL)
    private val nameAttrRegex = Regex("android:name\\s*=\\s*\"([^\"]*)\"")

    fun patch(manifest: File, stubClass: String): Patched {
        val text = manifest.readText()
        val appTag = appTagRegex.find(text)
            ?: error("No <application> tag found in ${manifest.path}")

        val original: String?
        val newAppTag: String

        val nameMatch = nameAttrRegex.find(appTag.value)
        if (nameMatch != null) {
            original = nameMatch.groupValues[1]
            newAppTag = appTag.value.replaceRange(
                nameMatch.range,
                "android:name=\"$stubClass\"",
            )
        } else {
            original = null
            // Insert the attribute right after "<application".
            newAppTag = appTag.value.replaceFirst(
                "<application",
                "<application android:name=\"$stubClass\"",
            )
        }

        val patched = text.replaceRange(appTag.range, newAppTag)
        manifest.writeText(patched)
        return Patched(original)
    }
}
