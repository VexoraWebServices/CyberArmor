plugins {
    alias(libs.plugins.kotlin.jvm)
}

dependencies {
    // Intentionally JDK-only at runtime (javax.crypto, java.util.zip, ProcessBuilder)
    // so the core pipeline compiles and runs without pulling Android/AGP.
    implementation(libs.kotlin.reflect)

    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(kotlin("test"))
    testRuntimeOnly(libs.junit.platform.launcher)
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnitPlatform()
}
