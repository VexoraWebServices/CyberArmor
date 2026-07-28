rootProject.name = "cyberarmor"

// JVM modules built by Gradle. The on-device artifacts (shell-native = C++/NDK,
// shell-stub = Java->dex) are built by their own scripts under shell-native/ and
// shell-stub/ because they target Android, not the JVM. See their READMEs.
include(
    "packer-core",
    "packer-service",
    "packer-cli",
)

dependencyResolutionManagement {
    repositories {
        mavenCentral()
        google()
    }
}
