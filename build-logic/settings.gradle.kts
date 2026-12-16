// Kotlin DSL toolchain can depend on Kotlin artifacts hosted by Maven Central.
// Plugin Portal alone occasionally returns incomplete Kotlin transitive POMs.
pluginManagement {
    repositories {
        // Only a retry after Kotlin-specific Central HTTP 429 enables the
        // same Google-hosted Central mirror approved for D-50. No new versions.
        if (System.getenv("DPPASS_KOTLIN_CENTRAL_MIRROR") == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/") {
                content { includeGroup("org.jetbrains.kotlin") }
            }
        }
        // Both the Kotlin DSL marker and its implementation are published
        // in the Gradle Plugin Portal. Do not query unrelated repositories:
        // an HTTP 429 on Central can prevent reaching the correct source.
        // Kotlin/AGP transitive dependencies keep their normal repositories.
        google {
            content {
                excludeGroup("org.gradle.kotlin.kotlin-dsl")
                excludeModule("org.gradle.kotlin", "gradle-kotlin-dsl-plugins")
            }
        }
        mavenCentral {
            content {
                excludeGroup("org.gradle.kotlin.kotlin-dsl")
                excludeModule("org.gradle.kotlin", "gradle-kotlin-dsl-plugins")
            }
        }
        gradlePluginPortal()
    }
}

// Сборка convention-плагинов DPpass: общие правила модулей в одном месте.
dependencyResolutionManagement {
    repositories {
        // Only a retry after Kotlin-specific Central HTTP 429 enables the
        // same Google-hosted Central mirror approved for D-50. No new versions.
        if (System.getenv("DPPASS_KOTLIN_CENTRAL_MIRROR") == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/") {
                content { includeGroup("org.jetbrains.kotlin") }
            }
        }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
    versionCatalogs {
        create("libs") {
            from(files("../gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "build-logic"
