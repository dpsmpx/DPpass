// Kotlin DSL toolchain can depend on Kotlin artifacts hosted by Maven Central.
// Plugin Portal alone occasionally returns incomplete Kotlin transitive POMs.
pluginManagement {
    repositories {
        // The Kotlin DSL marker is published in the Gradle Plugin Portal.
        // Avoid unrelated cold-cache requests to Google and Maven Central
        // for this exact group; transitive Kotlin artifacts keep both sources.
        google {
            content { excludeGroup("org.gradle.kotlin.kotlin-dsl") }
        }
        mavenCentral {
            content { excludeGroup("org.gradle.kotlin.kotlin-dsl") }
        }
        gradlePluginPortal()
    }
}

// Сборка convention-плагинов DPpass: общие правила модулей в одном месте.
dependencyResolutionManagement {
    repositories {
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
