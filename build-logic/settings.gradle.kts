// Kotlin DSL toolchain can depend on Kotlin artifacts hosted by Maven Central.
// Plugin Portal alone occasionally returns incomplete Kotlin transitive POMs.
pluginManagement {
    repositories {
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
