package com.dpsmpx.dppass.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import javax.inject.Inject

/** Подписанные вместе с APK данные, исполняемые только после отдельного ROOT-допуска. */
abstract class RootHelperAssetsTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Internal
    abstract val script: RegularFileProperty

    @get:Internal
    abstract val pidfdScript: RegularFileProperty

    @get:Internal
    abstract val sdkDirectory: DirectoryProperty

    @get:Internal
    abstract val ndkDirectory: DirectoryProperty

    @get:Input
    abstract val abis: ListProperty<String>

    @get:Input
    abstract val ndkVersion: Property<String>

    @get:Input
    abstract val includePacket: Property<Boolean>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun build() {
        val output = outputDir.get().asFile
        check(!output.exists() || output.deleteRecursively()) { "Could not clear previous ROOT helper outputs" }
        val targets = XrayNativeTask.abiArgs(abis.get())
        exec.exec {
            commandLine(
                listOf(
                    "python3", pidfdScript.get().asFile.path, "--ndk", ndkDirectory.get().asFile.path,
                    "--out", output.resolve("root-pidfd").path,
                ) + targets,
            )
        }
        val helpers = if (includePacket.get()) listOf("root-socket", "root-packet") else listOf("root-socket")
        for (helper in helpers) {
            exec.exec {
                environment("ANDROID_HOME", sdkDirectory.get().asFile.path)
                commandLine(
                    listOf("python3", script.get().asFile.path, "$helper-assets", "--out", output.resolve(helper).path) +
                        targets,
                )
            }
        }
    }
}
