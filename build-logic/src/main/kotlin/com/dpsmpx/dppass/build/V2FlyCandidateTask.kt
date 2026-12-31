package com.dpsmpx.dppass.build

import org.gradle.api.DefaultTask
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.process.ExecOperations
import javax.inject.Inject

/** Stage an explicitly selected, verified V2Fly candidate for a local debug APK only. */
abstract class V2FlyCandidateTask : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val candidate: DirectoryProperty

    @get:Input
    abstract val abis: ListProperty<String>

    @get:Internal
    abstract val script: RegularFileProperty

    @get:OutputDirectory
    abstract val jniDir: DirectoryProperty

    @get:OutputDirectory
    abstract val assetsDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun stage() {
        val jni = jniDir.get().asFile
        val assets = assetsDir.get().asFile
        for (dir in listOf(jni, assets)) {
            check(!dir.exists() || dir.deleteRecursively()) { "Could not clear previous V2Fly staging output" }
        }
        exec.exec {
            commandLine(
                listOf(
                    "python3", script.get().asFile.path, "stage",
                    "--out", candidate.get().asFile.path,
                    "--jni", jni.path, "--assets", assets.path,
                ) + XrayNativeTask.abiArgs(abis.get()),
            )
        }
    }
}
