package com.dpsmpx.dppass.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Process
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.AndroidWorkerPackage
import com.dpsmpx.dppass.engine.v2fly.V2FlyArtifact
import com.dpsmpx.dppass.engine.xray.PersonalVpnArtifact
import java.io.File

private fun <T> resolveWorker(
    context: Context,
    worker: AndroidWorkerPackage,
    unavailable: () -> Outcome.Failure,
    verify: (String, File, List<String>, Int) -> Outcome<T>,
): Outcome<T> {
    return try {
        val info = context.applicationInfo
        val manifest = worker.readManifest(
            File(info.sourceDir), context.packageName, info.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
            info.splitSourceDirs?.size ?: 0,
        )
        val directory = File(info.nativeLibraryDir).canonicalFile
        val file = directory.resolve(worker.binary)
        if (directory.canWrite() || file.canWrite() || !file.canExecute()) return unavailable()
        if (!worker.isolatedIn(directory)) return unavailable()
        val abis = if (Process.is64Bit()) Build.SUPPORTED_64_BIT_ABIS else Build.SUPPORTED_32_BIT_ABIS
        verify(manifest, directory, abis.toList(), Build.VERSION.SDK_INT)
    } catch (_: Exception) {
        unavailable()
    }
}

internal object AndroidV2FlyArtifact {
    fun resolve(context: Context): Outcome<V2FlyArtifact> =
        resolveWorker(context, AndroidWorkerPackage.V2FLY, ::unavailable, V2FlyArtifact.Companion::verifyInstalled)

    private fun unavailable(): Outcome.Failure =
        Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "V2Fly: требуется проверенная отдельная debug-сборка")
}

internal object AndroidPersonalVpnArtifact {
    fun resolve(context: Context): Outcome<PersonalVpnArtifact> =
        resolveWorker(context, AndroidWorkerPackage.PERSONAL, ::unavailable, PersonalVpnArtifact.Companion::verifyInstalled)

    private fun unavailable(): Outcome.Failure =
        Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "Личный VPN: требуется проверенная отдельная debug-сборка")
}
