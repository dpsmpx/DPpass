package com.dpsmpx.dppass.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Process
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnArtifact
import java.io.File

/**
 * Only the isolated developer APK may supply a worker. No files from
 * external storage, subscriptions, preferences, downloads or app cache.
 */
internal object AndroidPersonalVpnArtifact {
    fun resolve(context: Context): Outcome<PersonalVpnArtifact> {
        val info = context.applicationInfo
        if (context.packageName != "com.dpsmpx.dppass.personalvpn" || info.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            return unavailable()
        }
        return try {
            val directory = File(info.nativeLibraryDir).canonicalFile
            val file = directory.resolve(PersonalVpnArtifact.BINARY)
            if (directory.canWrite() || file.canWrite() || !file.canExecute()) return unavailable()
            val bytes = context.assets.open("personal-vpn/manifest.json").use { input ->
                val buffer = ByteArray(8193)
                var count = 0
                while (count < buffer.size) {
                    val n = input.read(buffer, count, buffer.size - count)
                    if (n < 0) break
                    count += n
                }
                if (count !in 1..8192) return unavailable()
                buffer.copyOf(count)
            }
            val abis = if (Process.is64Bit()) Build.SUPPORTED_64_BIT_ABIS else Build.SUPPORTED_32_BIT_ABIS
            PersonalVpnArtifact.verifyInstalled(bytes.decodeToString(throwOnInvalidSequence = true), directory, abis.toList(), Build.VERSION.SDK_INT)
        } catch (_: Exception) {
            unavailable()
        }
    }

    private fun unavailable(): Outcome.Failure =
        Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "Личный VPN: требуется проверенная отдельная debug-сборка")
}
