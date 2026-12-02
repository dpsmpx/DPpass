package com.dpsmpx.dppass.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.connection.Zapret2Backend

/** Выбор процесса фиксируется на входе в сервис, независимо от вида допуска. */
internal enum class RootDpiExecutor(
    val backend: Zapret2Backend,
    val label: Int,
    val kind: RootDpiPreflight.Kind,
    val profileId: String = backend.wire,
) {
    SOCKET(Zapret2Backend.ROOT_SOCKET, R.string.local_backend_root_socket, RootDpiPreflight.Kind.SOCKET),
    SOCKET_AUTO(Zapret2Backend.ROOT_SOCKET_AUTO, R.string.local_backend_root_socket_tcp_plan, RootDpiPreflight.Kind.SOCKET),
    PACKET(Zapret2Backend.ROOT_PACKET, R.string.local_backend_root_packet, RootDpiPreflight.Kind.NFQUEUE),
    ZAPRET2(Zapret2Backend.ROOT, R.string.local_backend_root, RootDpiPreflight.Kind.PACKET, "zapret2-root"),
    BYEDPI(Zapret2Backend.BYEDPI_ROOT, R.string.local_backend_byedpi_root, RootDpiPreflight.Kind.SOCKET),
    ;

    fun unavailable(context: Context): Int? = when {
        !RootDpiPreflight.permitsRoot(context.packageName) -> R.string.local_backend_root_unavailable
        this == SOCKET_AUTO && !experimentalAvailable(context) -> R.string.local_backend_root_socket_test_build
        this in setOf(SOCKET, SOCKET_AUTO) && !RootHelperDeployment.available(context, RootPackagedHelper.SOCKET) ->
            R.string.local_backend_root_socket_assets
        this == PACKET && (!experimentalAvailable(context) || !RootHelperDeployment.available(context, RootPackagedHelper.PACKET)) ->
            R.string.local_backend_root_packet_assets
        else -> null
    }

    fun create(context: Context): RootDpiRuntime = when (this) {
        SOCKET -> RootSocketRuntime(context, false)
        SOCKET_AUTO -> RootSocketRuntime(context, true)
        PACKET -> RootPacketRuntime(context)
        ZAPRET2 -> RootZapret2(context)
        BYEDPI -> RootByeDpi(context)
    }

    private fun experimentalAvailable(context: Context): Boolean = RootDpiPreflight.experimentalRootAvailable(
        context.packageName, (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
        signedCandidate(context),
    )

    // Metadata is embedded by Gradle in the signed APK, not a writable preference.
    @Suppress("DEPRECATION")
    private fun signedCandidate(context: Context): Boolean = runCatching {
        context.packageManager.getApplicationInfo(context.packageName, PackageManager.GET_META_DATA)
            .metaData?.getBoolean("com.dpsmpx.dppass.ROOT_ACCEPTANCE_CANDIDATE", false) == true
    }.getOrDefault(false)

    companion object {
        fun of(backend: Zapret2Backend): RootDpiExecutor? = entries.firstOrNull { it.backend == backend }
    }
}
