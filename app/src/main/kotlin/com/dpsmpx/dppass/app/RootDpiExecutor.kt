package com.dpsmpx.dppass.app

import android.content.Context
import android.content.pm.ApplicationInfo
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.connection.Zapret2Backend

/** Выбор процесса фиксируется на входе в сервис, независимо от вида допуска. */
internal enum class RootDpiExecutor(
    val backend: Zapret2Backend,
    private val defaultLabel: Int,
    val kind: RootDpiPreflight.Kind,
    val profileId: String = backend.wire,
) {
    SOCKET(Zapret2Backend.ROOT_SOCKET, R.string.local_backend_root_socket, RootDpiPreflight.Kind.SOCKET),
    ZAPRET2(Zapret2Backend.ROOT, R.string.local_backend_root, RootDpiPreflight.Kind.PACKET, "zapret2-root"),
    BYEDPI(Zapret2Backend.BYEDPI_ROOT, R.string.local_backend_byedpi_root, RootDpiPreflight.Kind.SOCKET);

    fun label(context: Context): Int =
        if (this == SOCKET && debugTcpPlanning(context)) R.string.local_backend_root_socket_tcp_plan else defaultLabel

    fun unavailable(context: Context): Int? = when {
        !RootDpiPreflight.permitsRoot(context.packageName) -> R.string.local_backend_root_unavailable
        this == SOCKET && !RootHelperDeployment.socketAvailable(context) -> R.string.local_backend_root_socket_assets
        else -> null
    }

    fun create(context: Context): RootDpiRuntime = when (this) {
        SOCKET -> RootSocketRuntime(context, debugTcpPlanning(context))
        ZAPRET2 -> RootZapret2(context)
        BYEDPI -> RootByeDpi(context)
    }

    private fun debugTcpPlanning(context: Context): Boolean =
        (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    companion object {
        fun of(backend: Zapret2Backend): RootDpiExecutor? = entries.firstOrNull { it.backend == backend }
    }
}
