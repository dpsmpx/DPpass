package com.dpsmpx.dppass.app

import android.content.Context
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
    ZAPRET2(Zapret2Backend.ROOT, R.string.local_backend_root, RootDpiPreflight.Kind.PACKET, "zapret2-root"),
    BYEDPI(Zapret2Backend.BYEDPI_ROOT, R.string.local_backend_byedpi_root, RootDpiPreflight.Kind.SOCKET);

    fun unavailable(context: Context): Int? = when {
        !RootDpiPreflight.permitsRoot(context.packageName) -> R.string.local_backend_root_unavailable
        this == SOCKET && !RootHelperDeployment.socketAvailable(context) -> R.string.local_backend_root_socket_assets
        else -> null
    }

    fun create(context: Context): RootDpiRuntime = when (this) {
        SOCKET -> RootSocketRuntime(context)
        ZAPRET2 -> RootZapret2(context)
        BYEDPI -> RootByeDpi(context)
    }

    companion object {
        fun of(backend: Zapret2Backend): RootDpiExecutor? = entries.firstOrNull { it.backend == backend }
    }
}
