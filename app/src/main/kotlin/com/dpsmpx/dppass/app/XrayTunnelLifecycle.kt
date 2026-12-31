package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelOwner

/** D-206. Отзыв относится ко всему экземпляру сервиса, включая команды в очереди. */
internal class XrayTunnelLifecycle(private val tunnel: TunnelOwner) {
    @Volatile
    var revoked = false
        private set

    val canStart: Boolean get() = !revoked && !tunnel.closeUncertain
    val trafficBlockedOnFailure: Boolean get() = canStart && tunnel.present

    fun revoke() {
        revoked = true
    }

    /** Даже при отзыве во время establish нужно принять fd для последующей остановки. */
    fun accept(handle: TunnelHandle?): Boolean = tunnel.replaceConfirmed(handle) && !revoked

    /** Вызывается после завершения запуска и подтверждения остановки ядра. */
    fun finish(keepTunnel: Boolean): Boolean =
        if (keepTunnel && !revoked) !tunnel.closeUncertain else tunnel.closeConfirmed()
}
