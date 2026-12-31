package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelOwner

/**
 * Exact owner of the candidate's platform descriptor. Only the matching
 * lease can retire it. Retry never closes a replacement or frees an
 * uncertain native owner. Calls are serialized by the service lifecycle.
 */
internal class V2FlyTunOwner(
    private val stopEngine: () -> Boolean,
    private val releaseLease: (Boolean) -> Boolean,
    private val engineRestartRequired: () -> Boolean = { false },
) {
    private val tunnel = TunnelOwner()
    private var engineStopped = false
    private var released = false

    val present: Boolean get() = tunnel.present
    val closeUncertain: Boolean get() = tunnel.closeUncertain
    val restartRequired: Boolean get() = engineRestartRequired()

    fun attach(tun: TunnelHandle) {
        check(!tunnel.present && !engineStopped && !released)
        tunnel.replace(tun)
    }

    fun stop(): Boolean {
        if (released) return true
        if (!engineStopped) {
            if (!stopEngine()) return false
            engineStopped = true
        }
        // A descriptor number may have been reused after a throwing close.
        // Do not retry it, and do not release an uncertain lease.
        if (!tunnel.closeConfirmed()) return false
        if (!releaseLease(true)) return false
        released = true
        return true
    }
}

/** One observed loss invalidates this start even if the same network later returns. */
internal class V2FlyNetworkGuard(private val handle: Long, private val current: () -> Long?) {
    private var lost = false

    fun matches(): Boolean {
        if (!lost) {
            lost = try {
                handle == 0L || current() != handle
            } catch (_: Exception) {
                true
            }
        }
        return !lost
    }

    fun startAndProbe(start: () -> Boolean, probe: () -> Boolean): Boolean =
        matches() && start() && matches() && probe() && matches()
}
