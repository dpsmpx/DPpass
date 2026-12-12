package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle

/**
 * Exact owner of the candidate's platform descriptor. Only the matching
 * lease can retire it. Retry never closes a replacement or frees an
 * uncertain native owner. Calls are serialized by the service lifecycle.
 */
internal class V2FlyTunOwner(
    private val stopEngine: () -> Boolean,
    private val releaseLease: (Boolean) -> Boolean,
) {
    private var handle: TunnelHandle? = null
    private var engineStopped = false
    private var released = false

    val present: Boolean get() = handle != null

    fun attach(tun: TunnelHandle) {
        check(handle == null && !engineStopped && !released)
        handle = tun
    }

    fun stop(): Boolean {
        if (released) return true
        if (!engineStopped) {
            if (!stopEngine()) return false
            engineStopped = true
        }
        val exact = handle
        if (exact != null) {
            // Never drop ownership if platform closure throws.
            exact.close()
            handle = null
        }
        if (!releaseLease(true)) return false
        released = true
        return true
    }
}
