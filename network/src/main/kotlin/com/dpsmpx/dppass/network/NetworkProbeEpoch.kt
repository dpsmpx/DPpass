package com.dpsmpx.dppass.network

import java.util.concurrent.atomic.AtomicLong

/** Проба наблюдателя относится к одной сети (D-67, D-113), даже если за время пробы Android вернулся к прежней сети. */
class NetworkProbeEpoch {
    data class Snapshot(val handle: Long, val generation: Long)

    enum class Status { CURRENT, NETWORK_DOWN, NETWORK_CHANGED }

    private val generation = AtomicLong()

    fun changed() {
        generation.incrementAndGet()
    }

    fun begin(currentNetwork: () -> Long?): Snapshot? {
        val before = generation.get()
        val handle = currentNetwork() ?: return null
        // D-215. Колбэк мог сменить сеть и вернуть тот же handle, пока читали систему.
        return if (generation.get() == before) Snapshot(handle, before) else null
    }

    fun status(probe: Snapshot, currentNetwork: () -> Long?): Status {
        val network = currentNetwork() ?: return Status.NETWORK_DOWN
        return if (network == probe.handle && generation.get() == probe.generation) Status.CURRENT else Status.NETWORK_CHANGED
    }
}
