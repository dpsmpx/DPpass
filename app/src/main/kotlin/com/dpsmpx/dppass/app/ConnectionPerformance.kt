package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Safe

/** One admitted connection attempt. No profile identity or payload enters the measurements. */
internal class ConnectionPerformance(private val started: Long) {
    enum class Mode {
        SUBSCRIPTION,
        RELAY,
        LOCAL_PROXY,
        SERVERLESS,
        LOCAL_VPN,
        BYEDPI_VPN,
        ROOT_SOCKET,
        ROOT_SOCKET_AUTO,
        ROOT_PACKET,
        ROOT_ZAPRET2,
        ROOT_BYEDPI,
    }

    fun ready(mode: Mode, now: Long = Clock.MONOTONIC.nowMillis()): Ready? {
        val elapsed = StartupPerformance.elapsed(started, now) ?: return null
        DeviceLog.log.info(
            "connection_ready_timing", "mode" to Safe(mode.name),
            "elapsed_ms" to elapsed,
        )
        return Ready(mode, started, now, elapsed)
    }

    data class Ready(val mode: Mode, val started: Long, val at: Long, val elapsed: Long) {
        fun reportDownstream(sample: FirstDownstream.Sample) {
            DeviceLog.log.info(
                "connection_downstream_timing", "mode" to Safe(mode.name),
                "ready_ms" to elapsed, "elapsed_ms" to sample.fromStart,
                "after_ready_ms" to sample.fromReady,
            )
        }
    }

    /**
     * Baseline is the first observed post-ready counter. Previously counted
     * health/control traffic is not treated as a newly observed increment.
     * A reset, invalid count or invalid time ends the measurement.
     */
    class FirstDownstream(private val started: Long, private val ready: Long) {
        data class Sample(val fromStart: Long, val fromReady: Long)
        private var baseline: Long? = null
        private var lastAt = ready
        private var finished = false

        fun observe(now: Long, downstream: Long): Sample? {
            if (finished) return null
            val fromStart = StartupPerformance.elapsed(started, now)
            val fromReady = StartupPerformance.elapsed(ready, now)
            val before = baseline
            if (fromStart == null || fromReady == null || now < lastAt || downstream < 0 ||
                (before != null && downstream < before)
            ) {
                finished = true
                return null
            }
            lastAt = now
            if (before == null) {
                baseline = downstream
                return null
            }
            if (downstream == before) return null
            finished = true
            return Sample(fromStart, fromReady)
        }
    }
}
