package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Safe

/** Monotonic elapsed time for a completed local phase, not a network or first-frame measurement. */
internal object StartupPerformance {
    enum class Phase {
        ACTIVITY_SHELL,
        GRAPH_BUILD,
        GEODATA_PREPARE,
        ENGINE_LOAD,
        ACTIVITY_GRAPH_WAIT,
        ACTIVITY_RESTORE,
        ACTIVITY_GRAPH_RENDER,
        APPLICATION_CREATE,
        ACTIVITY_FIRST_FRAME_CALLBACK,
        ACTIVITY_FIRST_FRAME_DURATION,
        PROCESS_FIRST_ACTIVITY_FRAME_CALLBACK,
    }

    fun elapsed(start: Long, end: Long): Long? =
        if (start < 0 || end < start) null else (end - start).takeIf { it <= 3_600_000L }

    fun record(phase: Phase, start: Long, end: Long = Clock.MONOTONIC.nowMillis(), restored: Boolean? = null) {
        val millis = elapsed(start, end) ?: return
        recordDuration(phase, millis, restored)
    }

    fun recordDuration(phase: Phase, millis: Long, restored: Boolean? = null) {
        if (millis !in 0..3_600_000L) return
        DeviceLog.log.info(
            "startup_phase", "phase" to Safe(phase.name), "elapsed_ms" to millis,
            "restore_requested" to restored,
        )
    }
}
