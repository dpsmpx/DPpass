package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Logger

/** Fixed, local-only durations. A returned stage is not necessarily successful. */
internal class ActivationTiming(private val log: Logger?, private val clock: Clock) {
    enum class Phase {
        WAIT_LOCK,
        READ_STATE,
        VALIDATION,
        CAPABILITY,
        COMPILE,
        BACKEND_VALIDATION,
        HEALTH_CHECK,
        COMMIT,
        REJECTION_HISTORY,
        TOTAL,
    }
    enum class Outcome { RETURNED, ACTIVATED, REJECTED }

    fun now(): Long? = if (log == null) null else clock.nowMillis()

    fun record(phase: Phase, start: Long?, outcome: Outcome = Outcome.RETURNED) {
        if (start == null || log == null) return
        val elapsed = elapsed(start, clock.nowMillis()) ?: return
        // Measurement failure must never affect activation or its committed state.
        try {
            log.info("activation_timing", "phase" to phase, "elapsed_ms" to elapsed, "outcome" to outcome)
        } catch (_: Exception) {
            // Optional local diagnostic sink.
        }
    }

    inline fun <T> measure(phase: Phase, action: () -> T): T {
        val start = now()
        val result = action()
        record(phase, start)
        return result
    }

    companion object {
        fun elapsed(start: Long, end: Long): Long? {
            if (end < start) return null
            val delta = end - start
            return delta.takeIf { it in 0..3_600_000L }
        }
    }
}
