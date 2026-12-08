package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.EngineState

/** One disruptive, explicitly approved DIRECT trial per connection run.
 * A transport tick is not proof of DIRECT reachability. Only the actual
 * payload check can accept DIRECT. The caller must retire the old engine
 * and pump before claiming a trial. Never retry a failed issuance.
 */
internal class PersonalVpnDirectReturn(
    private val enabled: Boolean,
    private val clock: Clock = Clock.MONOTONIC,
) {
    private var used = false

    @Synchronized fun due(connectedAt: Long): Boolean =
        enabled && !used && clock.nowMillis() - connectedAt >= MIN_RELAY_MS

    @Synchronized fun take(networkChanged: Boolean, timed: Boolean, stopped: Boolean, current: Boolean): Boolean {
        if (!enabled || used || !stopped || !current || (!networkChanged && !timed)) return false
        used = true
        return true
    }

    companion object {
        const val MIN_RELAY_MS = 120_000L
        fun fallbackAllowed(code: DiagCode?, engine: EngineState?, current: Boolean): Boolean =
            current && engine == EngineState.STOPPED &&
                (code == DiagCode.ENDPOINT_UNREACHABLE || code == DiagCode.PAYLOAD_STALLED || code == DiagCode.HEALTH_CHECK_FAILED)
    }
}
