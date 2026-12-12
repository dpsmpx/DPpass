package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.EngineState

/** One explicit initial DIRECT -> RELAY authorization, scoped to this
 * connection run. The server independently decides capability expiry.
 * No retry, stale-network transfer or fallback after an uncertain stop.
 */
internal class PersonalVpnAutoRoute(
    options: PersonalVpnClientStartTickets.RelayOptions?,
    private val clock: Clock = Clock.MONOTONIC,
) {
    private var grant = options?.takeIf { it.directFirst }
    private val started = clock.nowMillis()

    @Synchronized fun retire() { grant = null }

    @Synchronized fun take(
        failure: DiagCode?, engine: EngineState?, current: Boolean,
    ): PersonalVpnClientStartTickets.RelayOptions? {
        val candidate = grant
        grant = null
        if (candidate == null || !current || engine != EngineState.STOPPED) return null
        val now = clock.nowMillis()
        if (now < started || now - started !in 0L until MAX_LOCAL_AGE_MS) {
            return null
        }
        return candidate.takeIf {
            failure == DiagCode.ENDPOINT_UNREACHABLE ||
                failure == DiagCode.PAYLOAD_STALLED || failure == DiagCode.HEALTH_CHECK_FAILED
        }
    }

    companion object {
        const val MAX_LOCAL_AGE_MS = 60_000L
    }
}
