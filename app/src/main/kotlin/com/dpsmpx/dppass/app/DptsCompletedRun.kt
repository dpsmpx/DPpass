package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsPlan
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleAttempt
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleProbe
import com.dpsmpx.dppass.engine.xray.Zapret2SiteSearch

/** In-memory evidence belongs to one exact editor source and native session. */
internal class DptsCompletedRun private constructor(
    private val source: String,
    val plan: DptsPlan,
    val rows: List<Zapret2GoogleAttempt>,
    private val session: DptsSession,
    private val startedAt: Long,
    private val clock: () -> Long,
) {
    val network: String get() = session.network
    val generation: Long get() = session.generation

    // Native supervised calibration supports only these two network heads.
    val trainingNetworkSupported: Boolean get() = network == "MOBILE" || network == "WIFI"

    private var lastCheck = startedAt
    private var retired = false

    /** UI thread only. Losing ownership or observing a clock rollback is final. */
    fun matches(currentSource: String, currentSession: DptsSession?): Boolean {
        if (retired) return false
        val now = clock()
        retired = source != currentSource || session != currentSession || now < lastCheck ||
            now - startedAt >= Zapret2SiteSearch.TTL_MS
        lastCheck = now
        return !retired
    }

    companion object {
        fun capture(
            source: String, plan: DptsPlan, prepared: Zapret2GoogleProbe,
            rows: List<Zapret2GoogleAttempt>, session: DptsSession?, startedAt: Long, clock: () -> Long,
        ): DptsCompletedRun? {
            if (session == null || session.offline || startedAt < 0) return null
            val compiled = try {
                DptsScript.compile(source)
            } catch (_: IllegalArgumentException) {
                return null
            }
            val snapshot = rows.toList()
            if (compiled != plan || !DptsScript.completeEvidence(compiled, prepared, snapshot)) return null
            return DptsCompletedRun(source, compiled, snapshot, session, startedAt, clock).takeIf { it.matches(source, session) }
        }
    }
}
