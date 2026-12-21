package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous

/** D-171: route selection only. No listener, relay deployment, socket
 * punching or handshake implementation. A trusted executor must report
 * actual authenticated WireGuard traffic for the exact attempt. */
class PersonalVpnRecoveryPlan(
    private val pinned: PersonalVpnClientConfig.Assignment,
    private val clock: Clock = Clock.MONOTONIC,
) {
    enum class Route { DIRECT, RELAY }
    enum class State { WAITING_ASSIGNMENT, DIRECT, RELAY, BACKOFF, CONNECTED, UNREACHABLE }

    // Attempt is an identity token, not a value: only the exact issued
    // object may complete a generation. Do not generate a public copy().
    class Attempt internal constructor(val generation: Long, val route: Route, val assignment: PersonalVpnClientConfig.Assignment)
    private var generation = 0L
    private var assignment = pinned
    private var attempts = 0
    private var backoffStarted = 0L
    private var backoffMillis = 0L
    private var lastTime = clock.nowMillis()
    private var clockRetired = false
    private var current: Attempt? = null
    private var lastVerified: PersonalVpnRendezvous.VerifiedAssignment? = null
    private var earliestIssued = Long.MIN_VALUE

    @Volatile var state = State.WAITING_ASSIGNMENT
        private set

    /** New authenticated assignment after network change. Do not retry
     * old endpoint or mutate identity. Relay permission is explicit. */
    @Synchronized fun refresh(verified: PersonalVpnRendezvous.VerifiedAssignment): Boolean {
        if (checkedTime() == null) return false
        val updated = verified.assignment
        if (!verified.fresh() || verified === lastVerified || !verified.issuedAtOrAfter(earliestIssued) ||
            verified.previous != assignment || updated.copy(endpoint = pinned.endpoint, port = pinned.port) != pinned
        ) {
            return false
        }
        lastVerified = verified
        assignment = updated
        generation++
        current = null
        attempts = 0
        state = State.DIRECT
        return true
    }

    @Synchronized fun next(relayAvailable: Boolean): Attempt? {
        val now = checkedTime() ?: return null
        if (current != null) return null
        if (state == State.BACKOFF) {
            val elapsed = now - backoffStarted
            if (elapsed < 0) {
                retireClock()
                return null
            }
            if (elapsed < backoffMillis) return null
            state = State.DIRECT
        }
        if (state == State.RELAY && !relayAvailable) {
            failCycle(now)
            return null
        }
        val route = when (state) {
            State.DIRECT -> Route.DIRECT
            State.RELAY -> Route.RELAY
            else -> return null
        }
        return Attempt(++generation, route, assignment).also { current = it }
    }

    @Synchronized fun complete(attempt: Attempt, authenticated: Boolean): Boolean {
        val now = checkedTime() ?: return false
        if (current !== attempt) return false
        current = null
        if (authenticated) {
            state = State.CONNECTED
        } else if (attempt.route == Route.DIRECT) {
            state = State.RELAY
        } else {
            failCycle(now)
        }
        return true
    }

    @Synchronized fun networkChanged() {
        current = null
        generation++
        val now = clock.nowMillis()
        if (now < lastTime) {
            retireClock()
            return
        }
        lastTime = now
        clockRetired = false
        earliestIssued = now
        state = State.WAITING_ASSIGNMENT
    }

    private fun checkedTime(): Long? {
        if (clockRetired) return null
        val now = clock.nowMillis()
        if (now < lastTime) {
            retireClock()
            return null
        }
        lastTime = now
        return now
    }

    private fun retireClock() {
        clockRetired = true
        current = null
        state = State.UNREACHABLE
    }

    private fun failCycle(now: Long) {
        attempts++
        if (attempts >= 3) {
            state = State.UNREACHABLE
        } else {
            backoffStarted = now
            backoffMillis = if (attempts == 1) 1_000 else 4_000
            state = State.BACKOFF
        }
    }
}
