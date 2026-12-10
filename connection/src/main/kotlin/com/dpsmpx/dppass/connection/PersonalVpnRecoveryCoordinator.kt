package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * D-183: a caller-owned network generation, verified assignment and
 * recovery planner. The platform supplies network identity/currentness
 * and authenticated tunnel evidence. No automatic tunnel or relay.
 */
class PersonalVpnRecoveryCoordinator(
    private val pairs: PersonalVpnClientPairStore,
    private val clock: Clock = Clock.MONOTONIC,
    private val cycle: PersonalVpnRendezvousCycle = PersonalVpnRendezvousCycle(pairs, clock),
) {
    class NetworkGeneration internal constructor()
    private var network: NetworkGeneration? = null
    private var refreshing: NetworkGeneration? = null
    private var plan: PersonalVpnRecoveryPlan? = null
    private var pairGeneration: Any? = null

    @Synchronized fun beginNetwork(): NetworkGeneration {
        plan = null
        pairGeneration = null
        refreshing = null
        return NetworkGeneration().also { network = it }
    }

    @Synchronized fun stop() {
        network = null
        refreshing = null
        plan = null
        pairGeneration = null
    }

    @Synchronized private fun current(generation: NetworkGeneration): Boolean = network === generation && refreshing === generation

    @Synchronized private fun retire(generation: NetworkGeneration) {
        if (network === generation) stop()
    }

    @Synchronized private fun start(generation: NetworkGeneration): Boolean {
        if (network !== generation || refreshing != null || plan != null) return false
        refreshing = generation
        return true
    }

    @Synchronized private fun finish(generation: NetworkGeneration) {
        if (refreshing === generation) refreshing = null
    }

    suspend fun refresh(
        generation: NetworkGeneration,
        session: PersonalVpnRendezvousBrokerSession,
        physicalCurrent: () -> Boolean = { true },
    ): Outcome<PersonalVpnClientPairStore.Pairing> {
        // Reserve before invoking a caller callback; a stale or competing
        // refresh must not execute that callback or touch the broker.
        val context = currentCoroutineContext()
        context.ensureActive()
        if (!start(generation)) return refused()

        fun admitted(): Boolean {
            context.ensureActive()
            if (!current(generation)) return false
            val physical = physicalCurrent()
            context.ensureActive()
            if (!physical) {
                retire(generation)
                return false
            }
            return current(generation)
        }
        return try {
            cycle.refreshGuarded(
                session,
                ::admitted,
                { snapshot, verified -> commit(generation, snapshot, verified, ::admitted) },
            )
        } finally { finish(generation) }
    }

    @Synchronized private fun commit(
        generation: NetworkGeneration,
        snapshot: PersonalVpnClientPairStore.Snapshot,
        verified: PersonalVpnRendezvous.VerifiedAssignment,
        physicalCurrent: () -> Boolean,
    ): Outcome<PersonalVpnClientPairStore.Pairing> {
        if (network !== generation || refreshing !== generation || !physicalCurrent()) return refused()
        // A caller callback can synchronously retire this generation.
        if (network !== generation || refreshing !== generation) return refused()
        val candidate = PersonalVpnRecoveryPlan(snapshot.pair.assignment, clock)
        if (!candidate.refresh(verified)) return refused()
        return synchronized(pairs) {
            when (val saved = pairs.refresh(snapshot, verified)) {
                is Outcome.Failure -> saved
                is Outcome.Success -> {
                    pairGeneration = pairs.generationToken()
                    plan = candidate
                    saved
                }
            }
        }
    }

    @Synchronized fun state(generation: NetworkGeneration): PersonalVpnRecoveryPlan.State? = synchronized(pairs) {
        livePlan(generation)?.state ?: if (network === generation) PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT else null
    }

    @Synchronized fun next(generation: NetworkGeneration, relayAvailable: Boolean): PersonalVpnRecoveryPlan.Attempt? = synchronized(pairs) {
        livePlan(generation)?.next(relayAvailable)
    }

    @Synchronized fun complete(
        generation: NetworkGeneration,
        attempt: PersonalVpnRecoveryPlan.Attempt,
        authenticated: Boolean,
    ): Boolean = synchronized(pairs) {
        livePlan(generation)?.complete(attempt, authenticated) ?: false
    }

    private fun livePlan(generation: NetworkGeneration): PersonalVpnRecoveryPlan? {
        if (network !== generation) return null
        if (pairGeneration !== pairs.generationToken()) {
            plan = null
            pairGeneration = null
        }
        return plan
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "поколение восстановления не подтверждено")
}
