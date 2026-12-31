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
    private class ReadyPlan(
        val plan: PersonalVpnRecoveryPlan,
        val pairGeneration: Any,
        val physicalCurrent: () -> Boolean,
    )

    private var ready: ReadyPlan? = null

    @Synchronized fun beginNetwork(): NetworkGeneration {
        ready = null
        refreshing = null
        return NetworkGeneration().also { network = it }
    }

    @Synchronized fun stop() {
        network = null
        refreshing = null
        ready = null
    }

    @Synchronized private fun current(generation: NetworkGeneration): Boolean = network === generation && refreshing === generation

    @Synchronized private fun retire(generation: NetworkGeneration) {
        if (network === generation) stop()
    }

    @Synchronized private fun start(generation: NetworkGeneration): Boolean {
        if (network !== generation || refreshing != null) return false
        // Pair replacement invalidates the plan even without a prior state query.
        if (synchronized(pairs) { livePlan(generation) } != null) return false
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
            val physical = try {
                physicalCurrent()
            } catch (failure: RuntimeException) {
                // A failed platform predicate is not proof of ownership.
                // Retire only this refresh, preserving a replacement network.
                retire(generation)
                throw failure
            }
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
                { snapshot, verified -> commit(generation, snapshot, verified, ::admitted, physicalCurrent) },
            )
        } finally { finish(generation) }
    }

    @Synchronized private fun commit(
        generation: NetworkGeneration,
        snapshot: PersonalVpnClientPairStore.Snapshot,
        verified: PersonalVpnRendezvous.VerifiedAssignment,
        admitted: () -> Boolean,
        physicalCurrent: () -> Boolean,
    ): Outcome<PersonalVpnClientPairStore.Pairing> {
        if (network !== generation || refreshing !== generation || !admitted()) return refused()
        // A caller callback can synchronously retire this generation.
        if (network !== generation || refreshing !== generation) return refused()
        val candidate = PersonalVpnRecoveryPlan(snapshot.pair.assignment, clock)
        if (!candidate.refresh(verified) || !admitted()) return refused()
        if (!current(generation)) return refused()
        return synchronized(pairs) {
            when (val saved = pairs.refresh(snapshot, verified)) {
                is Outcome.Failure -> saved
                is Outcome.Success -> {
                    ready = ReadyPlan(candidate, pairs.generationToken(), physicalCurrent)
                    saved
                }
            }
        }
    }

    fun state(generation: NetworkGeneration): PersonalVpnRecoveryPlan.State? {
        val candidate = physicalPlan(generation)
        return synchronized(this) {
            synchronized(pairs) {
                if (candidate != null && livePlan(generation) === candidate) {
                    candidate.plan.state
                } else if (network === generation) {
                    PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT
                } else {
                    null
                }
            }
        }
    }

    fun next(generation: NetworkGeneration, relayAvailable: Boolean): PersonalVpnRecoveryPlan.Attempt? {
        val candidate = physicalPlan(generation) ?: return null
        return synchronized(this) {
            synchronized(pairs) {
                if (livePlan(generation) === candidate) candidate.plan.next(relayAvailable) else null
            }
        }
    }

    fun complete(
        generation: NetworkGeneration,
        attempt: PersonalVpnRecoveryPlan.Attempt,
        authenticated: Boolean,
    ): Boolean {
        val candidate = physicalPlan(generation) ?: return false
        return synchronized(this) {
            synchronized(pairs) {
                livePlan(generation) === candidate && candidate.plan.complete(attempt, authenticated)
            }
        }
    }

    /** Neither monitor is held across the platform predicate. Stop and
     * beginNetwork remain available while a platform callback is blocked.
     * The platform predicate must support concurrent reads. Revalidate
     * the exact ready plan before retirement or use. */
    private fun physicalPlan(generation: NetworkGeneration): ReadyPlan? {
        val candidate = synchronized(this) { synchronized(pairs) { livePlan(generation) } } ?: return null
        val physical = try {
            candidate.physicalCurrent()
        } catch (failure: RuntimeException) {
            synchronized(this) {
                synchronized(pairs) {
                    // A late exception from a replaced pair/plan must not
                    // retire the new plan, even in the same network epoch.
                    if (livePlan(generation) === candidate) retire(generation)
                }
            }
            throw failure
        }
        return synchronized(this) {
            synchronized(pairs) {
                when {
                    livePlan(generation) !== candidate -> null
                    !physical -> {
                        retire(generation)
                        null
                    }
                    else -> candidate
                }
            }
        }
    }

    private fun livePlan(generation: NetworkGeneration): ReadyPlan? {
        if (network !== generation) return null
        if (ready?.pairGeneration !== pairs.generationToken()) ready = null
        return ready
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "поколение восстановления не подтверждено")
}
