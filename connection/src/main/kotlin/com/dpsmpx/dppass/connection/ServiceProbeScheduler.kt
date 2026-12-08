package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.Ids
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceStrategy

/** No destination, URL, socket or credentials in a scheduled job. */
internal data class ServiceProbeIntent(
    val revision: Long, val profile: String, val group: String, val selector: String,
    val priority: Int, val strategy: ServiceStrategy, val windowMillis: Long,
)

data class ServiceProbeScope(
    val network: NetworkContext, val generation: Long, val executor: ServiceExecutor,
    val ownerNetworkVersion: Long = 0,
)
data class ServiceProbeKey(val profile: String, val group: String, val selector: String, val candidate: ProfileId)
enum class ServiceProbeResult { VERIFIED_SUCCESS, VERIFIED_FAILURE, VERIFIED_STALL }
data class ServiceProbeOutcome(val result: ServiceProbeResult, val rttMillis: Long?, val transferredBytes: Int)

/** A reservation, not permission to probe an arbitrary host. An eventual
 * executor must enforce the deadline and byte ceiling before doing I/O. */
class ServiceProbeTicket internal constructor(
    val token: Long, val key: ServiceProbeKey, val scope: ServiceProbeScope,
    val revision: Long, val maxBytes: Int, val deadlineMillis: Long,
)

data class ServiceCandidateScore(val key: ServiceProbeKey, val score: Double, val observations: Long)

/**
 * Session-owned queue and evidence book. No I/O. A future executor must
 * recheck the active session and the user's approved test endpoint before
 * consuming a ticket. One outstanding ticket, fixed reservation budget;
 * timeout, cancellation or rejected completion never refunds the budget.
 * Monotonic time is required; a clock rollback fails closed.
 */
class ServiceProbeScheduler(
    private val profiles: ServiceProfiles,
    private val clock: Clock = Clock.MONOTONIC,
) {
    private data class Epoch(val revision: Long, val scope: ServiceProbeScope)
    private data class Job(val key: ServiceProbeKey, val intent: ServiceProbeIntent, val enqueued: Long)
    private data class Active(val job: Job, val ticket: ServiceProbeTicket)
    private data class Evidence(val stats: StabilityStats, val windowMillis: Long)
    private data class Reservation(val at: Long)
    private var epoch: Epoch? = null
    private var lastTime: Long? = null
    private var clockInvalid = false
    private var sequence = 0L
    private var active: Active? = null
    private val queue = LinkedHashMap<ServiceProbeKey, Job>()
    private val evidence = LinkedHashMap<ServiceProbeKey, Evidence>()
    private val lastAdmission = LinkedHashMap<ServiceProbeKey, Long>()

    // Budget is intentionally retained across consent/network/profile changes.
    private val reservations = ArrayDeque<Reservation>()
    private var lastRecommendation: Long? = null
    private val recommendationTimes = ArrayDeque<Long>()

    /** Call on network/session changes even if the new epoch has no jobs. */
    @Synchronized
    fun enter(scope: ServiceProbeScope): Boolean {
        return synchronize(scope, now() ?: return false)
    }

    @Synchronized
    fun enqueue(
        scope: ServiceProbeScope, revision: Long, observation: ServiceObservation,
        selectorId: String, candidate: ProfileId,
    ): Boolean {
        val now = now() ?: return false
        if (!synchronize(scope, now) || epoch?.revision != revision || !Ids.isValid(candidate.value)) return false
        val intent = profiles.probeIntent(revision, observation, selectorId) ?: return false
        val key = ServiceProbeKey(intent.profile, intent.group, intent.selector, candidate)
        if (key in queue || active?.job?.key == key || queue.size >= MAX_QUEUE) return false
        val last = lastAdmission[key]
        if (last != null && now - last < PER_KEY_INTERVAL) return false
        queue[key] = Job(key, intent, now)
        return true
    }

    @Synchronized
    fun next(scope: ServiceProbeScope): ServiceProbeTicket? {
        val now = now() ?: return null
        if (!synchronize(scope, now) || active != null || reservations.size >= MAX_PROBES_HOUR ||
            (reservations.size + 1) * MAX_PROBE_BYTES > MAX_BYTES_HOUR || sequence == Long.MAX_VALUE
        ) {
            return null
        }
        // Aging overrides priority after one minute. FIFO among aged jobs;
        // stable insertion order for equal priorities.
        val job = queue.values.firstOrNull { now - it.enqueued >= AGE_MILLIS }
            ?: queue.values.maxByOrNull { it.intent.priority } ?: return null
        return reserve(scope, job, now)
    }

    /** Read-only budget check for the automatic pair planner. Actual
     * reservation remains atomic and shared with manual requests. */
    @Synchronized
    internal fun remainingProbes(scope: ServiceProbeScope): Int {
        val now = now() ?: return 0
        if (!synchronize(scope, now) || active != null) return 0
        return (MAX_PROBES_HOUR - reservations.size).coerceAtLeast(0)
    }

    /** Explicit single reviewed endpoint, never consume a different queued job. */
    @Synchronized
    internal fun reserveApproved(approval: ServiceProbeApproval): ServiceProbeTicket? {
        val now = now() ?: return null
        val scope = approval.scope
        if (!synchronize(scope, now) || epoch?.revision != approval.revision || active != null ||
            reservations.size >= MAX_PROBES_HOUR || (reservations.size + 1) * MAX_PROBE_BYTES > MAX_BYTES_HOUR ||
            sequence == Long.MAX_VALUE
        ) {
            return null
        }
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return null
        if (intent.profile != approval.key.profile || intent.group != approval.key.group ||
            !Ids.isValid(approval.key.candidate.value)
        ) {
            return null
        }
        if (lastAdmission[approval.key]?.let { now - it < PER_KEY_INTERVAL } == true) return null
        return reserve(scope, Job(approval.key, intent, now), now)
    }

    /** Discard session evidence and reservations in flight, not hourly spending. */
    @Synchronized
    internal fun invalidateEpoch() { clearEpoch() }

    private fun reserve(scope: ServiceProbeScope, job: Job, now: Long): ServiceProbeTicket {
        queue.remove(job.key)
        lastAdmission[job.key] = now
        reservations.addLast(Reservation(now))
        val deadline = now + PROBE_DEADLINE_MILLIS
        val ticket = ServiceProbeTicket(++sequence, job.key, scope, job.intent.revision, MAX_PROBE_BYTES, deadline)
        active = Active(job, ticket)
        return ticket
    }

    /** A completion is accepted once, only for the current unexpired
     * reservation. User-flow first-byte/close events must never call this. */

    /** Check without consuming the reservation. An executor must use the
     * actual current scope, not the scope copied from an old ticket. */
    @Synchronized
    fun isCurrent(scope: ServiceProbeScope, ticket: ServiceProbeTicket): Boolean {
        val now = now() ?: return false
        return synchronize(scope, now) && active?.ticket === ticket && now < ticket.deadlineMillis
    }

    /** Abandon only this exact reservation, without entering an old epoch.
     * Budget is never refunded. */
    @Synchronized
    fun abandon(ticket: ServiceProbeTicket): Boolean {
        if (active?.ticket !== ticket) return false
        active = null
        return true
    }

    @Synchronized
    fun complete(scope: ServiceProbeScope, ticket: ServiceProbeTicket, result: ServiceProbeOutcome): Boolean {
        val now = now() ?: return false
        if (!synchronize(scope, now)) return false
        val pending = active ?: return false
        if (pending.ticket !== ticket) return false
        active = null
        if (now >= ticket.deadlineMillis || result.transferredBytes !in 0..ticket.maxBytes ||
            (result.rttMillis != null && result.rttMillis !in 1..StabilityStats.MAX_RTT_MILLIS)
        ) {
            return false
        }
        val prior = evidence[ticket.key]?.stats ?: StabilityStats()
        if (ticket.key !in evidence && evidence.size >= MAX_EVIDENCE) return false
        val success = result.result == ServiceProbeResult.VERIFIED_SUCCESS
        val sample = StabilityObservation(success, result.rttMillis, result.result == ServiceProbeResult.VERIFIED_STALL, now)
        evidence[ticket.key] = Evidence(prior.fold(sample), pending.job.intent.windowMillis)
        return true
    }

    @Synchronized
    fun cancel(scope: ServiceProbeScope, ticket: ServiceProbeTicket): Boolean {
        val now = now() ?: return false
        if (!synchronize(scope, now) || active?.ticket !== ticket) return false
        active = null
        return true
    }

    @Synchronized
    fun score(
        scope: ServiceProbeScope, revision: Long, observation: ServiceObservation,
        selectorId: String, candidate: ProfileId, baseScore: Double,
    ): ServiceCandidateScore? {
        val now = now() ?: return null
        if (!synchronize(scope, now) || epoch?.revision != revision || !Ids.isValid(candidate.value)) return null
        val intent = profiles.probeIntent(revision, observation, selectorId) ?: return null
        val key = ServiceProbeKey(intent.profile, intent.group, intent.selector, candidate)
        val stats = evidence[key]?.stats?.decayTo(now)
        return ServiceCandidateScore(key, ServiceStrategyScore.score(intent.strategy, stats, baseScore), stats?.observations ?: 0)
    }

    /**
     * Advice only. No session switch: both scores are independently
     * recomputed and must concern the same service/epoch. Hysteresis,
     * hold and hourly limit are process-session-wide, not per group.
     */
    @Synchronized
    fun recommend(
        scope: ServiceProbeScope, revision: Long, observation: ServiceObservation,
        selectorId: String, incumbent: ProfileId, alternative: ProfileId,
        incumbentBase: Double, alternativeBase: Double,
    ): ServiceCandidateScore? {
        val now = now() ?: return null
        if (incumbent == alternative || !synchronize(scope, now)) return null
        if (lastRecommendation?.let { now - it < MIN_HOLD_MILLIS } == true || recommendationTimes.size >= MAX_RECOMMENDATIONS_HOUR) return null
        val a = score(scope, revision, observation, selectorId, incumbent, incumbentBase) ?: return null
        val b = score(scope, revision, observation, selectorId, alternative, alternativeBase) ?: return null
        if (a.observations < ServiceStrategyScore.MIN_OBSERVATIONS || b.observations < ServiceStrategyScore.MIN_OBSERVATIONS ||
            b.score - a.score < MIN_IMPROVEMENT
        ) {
            return null
        }
        lastRecommendation = now
        recommendationTimes.addLast(now)
        return b
    }

    private fun synchronize(scope: ServiceProbeScope, now: Long): Boolean {
        val revision = profiles.learningRevision()
        if (revision == null || scope.generation < 0) {
            clearEpoch()
            return false
        }
        val next = Epoch(revision, scope)
        if (epoch != next) {
            clearEpoch()
            epoch = next
        }
        while (reservations.firstOrNull()?.let { now - it.at >= HOUR } == true) reservations.removeFirst()
        while (recommendationTimes.firstOrNull()?.let { now - it >= HOUR } == true) recommendationTimes.removeFirst()
        if (active?.ticket?.let { now >= it.deadlineMillis } == true) active = null
        queue.entries.removeAll { now - it.value.enqueued >= MAX_QUEUE_AGE }
        evidence.entries.removeAll { now - it.value.stats.lastUpdatedMillis >= it.value.windowMillis }
        lastAdmission.entries.removeAll { now - it.value >= PER_KEY_INTERVAL }
        return true
    }

    private fun clearEpoch() {
        epoch = null
        queue.clear()
        evidence.clear()
        active = null
        lastAdmission.clear()
    }

    private fun now(): Long? {
        if (clockInvalid) return null
        val now = clock.nowMillis()
        if (now < 0 || now > Long.MAX_VALUE - HOUR || lastTime?.let { now < it } == true) {
            clockInvalid = true
            clearEpoch()
            return null
        }
        lastTime = now
        return now
    }

    companion object {
        const val MAX_QUEUE = 32
        const val MAX_EVIDENCE = 128
        const val MAX_PROBES_HOUR = 12
        const val MAX_PROBE_BYTES = 16 * 1024
        const val MAX_BYTES_HOUR = 192 * 1024
        const val PROBE_DEADLINE_MILLIS = 10_000L
        const val PER_KEY_INTERVAL = 60_000L
        const val AGE_MILLIS = 60_000L
        const val MAX_QUEUE_AGE = 5 * 60_000L
        const val HOUR = 60 * 60_000L
        const val MIN_HOLD_MILLIS = 120_000L
        const val MAX_RECOMMENDATIONS_HOUR = 2
        const val MIN_IMPROVEMENT = .12
    }
}
