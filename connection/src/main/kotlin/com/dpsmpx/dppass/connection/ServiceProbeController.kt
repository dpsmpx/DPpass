package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import com.dpsmpx.dppass.routing.DomainMatcher
import kotlinx.coroutines.sync.Mutex
import java.util.concurrent.atomic.AtomicBoolean

/** One explicit UI choice tied to the exact reviewed session and revision.
 * No discovered domains, suffix expansion or persistent approvals. */
class ServiceProbeChoice internal constructor(
    val groupName: String,
    val host: String,
    internal val approval: ServiceProbeApproval,
) {
    val candidate: ProfileId get() = approval.key.candidate
    private val used = AtomicBoolean(false)
    internal fun consume(): Boolean = used.compareAndSet(false, true)
    override fun toString(): String = "ServiceProbeChoice"
}

enum class ServiceProbeRequestStatus { RECORDED, UNAVAILABLE, STALE, LIMIT, BUSY, UNVERIFIED }

data class ServiceProbeRequestResult(
    val status: ServiceProbeRequestStatus,
    val elapsedMillis: Long? = null,
    val streamBytes: Int? = null,
)

/** Platform owner supplies current network snapshot; UI never starts a
 * core or manufactures a scope. A replacement cannot be retired by an
 * obsolete owner. Hourly budget is shared across owners and UI windows. */
class ServiceProbeController(
    private val profiles: ServiceProfiles,
    private val scheduler: ServiceProbeScheduler,
    private val executor: ServiceProbeExecutor,
    private val transport: ServiceProbeTransport = EngineServiceProbeTransport,
    private val configurationRevision: () -> Long? = { null },
    clock: Clock = Clock.MONOTONIC,
) {
    private val comparison = ServiceProbeComparison(clock)
    private class Binding(val session: EngineSession, val configurationRevision: Long?, val scope: () -> ServiceProbeScope?) {
        @Volatile var networkVersion = 0L
    }
    @Volatile private var owner: Binding? = null
    private val request = Mutex()

    @Synchronized
    fun bind(session: EngineSession, acceptedConfigurationRevision: Long? = configurationRevision(), scope: () -> ServiceProbeScope?) {
        scheduler.invalidateEpoch()
        owner = if ((session as? ServiceProbeEngineSession)?.serviceProbeAvailable() == true) {
            Binding(session, acceptedConfigurationRevision, scope)
        } else {
            comparison.clear()
            null
        }
        val live = current()
        val comparisonScope = live?.let(::comparisonScope)
        if (comparisonScope != null) comparison.enter(comparisonScope) else comparison.clear()
    }

    @Synchronized
    fun unbind(session: EngineSession) {
        if (owner?.session !== session) return
        owner = null
        scheduler.invalidateEpoch()
    }

    @Synchronized
    fun networkChanged(session: EngineSession) {
        val b = owner ?: return
        if (b.session !== session) return
        if (b.networkVersion == Long.MAX_VALUE) owner = null else b.networkVersion++
        scheduler.invalidateEpoch()
        comparison.clear()
    }

    @Synchronized
    fun clearObservations() {
        profiles.clearLearning()
        val b = owner
        if (b != null) {
            if (b.networkVersion == Long.MAX_VALUE) owner = null else b.networkVersion++
        }
        scheduler.invalidateEpoch()
        comparison.clear()
    }

    private fun current(): ServiceProbeSession? {
        val b = owner ?: return null
        if (b.session.state() != EngineState.RUNNING ||
            (b.session as? ServiceProbeEngineSession)?.serviceProbeAvailable() != true
        ) return null
        val scope = b.scope() ?: return null
        return ServiceProbeSession(b.session, scope.copy(ownerNetworkVersion = b.networkVersion)).takeIf { owner === b }
    }

    private fun comparisonScope(live: ServiceProbeSession): ServiceComparisonScope? {
        val binding = owner ?: return null
        val rev = profiles.learningRevision() ?: return null
        val config = configurationRevision() ?: return null
        if (binding.session !== live.session || binding.configurationRevision != config) return null
        val compiled = live.session.compiled
        return ServiceComparisonScope(rev, config, live.scope.network, live.scope.generation,
            compiled.backendId, compiled.backendVersion)
    }

    private fun target(approval: ServiceProbeApproval) = ServiceComparisonTarget(
        approval.key.profile, approval.key.group, approval.key.selector, approval.host,
    )

    /** No new probe and no switch: display recent successful HTTPS times
     * only for the exact reviewed endpoint and current configuration. */
    @Synchronized
    fun compare(choice: ServiceProbeChoice): ServiceLatencyComparison {
        val empty = ServiceLatencyComparison(emptyList(), null)
        val approval = choice.approval
        val live = current() ?: return empty
        if (live.session !== approval.session || live.scope != approval.scope ||
            profiles.learningRevision() != approval.revision
        ) return empty
        val scope = comparisonScope(live) ?: return empty
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return empty
        if (intent.profile != approval.key.profile || intent.group != approval.key.group) return empty
        return comparison.compare(scope, target(approval), approval.key.candidate, live.session.compiled.checksum,
            intent.strategy, intent.windowMillis)
    }

    @Synchronized
    private fun recordComparison(approval: ServiceProbeApproval, sample: ServiceProbeOutcome) {
        if (sample.result != ServiceProbeResult.VERIFIED_SUCCESS) return
        val elapsed = sample.rttMillis ?: return
        val live = current() ?: return
        if (live.session !== approval.session || live.scope != approval.scope ||
            profiles.learningRevision() != approval.revision
        ) return
        val scope = comparisonScope(live) ?: return
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return
        if (intent.profile != approval.key.profile || intent.group != approval.key.group) return
        comparison.record(scope, target(approval), approval.key.candidate, approval.candidateChecksum, elapsed, intent.windowMillis)
    }

    fun choices(reviewedRevision: Long): List<ServiceProbeChoice> {
        val live = current() ?: return emptyList()
        val state = profiles.state().valueOrNull() ?: return emptyList()
        if (!state.learningEnabled || state.revision != reviewedRevision) return emptyList()
        val active = state.profiles.single { it.id == state.activeId }
        val choices = ArrayList<ServiceProbeChoice>()
        for (group in active.groups) for (selector in group.selectors) {
            for (domain in selector.conditions.domains.filterIsInstance<DomainMatcher.Full>()) {
                if ('.' !in domain.name) continue
                val approval = executor.approve(live, state.revision, selector.id, domain.name) ?: continue
                if (approval.key.group != group.id) continue
                choices += ServiceProbeChoice(group.name, domain.name, approval)
                if (choices.size >= MAX_CHOICES) return choices
            }
        }
        return choices
    }

    /** Reviewable alternatives in the already running compiled session.
     * No additional connections until a distinct choice is explicitly run. */
    fun alternatives(choice: ServiceProbeChoice): List<ServiceProbeChoice> {
        val approval = choice.approval
        val live = current() ?: return emptyList()
        if (live.session !== approval.session || live.scope != approval.scope ||
            !profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null
        ) return emptyList()
        val engine = live.session as? ServiceProbeEngineSession ?: return emptyList()
        return engine.serviceCandidates().take(4).mapNotNull { candidate ->
            val reviewed = executor.approve(live, approval.revision, approval.key.selector, approval.host, candidate.profileId)
                ?: return@mapNotNull null
            if (reviewed.key.group != approval.key.group || reviewed.key.profile != approval.key.profile) null
            else ServiceProbeChoice(choice.groupName, choice.host, reviewed)
        }
    }

    suspend fun run(choice: ServiceProbeChoice): ServiceProbeRequestResult {
        if (!request.tryLock()) return result(ServiceProbeRequestStatus.BUSY)
        try {
            if (!choice.consume()) return result(ServiceProbeRequestStatus.STALE)
            val approval = choice.approval
            val live = current() ?: return result(ServiceProbeRequestStatus.UNAVAILABLE)
            if (live.session !== approval.session || live.scope != approval.scope ||
                profiles.learningRevision() != approval.revision ||
                (approval.key.candidate != live.session.compiled.profileId &&
                    (!profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null))
            ) return result(ServiceProbeRequestStatus.STALE)
            val ticket = synchronized(this) {
                val actual = current()
                if (actual == null || actual.session !== live.session || actual.scope != live.scope) null
                else scheduler.reserveApproved(approval)
            } ?: return result(ServiceProbeRequestStatus.LIMIT)
            var measurement: ServiceProbeOutcome? = null
            val status = executor.execute(ticket, approval, ::current, ServiceProbeTransport { session, host, bytes, remaining ->
                val sample = if (approval.key.candidate == session.compiled.profileId) transport.measure(session, host, bytes, remaining)
                else EngineServiceProbeTransport.measureCandidate(session, approval.key.candidate, host, bytes, remaining)
                sample.also { measurement = it }
            })
            return when (status) {
                ServiceProbeExecution.RECORDED -> {
                    val sample = checkNotNull(measurement)
                    recordComparison(approval, sample)
                    ServiceProbeRequestResult(ServiceProbeRequestStatus.RECORDED, sample.rttMillis, sample.transferredBytes)
                }
                ServiceProbeExecution.BUSY -> {
                    scheduler.abandon(ticket)
                    result(ServiceProbeRequestStatus.BUSY)
                }
                ServiceProbeExecution.REJECTED -> {
                    val now = current()
                    if (now == null || now.session !== live.session || now.scope != live.scope ||
                        profiles.learningRevision() != approval.revision
                    ) result(ServiceProbeRequestStatus.STALE) else result(ServiceProbeRequestStatus.UNVERIFIED)
                }
            }
        } finally {
            request.unlock()
        }
    }

    private fun result(status: ServiceProbeRequestStatus) = ServiceProbeRequestResult(status)

    companion object { const val MAX_CHOICES = 128 }
}
