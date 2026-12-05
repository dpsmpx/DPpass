package com.dpsmpx.dppass.connection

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
) {
    private class Binding(val session: EngineSession, val scope: () -> ServiceProbeScope?) {
        @Volatile var networkVersion = 0L
    }
    @Volatile private var owner: Binding? = null
    private val request = Mutex()

    @Synchronized
    fun bind(session: EngineSession, scope: () -> ServiceProbeScope?) {
        scheduler.invalidateEpoch()
        owner = if ((session as? ServiceProbeEngineSession)?.serviceProbeAvailable() == true) Binding(session, scope) else null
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
    }

    @Synchronized
    fun clearObservations() {
        profiles.clearLearning()
        val b = owner
        if (b != null) {
            if (b.networkVersion == Long.MAX_VALUE) owner = null else b.networkVersion++
        }
        scheduler.invalidateEpoch()
    }

    private fun current(): ServiceProbeSession? {
        val b = owner ?: return null
        if (b.session.state() != EngineState.RUNNING ||
            (b.session as? ServiceProbeEngineSession)?.serviceProbeAvailable() != true
        ) return null
        val scope = b.scope() ?: return null
        return ServiceProbeSession(b.session, scope.copy(ownerNetworkVersion = b.networkVersion)).takeIf { owner === b }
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

    suspend fun run(choice: ServiceProbeChoice): ServiceProbeRequestResult {
        if (!request.tryLock()) return result(ServiceProbeRequestStatus.BUSY)
        try {
            if (!choice.consume()) return result(ServiceProbeRequestStatus.STALE)
            val approval = choice.approval
            val live = current() ?: return result(ServiceProbeRequestStatus.UNAVAILABLE)
            if (live.session !== approval.session || live.scope != approval.scope ||
                profiles.learningRevision() != approval.revision
            ) return result(ServiceProbeRequestStatus.STALE)
            val ticket = synchronized(this) {
                val actual = current()
                if (actual == null || actual.session !== live.session || actual.scope != live.scope) null
                else scheduler.reserveApproved(approval)
            } ?: return result(ServiceProbeRequestStatus.LIMIT)
            var measurement: ServiceProbeOutcome? = null
            val status = executor.execute(ticket, approval, ::current, ServiceProbeTransport { session, host, bytes, remaining ->
                transport.measure(session, host, bytes, remaining).also { measurement = it }
            })
            return when (status) {
                ServiceProbeExecution.RECORDED -> {
                    val sample = checkNotNull(measurement)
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
