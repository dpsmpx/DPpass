package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withTimeoutOrNull

/** A platform owner supplies the exact current session and actual scope,
 * never an identity taken from a saved connection preference. */
data class ServiceProbeSession(val session: EngineSession, val scope: ServiceProbeScope)

/** Explicit one-endpoint approval from the UI, not from observed flows.
 * No path, URL query, port override, credentials or discovered address. */
class ServiceProbeApproval internal constructor(
    internal val session: EngineSession,
    internal val scope: ServiceProbeScope,
    internal val revision: Long,
    internal val key: ServiceProbeKey,
    internal val host: String,
    internal val candidateChecksum: String,
) {
    override fun toString(): String = "ServiceProbeApproval(revision=$revision)"
}

/** The transport must use the exact session, obey base routing and
 * admission, hard-cap total request/response bytes and stop by timeout.
 * Null means unsupported/refused/cancelled, not a measured network failure.
 * No automatic redirects, fallback, alternate candidate or destination.
 * Cancellation must terminate I/O before the transport returns. */
fun interface ServiceProbeTransport {
    suspend fun measure(session: EngineSession, host: String, maxBytes: Int, timeoutMillis: Long): ServiceProbeOutcome?
}

/** Production transport uses only the exact engine session capability. An
 * unverified or non-proxy result is not server-failure evidence. */
object EngineServiceProbeTransport : ServiceProbeTransport {
    override suspend fun measure(session: EngineSession, host: String, maxBytes: Int, timeoutMillis: Long): ServiceProbeOutcome? {
        val probe = session as? ServiceProbeEngineSession ?: return null
        if (!probe.serviceProbeAvailable()) return null
        val result = probe.measureServiceEndpoint(host, maxBytes, timeoutMillis) ?: return null
        return ServiceProbeOutcome(ServiceProbeResult.VERIFIED_SUCCESS, result.elapsedMillis, result.streamBytes)
    }

    internal suspend fun measureCandidate(
        session: EngineSession, candidate: ProfileId, host: String, maxBytes: Int, timeoutMillis: Long,
    ): ServiceProbeOutcome? {
        val probe = session as? ServiceProbeEngineSession ?: return null
        if (!probe.serviceProbeAvailable() || probe.serviceCandidates().none { it.profileId == candidate }) return null
        val result = probe.measureServiceCandidate(candidate, host, maxBytes, timeoutMillis) ?: return null
        return ServiceProbeOutcome(ServiceProbeResult.VERIFIED_SUCCESS, result.elapsedMillis, result.streamBytes)
    }
}

enum class ServiceProbeExecution { RECORDED, REJECTED, BUSY }

/** One outstanding I/O per core, including across epoch changes. */
class ServiceProbeExecutor(
    private val profiles: ServiceProfiles,
    private val scheduler: ServiceProbeScheduler,
    private val clock: Clock = Clock.MONOTONIC,
) {
    private val running = Mutex()

    /** Called only after explicit user review of this HTTPS host. */
    fun approve(
        current: ServiceProbeSession, revision: Long, selectorId: String, host: String,
        candidate: ProfileId = current.session.compiled.profileId,
    ): ServiceProbeApproval? {
        if (current.session.state() != EngineState.RUNNING || current.scope.executor != ServiceExecutor.XRAY ||
            current.scope.generation < 0
        ) {
            return null
        }
        val intent = profiles.approvedProbeIntent(revision, host, selectorId) ?: return null
        if (candidate != current.session.compiled.profileId && !profiles.alternativesAllowed(revision)) return null
        val checksum = candidateChecksum(current.session, candidate) ?: return null
        return ServiceProbeApproval(
            current.session, current.scope, revision,
            ServiceProbeKey(intent.profile, intent.group, intent.selector, candidate), host, checksum,
        )
    }

    suspend fun execute(
        ticket: ServiceProbeTicket,
        approval: ServiceProbeApproval,
        current: () -> ServiceProbeSession?,
        transport: ServiceProbeTransport? = null,
    ): ServiceProbeExecution {
        if (!running.tryLock()) return ServiceProbeExecution.BUSY
        try {
            if (ticket.key != approval.key || ticket.scope != approval.scope || ticket.revision != approval.revision ||
                ticket.maxBytes !in 1..ServiceProbeScheduler.MAX_PROBE_BYTES
            ) {
                return ServiceProbeExecution.REJECTED
            }
            val before = current() ?: return ServiceProbeExecution.REJECTED
            if (!matches(before, approval) || !scheduler.isCurrent(before.scope, ticket)) return ServiceProbeExecution.REJECTED
            val now = clock.nowMillis()
            if (now < 0 || ticket.deadlineMillis <= now) return ServiceProbeExecution.REJECTED
            val remaining = (ticket.deadlineMillis - now).coerceAtMost(ServiceProbeScheduler.PROBE_DEADLINE_MILLIS)
            val result = withTimeoutOrNull(remaining) {
                if (transport != null) {
                    transport.measure(before.session, approval.host, ticket.maxBytes, remaining)
                } else if (approval.key.candidate == before.session.compiled.profileId) {
                    EngineServiceProbeTransport.measure(before.session, approval.host, ticket.maxBytes, remaining)
                } else {
                    EngineServiceProbeTransport.measureCandidate(before.session, approval.key.candidate, approval.host, ticket.maxBytes, remaining)
                }
            } ?: return ServiceProbeExecution.REJECTED
            val after = current() ?: return ServiceProbeExecution.REJECTED
            if (!matches(after, approval) || !scheduler.isCurrent(after.scope, ticket)) return ServiceProbeExecution.REJECTED
            if (result.result == ServiceProbeResult.VERIFIED_SUCCESS && result.transferredBytes <= 0) return ServiceProbeExecution.REJECTED
            return if (scheduler.complete(after.scope, ticket, result)) ServiceProbeExecution.RECORDED else ServiceProbeExecution.REJECTED
        } finally {
            // Do not call enter/cancel with an obsolete scope after a switch.
            scheduler.abandon(ticket)
            running.unlock()
        }
    }

    private fun candidateChecksum(session: EngineSession, candidate: ProfileId): String? {
        if (session.compiled.profileId == candidate) return session.compiled.checksum
        val engine = session as? ServiceProbeEngineSession ?: return null
        return engine.serviceCandidates().singleOrNull { it.profileId == candidate }?.checksum
    }

    private fun matches(current: ServiceProbeSession, approved: ServiceProbeApproval): Boolean {
        if (current.session !== approved.session || current.session.state() != EngineState.RUNNING ||
            current.scope != approved.scope || candidateChecksum(current.session, approved.key.candidate) != approved.candidateChecksum
        ) {
            return false
        }
        if (approved.key.candidate != current.session.compiled.profileId && !profiles.alternativesAllowed(approved.revision)) return false
        val intent = profiles.approvedProbeIntent(approved.revision, approved.host, approved.key.selector) ?: return false
        return intent.profile == approved.key.profile && intent.group == approved.key.group
    }
}
