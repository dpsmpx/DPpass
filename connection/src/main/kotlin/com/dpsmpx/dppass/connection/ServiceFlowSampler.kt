package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.engine.ConnNetwork
import com.dpsmpx.dppass.engine.ConnState
import com.dpsmpx.dppass.engine.EngineConnection
import com.dpsmpx.dppass.engine.EngineConnections
import com.dpsmpx.dppass.engine.InboundKind
import com.dpsmpx.dppass.engine.RouteKind
import com.dpsmpx.dppass.routing.AppEvidence
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.TransportProtocol

/** No DNS, no payload inspection. Xray routeTarget names do not prove
 * provenance: use as hints only. An explicit local proxy destination
 * is tied to the flow; TUN names remain hints until the bridge attests them.
 */
internal object ServiceFlowEvidence {
    fun of(c: EngineConnection, owners: ConnectionOwners): ServiceObservation? {
        if (c.inboundKind !in setOf(InboundKind.TUN, InboundKind.LOCAL)) return null
        val split = c.target.lastIndexOf(':')
        if (split <= 0) return null
        val port = c.target.substring(split + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val target = c.target.substring(0, split)
        val ip = IpAddress.parse(target)
        val explicit = if (c.inboundKind == InboundKind.LOCAL && ip == null) Host.normalizeDomain(target) else null
        val hinted = Host.normalizeDomain(c.domain)
        val owner = if (c.state == ConnState.OPEN && c.inboundKind == InboundKind.TUN) owners.verifiedOwner(c) else null
        return ServiceObservation(
            RouteQuery(
                domain = explicit ?: hinted, ip = ip, port = port,
                protocol = if (c.network == ConnNetwork.TCP) TransportProtocol.TCP else TransportProtocol.UDP,
                packageName = owner,
            ),
            if (explicit != null) {
                DomainEvidence.FLOW_NAME
            } else if (hinted != null) {
                DomainEvidence.DNS_HINT
            } else {
                DomainEvidence.NONE
            },
            if (owner != null) AppEvidence.FLOW_OWNER else AppEvidence.NONE,
        )
    }
}

/**
 * Session-owned sampler of fresh flows. Never replays the tracker's closed
 * history after consent, network change or session restart. Only samples
 * new flows with a first response already present at the first poll;
 * the aggregate is deliberately not a reliability/success estimate.
 * No per-flow addresses or identifiers are retained (one numeric watermark).
 */
class ServiceFlowSampler(private val profiles: ServiceProfiles) {
    private data class Scope(val revision: Long, val network: NetworkContext, val generation: Long, val executor: ServiceExecutor, val discoveryEpoch: Long)
    private var scope: Scope? = null
    private var highId = 0L
    private var lastPoll = 0L

    fun reset() {
        scope = null
        highId = 0L
        lastPoll = 0L
    }

    /** Caller supplies the actual session/network epoch, not a preference. */
    fun sample(
        snapshot: EngineConnections,
        owners: ConnectionOwners,
        network: NetworkContext,
        generation: Long,
        executor: ServiceExecutor,
        monotonicMillis: Long,
    ): Int {
        val revision = profiles.learningRevision()
        if (revision == null || !snapshot.enabled || monotonicMillis < 0) {
            reset()
            return 0
        }
        val discoveryEpoch = profiles.discoverySamplingEpoch()
        val next = Scope(revision, network, generation, executor, discoveryEpoch)
        val latest = snapshot.connections.maxOfOrNull { it.id } ?: highId
        if (scope != next || monotonicMillis < lastPoll || latest < highId) {
            scope = next
            highId = latest
            lastPoll = monotonicMillis
            return 0
        }
        val elapsed = monotonicMillis - lastPoll
        if (elapsed < MIN_POLL_MILLIS) return 0
        val previous = highId
        highId = latest
        lastPoll = monotonicMillis
        var accepted = 0
        // Native snapshots are newest-first. Bound classifier/UID work,
        // never rescan skipped older rows on the following poll.
        for (c in snapshot.connections.asSequence().filter { it.id > previous }.take(MAX_FLOWS_PER_POLL)) {
            if (c.ageMillis !in 0..elapsed || c.firstByteMillis !in 0..c.durationMillis ||
                c.downBytes <= 0 || c.routeKind !in setOf(RouteKind.PROXY, RouteKind.DIRECT)
            ) {
                continue
            }
            val observation = ServiceFlowEvidence.of(c, owners) ?: continue
            if (profiles.observe(revision, observation, network, executor, c.firstByteMillis, discoveryEpoch).valueOrNull() == true) accepted++
        }
        return accepted
    }

    companion object {
        const val MAX_FLOWS_PER_POLL = 64
        const val MIN_POLL_MILLIS = 5_000L
    }
}
