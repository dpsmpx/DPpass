package com.dpsmpx.dppass.app

import java.util.UUID

/** Process-only, expiring, single-use transfer. Nothing executable goes in an Intent.
 * A factory must be side-effect free until Runtime.start and supply independent proof. */
internal class RootHotspotServiceLaunch(private val now: () -> Long) {
    data class Command(
        val mode: RootHotspotAdmission.Mode,
        val factory: (RootHotspotLifecycle.Request) -> RootHotspotServiceOwner.Runtime,
    )
    data class Fence(val tunnel: TunnelState.StatusSnapshot, val ownerEpoch: Long) {
        init { require(tunnel.status == TunnelStatus.Idle && ownerEpoch in 0 until Long.MAX_VALUE) }
    }
    data class Accepted(val command: Command, val fence: Fence, val offeredAt: Long) {
        fun current(tunnel: TunnelState.StatusSnapshot, time: Long): Boolean =
            tunnel == fence.tunnel && time >= offeredAt && time - offeredAt < TTL_MILLIS
    }
    private data class Ticket(val id: String, val accepted: Accepted)
    private var pending: Ticket? = null

    @Synchronized
    fun offer(command: Command, fence: Fence): String? {
        val time = now()
        if (time < 0) return null
        if (pending?.let { valid(it, time) } == true) return null
        return UUID.randomUUID().toString().also { pending = Ticket(it, Accepted(command, fence, time)) }
    }

    @Synchronized
    fun take(id: String?, fence: Fence?): Accepted? {
        val ticket = pending ?: return null
        val time = now()
        if (!valid(ticket, time)) {
            pending = null
            return null
        }
        if (ticket.id != id) return null
        pending = null
        return ticket.accepted.takeIf { fence != null && it.fence == fence && it.current(fence.tunnel, time) }
    }

    @Synchronized
    fun revoke(id: String) {
        if (pending?.id == id) pending = null
    }

    private fun valid(ticket: Ticket, time: Long) =
        ticket.accepted.current(ticket.accepted.fence.tunnel, time)

    companion object { const val TTL_MILLIS = 30_000L }
}

/** Destruction races with queued worker startup. Before bind, close prevents
 * the real factory from executing; after bind, close returns only its request. */
internal class RootHotspotServiceLease {
    private var closed = false
    private var request: RootHotspotLifecycle.Request? = null

    @Synchronized
    fun bind(value: RootHotspotLifecycle.Request): Boolean {
        if (closed || request != null) return false
        request = value
        return true
    }

    @Synchronized
    fun current(): RootHotspotLifecycle.Request? = request

    @Synchronized
    fun close(): RootHotspotLifecycle.Request? {
        closed = true
        return request
    }
}

/** Refusal before any factory or platform mutation. */
internal object RootHotspotUnstartedRuntime : RootHotspotServiceOwner.Runtime {
    override fun start() = RootHotspotLifecycle.StartResult.REFUSED
    override fun stop() = RootHotspotLifecycle.StopResult.STOPPED
    override fun snapshot() = RootHotspotLifecycle.Snapshot(RootHotspotLifecycle.State.IDLE, null)
}
