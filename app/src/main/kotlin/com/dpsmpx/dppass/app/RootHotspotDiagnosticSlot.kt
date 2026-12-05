package com.dpsmpx.dppass.app

import java.util.concurrent.atomic.AtomicBoolean

/** D-120: one read-only ROOT survey per process, including while a hidden
 * screen is cancelling a blocking command. No queued implicit retries. */
internal class RootHotspotDiagnosticSlot {
    private val occupied = AtomicBoolean()

    fun <T> runIfFree(block: () -> T): T? {
        if (!occupied.compareAndSet(false, true)) return null
        return try {
            block()
        } finally {
            occupied.set(false)
        }
    }

    companion object {
        val process = RootHotspotDiagnosticSlot()
    }
}

/** A survey is a historical observation, never an activation credential.
 * Even returning to Idle after another session invalidates this snapshot. */
internal data class RootHotspotDiagnosticReport(
    val snapshot: TunnelState.StatusSnapshot,
    val text: String,
    val ownerEpoch: Long,
) {
    fun forSnapshot(current: TunnelState.StatusSnapshot, currentOwnerEpoch: Long?): String? =
        text.takeIf { snapshot == current && current.status == TunnelStatus.Idle && ownerEpoch == currentOwnerEpoch }
}

/** Only an in-process owner can be stopped from this screen. A persisted
 * claim discovered by a ROOT survey is not an executable stop target. */
internal fun hotspotStopTarget(snapshot: RootHotspotServiceOwner.Snapshot): RootHotspotLifecycle.Request? =
    when (snapshot.state) {
        RootHotspotServiceOwner.State.STARTING, RootHotspotServiceOwner.State.READY,
        RootHotspotServiceOwner.State.CLEANUP_PENDING,
        -> snapshot.request
        RootHotspotServiceOwner.State.IDLE, RootHotspotServiceOwner.State.STOPPING -> null
    }
