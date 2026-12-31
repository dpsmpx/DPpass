package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class RootHotspotDiagnosticSlotTest {
    @Test fun overlappingSurveyIsNotExecutedOrQueued() {
        val slot = RootHotspotDiagnosticSlot()
        assertEquals(
            "first",
            slot.runIfFree {
                assertNull(slot.runIfFree<String> { error("second ROOT command") })
                "first"
            },
        )
        assertEquals("next", slot.runIfFree { "next" })
    }

    @Test fun failureReleasesSlot() {
        val slot = RootHotspotDiagnosticSlot()
        assertThrows(IllegalStateException::class.java) {
            slot.runIfFree<String> { error("failed survey") }
        }
        assertEquals("retry", slot.runIfFree { "retry" })
    }

    @Test fun reportIsInvalidAfterIdleRevisionChanges() {
        val first = TunnelState.StatusSnapshot(TunnelStatus.Idle, 1)
        val report = RootHotspotDiagnosticReport(first, "observed", 0)
        assertEquals("observed", report.forSnapshot(first, 0))
        assertNull(report.forSnapshot(first, 1))
        assertNull(report.forSnapshot(first, null))
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Idle, 2), 0))
    }

    @Test fun stopTargetsOnlyRetainedExactProcessOwner() {
        val request = RootHotspotLifecycle.Request(2, RootHotspotAdmission.Mode.VPN)
        for (state in RootHotspotServiceOwner.State.entries) {
            val snapshot = RootHotspotServiceOwner.Snapshot(state, request)
            val expected = when (state) {
                RootHotspotServiceOwner.State.STARTING, RootHotspotServiceOwner.State.READY,
                RootHotspotServiceOwner.State.CLEANUP_PENDING,
                -> request
                else -> null
            }
            assertEquals(expected, hotspotStopTarget(snapshot))
            assertNull(hotspotStopTarget(RootHotspotServiceOwner.Snapshot(state, null)))
        }
    }

    @Test fun reportIsUnavailableDuringAnyNonIdleStatus() {
        val first = TunnelState.StatusSnapshot(TunnelStatus.Idle, 1)
        val report = RootHotspotDiagnosticReport(first, "observed", 0)
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Connecting(null), 1), 0))
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Stopping, 1), 0))
        val invalid = TunnelState.StatusSnapshot(TunnelStatus.Connecting(null), 2)
        assertNull(RootHotspotDiagnosticReport(invalid, "observed", 0).forSnapshot(invalid, 0))
    }
}
