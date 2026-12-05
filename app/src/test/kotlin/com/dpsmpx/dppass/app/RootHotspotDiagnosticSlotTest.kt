package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class RootHotspotDiagnosticSlotTest {
    @Test fun overlappingSurveyIsNotExecutedOrQueued() {
        val slot = RootHotspotDiagnosticSlot()
        assertEquals("first", slot.runIfFree {
            assertNull(slot.runIfFree<String> { error("second ROOT command") })
            "first"
        })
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
        val report = RootHotspotDiagnosticReport(first, "observed")
        assertEquals("observed", report.forSnapshot(first))
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Idle, 2)))
    }

    @Test fun reportIsUnavailableDuringAnyNonIdleStatus() {
        val first = TunnelState.StatusSnapshot(TunnelStatus.Idle, 1)
        val report = RootHotspotDiagnosticReport(first, "observed")
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Connecting(null), 1)))
        assertNull(report.forSnapshot(TunnelState.StatusSnapshot(TunnelStatus.Stopping, 1)))
        val invalid = TunnelState.StatusSnapshot(TunnelStatus.Connecting(null), 2)
        assertNull(RootHotspotDiagnosticReport(invalid, "observed").forSnapshot(invalid))
    }
}
