package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StorageRecoveryGateTest {
    @Test fun ownersIncludeCleanupAndBlockResetEvenAtIdle() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireTunnel())
        assertTrue(gate.acquireTunnel())
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releaseTunnel()
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releaseTunnel()
        assertTrue(gate.begin(TunnelStatus.Idle))
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.complete(Outcome.Success("lost/1"))
        assertTrue(gate.blocked())
        assertFalse(gate.acquireTunnel())
    }

    @Test fun archiveImportExcludesVpnAndReset() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireTunnel())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        gate.releaseTunnel()
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Connecting(null)))
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releaseArchiveImport()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
        assertTrue(gate.begin(TunnelStatus.Idle))
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
    }

    @Test fun profileArchiveImportRejectsStoppingAndBlockedFailure() {
        val gate = StorageRecoveryGate()
        val diagnostic = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Stopping))
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Failed(diagnostic, rootCleanupPending = true)))
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Failed(diagnostic, trafficBlocked = true)))
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.acquirePersonalVpnServer())
        assertFalse(gate.acquirePersonalVpnClient())
        assertFalse(gate.acquireTunnel())
        gate.releaseArchiveImport()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
    }

    @Test fun personalVpnOperationsExcludeArchiveAndReset() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquirePersonalVpn())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releasePersonalVpn()
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.acquirePersonalVpn())
        gate.releaseArchiveImport()
        assertTrue(gate.begin(TunnelStatus.Idle))
        assertFalse(gate.acquirePersonalVpn())
    }

    @Test fun serverLeaseExcludesRegistryOrdinaryVpnAndRecoveryUntilRetirement() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquirePersonalVpn())
        assertFalse(gate.acquirePersonalVpnServer())
        gate.releasePersonalVpn()
        assertTrue(gate.acquirePersonalVpnServer())
        assertFalse(gate.acquirePersonalVpnServer())
        assertFalse(gate.acquirePersonalVpn())
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releasePersonalVpnServer()
        assertTrue(gate.acquirePersonalVpn())
        gate.releasePersonalVpn()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
    }

    @Test fun personalClientExcludesPairWritesServerAndOtherServicesUntilCleanup() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquirePersonalVpn())
        assertFalse(gate.acquirePersonalVpnClient())
        gate.releasePersonalVpn()
        assertTrue(gate.acquirePersonalVpnClient())
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.acquirePersonalVpn())
        assertFalse(gate.acquirePersonalVpnServer())
        assertFalse(gate.acquirePersonalVpnClient())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        gate.releasePersonalVpnClient()
        assertTrue(gate.acquirePersonalVpnServer())
        gate.releasePersonalVpnServer()
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        gate.releaseArchiveImport()
    }

    @Test fun hotspotPermitExcludesAllOtherOwnersAndResetUntilExactRelease() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireTunnel())
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        gate.releaseTunnel()
        assertNull(gate.acquireRootHotspot(TunnelStatus.Stopping))
        val first = assertNotNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.acquirePersonalVpn())
        assertFalse(gate.acquirePersonalVpnClient())
        assertFalse(gate.acquirePersonalVpnServer())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        first.close()
        val second = assertNotNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        first.close()
        assertFalse(gate.acquireTunnel())
        second.close()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
        assertTrue(gate.begin(TunnelStatus.Idle))
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
    }

    @Test fun hotspotCannotOverlapArchiveOrPersonalVpn() {
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        gate.releaseArchiveImport()
        assertTrue(gate.acquirePersonalVpnServer())
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        gate.releasePersonalVpnServer()
        assertTrue(gate.acquirePersonalVpnClient())
        assertNull(gate.acquireRootHotspot(TunnelStatus.Idle))
        gate.releasePersonalVpnClient()
        assertNotNull(gate.acquireRootHotspot(TunnelStatus.Idle)).close()
    }

    @Test fun xrayCleanupPendingBlocksImportResetAndHotspotEvenWithoutTrafficBlock() {
        val gate = StorageRecoveryGate()
        val diagnostic = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        val pending = TunnelStatus.Failed(diagnostic, xrayCleanupPending = true)
        assertTrue(pending.busy)
        assertFalse(pending.trafficBlocked)
        assertFalse(gate.acquireArchiveImport(pending))
        assertFalse(gate.begin(pending))
        assertNull(gate.acquireRootHotspot(pending))
        assertTrue(gate.acquireArchiveImport(TunnelStatus.Idle))
        gate.releaseArchiveImport()
        assertTrue(gate.begin(TunnelStatus.Idle))
    }

    @Test fun stoppingAndBlockedFailureCannotReset() {
        val gate = StorageRecoveryGate()
        val diagnostic = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        assertFalse(gate.begin(TunnelStatus.Stopping))
        assertFalse(gate.begin(TunnelStatus.Connecting(null)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, rootCleanupPending = true)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, trafficBlocked = true)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, personalCleanup = PersonalCleanup.RETRY)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, personalCleanup = PersonalCleanup.RESTART_REQUIRED)))
        assertTrue(gate.begin(TunnelStatus.Failed(diagnostic)))
        val failure = Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
        gate.complete(failure)
        assertEquals(StorageRecoveryGate.State.Finished(failure), gate.state.value)
        assertTrue(gate.blocked())
    }
}
