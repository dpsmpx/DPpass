package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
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

    @Test fun stoppingAndBlockedFailureCannotReset() {
        val gate = StorageRecoveryGate()
        val diagnostic = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        assertFalse(gate.begin(TunnelStatus.Stopping))
        assertFalse(gate.begin(TunnelStatus.Connecting(null)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, rootCleanupPending = true)))
        assertFalse(gate.begin(TunnelStatus.Failed(diagnostic, trafficBlocked = true)))
        assertTrue(gate.begin(TunnelStatus.Failed(diagnostic)))
        val failure = Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
        gate.complete(failure)
        assertEquals(StorageRecoveryGate.State.Finished(failure), gate.state.value)
        assertTrue(gate.blocked())
    }
}
