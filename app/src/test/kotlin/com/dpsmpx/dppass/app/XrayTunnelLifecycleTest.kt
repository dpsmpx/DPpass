package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelOwner
import com.dpsmpx.dppass.tunnel.TunnelSpec
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class XrayTunnelLifecycleTest {
    private class Handle(override val fd: Int, val fail: Boolean = false) : TunnelHandle {
        var closes = 0
        override val spec: TunnelSpec get() = error("не используется")
        override fun protect(socketFd: Int) = true
        override fun close() {
            closes++
            check(!fail)
        }
    }

    private val tunnel = TunnelOwner()
    private val lifecycle = XrayTunnelLifecycle(tunnel)

    @Test
    fun reconnectRetainsTunnelUntilReplacementAndAllowsCleanStop() {
        val first = Handle(1)
        val second = Handle(2)
        assertTrue(lifecycle.accept(first))
        assertTrue(lifecycle.finish(keepTunnel = true))
        assertEquals(0, first.closes)
        assertTrue(lifecycle.trafficBlockedOnFailure)
        assertTrue(lifecycle.accept(second))
        assertEquals(1, first.closes)
        assertTrue(lifecycle.finish(keepTunnel = false))
        assertEquals(1, second.closes)
        assertTrue(lifecycle.canStart)
        assertFalse(tunnel.present)
    }

    @Test
    fun revokeWhileEstablishingRetainsLateHandleButRejectsQueuedRestart() {
        val first = Handle(1)
        val late = Handle(2)
        assertTrue(lifecycle.accept(first))
        lifecycle.revoke()
        assertFalse(lifecycle.canStart)
        assertFalse(lifecycle.trafficBlockedOnFailure)
        assertFalse(lifecycle.accept(late))
        assertEquals(1, first.closes)
        assertTrue(tunnel.present)
        assertTrue(lifecycle.finish(keepTunnel = true))
        assertTrue(lifecycle.finish(keepTunnel = false))
        assertEquals(1, late.closes)
        assertFalse(lifecycle.canStart)
        assertFalse(tunnel.present)
    }

    @Test
    fun failedReplacementForbidsRestartAndStillClosesNewHandleOnStop() {
        val first = Handle(1, fail = true)
        val second = Handle(2)
        assertTrue(lifecycle.accept(first))
        assertFalse(lifecycle.accept(second))
        assertFalse(lifecycle.canStart)
        assertFalse(lifecycle.trafficBlockedOnFailure)
        assertFalse(lifecycle.finish(keepTunnel = true))
        assertEquals(0, second.closes)
        repeat(2) { assertFalse(lifecycle.finish(keepTunnel = false)) }
        assertEquals(1, first.closes)
        assertEquals(1, second.closes)
        assertFalse(lifecycle.canStart)
    }

    @Test
    fun ambiguousStopSurvivesServiceDestructionAndKeepsStoragePermit() = runBlocking {
        val gate = StorageRecoveryGate()
        val slot = PersonalVpnClientCleanupSlot()
        val handle = Handle(1, fail = true)
        assertTrue(gate.acquireTunnel())
        assertTrue(lifecycle.accept(handle))
        assertFalse(lifecycle.finish(keepTunnel = false))
        assertFalse(lifecycle.canStart)
        assertFalse(lifecycle.trafficBlockedOnFailure)
        val pending = slot.install({ lifecycle.finish(keepTunnel = false) }, release = gate::releaseTunnel) {
            assertFalse(it)
        }
        repeat(2) {
            assertFalse(slot.retry(pending))
            assertSame(pending, slot.pending())
            assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
            assertFalse(gate.begin(TunnelStatus.Idle))
        }
        assertEquals(1, handle.closes)
    }
}
