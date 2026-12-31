package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class V2FlyTunOwnerTest {
    @Test
    fun lostNetworkInvalidatesStartupAtEveryBoundary() {
        for (loss in 0..2) {
            var checks = 0
            val guard = V2FlyNetworkGuard(11) { if (checks++ == loss) 22L else 11L }
            val events = mutableListOf<String>()
            assertFalse(guard.startAndProbe({ events.add("start") }, { events.add("probe") }))
            assertEquals(listOf("start", "probe").take(loss), events)
            assertFalse(guard.matches())
        }
    }

    @Test
    fun missingOrUnreadableNetworkNeverConfirmsAWorker() {
        assertFalse(V2FlyNetworkGuard(1) { null }.matches())
        assertFalse(V2FlyNetworkGuard(0) { 0L }.matches())
        assertFalse(V2FlyNetworkGuard(1) { error("network unavailable") }.matches())
        val stable = V2FlyNetworkGuard(1) { 1L }
        assertFalse(stable.startAndProbe({ false }, { error("probe after failed start") }))
        assertFalse(stable.startAndProbe({ true }, { false }))
        assertTrue(stable.startAndProbe({ true }, { true }))
        assertTrue(stable.matches())
    }

    @Test
    fun retriesNativeStopBeforeClosingExactTun() {
        val events = mutableListOf<String>()
        var canStop = false
        val owner = V2FlyTunOwner(
            { events += "stop"; canStop },
            { verified -> events += "release"; verified },
        )
        owner.attach(handle { events += "close" })
        assertFalse(owner.stop())
        assertTrue(owner.present)
        assertEquals(listOf("stop"), events)
        canStop = true
        assertTrue(owner.stop())
        assertFalse(owner.present)
        assertTrue(owner.stop())
        assertEquals(listOf("stop", "stop", "close", "release"), events)
    }

    @Test
    fun ambiguousCloseIsNeverRetriedAndLeaseStaysOwned() {
        val events = mutableListOf<String>()
        var fail = true
        val owner = V2FlyTunOwner({ events += "stop"; true }, { events += "release"; it })
        owner.attach(
            handle {
                events += "close"
                if (fail) error("synthetic close failure")
            },
        )
        assertFalse(owner.stop())
        assertTrue(owner.present)
        assertTrue(owner.closeUncertain)
        fail = false
        repeat(2) { assertFalse(owner.stop()) }
        assertEquals(listOf("stop", "close"), events)
    }

    @Test
    fun failedLeaseReleaseDoesNotRepeatNativeStopOrClose() {
        val events = mutableListOf<String>()
        var canRelease = false
        val owner = V2FlyTunOwner(
            { events += "stop"; true },
            { verified -> events += "release"; verified && canRelease },
        )
        owner.attach(handle { events += "close" })
        assertFalse(owner.stop())
        assertFalse(owner.present)
        assertFalse(owner.closeUncertain)
        canRelease = true
        assertTrue(owner.stop())
        assertTrue(owner.stop())
        assertEquals(listOf("stop", "close", "release", "release"), events)
    }

    @Test
    fun unstartedWorkerReleasesLeaseWithoutDescriptor() {
        val events = mutableListOf<String>()
        val owner = V2FlyTunOwner({ events += "stop"; true }, { events += "release"; it })
        assertTrue(owner.stop())
        assertFalse(owner.present)
        assertTrue(owner.stop())
        assertEquals(listOf("stop", "release"), events)
    }

    @Test
    fun abandonedOwnerRetainsRecoveryPermitUntilConfirmedStop() = kotlinx.coroutines.runBlocking {
        var canStop = false
        val gate = StorageRecoveryGate()
        val slot = PersonalVpnClientCleanupSlot()
        val owner = V2FlyTunOwner({ canStop }, { it })
        owner.attach(handle {})
        assertTrue(gate.acquireTunnel())
        val pending = slot.install({ owner.stop() }, gate::releaseTunnel) {}
        assertFalse(slot.retry(pending))
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        canStop = true
        assertTrue(slot.retry(pending))
        assertTrue(gate.begin(TunnelStatus.Idle))
    }

    @Test
    fun ambiguousDescriptorKeepsRecoveryPermitAfterRepeatedStop() = kotlinx.coroutines.runBlocking {
        var closes = 0
        val gate = StorageRecoveryGate()
        val slot = PersonalVpnClientCleanupSlot()
        val owner = V2FlyTunOwner({ true }, { error("must retain lease") })
        owner.attach(handle { closes++; error("ambiguous close") })
        assertTrue(gate.acquireTunnel())
        val pending = slot.install({ owner.stop() }, gate::releaseTunnel) {}
        repeat(3) {
            assertFalse(slot.retry(pending))
            assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
            assertFalse(gate.begin(TunnelStatus.Idle))
        }
        assertEquals(1, closes)
        assertTrue(owner.closeUncertain)
    }

    @Test
    fun linkageErrorClosingDescriptorKeepsLeaseAndPermit() = kotlinx.coroutines.runBlocking {
        val gate = StorageRecoveryGate()
        val slot = PersonalVpnClientCleanupSlot()
        var closes = 0
        var stops = 0
        val owner = V2FlyTunOwner(
            { stops++; true },
            { error("must retain lease") },
        )
        owner.attach(
            handle {
                closes++
                throw UnsatisfiedLinkError("fixture")
            },
        )
        assertTrue(gate.acquireTunnel())
        val pending = slot.install({ owner.stop() }, gate::releaseTunnel) {}
        repeat(3) {
            assertFalse(slot.retry(pending))
            assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
            assertFalse(gate.begin(TunnelStatus.Idle))
        }
        assertEquals(1, stops)
        assertEquals(1, closes)
        assertTrue(owner.closeUncertain)
    }

    private fun handle(close: () -> Unit): TunnelHandle = object : TunnelHandle {
        override val fd: Int = 42
        override val spec: TunnelSpec get() = error("not used")
        override fun protect(socketFd: Int): Boolean = false
        override fun close() = close.invoke()
    }
}
