package com.dpsmpx.dppass.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class PersonalVpnClientCleanupSlotTest {
    @Test
    fun failedCleanupRetainsExactTicketAndPermit() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquirePersonalVpnClient())
        var stopped = false
        val ticket = slot.install({ stopped }, release = { gate.releasePersonalVpnClient() }) {}
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertFalse(gate.acquirePersonalVpnClient())
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.begin(TunnelStatus.Idle))
        stopped = true
        assertTrue(slot.retry(ticket))
        assertNull(slot.pending())
        assertTrue(gate.acquirePersonalVpnClient())
        gate.releasePersonalVpnClient()
    }

    @Test
    fun staleTicketCannotRetireReplacement() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val first = slot.install({ true }) {}
        assertTrue(slot.retry(first))
        val next = slot.install({ error("foreign cleanup") }) {}
        assertFalse(slot.retry(first))
        assertSame(next, slot.pending())
    }

    @Test
    fun cleanupExceptionRetainsOwner() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val results = mutableListOf<Boolean>()
        val ticket = slot.install({ error("fixture") }) { results.add(it) }
        assertFalse(slot.retry(ticket))
        assertEquals(listOf(false), results)
        assertSame(ticket, slot.pending())
    }

    @Test
    fun duplicateInstallCannotReplacePendingOwner() {
        val slot = PersonalVpnClientCleanupSlot()
        val ticket = slot.install({ false }) {}
        assertFailsWith<IllegalStateException> { slot.install({ true }) {} }
        assertSame(ticket, slot.pending())
    }

    @Test
    fun concurrentStopRetriesReleaseOnlyOnce() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        var attempts = 0
        var releases = 0
        val ticket = slot.install(
            {
                attempts++
                entered.complete(Unit)
                release.await()
                true
            },
            release = { releases++ },
        ) {}
        val first = async { slot.retry(ticket) }
        entered.await()
        val second = async { slot.retry(ticket) }
        release.complete(Unit)
        assertTrue(first.await())
        assertFalse(second.await())
        assertEquals(1, attempts)
        assertEquals(1, releases)
        assertNull(slot.pending())
    }

    @Test
    fun publicationFailureDoesNotRepeatConfirmedNativeCleanup() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var attempts = 0
        var publications = 0
        var releases = 0
        val ticket = slot.install(
            {
                attempts++
                true
            },
            release = { releases++ },
        ) {
            publications++
            if (publications == 1) error("fixture")
        }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertEquals(0, releases)
        assertTrue(slot.retry(ticket))
        assertEquals(1, attempts)
        assertEquals(2, publications)
        assertEquals(1, releases)
        assertNull(slot.pending())
    }

    @Test
    fun releaseFailureRetainsTicketWithoutRepeatingCleanup() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var attempts = 0
        var releases = 0
        val ticket = slot.install(
            {
                attempts++
                true
            },
            release = {
                releases++
                if (releases == 1) error("fixture before release")
            },
        ) {}
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertTrue(slot.retry(ticket))
        assertEquals(1, attempts)
        assertEquals(2, releases)
        assertNull(slot.pending())
    }

    @Test
    fun failedPublicationOfFailedCleanupStillAllowsRealRetry() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var attempts = 0
        val ticket = slot.install({ ++attempts == 2 }) { if (!it) error("fixture") }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertTrue(slot.retry(ticket))
        assertEquals(2, attempts)
        assertNull(slot.pending())
    }
}
