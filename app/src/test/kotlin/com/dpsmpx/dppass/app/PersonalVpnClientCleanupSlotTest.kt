package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.TrafficStats
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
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
    fun abandonedXraySessionRetainsStorageUntilExactStop() = runBlocking {
        val gate = StorageRecoveryGate()
        val slot = PersonalVpnClientCleanupSlot()
        assertTrue(gate.acquireTunnel())
        var stops = 0
        val owner = object : EngineSession {
            override val compiled: CompiledConfig get() = error("нет конфигурации")
            override fun stats(): TrafficStats = error("нет статистики")
            override fun state() = if (stops >= 4) EngineState.STOPPED else EngineState.FAILED

            override suspend fun stop() {
                when (++stops) {
                    1 -> throw IllegalStateException()
                    2 -> throw UnsatisfiedLinkError()
                }
            }
        }
        val ticket = slot.install({ stopConfirmed(owner) }, release = gate::releaseTunnel) {}
        repeat(3) {
            assertFalse(slot.retry(ticket))
            assertSame(ticket, slot.pending())
            assertFalse(gate.begin(TunnelStatus.Idle))
        }
        assertTrue(slot.retry(ticket))
        assertTrue(gate.begin(TunnelStatus.Idle))
        assertFalse(slot.retry(ticket))
        assertEquals(4, stops)
    }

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
    fun cleanupLinkageErrorPublishesFailureAndRetainsPermit() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val gate = StorageRecoveryGate()
        val results = mutableListOf<Boolean>()
        assertTrue(gate.acquireTunnel())
        var attempts = 0
        val ticket = slot.install(
            {
                if (++attempts == 1) throw UnsatisfiedLinkError("fixture")
                true
            },
            release = gate::releaseTunnel,
        ) { results.add(it) }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertFalse(gate.acquireArchiveImport(TunnelStatus.Idle))
        assertFalse(gate.begin(TunnelStatus.Idle))
        assertTrue(slot.retry(ticket))
        assertEquals(listOf(false, true), results)
        assertEquals(2, attempts)
        assertNull(slot.pending())
        assertTrue(gate.begin(TunnelStatus.Idle))
    }

    @Test
    fun publicationLinkageErrorDoesNotRepeatConfirmedCleanup() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireTunnel())
        var attempts = 0
        var publications = 0
        val ticket = slot.install(
            { attempts++; true },
            release = gate::releaseTunnel,
        ) {
            assertTrue(it)
            if (++publications == 1) throw NoClassDefFoundError("fixture")
        }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertFalse(gate.begin(TunnelStatus.Idle))
        assertTrue(slot.retry(ticket))
        assertEquals(1, attempts)
        assertEquals(2, publications)
        assertNull(slot.pending())
        assertTrue(gate.begin(TunnelStatus.Idle))
    }

    @Test
    fun releaseLinkageErrorRetriesOnlyReleaseStage() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquireTunnel())
        var attempts = 0
        var publications = 0
        var releases = 0
        val ticket = slot.install(
            { attempts++; true },
            release = {
                if (++releases == 1) throw UnsatisfiedLinkError("fixture")
                gate.releaseTunnel()
            },
        ) { publications++ }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertFalse(gate.begin(TunnelStatus.Idle))
        assertTrue(slot.retry(ticket))
        assertEquals(1, attempts)
        assertEquals(1, publications)
        assertEquals(2, releases)
        assertNull(slot.pending())
        assertTrue(gate.begin(TunnelStatus.Idle))
    }

    @Test
    fun failedCleanupPublicationLinkageErrorDoesNotPreventNativeRetry() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var attempts = 0
        var releases = 0
        val ticket = slot.install(
            { ++attempts == 2 },
            release = { releases++ },
        ) {
            if (!it) throw UnsatisfiedLinkError("fixture")
        }
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertTrue(slot.retry(ticket))
        assertEquals(2, attempts)
        assertEquals(1, releases)
        assertNull(slot.pending())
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

    @Test
    fun successfulPublicationIsNotRepeatedWhenPermitReleaseFails() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val gate = StorageRecoveryGate()
        assertTrue(gate.acquirePersonalVpnClient())
        var cleanups = 0
        var releases = 0
        val publications = mutableListOf<Boolean>()
        val ticket = slot.install(
            { cleanups++; true },
            release = {
                if (++releases < 3) error("before permit release")
                gate.releasePersonalVpnClient()
            },
        ) { publications.add(it) }
        repeat(2) {
            assertFalse(slot.retry(ticket))
            assertSame(ticket, slot.pending())
            assertFalse(gate.acquirePersonalVpnClient())
            assertFalse(gate.acquireTunnel())
        }
        assertTrue(slot.retry(ticket))
        assertEquals(1, cleanups)
        assertEquals(listOf(true), publications)
        assertEquals(3, releases)
        assertNull(slot.pending())
        assertTrue(gate.acquirePersonalVpnClient())
        gate.releasePersonalVpnClient()
    }

    @Test
    fun failedCleanupPublicationsDoNotSuppressEventualSuccess() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val publications = mutableListOf<Boolean>()
        var attempts = 0
        var releases = 0
        val ticket = slot.install(
            { ++attempts == 3 },
            release = { releases++ },
        ) { publications.add(it) }
        repeat(2) { assertFalse(slot.retry(ticket)) }
        assertTrue(slot.retry(ticket))
        assertEquals(listOf(false, false, true), publications)
        assertEquals(3, attempts)
        assertEquals(1, releases)
        assertNull(slot.pending())
    }

    @Test
    fun failedSuccessPublicationAndReleaseRetryOnlyUnfinishedStages() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var cleanups = 0
        var publications = 0
        var releases = 0
        val ticket = slot.install(
            { cleanups++; true },
            release = { if (++releases == 1) error("release failed") },
        ) {
            assertTrue(it)
            if (++publications == 1) error("publication failed")
        }
        assertFalse(slot.retry(ticket))
        assertEquals(0, releases)
        assertFalse(slot.retry(ticket))
        assertSame(ticket, slot.pending())
        assertTrue(slot.retry(ticket))
        assertEquals(1, cleanups)
        assertEquals(2, publications)
        assertEquals(2, releases)
        assertNull(slot.pending())
    }

    @Test
    fun concurrentRetryAfterReleaseFailureDoesNotRepublishOrTouchReplacement() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        var cleanups = 0
        var publications = 0
        var releases = 0
        val ticket = slot.install(
            { cleanups++; true },
            release = { if (++releases == 1) error("release failed") },
        ) { publications++ }
        assertFalse(slot.retry(ticket))
        val first = async { slot.retry(ticket) }
        val second = async { slot.retry(ticket) }
        assertTrue(first.await() xor second.await())
        assertEquals(1, cleanups)
        assertEquals(1, publications)
        assertEquals(2, releases)
        val next = slot.install({ error("replacement cleanup") }) {}
        assertFalse(slot.retry(ticket))
        assertSame(next, slot.pending())
    }

    @Test
    fun cancellingCallerCannotAbandonProcessOwnedCleanup() = runBlocking {
        val slot = PersonalVpnClientCleanupSlot()
        val entered = CompletableDeferred<Unit>()
        val proceed = CompletableDeferred<Unit>()
        var releases = 0
        val ticket = slot.install(
            {
                entered.complete(Unit)
                proceed.await()
                true
            },
            release = { releases++ },
        ) {}
        val worker = launch(start = CoroutineStart.UNDISPATCHED) { slot.retry(ticket) }
        entered.await()
        worker.cancel()
        proceed.complete(Unit)
        worker.cancelAndJoin()
        assertEquals(1, releases)
        assertNull(slot.pending())
        assertFalse(slot.retry(ticket))
    }
}
