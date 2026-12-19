package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.desktop.SessionStatus.CleanupRequired
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.PersonalVpnCleanupEvidence
import com.dpsmpx.dppass.engine.SystemTun
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.TunInput
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

class DesktopSessionResourcesTest {
    private class Tunnel(private val failClose: Boolean = false) : DesktopTunnel {
        override val tunInput: TunInput? = null
        override val systemTun: SystemTun? = null
        var closes = 0

        override fun close() {
            closes++
            if (failClose) error("test")
        }

        suspend fun pending() = PendingTunnel().also { it.acquire { Outcome.Success(this) } }
    }

    private class Owner(private val result: suspend Owner.() -> EngineState) : EngineSession, PersonalVpnCleanupEvidence {
        override val compiled: CompiledConfig get() = fail("данные подключения для остановки не нужны")
        override var requiresProcessRestart = false
        private var state = EngineState.RUNNING
        var stops = 0

        override fun state(): EngineState = state
        override fun stats(): TrafficStats = TrafficStats(0, 0)
        override suspend fun stop() {
            stops++
            state = result()
        }
    }

    @Test
    fun onlyAConfirmedStopPermitsRelease() = runBlocking {
        for (first in EngineState.entries.filter { it != EngineState.STOPPED }) {
            val resources = DesktopSessionResources()
            val tunnel = Tunnel()
            val owner = Owner { if (stops == 1) first else EngineState.STOPPED }
            resources.accept(owner, tunnel.pending())
            assertFalse(resources.stopEngine())
            assertSame(owner, resources.session)
            assertSame(tunnel, resources.tunnel)
            assertEquals(CleanupRequired.RETRY_STOP, resources.problem)
            assertTrue(resources.occupied)
            assertFalse(resources.closeTunnel())
            assertEquals(0, tunnel.closes)
            assertTrue(resources.stopEngine())
            assertNull(resources.problem)
            assertNull(resources.session)
            assertTrue(resources.occupied)
            assertTrue(resources.closeTunnel())
            assertFalse(resources.occupied)
            assertEquals(2, owner.stops)
            assertEquals(1, tunnel.closes)
        }
    }

    @Test
    fun recoveryRetainsTunAcrossConfirmedOwnerChange() = runBlocking {
        val resources = DesktopSessionResources()
        val tunnel = Tunnel()
        val first = Owner { EngineState.STOPPED }
        val next = Owner { EngineState.STOPPED }
        resources.accept(first, tunnel.pending())
        assertTrue(resources.stopEngine())
        resources.accept(next, PendingTunnel())
        assertSame(tunnel, resources.tunnel)
        assertSame(next, resources.session)
        assertEquals(0, tunnel.closes)
        resources.shutdown()
        assertEquals(1, first.stops)
        assertEquals(1, next.stops)
        assertEquals(1, tunnel.closes)
    }

    @Test
    fun restartRequiredOrMissingJniNeverRetriesEvenOnExit() = runBlocking {
        for (jni in listOf(false, true)) {
            val resources = DesktopSessionResources()
            val tunnel = Tunnel()
            val owner = Owner {
                if (jni) throw UnsatisfiedLinkError("test")
                requiresProcessRestart = true
                EngineState.FAILED
            }
            resources.accept(owner, tunnel.pending())
            repeat(2) { assertFalse(resources.stopEngine()) }
            assertEquals(CleanupRequired.RESTART_ENGINE, resources.problem)
            assertFalse(resources.closeTunnel())
            assertEquals(0, tunnel.closes)
            resources.shutdown()
            assertEquals(1, tunnel.closes)
            assertEquals(1, owner.stops)
        }
    }

    @Test
    fun exceptionWithLocalProxyStillRequiresExactRetry() = runBlocking {
        val resources = DesktopSessionResources()
        val owner = Owner {
            if (stops == 1) error("test")
            EngineState.STOPPED
        }
        resources.accept(owner, PendingTunnel())
        assertFalse(resources.stopEngine())
        assertTrue(resources.occupied)
        assertTrue(resources.stopEngine())
        assertFalse(resources.occupied)
        assertEquals(2, owner.stops)
    }

    @Test
    fun uncertainStartKeepsPendingTunWithoutClaimingAnEngine() = runBlocking {
        val resources = DesktopSessionResources()
        val tunnel = Tunnel()
        val pending = tunnel.pending()
        resources.finishAttempt(pending, uncertain = true)
        assertNull(pending.take())
        assertTrue(resources.occupied)
        assertNull(resources.session)
        assertEquals(CleanupRequired.RESTART_ENGINE, resources.problem)
        assertFalse(resources.stopEngine())
        assertFalse(resources.closeTunnel())
        assertEquals(0, tunnel.closes)
        resources.shutdown()
        assertEquals(1, tunnel.closes)
    }

    @Test
    fun unconfirmedCloseIsNeverRepeatedEvenForAnUnclaimedTun() = runBlocking {
        for (accepted in listOf(false, true)) {
            val resources = DesktopSessionResources()
            val tunnel = Tunnel(failClose = true)
            if (accepted) {
                resources.accept(Owner { EngineState.STOPPED }, tunnel.pending())
                assertTrue(resources.stopEngine())
                assertFalse(resources.closeTunnel())
            } else {
                resources.finishAttempt(tunnel.pending(), uncertain = false)
            }
            assertEquals(CleanupRequired.RESTART_TUNNEL, resources.problem)
            assertTrue(resources.occupied)
            assertFalse(resources.closeTunnel())
            resources.shutdown()
            assertEquals(1, tunnel.closes)
        }
    }

    @Test
    fun cancellationAndProcessExitWaitForInFlightStop() = runBlocking {
        withTimeout(5000) {
            val resources = DesktopSessionResources()
            val tunnel = Tunnel()
            val entered = CompletableDeferred<Unit>()
            val allowStop = CompletableDeferred<Unit>()
            val owner = Owner {
                entered.complete(Unit)
                allowStop.await()
                EngineState.STOPPED
            }
            resources.accept(owner, tunnel.pending())
            val task = launch { resources.stopEngine() }
            entered.await()
            task.cancel()
            val exit = launch(start = CoroutineStart.UNDISPATCHED) { resources.shutdown() }
            try {
                assertFalse(exit.isCompleted)
                assertSame(owner, resources.session)
                assertEquals(0, tunnel.closes)
            } finally {
                allowStop.complete(Unit)
            }
            task.join()
            exit.join()
            assertNull(resources.session)
            assertEquals(1, owner.stops)
            assertEquals(1, tunnel.closes)
        }
    }

    @Test
    fun ownerReturnedAfterProcessExitIsImmediatelyReleased() = runBlocking {
        val resources = DesktopSessionResources()
        val tunnel = Tunnel()
        val owner = Owner { EngineState.STOPPED }
        resources.shutdown()
        assertFalse(resources.accept(owner, tunnel.pending()))
        assertEquals(1, owner.stops)
        assertEquals(1, tunnel.closes)
    }
}
