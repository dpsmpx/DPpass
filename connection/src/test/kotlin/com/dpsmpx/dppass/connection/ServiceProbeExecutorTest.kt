package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.routing.TransportProtocol
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProbeExecutorTest {
    private val clock = ManualClock(1_000)
    private val profiles = ServiceProfiles(InMemoryBlobStore(), clock)
    private val scheduler = ServiceProbeScheduler(profiles, clock)
    private val executor = ServiceProbeExecutor(profiles, scheduler, clock)
    private val candidate = ProfileId("candidate")
    private val scope = ServiceProbeScope(NetworkContext(NetworkType.WIFI, RestrictionClass.UNKNOWN), 1, ServiceExecutor.XRAY)
    private val session = Session()
    private var current: ServiceProbeSession? = ServiceProbeSession(session, scope)
    private val exact = ServiceSelector("exact", Conditions(domains = listOf(DomainMatcher.Full("game.example"))))
    private val suffix = ServiceSelector("suffix", Conditions(domains = listOf(DomainMatcher.Suffix("video.example"))))
    private val profile = AdaptiveConnectionProfile("p1", "Profile", listOf(
        ServiceGroup("g1", "Group", ServiceKind.GAMES, strategy = ServiceStrategy.LOW_LATENCY,
            selectors = listOf(exact, suffix)),
    ))
    private val observation = ServiceObservation(
        RouteQuery(domain = "game.example", port = 443, protocol = TransportProtocol.TCP), DomainEvidence.FLOW_NAME,
    )

    private inner class Session : EngineSession {
        override val compiled = CompiledConfig("test", "1", candidate, "{}", "synthetic")
        private var state = EngineState.RUNNING
        override fun state() = state
        override fun stats() = TrafficStats(0, 0)
        override suspend fun stop() { state = EngineState.STOPPED }
    }

    private fun enable() {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
    }

    private fun approved() = assertNotNull(executor.approve(assertNotNull(current), 1, "exact", "game.example"))

    private fun ticket(): ServiceProbeTicket {
        assertTrue(scheduler.enqueue(scope, 1, observation, "exact", candidate))
        return assertNotNull(scheduler.next(scope))
    }

    private fun success() = ServiceProbeOutcome(ServiceProbeResult.VERIFIED_SUCCESS, 50, 128)

    @Test
    fun onlyExplicitExactDomainAndCurrentXrayMayBeApproved() {
        assertNull(executor.approve(assertNotNull(current), 0, "exact", "game.example"))
        enable()
        val live = assertNotNull(current)
        assertNotNull(executor.approve(live, 1, "exact", "game.example"))
        assertNull(executor.approve(live, 1, "suffix", "a.video.example"))
        assertNull(executor.approve(live, 1, "exact", "https://game.example/"))
        assertNull(executor.approve(live, 1, "exact", "other.example"))
        assertNull(executor.approve(live.copy(scope = scope.copy(executor = ServiceExecutor.ROOT)), 1, "exact", "game.example"))
    }

    @Test
    fun consumesExactTicketOnceAndSuppliesRemainingBudget() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        clock.advance(250)
        var calls = 0
        val transport = ServiceProbeTransport { s, host, bytes, remaining ->
            calls++
            assertTrue(s === session)
            assertEquals("game.example", host)
            assertEquals(t.maxBytes, bytes)
            assertEquals(9_750L, remaining)
            success()
        }
        assertEquals(ServiceProbeExecution.RECORDED, executor.execute(t, approval, { current }, transport))
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(t, approval, { current }, transport))
        assertEquals(1, calls)
        assertEquals(1L, scheduler.score(scope, 1, observation, "exact", candidate, .4)?.observations)
    }

    @Test
    fun refusesStaleOwnerAndConsentBeforeIo() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        current = ServiceProbeSession(Session(), scope)
        var calls = 0
        val transport = ServiceProbeTransport { _, _, _, _ -> calls++; success() }
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(t, approval, { current }, transport))
        current = ServiceProbeSession(session, scope)
        clock.advance(61_000)
        val second = ticket()
        assertTrue(profiles.replace(1, "p1", listOf(profile), false).isSuccess)
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(second, approval, { current }, transport))
        assertEquals(0, calls)
    }

    @Test
    fun staleCompletionCannotReenterOldEpochAndConcurrentExecutionIsBusy() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val result = async {
            executor.execute(t, approval, { current }, ServiceProbeTransport { _, _, _, _ ->
                entered.complete(Unit)
                release.await()
                success()
            })
        }
        entered.await()
        val nextScope = scope.copy(generation = 2)
        current = ServiceProbeSession(session, nextScope)
        assertTrue(scheduler.enter(nextScope))
        assertTrue(scheduler.enqueue(nextScope, 1, observation, "exact", candidate))
        val next = assertNotNull(scheduler.next(nextScope))
        val nextApproval = approved()
        assertEquals(ServiceProbeExecution.BUSY, executor.execute(next, nextApproval, { current },
            ServiceProbeTransport { _, _, _, _ -> error("concurrent I/O") }))
        release.complete(Unit)
        assertEquals(ServiceProbeExecution.REJECTED, result.await())
        assertTrue(scheduler.isCurrent(nextScope, next))
        assertEquals(ServiceProbeExecution.RECORDED, executor.execute(next, nextApproval, { current },
            ServiceProbeTransport { _, _, _, _ -> success() }))
    }

    @Test
    fun cancellationAndOversizedResultDoNotProduceEvidence() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        val entered = CompletableDeferred<Unit>()
        val job = async {
            executor.execute(t, approval, { current }, ServiceProbeTransport { _, _, _, _ ->
                entered.complete(Unit)
                CompletableDeferred<Unit>().await()
                success()
            })
        }
        entered.await()
        job.cancelAndJoin()
        assertFalse(scheduler.isCurrent(scope, t))
        clock.advance(61_000)
        val second = ticket()
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(second, approval, { current },
            ServiceProbeTransport { _, _, _, _ -> success().copy(transferredBytes = second.maxBytes + 1) }))
        assertEquals(0L, scheduler.score(scope, 1, observation, "exact", candidate, .4)?.observations)
    }
}
