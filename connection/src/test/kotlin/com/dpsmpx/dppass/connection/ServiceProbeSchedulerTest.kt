package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProbeSchedulerTest {
    private val clock = ManualClock(1_000)
    private val profiles = ServiceProfiles(InMemoryBlobStore(), clock)
    private val queue = ServiceProbeScheduler(profiles, clock)
    private val scope = ServiceProbeScope(NetworkContext(NetworkType.WIFI, RestrictionClass.UNKNOWN), 1, ServiceExecutor.XRAY)
    private fun group(id: String, priority: Int) = ServiceGroup(
        id, id, ServiceKind.CUSTOM,
        strategy = ServiceStrategy.LOW_LATENCY, priority = priority,
        selectors = listOf(ServiceSelector(id, Conditions(domains = listOf(DomainMatcher.Full("$id.example"))))),
    )
    private val profile = AdaptiveConnectionProfile("p1", "Profile", listOf(group("low", 1), group("high", 100)))
    private fun observation(id: String) = ServiceObservation(RouteQuery(domain = "$id.example"), DomainEvidence.FLOW_NAME)
    private fun enable() { assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess) }
    private fun enqueue(id: String, candidate: String = "a", s: ServiceProbeScope = scope) =
        queue.enqueue(s, 1, observation(id), id, ProfileId(candidate))
    private fun success() = ServiceProbeOutcome(ServiceProbeResult.VERIFIED_SUCCESS, 50, 100)

    @Test
    fun priorityAndAgingPreventStarvation() {
        enable()
        assertTrue(enqueue("low"))
        assertTrue(enqueue("high"))
        val first = assertNotNull(queue.next(scope))
        assertEquals("high", first.key.group)
        assertNull(queue.next(scope))
        assertTrue(queue.complete(scope, first, success()))
        assertFalse(queue.complete(scope, first, success()))
        assertFalse(enqueue("high"))
        clock.advance(61_000)
        assertTrue(enqueue("high", "b"))
        val second = assertNotNull(queue.next(scope))
        assertEquals("low", second.key.group)
        assertTrue(queue.cancel(scope, second))
        assertEquals("high", queue.next(scope)?.key?.group)
    }

    @Test
    fun budgetSurvivesNetworkChangesAndCancellation() {
        enable()
        for (i in 0 until ServiceProbeScheduler.MAX_PROBES_HOUR) {
            val s = scope.copy(generation = i.toLong())
            assertTrue(enqueue("high", "candidate-$i", s))
            assertTrue(queue.cancel(s, assertNotNull(queue.next(s))))
        }
        val other = scope.copy(generation = 100)
        assertTrue(enqueue("high", "extra", other))
        assertNull(queue.next(other))
        clock.advance(ServiceProbeScheduler.HOUR)
        assertTrue(enqueue("high", "extra", other))
        assertNotNull(queue.next(other))
    }

    @Test
    fun scopeAndConsentFenceResultsAndRejectOversize() {
        enable()
        assertTrue(enqueue("high"))
        val t = assertNotNull(queue.next(scope))
        assertFalse(queue.complete(scope, t, success().copy(transferredBytes = t.maxBytes + 1)))
        assertFalse(queue.complete(scope, t, success()))
        clock.advance(61_000)
        assertTrue(enqueue("high"))
        val second = assertNotNull(queue.next(scope))
        val other = scope.copy(generation = 2)
        assertTrue(queue.enter(other))
        assertFalse(queue.complete(other, second, success()))
        assertEquals(0L, queue.score(other, 1, observation("high"), "high", ProfileId("a"), .4)?.observations)
        assertTrue(profiles.replace(1, "p1", listOf(profile), false).isSuccess)
        assertNull(queue.next(other))
        assertFalse(queue.enter(other))
    }

    @Test
    fun verifiedEvidenceAndFallbackStaySeparateByServiceCandidateAndExecutor() {
        enable()
        repeat(5) {
            assertTrue(enqueue("high"))
            val t = assertNotNull(queue.next(scope))
            assertTrue(queue.complete(scope, t, success()))
            clock.advance(61_000)
        }
        val rank = assertNotNull(queue.score(scope, 1, observation("high"), "high", ProfileId("a"), .4))
        assertEquals(5L, rank.observations)
        assertTrue(rank.score > .4)
        assertEquals(.4, queue.score(scope, 1, observation("low"), "low", ProfileId("a"), .4)?.score)
        assertEquals(.4, queue.score(scope, 1, observation("high"), "high", ProfileId("b"), .4)?.score)
        assertNull(queue.score(scope, 1, observation("low"), "high", ProfileId("a"), .4))
        assertNull(queue.recommend(scope, 1, observation("high"), "high", ProfileId("b"), ProfileId("a"), .4, .4))
        val other = scope.copy(executor = ServiceExecutor.ROOT)
        assertEquals(.4, queue.score(other, 1, observation("high"), "high", ProfileId("a"), .4)?.score)
    }

    @Test
    fun blockedWeakUnconsentedAndExpiredJobsNeverGetEvidence() {
        assertFalse(enqueue("high"))
        enable()
        assertFalse(queue.enqueue(scope, 1, observation("high").copy(domainEvidence = DomainEvidence.DNS_HINT), "high", ProfileId("a")))
        assertFalse(queue.enqueue(scope, 1, observation("high"), "low", ProfileId("a")))
        assertTrue(enqueue("high"))
        val t = assertNotNull(queue.next(scope))
        clock.advance(ServiceProbeScheduler.PROBE_DEADLINE_MILLIS)
        assertFalse(queue.complete(scope, t, success()))
        assertTrue(
            profiles.replace(
                1, "p1",
                listOf(
                    profile.copy(
                        groups = profile.groups.map {
                            it.copy(access = ServiceAccess.BLOCK)
                        },
                    ),
                ),
                true,
            ).isSuccess,
        )
        assertFalse(queue.enqueue(scope, 2, observation("high"), "high", ProfileId("a")))
    }
}
