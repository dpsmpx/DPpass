package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.engine.ConnNetwork
import com.dpsmpx.dppass.engine.ConnState
import com.dpsmpx.dppass.engine.EngineConnection
import com.dpsmpx.dppass.engine.EngineConnections
import com.dpsmpx.dppass.engine.InboundKind
import com.dpsmpx.dppass.engine.RouteKind
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceFlowSamplerTest {
    private val clock = ManualClock(1_000)
    private val profiles = ServiceProfiles(InMemoryBlobStore(), clock)
    private val sampler = ServiceFlowSampler(profiles)
    private val net = NetworkContext(NetworkType.WIFI, RestrictionClass.UNKNOWN)
    private val profile = AdaptiveConnectionProfile(
        "p1", "Profile",
        listOf(
            ServiceGroup(
                "game", "Game", ServiceKind.GAMES, strategy = ServiceStrategy.LOW_LATENCY,
                selectors = listOf(
                    ServiceSelector("domain", Conditions(domains = listOf(DomainMatcher.Full("game.example")))),
                    ServiceSelector("app", Conditions(apps = listOf("org.example.game"))),
                ),
            ),
        ),
    )

    private fun conn(
        id: Long, age: Long = 100, target: String = "game.example:443",
        inbound: InboundKind = InboundKind.LOCAL, state: ConnState = ConnState.OPEN,
        route: RouteKind = RouteKind.PROXY, down: Long = 100,
    ) =
        EngineConnection(
            id, ConnNetwork.TCP, "in", "192.0.2.1:1234", target, "game.example", "tls", "out", state,
            age, age, 0, 50, 80, down, 1, 1, route, inbound,
        )

    private fun sample(vararg c: EngineConnection, generation: Long = 1, owners: ConnectionOwners = ConnectionOwners.NONE): Int =
        sampler.sample(EngineConnections(true, 0, c.toList()), owners, net, generation, ServiceExecutor.XRAY, clock.nowMillis())

    @Test
    fun freshResponseOnlyOnceAndConsentNetworkFences() {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
        assertEquals(0, sample(conn(1)))
        clock.advance(10_000)
        assertEquals(1, sample(conn(2), conn(1)))
        assertEquals(50.0, profiles.summaries().valueOrNull()?.single()?.meanFirstByteMillis)
        clock.advance(10_000)
        assertEquals(0, sample(conn(2)))
        assertEquals(0, sample(conn(3), generation = 2))
        clock.advance(10_000)
        assertEquals(0, sample(conn(4, age = 30_000), generation = 2))
        clock.advance(10_000)
        assertEquals(0, sample(conn(5, down = 0), generation = 2))
        assertTrue(profiles.replace(1, "p1", listOf(profile), false).isSuccess)
        clock.advance(10_000)
        assertEquals(0, sample(conn(6), generation = 2))
        assertTrue(profiles.summaries().valueOrNull()!!.isEmpty())
    }

    @Test
    fun routeHintAndDisplayOwnerAreNotTrusted() {
        val c = conn(1, target = "203.0.113.8:443", inbound = InboundKind.TUN)
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
        val display = ConnectionOwners { "org.example.game" }
        assertNull(profiles.decide(ServiceFlowEvidence.of(c, display)!!).valueOrNull()?.decision?.selectedGroup)
        val verified = object : ConnectionOwners {
            override fun owner(c: EngineConnection) = "org.example.game"
            override fun verifiedOwner(c: EngineConnection) = "org.example.game"
        }
        assertEquals("game", profiles.decide(ServiceFlowEvidence.of(c, verified)!!).valueOrNull()?.decision?.selectedGroup)
        assertNull(profiles.decide(ServiceFlowEvidence.of(c.copy(state = ConnState.CLOSED), verified)!!).valueOrNull()?.decision?.selectedGroup)
        assertNull(ServiceFlowEvidence.of(c.copy(inboundKind = InboundKind.SHARE), verified))
    }

    @Test
    fun discoveryConsentFencesHistoryAndCreatesOnlyReviewedOffGroup() {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
        assertEquals(0, sample(conn(1, target = "new.example:443")))
        clock.advance(10_000)
        assertEquals(0, sample(conn(2, target = "new.example:443")))
        assertTrue(profiles.setDiscovery(1, true))
        clock.advance(10_000)
        assertEquals(0, sample(conn(3, target = "new.example:443")))
        repeat(5) { i ->
            clock.advance(10_000)
            assertEquals(1, sample(conn(4L + i, target = "new.example:443")))
        }
        val candidate = profiles.discoveryReport(1).valueOrNull()!!.candidates.single()
        assertEquals("new.example", candidate.value)
        assertEquals(5, candidate.observations)
        assertEquals(DiscoveryKind.DOMAIN, candidate.kind)
        assertTrue(!candidate.toString().contains("new.example"))
        assertTrue(!profiles.acceptDiscovery(0, candidate.id, "New").isSuccess)
        val saved = profiles.acceptDiscovery(1, candidate.id, "New").valueOrNull()!!
        val group = saved.profiles.single().groups.last()
        assertEquals(ServiceStrategy.OFF, group.strategy)
        assertEquals(com.dpsmpx.dppass.routing.ServiceAccess.KEEP_BASE_POLICY, group.access)
        assertEquals(listOf(DomainMatcher.Full("new.example")), group.selectors.single().conditions.domains)
        assertEquals(false, profiles.discoveryReport(saved.revision).valueOrNull()?.enabled)
        assertTrue(!profiles.acceptDiscovery(saved.revision, candidate.id, "Replay").isSuccess)
    }

    @Test
    fun discoveryRejectsHintsAndExpiresOrDismisses() {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
        assertTrue(profiles.setDiscovery(1, true))
        assertEquals(0, sample(conn(1, target = "203.0.113.8:443", inbound = InboundKind.TUN)))
        clock.advance(10_000)
        assertEquals(0, sample(conn(2, target = "203.0.113.8:443", inbound = InboundKind.TUN)))
        repeat(5) { i ->
            clock.advance(10_000)
            assertEquals(1, sample(conn(3L + i, target = "new.example:443")))
        }
        val candidate = profiles.discoveryReport(1).valueOrNull()!!.candidates.single()
        assertTrue(profiles.dismissDiscovery(1, candidate.id))
        assertTrue(profiles.discoveryReport(1).valueOrNull()!!.candidates.isEmpty())
        assertTrue(!profiles.acceptDiscovery(1, candidate.id, "Dismissed").isSuccess)
        clock.advance(ServiceProfiles.DISCOVERY_WINDOW_MILLIS)
        assertEquals(false, profiles.discoveryReport(1).valueOrNull()?.enabled)
    }

    @Test
    fun scopedScoringUsesVerifiedSamplesAndFallsBack() {
        val stats = (1L..20).fold(StabilityStats()) { s, i -> s.fold(StabilityObservation(true, 40, false, i * 1_000)) }
        assertEquals(.4, ServiceStrategyScore.score(ServiceStrategy.OFF, stats, .4))
        assertEquals(.4, ServiceStrategyScore.score(ServiceStrategy.LOW_LATENCY, null, .4))
        assertEquals(.4, ServiceStrategyScore.score(ServiceStrategy.LOW_LATENCY, StabilityStats(), .4))
        assertTrue(ServiceStrategyScore.score(ServiceStrategy.LOW_LATENCY, stats, .4) > .4)
    }
}
