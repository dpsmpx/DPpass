package com.dpsmpx.dppass.routing

import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.PortRange
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServicePolicyTest {
    private val ip = IpAddress.parse("203.0.113.8")!!
    private fun group(id: String, c: Conditions, priority: Int = 0, block: Boolean = false, strategy: ServiceStrategy = ServiceStrategy.BALANCED) =
        ServiceGroup(
            id, id, ServiceKind.CUSTOM, if (block) ServiceAccess.BLOCK else ServiceAccess.KEEP_BASE_POLICY,
            strategy, priority, listOf(ServiceSelector("rule-$id", c)),
        )
    private fun policy(vararg groups: ServiceGroup) =
        ServicePolicy.compile(AdaptiveConnectionProfile("p1", "Profile", groups.toList()))
    private fun domain(name: String) = Conditions(domains = listOf(DomainMatcher.Suffix(name)))
    private fun flow(name: String?, evidence: DomainEvidence = DomainEvidence.FLOW_NAME) =
        ServiceObservation(RouteQuery(domain = name, ip = ip, port = 443, protocol = TransportProtocol.TCP), evidence)

    @Test
    fun defaultsDoNotGuessOrBlock() {
        val defaults = AdaptiveConnectionProfile.defaults()
        assertEquals(ServiceKind.entries.toSet(), defaults.groups.map { it.kind }.toSet())
        val decision = ServicePolicy.compile(defaults).decide(flow("unknown.example"))
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, decision.access)
        assertEquals(ClassificationConfidence.UNKNOWN, decision.confidence)
        assertEquals(ServiceStrategy.OFF, decision.strategy)
    }

    @Test
    fun blockWinsRegardlessOfPriorityOrAdaptation() {
        val allow = group("allow", domain("video.example"), 100, strategy = ServiceStrategy.STABLE_TRANSFER)
        val block = group("deny", domain("video.example"), 0, block = true, strategy = ServiceStrategy.OFF)
        val result = policy(allow, block).decide(flow("cdn.video.example"))
        assertEquals(ServiceAccess.BLOCK, result.access)
        assertEquals(ServiceDecisionReason.EXPLICIT_BLOCK, result.reason)
        assertEquals(ServiceStrategy.OFF, result.strategy)
        assertEquals(result, policy(block, allow).decide(flow("cdn.video.example")))
    }

    @Test
    fun sharedIpAndDnsHintDoNotBecomeDomainBlock() {
        val p = policy(group("video", domain("video.example"), block = true))
        assertEquals(ServiceAccess.BLOCK, p.decide(flow("video.example")).access)
        for (f in listOf(flow(null), flow("unrelated.example"), flow("video.example", DomainEvidence.DNS_HINT), flow("notvideo.example"))) {
            assertEquals(ServiceAccess.KEEP_BASE_POLICY, p.decide(f).access)
        }
    }

    @Test
    fun verifiedOwnerAndPortMustBothMatch() {
        val p = policy(group("game", Conditions(apps = listOf("org.example.game"), ports = listOf(PortRange(27000, 27100))), block = true))
        val q = RouteQuery(packageName = "org.example.game", port = 27001)
        assertEquals(ServiceAccess.BLOCK, p.decide(ServiceObservation(q, appEvidence = AppEvidence.FLOW_OWNER)).access)
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, p.decide(ServiceObservation(q, appEvidence = AppEvidence.HEURISTIC)).access)
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, p.decide(ServiceObservation(q.copy(port = 443), appEvidence = AppEvidence.FLOW_OWNER)).access)
    }

    @Test
    fun weakPortRuleCannotBlockAndExplicitIpIsNotServiceIdentity() {
        val c = Conditions(ports = listOf(PortRange(443, 443)))
        assertFailsWith<IllegalArgumentException> { policy(group("unsafe", c, block = true)) }
        val weak = policy(group("web", c)).decide(flow(null))
        assertEquals(ClassificationConfidence.WEAK, weak.confidence)
        assertNull(weak.selectedGroup)
        val endpoint = policy(group("endpoint", Conditions(ipCidrs = listOf(Cidr.of(ip, 32))))).decide(flow(null))
        assertEquals(ClassificationConfidence.EXPLICIT_ENDPOINT, endpoint.confidence)
    }

    @Test
    fun equalPriorityAmbiguityDisablesAdaptationButNotAccess() {
        val a = group("game", domain("service.example"), 7, strategy = ServiceStrategy.LOW_LATENCY)
        val b = group("video", domain("service.example"), 7, strategy = ServiceStrategy.STABLE_TRANSFER)
        val result = policy(a, b).decide(flow("service.example"))
        assertEquals(ClassificationConfidence.AMBIGUOUS, result.confidence)
        assertEquals(ServiceStrategy.OFF, result.strategy)
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, result.access)
        assertEquals("video", policy(a, b.copy(priority = 8)).decide(flow("service.example")).selectedGroup)
    }

    @Test
    fun snapshotIsolatedFromMutableInputAndInvalidRulesRejected() {
        val domains = mutableListOf<DomainMatcher>(DomainMatcher.Full("game.example"))
        val groups = mutableListOf(group("game", Conditions(domains = domains), block = true))
        val p = ServicePolicy.compile(AdaptiveConnectionProfile("p1", "Profile", groups))
        groups.clear()
        domains.clear()
        assertEquals(ServiceAccess.BLOCK, p.decide(flow("game.example")).access)
        assertFailsWith<IllegalArgumentException> { policy(group("bad", Conditions())) }
        assertFailsWith<IllegalArgumentException> { policy(group("bad", Conditions(domains = listOf(DomainMatcher.Keyword("game"))))) }
        assertFailsWith<IllegalArgumentException> { policy(group("bad", Conditions(ipCidrs = listOf(Cidr.ALL_V4)))) }
        val unknown = ServiceGroup("unknown", "Unknown", ServiceKind.UNKNOWN, ServiceAccess.BLOCK)
        assertFailsWith<IllegalArgumentException> { policy(unknown) }
        assertTrue(policy(group("a", domain("a.example"))).decide(flow("b.example")).matchedGroups.isEmpty())
    }
}
