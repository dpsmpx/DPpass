package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.PortRange
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.TransportProtocol
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ServiceFirewallCompilerTest {
    private fun profile(vararg c: Conditions) = AdaptiveConnectionProfile(
        "p1", "Profile",
        listOf(
            ServiceGroup(
                "deny", "Deny", ServiceKind.CUSTOM, access = ServiceAccess.BLOCK,
                selectors = c.mapIndexed { i, conditions -> ServiceSelector("r$i", conditions) },
            ),
        ),
    )

    @Test
    fun wireMatchesNativeContract() {
        val c = Conditions(
            domains = listOf(DomainMatcher.Suffix("example.org")), protocols = setOf(TransportProtocol.TCP),
            ports = listOf(PortRange(443, 443)),
        )
        val ip = Conditions(
            ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr), protocols = setOf(TransportProtocol.UDP),
            ports = listOf(PortRange(1, 100)),
        )
        val compiled = assertNotNull(ServiceFirewallCompiler.compile(profile(c, ip), ServiceFirewallScope.LOCAL_DESTINATION, 0, 1).valueOrNull())
        assertEquals(2, compiled.ruleCount)
        assertEquals("v1\t0\t1\tlocal\ns:example.org\t-\ttcp\t443\n-\t203.0.113.0/24\tudp\t1-100", compiled.bytes().decodeToString())
        assertFalse(ServiceFirewallCompiler.compile(profile(c, ip), ServiceFirewallScope.TUN_IP, 0, 1).isSuccess)
        assertTrue(ServiceFirewallCompiler.compile(profile(ip), ServiceFirewallScope.TUN_IP, 0, 1).isSuccess)
    }

    @Test
    fun unsupportedRulesRejectWholeRevisionAndClearIsExplicit() {
        val app = Conditions(apps = listOf("org.example.game"))
        val ip = Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr))
        val mixed = ip.copy(domains = listOf(DomainMatcher.Full("game.example")))
        for (c in listOf(app, mixed)) {
            assertFalse(ServiceFirewallCompiler.compile(profile(ip, c), ServiceFirewallScope.LOCAL_DESTINATION, 0, 1).isSuccess)
        }
        assertFalse(ServiceFirewallCompiler.compile(profile(ip), ServiceFirewallScope.TUN_IP, 1, 1).isSuccess)
        val cleared = assertNotNull(ServiceFirewallCompiler.compile(AdaptiveConnectionProfile.defaults(), ServiceFirewallScope.TUN_IP, 1, 2).valueOrNull())
        assertEquals("v1\t1\t2\ttun", cleared.bytes().decodeToString())
    }
}
