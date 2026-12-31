package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class V2FlyStartupProbeTest {
    private val endpoint = Endpoint(Host.parse("2001:db8::53")!!, 5353)
    private val remote = DnsServer("remote", DnsTransport.Udp(endpoint), DnsRoute.TUNNEL)
    private val dns = DnsPolicy(listOf(remote), "remote")

    @Test
    fun onlyConfiguredDefaultTunnelResolverAndGenerationAreEligible() {
        val unused = SessionDnsProbe { _, _ -> error("no probe expected") }
        assertNull(V2FlyStartupProbe.capture(dns, null))
        assertNull(V2FlyStartupProbe.capture(dns.copy(defaultServerId = "missing"), unused))
        for (invalid in listOf(
            DnsServer("default", DnsTransport.Udp(endpoint), DnsRoute.DIRECT),
            DnsServer("default", DnsTransport.Tcp(endpoint), DnsRoute.TUNNEL),
            DnsServer("default", DnsTransport.Udp(Endpoint(Host.parse("example.test")!!, 53)), DnsRoute.TUNNEL),
        )) {
            assertNull(V2FlyStartupProbe.capture(DnsPolicy(listOf(invalid, remote), "default"), unused))
        }
    }

    @Test
    fun staleEmptyAndOutOfBudgetEvidenceCannotConnect() {
        var answer = DnsProbeResult(DnsProbeOutcome.OK, 10, 17, "")
        var requests = 0
        val probe = checkNotNull(
            V2FlyStartupProbe.capture(dns) { target, timeout ->
                requests++
                assertEquals("udp://[2001:db8::53]:5353", target)
                assertEquals(8000, timeout)
                answer
            },
        )
        assertFalse(probe.check { false }.isSuccess)
        assertEquals(0, requests)
        var running = true
        assertFalse(probe.check { running.also { running = false } }.isSuccess)
        assertEquals(1, requests)
        assertTrue(probe.check { true }.isSuccess)
        for (bad in listOf(
            DnsProbeResult(DnsProbeOutcome.OK, 1, 0, ""),
            DnsProbeResult(DnsProbeOutcome.OK, -1, 17, ""),
            DnsProbeResult(DnsProbeOutcome.OK, 8001, 17, ""),
            DnsProbeResult(DnsProbeOutcome.BAD_ANSWER, 1, 17, ""),
            DnsProbeResult(DnsProbeOutcome.NOT_RUNNING, 1, 0, ""),
        )) {
            answer = bad
            assertFalse(probe.check { true }.isSuccess)
        }
    }
}
