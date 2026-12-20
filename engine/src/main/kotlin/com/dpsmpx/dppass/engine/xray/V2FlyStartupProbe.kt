package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport

/** Bind the approved resolver and native generation once, while the lease owns startup. */
internal class V2FlyStartupProbe private constructor(
    private val server: DnsServer,
    private val target: String,
    private val session: SessionDnsProbe,
) {
    fun check(running: () -> Boolean): Outcome<Unit> {
        if (!running()) return failed()
        val result = session.ask(target, TIMEOUT_MS)
        if (!running()) return failed()
        if (result.outcome == DnsProbeOutcome.OK &&
            (result.receivedBytes <= 0 || result.elapsedMillis !in 0..TIMEOUT_MS)
        ) {
            return failed()
        }
        return XrayHealth.outcome(server, result)
    }

    private fun failed() = Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "V2Fly: ответ DNS активной сессии не подтверждён")

    companion object {
        private const val TIMEOUT_MS = 8_000

        fun capture(dns: DnsPolicy, session: SessionDnsProbe?): V2FlyStartupProbe? {
            if (session == null) return null
            val server = dns.server(dns.defaultServerId) ?: return null
            val endpoint = (server.transport as? DnsTransport.Udp)?.server ?: return null
            if (server.route != DnsRoute.TUNNEL || endpoint.host !is Host.Ip) return null
            return V2FlyStartupProbe(server, "udp://$endpoint", session)
        }
    }
}
