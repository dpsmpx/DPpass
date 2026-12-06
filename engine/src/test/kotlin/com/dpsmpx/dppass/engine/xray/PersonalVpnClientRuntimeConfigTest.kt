package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsStrategy
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.RouteQuery
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnClientRuntimeConfigTest {
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val a = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1")

    @Test fun onePinnedPeerIpv4OnlyAndTunnelDnsCompileThroughXray() {
        val ir = assertNotNull(PersonalVpnClientConfig.runtimeConfig(client, a, a.serverId).valueOrNull())
        val profile = ir.profiles.single()
        val wg = assertIs<ProtocolSpec.WireGuard>(profile.protocol)
        assertEquals(listOf(a.address), wg.addresses)
        assertEquals(listOf("0.0.0.0/0"), wg.allowedIps)
        assertEquals(a.serverPublicKey, wg.publicKey.reveal())
        assertEquals(25, wg.keepalive)
        assertFalse(ir.routing.bypassLan)
        assertFalse(ir.routing.automaticDomestic)
        assertEquals(RouteAction.PROXY, ir.routing.defaultAction)
        val routes = RouteEvaluator(ir.routing)
        assertEquals(RouteAction.PROXY, routes.decide(RouteQuery(ip = IpAddress.parse("192.168.1.1"))).action)
        assertEquals(RouteAction.BLOCK, routes.decide(RouteQuery(ip = IpAddress.parse("2001:db8::1"))).action)
        assertEquals(DnsRoute.TUNNEL, ir.dns.servers.single().route)
        assertEquals(DnsStrategy.IPV4_ONLY, ir.dns.strategy)
        assertTrue(ir.dns.leakProtection)
        val artifact = assertNotNull(XrayCompiler().compile(ir, CompilePlan(profile.id, true)).valueOrNull())
        val payload = Json.parse(artifact.payloadForEngine()) as JsonObject
        val outbounds = (payload["outbounds"] as JsonArray).items.map { it as JsonObject }
        val outbound = outbounds.first()
        assertEquals(JsonString("wireguard"), outbound["protocol"])
        val settings = outbound["settings"] as JsonObject
        val peer = (settings["peers"] as JsonArray).items.single() as JsonObject
        assertEquals(JsonString("192.168.1.12:51820"), peer["endpoint"])
        assertEquals(JsonString(a.serverPublicKey), peer["publicKey"])
        assertEquals(JsonString(client.keyForCompiler()), settings["secretKey"])
    }

    @Test fun relayOnlyChangesEphemeralEndpointAndDoesNotBroadenAssignment() {
        val direct = assertNotNull(PersonalVpnClientConfig.runtimeConfig(client, a, a.serverId).valueOrNull())
        val relay = assertNotNull(PersonalVpnClientConfig.relayRuntimeConfig(client, a, a.serverId, 43123).valueOrNull())
        val p = relay.profiles.single()
        assertEquals(direct.profiles.single().protocol, p.protocol)
        assertEquals(direct.routing, relay.routing)
        assertEquals(direct.dns, relay.dns)
        val artifact = assertNotNull(XrayCompiler().compile(relay, CompilePlan(p.id, true)).valueOrNull())
        val payload = Json.parse(artifact.payloadForEngine()) as JsonObject
        val outbound = (payload["outbounds"] as JsonArray).items.first() as JsonObject
        val settings = outbound["settings"] as JsonObject
        val peer = (settings["peers"] as JsonArray).items.single() as JsonObject
        assertEquals(JsonString("127.0.0.1:43123"), peer["endpoint"])
        assertEquals(JsonString(a.serverPublicKey), peer["publicKey"])
        assertFalse(PersonalVpnClientConfig.encode(a.copy(endpoint = "127.0.0.1")).isSuccess)
        assertFalse(PersonalVpnClientConfig.runtimeConfig(client, a.copy(endpoint = "127.0.0.1"), a.serverId).isSuccess)
        for (port in listOf(-1, 0, 1023, 65536)) {
            assertFalse(PersonalVpnClientConfig.relayRuntimeConfig(client, a, a.serverId, port).isSuccess)
        }
        assertFalse(PersonalVpnClientConfig.relayRuntimeConfig(server, a, a.serverId, 43123).isSuccess)
        assertFalse(PersonalVpnClientConfig.relayRuntimeConfig(client, a, "wrong", 43123).isSuccess)
    }

    @Test fun refusesIdentityMismatchFingerprintMismatchAndInvalidEndpoint() {
        assertFalse(PersonalVpnClientConfig.runtimeConfig(server, a, a.serverId).isSuccess)
        assertFalse(PersonalVpnClientConfig.runtimeConfig(client, a, "wrong").isSuccess)
        assertFalse(PersonalVpnClientConfig.runtimeConfig(client, a.copy(endpoint = "example.test"), a.serverId).isSuccess)
    }
}
