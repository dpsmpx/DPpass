package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.TlsFingerprint
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.config.VmessCipher
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RoutingPolicy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class V2FlyCandidateCompilerTest {
    private val id = ProfileId("worker-test")
    private val uuid = "00000000-0000-4000-8000-000000000001"
    private val profile = ServerProfile(
        id, "Worker", Endpoint(Host.parse("192.0.2.1")!!, 443),
        ProtocolSpec.Vmess(Secret(uuid)), TransportSpec.Tcp,
        SecuritySpec.Tls("example.test", emptyList(), null),
    )
    private val dns = DnsPolicy(
        listOf(DnsServer("remote", DnsTransport.Udp(Endpoint(Host.parse("192.0.2.53")!!, 53)), DnsRoute.TUNNEL)),
        "remote",
    )
    private val compiler = V2FlyCandidateCompiler()
    private fun ir(p: ServerProfile = profile, d: DnsPolicy = dns) =
        ConfigIr(null, listOf(p), RoutingPolicy(defaultAction = RouteAction.PROXY), d)

    @Test
    fun separatesWorkerFromRoutingForEveryCipher() {
        for (cipher in VmessCipher.entries) {
            val input = ir(profile.copy(protocol = ProtocolSpec.Vmess(Secret(uuid), cipher)))
            val plan = CompilePlan(id, withTun = true)
            val pair = assertNotNull(compiler.compile(input, plan).valueOrNull())
            val worker = Json.parse(pair.workerPayloadForEngine()) as JsonObject
            assertEquals(
                Json.parse("""{"address":"192.0.2.1","port":443,"id":"$uuid","server_name":"example.test","cipher":"${cipher.wire}"}"""),
                worker,
            )
            val bridge = Json.parse(pair.bridgePayloadForEngine()) as JsonObject
            val baseline = assertNotNull(XrayCompiler().compile(input, plan).valueOrNull()).payloadForEngine()
            assertEquals(baseline, pair.baselinePayloadForEngine())
            val original = Json.parse(baseline) as JsonObject
            assertEquals(original.fields - "outbounds", bridge.fields - "outbounds")
            val replaced = (bridge["outbounds"] as JsonArray).items
            val previous = (original["outbounds"] as JsonArray).items
            assertEquals(Json.parse("""{"tag":"proxy","protocol":"blackhole"}"""), replaced.first())
            assertEquals(previous.drop(1), replaced.drop(1))
            assertFalse(pair.bridgePayloadForEngine().contains(uuid))
            assertFalse(pair.toString().contains(uuid))
            assertEquals(pair.workerChecksum, assertNotNull(compiler.compile(input, plan).valueOrNull()).workerChecksum)
            assertEquals(pair.bridgeChecksum, assertNotNull(compiler.compile(input, plan).valueOrNull()).bridgeChecksum)
        }
    }

    @Test
    fun preservesIpIdentityWhenSniNotSpecified() {
        val ipv6 = profile.copy(
            endpoint = Endpoint(Host.parse("2001:db8::1")!!, 8443),
            security = SecuritySpec.Tls(null, emptyList(), null),
        )
        val result = assertNotNull(compiler.compile(ir(ipv6), CompilePlan(id, false)).valueOrNull())
        val worker = Json.parse(result.workerPayloadForEngine()) as JsonObject
        assertEquals(JsonString("2001:db8::1"), worker["address"])
        assertEquals(worker["address"], worker["server_name"])
    }

    @Test
    fun rejectsUnsupportedSemanticsWithPathsAndNoSecrets() {
        val invalid = listOf(
            profile.copy(endpoint = Endpoint(Host.parse("example.test")!!, 443)) to "$.profiles[0].server",
            profile.copy(endpoint = Endpoint(Host.parse("0.0.0.0")!!, 443)) to "$.profiles[0].server",
            profile.copy(endpoint = Endpoint(Host.parse("ff02::1")!!, 443)) to "$.profiles[0].server",
            profile.copy(transport = TransportSpec.WebSocket("/", null)) to "$.profiles[0].transport",
            profile.copy(security = SecuritySpec.None) to "$.profiles[0].security",
            profile.copy(security = SecuritySpec.Tls("example.test", listOf("h2"), null)) to "$.profiles[0].security.alpn",
            profile.copy(security = SecuritySpec.Tls("example.test", emptyList(), TlsFingerprint.CHROME)) to "$.profiles[0].security.fingerprint",
        )
        for ((p, path) in invalid) {
            val failure = assertIs<Outcome.Failure>(compiler.compile(ir(p), CompilePlan(id, false)))
            assertTrue(failure.errors.any { it.path == path })
            assertFalse(failure.toString().contains(uuid))
        }
        val doh = dns.copy(servers = listOf(DnsServer("remote", DnsTransport.Https("https://dns.example.test/dns-query"), DnsRoute.TUNNEL)))
        assertTrue(assertIs<Outcome.Failure>(compiler.compile(ir(d = doh), CompilePlan(id, true))).errors.any { it.path == "$.dns.servers[0]" })
        assertIs<Outcome.Failure>(compiler.compile(ir(), CompilePlan(id, true, splitClientHello = true)))
        assertIs<Outcome.Failure>(compiler.compile(ir(), CompilePlan(ProfileId("missing"), false)))
    }
}
