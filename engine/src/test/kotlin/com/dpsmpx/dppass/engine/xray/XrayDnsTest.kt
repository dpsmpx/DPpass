package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsRule
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.SplitSites
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

class XrayDnsTest {
    private val compiler = XrayCompiler()
    private val ir = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir

    private fun compile(dns: DnsPolicy) = compiler.compile(ir.copy(dns = dns), CompilePlan(ir.profiles.first().id, withTun = true))

    private fun servers(dns: DnsPolicy): List<JsonObject> {
        val config = Json.parse(compile(dns).valueOrNull()!!.payloadForEngine()) as JsonObject
        return ((config["dns"] as JsonObject)["servers"] as JsonArray).items.map { it as JsonObject }
    }

    private fun udp(host: String) = DnsTransport.Udp(Endpoint(Host.parse(host)!!, 5353))

    @Test
    fun reservedUdpNamesAreRejectedEvenWhenUsedOnlyByRules() {
        for (name in listOf("LOCALHOST.", "FakeDNS")) {
            val remote = DnsServer("remote", udp("dns.example.org"), DnsRoute.TUNNEL)
            val special = DnsServer("special", udp(name), DnsRoute.TUNNEL)
            val rules = listOf("a.example.org", "b.example.org").map {
                DnsRule(listOf(DomainMatcher.Full(it)), emptyList(), "special")
            }
            val result = compile(DnsPolicy(listOf(remote, special), "remote", rules))
            val error = assertIs<Outcome.Failure>(result).errors.single()
            assertEquals(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, error.code)
            assertEquals("$.dns.servers[1].address", error.path)
        }
    }

    @Test
    fun repeatedRulesAndDefaultKeepTheirOwnFlagsAndOrder() {
        val remote = DnsServer("remote", udp("localhost.example.org"), DnsRoute.TUNNEL)
        val local = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        val rules = listOf("remote", "local", "remote").mapIndexed { i, id ->
            DnsRule(listOf(DomainMatcher.Full("$i.example.org")), emptyList(), id)
        }
        val entries = servers(DnsPolicy(listOf(remote, local), "remote", rules))
        assertEquals(4, entries.size)
        for ((i, entry) in entries.take(3).withIndex()) {
            assertEquals(Json.strings(listOf("full:$i.example.org")), entry["domains"])
            assertEquals(Json.bool(true), entry["skipFallback"])
            assertEquals(Json.bool(true), entry["finalQuery"])
        }
        assertEquals(Json.str("localhost"), entries[1]["address"])
        assertEquals(Json.str("localhost.example.org"), entries.last()["address"])
        assertNull(entries.last()["domains"])
        assertNull(entries.last()["skipFallback"])
    }

    @Test
    fun programmaticDnsCannotFallBackToSystemOrChangeTransport() {
        for (policy in listOf(
            DnsPolicy(emptyList(), "missing"),
            DnsPolicy(listOf(DnsServer("s", DnsTransport.System, DnsRoute.TUNNEL)), "s"),
            DnsPolicy(listOf(DnsServer("s", udp("192.0.2.53"), DnsRoute.TUNNEL)), "missing"),
            DnsPolicy(listOf(DnsServer("s", DnsTransport.Udp(Endpoint(Host.Domain("tcp+local://dns.example.org"), 53)), DnsRoute.TUNNEL)), "s"),
        )) {
            assertIs<Outcome.Failure>(compile(policy))
        }
        val invalid = DnsServer("s", DnsTransport.Https("https:///dns-query"), DnsRoute.DIRECT)
        val policy = DnsPolicy(listOf(invalid), "s", leakProtection = false)
        val serverless = compiler.compileServerless(ServerlessPlan(policy, SplitSites.NONE, splitRest = true))
        for (result in listOf(compile(policy), serverless)) {
            val error = assertIs<Outcome.Failure>(result).errors.single()
            assertEquals(DiagCode.DNS_SERVER_INVALID, error.code)
            assertEquals("$.dns.servers[0].url", error.path)
        }
    }

    @Test
    fun malformedProgrammaticRulesFailBeforeEitherCompilerCanSelectAResolver() {
        val local = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        val invalidRules = listOf(
            DnsRule(listOf(DomainMatcher.Full("")), emptyList(), local.id) to DiagCode.DOMAIN_INVALID,
            DnsRule(listOf(DomainMatcher.Suffix("EXAMPLE.org")), emptyList(), local.id) to DiagCode.DOMAIN_INVALID,
            DnsRule(listOf(DomainMatcher.Keyword("example")), emptyList(), local.id) to DiagCode.DOMAIN_INVALID,
            DnsRule(emptyList(), listOf("invalid:geo"), local.id) to DiagCode.GEO_CODE_INVALID,
        )
        for ((rule, code) in invalidRules) {
            val policy = DnsPolicy(listOf(local), local.id, listOf(rule), leakProtection = false)
            for (result in listOf(compile(policy), compiler.compileServerless(ServerlessPlan(policy, SplitSites.NONE, splitRest = true)))) {
                assertIs<Outcome.Failure>(result)
                assertEquals(code, result.errors.single().code)
            }
        }
    }

    @Test
    fun ipv6AndDohQuerySurviveCompilation() {
        val doh = "https://[2001:db8::53]:8443/dns-query?name=abc%20xyz"
        val endpoint = Endpoint(Host.parse("2001:db8::53")!!, 5353)
        for ((transport, expected) in listOf(
            udp("2001:db8::53") to "2001:db8::53",
            DnsTransport.Tcp(endpoint) to "tcp://[2001:db8::53]:5353",
            DnsTransport.Https(doh) to doh,
        )) {
            val entry = servers(DnsPolicy(listOf(DnsServer("s", transport, DnsRoute.TUNNEL)), "s")).single()
            assertEquals(Json.str(expected), entry["address"])
            if (transport is DnsTransport.Udp) assertEquals(Json.num(5353), entry["port"])
        }
    }
}
