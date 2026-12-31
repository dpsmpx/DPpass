package com.dpsmpx.dppass.routing

import com.dpsmpx.dppass.diagnostics.DiagCode
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsEndpointTest {
    @Test
    fun addressesAreParsedWithoutGuessingThePort() {
        val cases = mapOf(
            "Dns.Example.Org." to "dns.example.org:53",
            "192.0.2.53:1" to "192.0.2.53:1",
            "2001:db8::53" to "[2001:db8::53]:53",
            "2001:db8::53:5353" to "[2001:db8::53:5353]:53",
            "[2001:db8::53]" to "[2001:db8::53]:53",
            "[2001:db8::53]:65535" to "[2001:db8::53]:65535",
        )
        for ((raw, expected) in cases) assertEquals(expected, DnsEndpoint.parse(raw, 53).toString())
        assertEquals(853, DnsEndpoint.parse("[2001:db8::53]", 853)?.port)
    }

    @Test
    fun malformedAddressIsNeverRepaired() {
        for (text in listOf(
            "[2001:db8::53]5353", "[2001:db8::53]:", "[2001:db8::53]:+53", "[2001:db8::53]:0",
            "[2001:db8::53]:65536", "[2001:db8::53", "[dns.example.org]:53", "[192.0.2.53]:53",
            "dns.example.org:", "dns.example.org:+53", " dns.example.org:53", "dns.example.org:５３",
        )) {
            assertNull(DnsEndpoint.parse(text, 53), text)
        }
    }

    @Test
    fun dohKeepsIpv6AndQueryButRejectsAmbiguousAuthoritiesAndInvalidEscapes() {
        for (url in listOf(
            "https://[2001:db8::53]:443/dns-query?a=b%20c",
            "https://dns.example.org", "https://192.0.2.53:8443/dns-query",
        )) {
            assertTrue(DnsEndpoint.validDoh(url), url)
        }
        for (url in listOf(
            "http://dns.example.org", "https://", "https:///dns-query", "https://:443",
            "https://2001:db8::53/dns-query", "https://[2001:db8::53]:0", "https://[2001:db8::53]443",
            "https://dns.example.org:", "https://dns.example.org:65536", "https://dns.example.org/#part",
            "https://dns.example.org/%zz", "https://user@dns.example.org/", "https://dns.example.org/ab cd",
            "https://dns.example.org/" + "a".repeat(2048),
        )) {
            assertFalse(DnsEndpoint.validDoh(url))
        }
    }

    @Test
    fun programmaticServerIdMustMatchDocumentFormat() {
        for (id in listOf("", "UPPER", "dns:local", "dns/secret-marker", "a".repeat(65))) {
            val server = DnsServer(id, DnsTransport.System, DnsRoute.DIRECT)
            val error = DnsValidator.validate(DnsPolicy(listOf(server), id, leakProtection = false)).single()
            assertEquals(DiagCode.ID_INVALID, error.code)
            assertEquals("$.dns.servers[0].id", error.path)
            assertFalse(error.render().contains("secret-marker"))
        }
    }

    @Test
    fun programmaticFullAndSuffixMustBeCanonicalDomains() {
        val server = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        for (name in listOf("", "EXAMPLE.org", "example.org.", "a b", "a/b", "secret-marker:bad")) {
            for ((matcher, field) in listOf(DomainMatcher.Full(name) to "domain", DomainMatcher.Suffix(name) to "domain_suffix")) {
                val rule = DnsRule(listOf(matcher), emptyList(), server.id)
                val policy = DnsPolicy(listOf(server), server.id, listOf(rule), leakProtection = false)
                val error = DnsValidator.validate(policy).single()
                assertEquals(DiagCode.DOMAIN_INVALID, error.code)
                assertEquals("$.dns.rules[0].$field", error.path)
                assertFalse(error.render().contains("secret-marker"))
            }
        }
    }

    @Test
    fun unsupportedDnsKeywordsCannotDisappearOnExport() {
        val server = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        for (keyword in listOf("", "example", "secret-marker")) {
            val rule = DnsRule(listOf(DomainMatcher.Keyword(keyword)), emptyList(), server.id)
            val error = DnsValidator.validate(DnsPolicy(listOf(server), server.id, listOf(rule), leakProtection = false)).single()
            assertEquals(DiagCode.DOMAIN_INVALID, error.code)
            assertEquals("$.dns.rules[0].domain_keyword", error.path)
            assertFalse(error.render().contains("secret-marker"))
        }
    }

    @Test
    fun invalidGeositeCannotBecomeAnEmptyOrBroaderRule() {
        val server = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        for (code in listOf("", "UPPER", "category:bad", "a/b", "a".repeat(65))) {
            val rule = DnsRule(emptyList(), listOf(code), server.id)
            val error = DnsValidator.validate(DnsPolicy(listOf(server), server.id, listOf(rule), leakProtection = false)).single()
            assertEquals(DiagCode.GEO_CODE_INVALID, error.code)
            assertEquals("$.dns.rules[0].geosite[0]", error.path)
        }
    }

    @Test
    fun canonicalExplicitSplitDnsPolicyRemainsValid() {
        val remote = DnsServer("remote", DnsTransport.Https("https://dns.example.org/dns-query"), DnsRoute.TUNNEL)
        val local = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        val rule = DnsRule(listOf(DomainMatcher.Full("one.example.org"), DomainMatcher.Suffix("example.net")), listOf("category-ru@special"), local.id)
        assertTrue(DnsValidator.validate(DnsPolicy(listOf(remote, local), remote.id, listOf(rule))).isEmpty())
    }

    @Test
    fun diagnosticDoesNotQuoteAnInvalidUrl() {
        val server = DnsServer("remote", DnsTransport.Https("https://dns.example.org/%zz?key=marker"), DnsRoute.TUNNEL)
        val error = DnsValidator.validate(DnsPolicy(listOf(server), "remote")).single()
        assertEquals(DiagCode.DNS_SERVER_INVALID, error.code)
        assertEquals("$.dns.servers[0].url", error.path)
        assertFalse(error.render().contains("marker"))
    }
}
