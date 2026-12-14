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
    fun diagnosticDoesNotQuoteAnInvalidUrl() {
        val server = DnsServer("remote", DnsTransport.Https("https://dns.example.org/%zz?key=marker"), DnsRoute.TUNNEL)
        val error = DnsValidator.validate(DnsPolicy(listOf(server), "remote")).single()
        assertEquals(DiagCode.DNS_SERVER_INVALID, error.code)
        assertEquals("$.dns.servers[0].url", error.path)
        assertFalse(error.render().contains("marker"))
    }
}
