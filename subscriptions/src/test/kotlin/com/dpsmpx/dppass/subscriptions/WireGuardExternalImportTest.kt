package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.diagnostics.DiagCode
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class WireGuardExternalImportTest {
    private val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val peer = """{"address":"example.com","port":51820,"public_key":"$key","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":25}"""
    private val endpoint = """{"type":"wireguard","tag":"WG","address":["10.8.0.2/32"],"private_key":"$key","peers":[$peer]}"""
    private val clash = """
        proxies:
          - name: WG
            type: wireguard
            server: example.com
            port: 51820
            ip: 10.8.0.2
            private-key: $key
            public-key: $key
            allowed-ips: [0.0.0.0/0]
            persistent-keepalive: 25
            udp: true
            mtu: 1408
    """.trimIndent()

    @Test
    fun equivalentProfilesShareIdentityAcrossFormats() {
        val expected = PayloadDecoder.decode(endpoint.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        val protocol = assertIs<ProtocolSpec.WireGuard>(expected.protocol)
        assertEquals(1408, protocol.mtu)
        assertEquals(25, protocol.keepalive)
        assertEquals(listOf("10.8.0.2/32"), protocol.addresses)
        for (body in listOf(
            """{"endpoints":[$endpoint]}""",
            """{"outbounds":[],"endpoints":[$endpoint]}""",
            """[{"endpoints":[$endpoint]}]""",
            clash,
            Base64.getEncoder().encodeToString(clash.toByteArray()),
        )) {
            val imported = PayloadDecoder.decode(body.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
            assertEquals(expected, imported)
        }
        assertFalse(key in expected.toString())
    }

    @Test
    fun fullClashPeerAndIpv6ArePreserved() {
        val full = """
            {"type":"wireguard","name":"IPv6","ipv6":"2001:db8::2","private-key":"$key",
            "udp":true,"mtu":1408,"peers":[{"server":"2001:db8::1","port":51820,"public-key":"$key","allowed-ips":["::/0"]}]}
        """.trimIndent()
        val p = PayloadDecoder.decode(full.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        assertEquals("[2001:db8::1]:51820", p.endpoint.toString())
        assertEquals(listOf("2001:db8::2/128"), assertIs<ProtocolSpec.WireGuard>(p.protocol).addresses)
    }

    @Test
    fun rejectsNonrepresentableSettingsAndKeepsEntryPaths() {
        val bad = listOf(
            endpoint.replace("\"peers\"", "\"system\":true,\"peers\""),
            endpoint.replace("\"peers\"", "\"detour\":\"other\",\"peers\""),
            endpoint.replace("0.0.0.0/0", "10.0.0.0/8"),
            endpoint.replace("[$peer]", "[$peer,$peer]"),
            endpoint.replace("\"public_key\"", "\"reserved\":[1,2,3],\"public_key\""),
        )
        val text = """{"outbounds":[],"endpoints":[${bad.joinToString(",")},$endpoint]}"""
        val result = PayloadDecoder.decode(text.toByteArray(), "s", 20)
        assertEquals(listOf("endpoints[5]"), result.valueOrNull()!!.paths)
        assertEquals(
            (0..4).map { "endpoints[$it]" },
            result.diagnostics.filter {
                it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED
            }.map { it.path },
        )
        assertTrue(result.diagnostics.none { key in it.toString() })
        for (invalid in listOf(
            clash.replace("udp: true", "udp: false"),
            clash.replace("mtu: 1408", "mtu: 100"),
            clash.replace("0.0.0.0/0", "10.0.0.0/8"),
            clash + "\n    dialer-proxy: other",
        )) {
            assertTrue(PayloadDecoder.decode(invalid.toByteArray(), "s", 10).valueOrNull()!!.profiles.isEmpty())
        }
    }

    @Test
    fun endpointBudgetIsSharedWithOutbounds() {
        val text = """{"outbounds":[{"type":"direct"}],"endpoints":[$endpoint]}"""
        val limited = PayloadDecoder.decode(text.toByteArray(), "s", 1)
        assertTrue(limited.valueOrNull()!!.profiles.isEmpty())
        val accepted = PayloadDecoder.decode(text.toByteArray(), "s", 2)
        assertEquals(listOf("endpoints[0]"), accepted.valueOrNull()!!.paths)
    }
}
