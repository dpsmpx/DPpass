package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.TransportSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class WireGuardImportTest {
    private val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val conf = """
        [Interface]
        PrivateKey = $key
        Address = 10.8.0.2/32
        DNS = 10.8.0.1
        [Peer]
        PublicKey = $key
        AllowedIPs = 0.0.0.0/0
        Endpoint = example.com:51820
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun confAndXrayJsonKeepSameIdentity() {
        val p = PayloadDecoder.decode(conf.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        assertEquals(TransportSpec.Native, p.transport)
        assertEquals(25, assertIs<ProtocolSpec.WireGuard>(p.protocol).keepalive)
        val json = """
            {"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"$key","address":["10.8.0.2/32"],"peers":[{"publicKey":"$key",
            "endpoint":"example.com:51820","allowedIPs":["0.0.0.0/0"],"keepAlive":25}],"remoteDNS":["10.8.0.1"]}}]}
        """.trimIndent()
        assertEquals(p.id, PayloadDecoder.decode(json.toByteArray(), "s", 10).valueOrNull()!!.profiles.single().id)
        assertEquals(p, PayloadDecoder.decode(Base64.getEncoder().encode(conf.toByteArray()), "s", 10).valueOrNull()!!.profiles.single())
        assertFalse(key in p.toString())
    }

    @Test
    fun repeatedListsMatchCommaSeparatedConfAndPreserveDnsOrder() {
        val comma = conf.replace("10.8.0.2/32", "10.8.0.2/32, 2001:db8::2/128")
            .replace("10.8.0.1", "10.8.0.1, 2001:db8::1, 10.8.0.3")
            .replace("0.0.0.0/0", "0.0.0.0/0, ::/0")
        val split = comma.replace(", 2001:db8::2", " # v4\naDdReSs = 2001:db8::2")
            .replace(", 2001:db8::1,", "\nDNS = 2001:db8::1,")
            .replace(", ::/0", "\nAllowedIPs = ::/0")
        val expected = assertNotNull(PayloadDecoder.decode(comma.toByteArray(), "s", 1).valueOrNull())
        val wg = assertIs<ProtocolSpec.WireGuard>(expected.profiles.single().protocol)
        assertEquals(listOf("10.8.0.1", "2001:db8::1", "10.8.0.3"), wg.remoteDns)
        for (bytes in listOf(split.toByteArray(), Base64.getEncoder().encode(split.toByteArray()))) {
            assertEquals(expected, PayloadDecoder.decode(bytes, "s", 1).valueOrNull())
            assertFalse(PayloadDecoder.decode(bytes, "s", 0).isSuccess)
        }
    }

    @Test
    fun keepaliveOffIsExplicitZero() {
        val expected = assertNotNull(PayloadDecoder.decode(conf.substringBefore("PersistentKeepalive").toByteArray(), "s", 1).valueOrNull())
        for (value in listOf("off", "OFF", "0")) {
            val text = conf.replace("= 25", "= $value")
            assertEquals(expected, PayloadDecoder.decode(text.toByteArray(), "s", 1).valueOrNull())
        }
    }

    @Test
    fun repeatedListsCannotOverrideLimitsOrSingularFields() {
        val local = listOf(
            "PrivateKey = $key", "MTU = 1408\nmtu = 1420", "Address = 10.8.0.3/32", "DNS = 10.8.0.2,",
            "DNS = 10.8.0.2, 10.8.0.3\nDNS = 10.8.0.4, 10.8.0.5", "AllowedIPs = ::/0", "DNS = 10.8.0.2\nPostUp = echo test",
        )
        val peer = listOf(
            "PublicKey = $key", "Endpoint = example.com:51820", "persistentkeepalive = off", "AllowedIPs = 0.0.0.0/0",
            "AllowedIPs = ::/0", "AllowedIPs = 10.0.0.0/8", "DNS = 10.8.0.2", "Address = 2001:db8::2/128",
        )
        val bad = local.map { conf.replace("[Peer]", "$it\n[Peer]") } + peer.map { "$conf\n$it" } +
            listOf("false", "+25", "-0", "٢٥", "65536").map { conf.replace("= 25", "= $it") }
        for ((i, text) in bad.withIndex()) {
            for (bytes in listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))) {
                val result = PayloadDecoder.decode(bytes, "s", 1)
                assertFalse(result.isSuccess, "вариант $i")
                assertFalse(key in result.diagnostics.toString())
            }
        }
    }

    @Test
    fun refusesScriptsPartialRoutesDuplicatePeerAndAmnezia() {
        val unsupportedProfiles = listOf(
            conf.replace("[Peer]", "PostUp = echo synthetic\n[Peer]"), conf.replace("0.0.0.0/0", "10.0.0.0/8"),
            conf + "\n[Peer]", conf.replace("[Peer]", "Jc = 4\n[Peer]"),
        )
        for (text in unsupportedProfiles) {
            val result = PayloadDecoder.decode(text.toByteArray(), "s", 10)
            assertFalse(result.isSuccess)
            assertTrue(result.diagnostics.none { key in it.message })
        }
    }

    @Test
    fun commentedInterfaceHeaderUsesSameRecognitionAsParser() {
        val original = assertNotNull(PayloadDecoder.decode(conf.toByteArray(), "s", 10).valueOrNull())
        for (text in listOf(
            conf.replace("[Interface]", "[Interface] # synthetic comment"),
            "# heading\n; another comment\n" + conf.replace("[Interface]", "[INTERFACE] # fixture"),
            conf.replace("[Peer]", "[Peer] # synthetic comment"),
        )) {
            for (bytes in listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))) {
                assertEquals(original, PayloadDecoder.decode(bytes, "s", 10).valueOrNull())
            }
        }
    }

    @Test
    fun malformedEndpointAuthorityIsNeverSilentlyNormalized() {
        for (endpoint in listOf(
            "[example.com]:51820", "[192.0.2.1]:51820", "example.com]:51820",
            "[example.com:51820", "2001:db8::1:51820", "[2001:db8::1]51820",
            "[2001:db8::1]:+51820", "example.com:+51820", "example.com:0",
            "example.com:65536", "example.com: 51820", "example.com:",
            "example.com:51820/path", "example.com:51820?query", "example.com",
            "192.0.2.1:999999999999999999",
            "[2001:db8:192.0.2.1::1]:51820", "[2001:db8::\u0661]:51820",
        )) {
            val text = conf.replace("example.com:51820", endpoint)
            for (bytes in listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))) {
                val result = PayloadDecoder.decode(bytes, "s", 10)
                assertFalse(result.isSuccess, endpoint)
                assertTrue(result.diagnostics.none { key in it.message })
            }
        }
    }

    @Test
    fun validEndpointFormsKeepCanonicalIdentityAcrossEncodings() {
        for (endpoint in listOf("example.com:51820", "192.0.2.1:51820", "[2001:db8::1]:51820")) {
            val text = conf.replace("example.com:51820", endpoint)
            val plain = assertNotNull(PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull())
            val wrapped = assertNotNull(PayloadDecoder.decode(Base64.getEncoder().encode(text.toByteArray()), "s", 10).valueOrNull())
            assertEquals(endpoint, plain.profiles.single().endpoint.toString())
            assertEquals(plain, wrapped)
        }
    }

    @Test
    fun commentedHeaderCannotBypassUnsupportedCommandsOrEntryBudget() {
        val text = conf.replace("[Interface]", "[Interface] # fixture")
        for (document in listOf(text, text.replace("[Peer]", "PostUp = echo synthetic\n[Peer]"))) {
            for (bytes in listOf(document.toByteArray(), Base64.getEncoder().encode(document.toByteArray()))) {
                assertFalse(PayloadDecoder.decode(bytes, "s", 0).isSuccess)
                if (document != text) assertFalse(PayloadDecoder.decode(bytes, "s", 10).isSuccess)
            }
        }
    }

    @Test
    fun xrayEndpointUsesSameStrictAuthorityRules() {
        for (endpoint in listOf("[example.com]:51820", "2001:db8::1:51820", "example.com:+51820")) {
            val json = """
                {"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"$key","address":["10.8.0.2/32"],
                "peers":[{"publicKey":"$key","endpoint":"$endpoint","allowedIPs":["0.0.0.0/0"]}]}}]}
            """.trimIndent()
            for (bytes in listOf(json.toByteArray(), Base64.getEncoder().encode(json.toByteArray()))) {
                val result = PayloadDecoder.decode(bytes, "s", 10)
                assertTrue(result.valueOrNull()?.profiles.orEmpty().isEmpty())
                assertTrue(result.diagnostics.none { key in it.message })
            }
        }
    }
}
