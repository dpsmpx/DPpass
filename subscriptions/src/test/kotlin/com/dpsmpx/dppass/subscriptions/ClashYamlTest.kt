package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.diagnostics.DiagCode
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ClashYamlTest {
    private val fixture = """
        proxies:
          - name: Vision
            type: vless
            server: 192.0.2.20
            port: 443
            uuid: 00000000-0000-4000-8000-000000000011
            flow: xtls-rprx-vision
            tls: true
            udp: true
            servername: example.com
            client-fingerprint: chrome
            reality-opts:
              public-key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
              short-id: 01234567
          - {name: Trojan, type: trojan, server: 192.0.2.21, port: 443, password: test-password-1, sni: example.com, network: ws, ws-opts: {path: /ws, headers: {Host: example.com}}}
          - {name: SS, type: ss, server: 192.0.2.22, port: 8388, cipher: 2022-blake3-aes-128-gcm, password: AAECAwQFBgcICQoLDA0ODw==}
          - {name: HY2, type: hysteria2, server: 192.0.2.23, port: 443, password: test-password-2, sni: example.com, obfs: salamander, obfs-password: test-obfs-1}
        proxy-providers:
          remote: {type: http, url: 'https://example.com/fixture'}
        rules:
          - MATCH,DIRECT
    """.trimIndent()

    @Test
    fun blockAndFlowYamlWithBase64PreserveProtocolsAndIgnoreExternalPolicy() {
        val plain = PayloadDecoder.decode(fixture.toByteArray(), "s", 10)
        val profiles = plain.valueOrNull()!!.profiles
        assertEquals(4, profiles.size)
        assertIs<SecuritySpec.Reality>(profiles[0].security)
        assertEquals(TransportSpec.WebSocket("/ws", "example.com"), profiles[1].transport)
        assertIs<ProtocolSpec.Shadowsocks>(profiles[2].protocol)
        assertIs<ProtocolSpec.Hysteria2>(profiles[3].protocol)
        assertTrue(profiles.all { ConfigValidator.validateProfile(it, "p").none { d -> d.isError } })
        assertEquals(listOf("proxies[0]", "proxies[1]", "proxies[2]", "proxies[3]"), plain.valueOrNull()!!.paths)
        assertTrue(plain.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
        assertEquals(null, plain.valueOrNull()!!.providerRouting)
        assertEquals(plain.valueOrNull(), PayloadDecoder.decode(Base64.getEncoder().encode(fixture.toByteArray()), "s", 10).valueOrNull())
    }

    @Test
    fun skipsUnsupportedEntriesWithoutChangingOtherIndexes() {
        val text = fixture.replace("type: vless", "type: vless\n    skip-cert-verify: true")
        val result = PayloadDecoder.decode(text.toByteArray(), "s", 3)
        assertEquals(listOf("proxies[1]", "proxies[2]"), result.valueOrNull()!!.paths)
        assertEquals(2, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
    }

    @Test
    fun refusesAliasesDuplicateRootAndCustomTags() {
        val alias = "proxies: &a [*a]"
        assertFalse(PayloadDecoder.decode(alias.toByteArray(), "s", 10).isSuccess)
        assertFalse(PayloadDecoder.decode("proxies: []\nproxies: []".toByteArray(), "s", 10).isSuccess)
        val tagged = "proxies: [!unknown {type: vless}]"
        assertTrue(PayloadDecoder.decode(tagged.toByteArray(), "s", 10).valueOrNull()?.profiles.orEmpty().isEmpty())
    }

    @Test
    fun yamlRootFlowAndIndentedBlockKeepIdentityAndIgnoreProviderPolicy() {
        val proxy = "{name: T, type: trojan, server: 192.0.2.20, port: 443, password: test-password-1, sni: example.com}"
        val canonical = PayloadDecoder.decode("proxies: [$proxy]".toByteArray(), "s", 10).valueOrNull()!!
        for (text in listOf(
            "{proxies: [$proxy], rules: ['MATCH,DIRECT']}",
            "{'rules': ['MATCH,DIRECT'], 'proxies': [$proxy]}",
            "--- {\"proxies\": [$proxy], rules: ['MATCH,DIRECT']}",
            "# provider\n  proxies: [$proxy]\n  rules: ['MATCH,DIRECT']",
        )) {
            val result = PayloadDecoder.decode(text.toByteArray(), "s", 10)
            assertEquals(canonical, result.valueOrNull())
            assertTrue(result.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
            assertEquals(canonical, PayloadDecoder.decode(Base64.getEncoder().encode(text.toByteArray()), "s", 10).valueOrNull())
        }
    }

    @Test
    fun flowYamlRetainsPartialImportIndexesAndEntryLimit() {
        val proxy = "{name: T, type: trojan, server: 192.0.2.20, port: 443, password: test-password-1, sni: example.com}"
        val text = "{proxies: [{type: unknown}, $proxy, $proxy]}"
        val result = PayloadDecoder.decode(text.toByteArray(), "s", 2)
        assertEquals(listOf("proxies[1]"), result.valueOrNull()!!.paths)
        assertEquals(2, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
    }

    @Test
    fun flowYamlDoesNotFallbackFromJsonOrAcceptMixedDialectAndAliases() {
        for (text in listOf(
            "{\"proxies\": [],}", // malformed strict JSON, not an explicit YAML root
            "{\"proxies\": [], rules: []}", // JSON-looking first key
            "{proxies: [], proxies: []}",
            "{proxies: &a [*a]}",
            "{proxies: [], outbounds: []}",
            "proxies: []\nendpoints: []",
            "proxies: []\nformat: dppass",
            "--- {proxies: []}\n--- {proxies: []}",
        )) {
            assertFalse(PayloadDecoder.decode(text.toByteArray(), "s", 10).isSuccess)
        }
    }

    @Test
    fun flowPreambleAcceptsCommentsAndDocumentMarkerInBothEncodings() {
        val proxy = "{name: T, type: trojan, server: 192.0.2.20, port: 443, password: test-password-1, sni: example.com}"
        val canonical = PayloadDecoder.decode("proxies: [$proxy]".toByteArray(), "s", 10).valueOrNull()!!
        for (text in listOf(
            "# provider\n# generated\n{proxies: [$proxy]}",
            "# provider\r\n\r\n--- # document\r\n{\"proxies\": [$proxy]}",
            "---\n# generated\n{proxies: [$proxy]}",
        )) {
            for (bytes in listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))) {
                assertEquals(canonical, PayloadDecoder.decode(bytes, "s", 10).valueOrNull())
            }
        }
    }

    @Test
    fun commentsDoNotBypassJsonFenceOrYamlSafetyChecks() {
        for (text in listOf(
            "# provider\n{\n\"proxies\": [],\n}",
            "# provider\n{\"proxies\": [], rules: []}",
            "# provider\n[\n{proxies: []}\n]",
            "# provider\n--- # document\n{proxies: [], proxies: []}",
            "# provider\n--- # document\n{proxies: &a [*a]}",
            "# provider\n--- # document\n{proxies: [], outbounds: []}",
            "# provider\n--- {proxies: []}\n--- {proxies: []}",
        )) {
            for (bytes in listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))) {
                assertFalse(PayloadDecoder.decode(bytes, "s", 10).isSuccess, text)
            }
        }
    }

    @Test
    fun yamlSip008MixIsRejectedInBlockFlowAndBase64() {
        val proxy = "{name: T, type: trojan, server: 192.0.2.20, port: 443, password: test-password-1}"
        val valid = "proxies: [$proxy]"
        for (text in listOf(
            "$valid\nversion: 1\nservers: []",
            "{proxies: [$proxy], version: 1, servers: []}",
            "--- # provider\n{version: 1, servers: null, proxies: [$proxy]}",
        )) {
            assertFalse(PayloadDecoder.decode(text.toByteArray(), "s", 10).isSuccess)
            assertFalse(PayloadDecoder.decode(Base64.getEncoder().encode(text.toByteArray()), "s", 10).isSuccess)
        }
        // A single extra metadata field is not a SIP008 document marker.
        assertEquals(
            PayloadDecoder.decode(valid.toByteArray(), "s", 10).valueOrNull(),
            PayloadDecoder.decode("$valid\nversion: 1".toByteArray(), "s", 10).valueOrNull(),
        )
    }

    @Test
    fun jsonClashAndXrayHysteriaUseSamePipeline() {
        val clash = """{"proxies":[{"type":"trojan","name":"T","server":"192.0.2.20","port":443,"password":"test-password-1","sni":"example.com"}]}"""
        assertIs<ProtocolSpec.Trojan>(PayloadDecoder.decode(clash.toByteArray(), "s", 10).valueOrNull()!!.profiles.single().protocol)
        val xray = """
            {"outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":"192.0.2.23","port":443},"streamSettings":{"network":"hysteria",
            "security":"tls","hysteriaSettings":{"version":2,"auth":"test-password-2"},"tlsSettings":{"serverName":"example.com"},
            "finalmask":{"udp":[{"type":"salamander","settings":{"password":"test-obfs-1"}}]}}}]}
        """.trimIndent()
        val profile = PayloadDecoder.decode(xray.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        assertIs<ProtocolSpec.Hysteria2>(profile.protocol)
        assertTrue(ConfigValidator.validateProfile(profile, "p").none { it.isError })
    }
}
