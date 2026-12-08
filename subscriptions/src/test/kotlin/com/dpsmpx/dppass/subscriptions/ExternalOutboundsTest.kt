package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ShadowsocksMethod
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.config.VlessFlow
import com.dpsmpx.dppass.config.XHttpMode
import com.dpsmpx.dppass.diagnostics.DiagCode
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ExternalOutboundsTest {
    private val vless = """
        {"type":"vless","tag":"One","server":"192.0.2.10","server_port":443,"uuid":"00000000-0000-4000-8000-000000000011","tls":{"enabled":true,
        "server_name":"example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"example.com"}}}
    """.trimIndent()
    private val trojan = """
        {"protocol":"trojan","tag":"Two","settings":{"servers":[{"address":"192.0.2.11","port":443,"password":"test-password-1"}]},
        "streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"example.com"},"grpcSettings":{"serviceName":"svc"}}}
    """.trimIndent()
    private val hy2 = """
        {"type":"hysteria2","server":"192.0.2.12","server_port":443,"password":"test-password-2","tls":{"enabled":true,
        "server_name":"example.com"},"obfs":{"type":"salamander","password":"test-obfs-1"}}
    """.trimIndent()
    private val ss = """
        {"protocol":"shadowsocks","settings":{"address":"192.0.2.13","port":8388,"method":"2022-blake3-aes-128-gcm",
        "password":"AAECAwQFBgcICQoLDA0ODw=="}}
    """.trimIndent()

    private fun document(vararg entries: String) = """{"outbounds":[${entries.joinToString(",")}]}"""

    @Test
    fun mixedArrayAcceptsClashRecordsAndDocumentsWithSharedBudget() {
        val clash = """{"type":"trojan","name":"Clash","server":"192.0.2.20","port":443,"password":"test-password-3"}"""
        val invalid = clash.replace("\"port\":443", "\"port\":0")
        val nested = """{"proxies":[$invalid,$clash],"rules":["MATCH,DIRECT"]}"""
        val raw = """[$vless,$clash,$nested,{"outbounds":[$trojan]}]"""
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        val decoded = result.valueOrNull()!!
        assertEquals(
            listOf("outbounds[0]", "proxies[1]", "documents[2].proxies[1]", "documents[3].outbounds[0]"),
            decoded.paths,
        )
        assertEquals(null, decoded.providerRouting)
        assertTrue(result.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
        assertTrue(result.diagnostics.any { it.path == "documents[2].proxies[0]" })
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 3)
        assertEquals(listOf("outbounds[0]", "proxies[1]"), limited.valueOrNull()!!.paths)
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun invalidNestedDocumentsKeepOneIndexAndNeverBecomeStandaloneRecords() {
        val clash = """{"type":"ss","name":"Example","server":"192.0.2.2","port":8388,"cipher":"aes-128-gcm","password":"test"}"""
        val malformed = listOf(
            """{"outbounds":{}}""",
            """{"endpoints":null}""",
            """{"proxies":"private-value"}""",
            """{"proxies":[]}""",
            """{"outbounds":[],"endpoints":[]}""",
            """{"format":"foreign","proxies":[$clash]}""",
            """{"format":"foreign","outbounds":[$vless]}""",
            clash.dropLast(1) + ""","proxies":null}""",
        )
        val raw = "[${(malformed + vless + clash).joinToString(",")}]"
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 20)
        val decoded = result.valueOrNull()!!
        assertEquals(listOf("outbounds[8]", "proxies[9]"), decoded.paths)
        assertEquals(malformed.indices.map { "documents[$it]" }, result.diagnostics.mapNotNull { it.path })
        assertFalse(result.diagnostics.toString().contains("private-value"))
        assertEquals(decoded, PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 20).valueOrNull())
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 8)
        assertTrue(limited.valueOrNull()!!.profiles.isEmpty())
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun uriStringsInMixedArraysAreImportedWithoutProviderPolicy() {
        val uri = "socks5://192.0.2.1:1080#Example"
        val unsupported = "tuic://secret-example@192.0.2.2:443"
        val raw = """["$uri",$vless,"$unsupported","happ://routing/secret-policy","not a link","$uri"]"""
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        val decoded = result.valueOrNull()!!
        assertEquals(listOf("links[0]", "outbounds[1]", "links[5]"), decoded.paths)
        assertEquals(ShareLinkParser.parse(uri, "s").valueOrNull(), decoded.profiles.first())
        assertEquals(decoded.profiles.first().id, decoded.profiles.last().id)
        assertEquals(
            listOf("links[2]", "links[3]", "links[4]"),
            result.diagnostics.filter {
                it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED
            }.map { it.path },
        )
        assertEquals(null, decoded.providerProfile)
        assertEquals(null, decoded.providerRouting)
        assertEquals(null, decoded.providerDns)
        assertFalse(result.diagnostics.toString().contains("secret-example"))
        assertFalse(result.diagnostics.toString().contains("secret-policy"))
        assertEquals(decoded, PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 10).valueOrNull())
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 2)
        assertEquals(listOf("links[0]", "outbounds[1]"), limited.valueOrNull()!!.paths)
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun uriArrayElementsDoNotContainMultipleLines() {
        val raw = """["socks5://192.0.2.1:1080\nsocks5://192.0.2.2:1080","socks5://192.0.2.3:1080"]"""
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        assertEquals(listOf("links[1]"), result.valueOrNull()!!.paths)
        assertTrue(result.diagnostics.any { it.path == "links[0]" })
    }

    @Test
    fun ambiguousStandaloneRecordsAreNotReinterpreted() {
        val clash = """{"type":"trojan","name":"Clash","server":"192.0.2.20","port":443,"password":"test-password-3"}"""
        val ambiguous = clash.dropLast(1) + ",\"server_port\":443}"
        val mixedProtocol = clash.dropLast(1) + ",\"protocol\":\"trojan\"}"
        val raw = """[$ambiguous,$mixedProtocol,$clash]"""
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        assertEquals(listOf("proxies[2]"), result.valueOrNull()!!.paths)
        assertEquals(2, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
    }

    @Test
    fun importsPlainProxyProfilesIncludingSocks4aAndRejectsUnsupportedVersions() {
        val socks = """{"protocol":"socks","settings":{"servers":[{"address":"192.0.2.11","port":1080,
            "users":[{"user":"test-user","pass":"test-password"}]}]}}"""
        val http = """{"type":"http","server":"192.0.2.12","server_port":8080}"""
        val legacy = """{"type":"socks","server":"192.0.2.13","server_port":1080,"version":"4a"}"""
        val unsupported = legacy.replace("\"4a\"", "\"6\"")
        val result = PayloadDecoder.decode(document(socks, http, legacy, unsupported).toByteArray(), "s", 10)
        val imported = result.valueOrNull()!!
        assertEquals(listOf("outbounds[0]", "outbounds[1]", "outbounds[2]"), imported.paths)
        assertEquals(listOf("socks5", "http-proxy", "socks4a"), imported.profiles.map { assertIs<ProtocolSpec.PlainProxy>(it.protocol).variant.wire })
        assertEquals(listOf("outbounds[3]"), result.diagnostics.filter { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }.map { it.path })
        assertTrue(imported.profiles.all { it.transport == TransportSpec.Tcp && it.security == SecuritySpec.None })

        val yaml = "proxies:\n  - {name: Test, type: socks5, server: 192.0.2.12, port: 1080, udp: true}"
        val accepted = PayloadDecoder.decode(yaml.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        assertEquals("socks5", assertIs<ProtocolSpec.PlainProxy>(accepted.protocol).variant.wire)
    }

    @Test
    fun importsExistingProtocolsFromBothJsonDialectsAndBase64() {
        val text = document(vless, trojan, hy2, ss)
        val plain = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()!!
        val encoded = Base64.getEncoder().encode(text.toByteArray())
        val wrapped = PayloadDecoder.decode(encoded, "s", 10).valueOrNull()!!
        assertEquals(plain, wrapped)
        assertEquals(listOf("outbounds[0]", "outbounds[1]", "outbounds[2]", "outbounds[3]"), plain.paths)
        assertIs<ProtocolSpec.Vless>(plain.profiles[0].protocol)
        assertEquals(TransportSpec.WebSocket("/ws", "example.com"), plain.profiles[0].transport)
        assertEquals(SecuritySpec.Tls("example.com", emptyList(), null), plain.profiles[0].security)
        assertIs<ProtocolSpec.Trojan>(plain.profiles[1].protocol)
        assertEquals(TransportSpec.Grpc("svc"), plain.profiles[1].transport)
        assertIs<ProtocolSpec.Hysteria2>(plain.profiles[2].protocol)
        assertIs<ProtocolSpec.Shadowsocks>(plain.profiles[3].protocol)
        assertEquals(null, plain.providerRouting)
        assertEquals(null, plain.providerDns)
    }

    @Test
    fun xrayDefaultAccountMetadataKeepsCanonicalIdentityAcrossSupportedShapes() {
        val accountLabel = "private-label@example.test"
        val plain = listOf(
            """{"protocol":"vless","settings":{"address":"192.0.2.10","port":443,"id":"00000000-0000-4000-8000-000000000011","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}""",
            """{"protocol":"trojan","settings":{"address":"192.0.2.11","port":443,"password":"test-password"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}""",
            """{"protocol":"shadowsocks","settings":{"address":"192.0.2.12","port":8388,"method":"aes-256-gcm","password":"test-password"}}""",
            """{"protocol":"socks","settings":{"address":"192.0.2.13","port":1080,"user":"test-user","pass":"test-password"}}""",
            """{"protocol":"http","settings":{"address":"192.0.2.14","port":8080,"user":"test-user","pass":"test-password"}}""",
            """{"protocol":"http","settings":{"address":"192.0.2.15","port":443,"user":"test-user","pass":"test-password"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}""",
        )
        val withMetadata = plain.mapIndexed { index, text ->
            val extras = if (index == 0) ""","level":0""" else ",\"level\":0,\"email\":\"$accountLabel\""
            val end = text.indexOf('}', text.indexOf("\"settings\""))
            text.substring(0, end) + extras + text.substring(end)
        }
        val baseline = PayloadDecoder.decode(document(*plain.toTypedArray()).toByteArray(), "s", 10).valueOrNull()!!
        assertEquals(plain.size, baseline.profiles.size)
        val decoded = PayloadDecoder.decode(document(*withMetadata.toTypedArray()).toByteArray(), "s", 10)
        assertEquals(baseline, decoded.valueOrNull())
        assertFalse(decoded.toString().contains(accountLabel))
        val legacy = """{"protocol":"socks","settings":{"servers":[{"address":"192.0.2.13","port":1080,""" +
            """"users":[{"user":"test-user","pass":"test-password","level":0,"email":"$accountLabel"}]}]}}"""
        assertEquals(baseline.profiles[3], PayloadDecoder.decode(document(legacy).toByteArray(), "s", 10).valueOrNull()!!.profiles.single())
    }

    @Test
    fun xrayVlessAndVmessAccountLabelsDoNotChangeImportedProfiles() {
        val label = "private-account@example.test"
        val uuid = "00000000-0000-4000-8000-000000000011"
        val entries = listOf("vless" to """"encryption":"none"""", "vmess" to """"security":"auto","alterId":0""")
        for ((protocol, fields) in entries) {
            val account = """"id":"$uuid",$fields"""
            val stream = """"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}"""
            fun profile(legacy: Boolean, metadata: String): String {
                val user = "$account$metadata"
                val address = """"address":"192.0.2.10","port":443"""
                val settings = if (legacy) {
                    """{"vnext":[{$address,"users":[{$user}]}]}"""
                } else {
                    """{$address,$user}"""
                }
                return """{"protocol":"$protocol","settings":$settings,$stream}"""
            }
            for (legacy in listOf(false, true)) {
                val baseline = PayloadDecoder.decode(document(profile(legacy, "")).toByteArray(), "s", 10).valueOrNull()!!
                assertEquals(1, baseline.profiles.size)
                val raw = document(profile(legacy, ""","level":0,"email":"$label""""))
                val decoded = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
                assertEquals(baseline, decoded.valueOrNull())
                assertEquals(baseline, PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 10).valueOrNull())
                assertFalse(decoded.toString().contains(label))
                val invalid = listOf(
                    ""","level":1""",
                    ""","level":"0"""",
                    ""","email":null""",
                    ""","email":7""",
                    ""","email":"private\u0000label"""",
                    ""","email":"$label","unexpected":true""",
                ).map { profile(legacy, it) }
                val rejected = PayloadDecoder.decode(document(*(invalid + profile(legacy, "")).toTypedArray()).toByteArray(), "s", 20)
                assertEquals(listOf("outbounds[${invalid.size}]"), rejected.valueOrNull()!!.paths)
                assertEquals(baseline.profiles, rejected.valueOrNull()!!.profiles)
                assertEquals(invalid.size, rejected.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
                assertFalse(rejected.diagnostics.toString().contains("private"))
                if (protocol == "vmess") {
                    val obsolete = profile(legacy, "").replace("\"alterId\":0", "\"alterId\":1")
                    val result = PayloadDecoder.decode(document(obsolete, profile(legacy, "")).toByteArray(), "s", 10)
                    assertEquals(listOf("outbounds[1]"), result.valueOrNull()!!.paths)
                }
            }
        }
    }

    @Test
    fun xrayAccountMetadataNeverImportsNonDefaultPolicyOrUnknownOptions() {
        val valid = """{"protocol":"socks","settings":{"address":"192.0.2.13","port":1080,"user":"test-user","pass":"test-password"}}"""
        val invalid = listOf(
            ""","level":1""",
            ""","level":"0"""",
            ""","level":null""",
            ""","email":42""",
            ""","email":"private\u0000label"""",
            ""","headers":{"X-Test":"private-value"}""",
            ""","version":"4a"""",
        ).map { extra -> valid.dropLast(2) + extra + "}}" }
        val result = PayloadDecoder.decode(document(*(invalid + valid).toTypedArray()).toByteArray(), "s", 20)
        assertEquals(listOf("outbounds[${invalid.size}]"), result.valueOrNull()!!.paths)
        assertEquals(invalid.size, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
        assertFalse(result.diagnostics.toString().contains("private-value"))
        assertFalse(result.diagnostics.toString().contains("private"))
    }

    @Test
    fun classicShadowsocksFromBothJsonDialectsAndClash() {
        val xray = """{"protocol":"shadowsocks","settings":{"address":"192.0.2.13","port":8388,"method":"aes-256-gcm","password":"test-password:with-colon"}}"""
        val sing = """{"type":"shadowsocks","server":"192.0.2.13","server_port":8388,"method":"aes-256-gcm","password":"test-password:with-colon"}"""
        val clash = """
            {"proxies":[{"type":"ss","name":"Classic","server":"192.0.2.13","port":8388,"cipher":"aes-256-gcm",
            "password":"test-password:with-colon","udp":true}]}
        """.trimIndent()
        for (text in listOf(document(xray), document(sing), clash)) {
            val decoded = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()!!
            val profile = decoded.profiles.single()
            val protocol = assertIs<ProtocolSpec.Shadowsocks>(profile.protocol)
            assertEquals(ShadowsocksMethod.AES_256_GCM, protocol.method)
            assertTrue(ConfigValidator.validateProfile(profile, "p").none { it.isError })
        }
    }

    @Test
    fun rejectsUnsupportedSettingsAndKeepsOriginalEntryIndexes() {
        val invalid = listOf(
            vless.replace("\"enabled\":true", "\"enabled\":true,\"insecure\":true"),
            vless.replace("\"tag\":\"One\"", "\"detour\":\"private-value\""),
            trojan.replace("\"security\":\"tls\"", "\"security\":\"reality\""),
            ss.replace("2022-blake3-aes-128-gcm", "aes-128-cfb"),
            vless.replace("192.0.2.10", "192.0.2.10#injected"),
            """{"type":"selector","outbounds":["One"]}""",
        )
        val result = PayloadDecoder.decode(document(*(invalid + vless).toTypedArray()).toByteArray(), "s", 10)
        assertEquals(listOf("outbounds[6]"), result.valueOrNull()!!.paths)
        assertEquals(6, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
        assertFalse("private-value" in result.diagnostics.joinToString())
    }

    @Test
    fun preservesStableIdentityAndNeverAppliesExternalRouting() {
        val text = document(vless, vless.replace("One", "Renamed"))
        val result = PayloadDecoder.decode(text.replace("{\"outbounds\"", "{\"route\":{},\"outbounds\"").toByteArray(), "s", 10)
        val decoded = result.valueOrNull()!!
        assertEquals(decoded.profiles[0].id, decoded.profiles[1].id)
        assertEquals(null, decoded.providerRouting)
        assertTrue(result.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
    }

    @Test
    fun enforcesEntryLimitsAndRejectsMalformedJson() {
        val limited = PayloadDecoder.decode(document(vless, trojan).toByteArray(), "s", 1)
        assertEquals(1, limited.valueOrNull()!!.profiles.size)
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
        val duplicate = """{"outbounds":[],"outbounds":[]}"""
        assertFalse(PayloadDecoder.decode(duplicate.toByteArray(), "s", 10).isSuccess)
        assertFalse(PayloadDecoder.decode("""{"outbounds":{}}""".toByteArray(), "s", 10).isSuccess)
    }

    private val realityKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    private val xrayReality = """
        {"protocol":"vless","tag":"Vision","settings":{"vnext":[{"address":"192.0.2.20","port":443,
        "users":[{"id":"00000000-0000-4000-8000-000000000011","encryption":"none","flow":"xtls-rprx-vision"}]}]},
        "streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"example.com","password":"$realityKey",
        "shortId":"01234567","fingerprint":"chrome"}}}
    """.trimIndent()
    private val singReality = """
        {"type":"vless","server":"192.0.2.20","server_port":443,"uuid":"00000000-0000-4000-8000-000000000011","flow":"xtls-rprx-vision",
        "tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,
        "public_key":"$realityKey","short_id":"01234567"}}}
    """.trimIndent()

    @Test
    fun realityVisionInBothDialects() {
        val profiles = PayloadDecoder.decode(document(xrayReality, singReality).toByteArray(), "s", 10).valueOrNull()!!.profiles
        assertEquals(2, profiles.size)
        for (profile in profiles) {
            assertEquals(VlessFlow.VISION, assertIs<ProtocolSpec.Vless>(profile.protocol).flow)
            assertEquals(realityKey, assertIs<SecuritySpec.Reality>(profile.security).publicKey)
            assertEquals(TransportSpec.Tcp, profile.transport)
            assertTrue(ConfigValidator.validateProfile(profile, "p").none { it.isError })
        }
        assertEquals(profiles[0].id, profiles[1].id)
    }

    @Test
    fun preservesXrayVisionUdp443AndRejectsItInOtherDialect() {
        val xray = xrayReality.replace("xtls-rprx-vision", "xtls-rprx-vision-udp443")
        val sing = singReality.replace("xtls-rprx-vision", "xtls-rprx-vision-udp443")
        val result = PayloadDecoder.decode(document(xray, sing).toByteArray(), "s", 10)
        val decoded = result.valueOrNull()!!
        assertEquals(listOf("outbounds[0]"), decoded.paths)
        val protocol = assertIs<ProtocolSpec.Vless>(decoded.profiles.single().protocol)
        assertEquals(VlessFlow.VISION_UDP443, protocol.flow)
        assertTrue(result.diagnostics.any { it.path == "outbounds[1]" && it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
    }

    @Test
    fun xhttpAndHttpUpgradeKeepTransportSettings() {
        val xhttp = """
            {"protocol":"vless","settings":{"address":"192.0.2.20","port":443,"id":"00000000-0000-4000-8000-000000000011","encryption":"none"},
            "streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com"},"xhttpSettings":{"path":"/x",
            "host":"example.com","mode":"stream-one","xPaddingBytes":"100-200"}}}
        """.trimIndent()
        val upgrade = """
            {"type":"trojan","server":"192.0.2.20","server_port":443,"password":"test-password-2","tls":{"enabled":true,
            "server_name":"example.com"},"transport":{"type":"httpupgrade","path":"/u","host":"example.com"}}
        """.trimIndent()
        val decoded = PayloadDecoder.decode(document(xhttp, upgrade).toByteArray(), "s", 10).valueOrNull()!!
        assertEquals(2, decoded.profiles.size)
        val x = assertIs<TransportSpec.XHttp>(decoded.profiles[0].transport)
        assertEquals(XHttpMode.STREAM_ONE, x.mode)
        assertEquals("/x", x.path)
        assertEquals("100-200", x.extra.xPaddingBytes.toString())
        assertEquals(TransportSpec.HttpUpgrade("/u", "example.com"), decoded.profiles[1].transport)
    }

    @Test
    fun arraysKeepNestedPathsAndOneGlobalBudget() {
        val array = """[${document(xrayReality, trojan)},$singReality,${document(hy2)}]"""
        val result = PayloadDecoder.decode(array.toByteArray(), "s", 3)
        val decoded = result.valueOrNull()!!
        assertEquals(listOf("documents[0].outbounds[0]", "documents[0].outbounds[1]", "outbounds[1]"), decoded.paths)
        assertTrue(result.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
        val encoded = Base64.getEncoder().encode(array.toByteArray())
        assertEquals(decoded, PayloadDecoder.decode(encoded, "s", 3).valueOrNull())
    }

    @Test
    fun rejectsConflictingRealityAndTransportOptions() {
        val bothKeys = xrayReality.replace("\"password\":", "\"publicKey\":\"$realityKey\",\"password\":")
        val missingFingerprint = singReality.replace("\"fingerprint\":\"chrome\"", "\"fingerprint\":\"unknown\"")
        val conflicting = trojan.replace("\"grpcSettings\":", "\"xhttpSettings\":{},\"grpcSettings\":")
        val result = PayloadDecoder.decode(document(bothKeys, missingFingerprint, conflicting, singReality).toByteArray(), "s", 10)
        assertEquals(listOf("outbounds[3]"), result.valueOrNull()!!.paths)
        assertEquals(3, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
    }

    @Test
    fun standaloneJsonProfilesAndKnownUnsupportedFiles() {
        assertEquals(1, PayloadDecoder.decode(vless.toByteArray(), "s", 10).valueOrNull()!!.profiles.size)
        val clash = """{"type":"trojan","name":"One","server":"example.com","port":443,"password":"synthetic-password"}"""
        assertEquals(1, PayloadDecoder.decode(clash.toByteArray(), "s", 10).valueOrNull()!!.profiles.size)
        val wg = "[Interface]\nPrivateKey = synthetic"
        val encoded = Base64.getEncoder().encode(wg.toByteArray())
        val result = PayloadDecoder.decode(encoded, "s", 10)
        assertFalse(result.isSuccess)
        assertTrue(result.diagnostics.any { "WireGuard" in it.message && "synthetic" !in it.message })
    }
}
