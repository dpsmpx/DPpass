package com.dpsmpx.dppass.subscriptions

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

class ExternalOutboundsTest {
    private val vless = """{"type":"vless","tag":"One","server":"192.0.2.10","server_port":443,"uuid":"00000000-0000-4000-8000-000000000011","tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"example.com"}}}"""
    private val trojan = """{"protocol":"trojan","tag":"Two","settings":{"servers":[{"address":"192.0.2.11","port":443,"password":"test-password-1"}]},"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"example.com"},"grpcSettings":{"serviceName":"svc"}}}"""
    private val hy2 = """{"type":"hysteria2","server":"192.0.2.12","server_port":443,"password":"test-password-2","tls":{"enabled":true,"server_name":"example.com"},"obfs":{"type":"salamander","password":"test-obfs-1"}}"""
    private val ss = """{"protocol":"shadowsocks","settings":{"address":"192.0.2.13","port":8388,"method":"2022-blake3-aes-128-gcm","password":"AAECAwQFBgcICQoLDA0ODw=="}}"""

    private fun document(vararg entries: String) = """{"outbounds":[${entries.joinToString(",")}]}"""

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
    fun rejectsUnsupportedSettingsAndKeepsOriginalEntryIndexes() {
        val invalid = listOf(
            vless.replace("\"enabled\":true", "\"enabled\":true,\"insecure\":true"),
            vless.replace("\"tag\":\"One\"", "\"detour\":\"private-value\""),
            trojan.replace("\"security\":\"tls\"", "\"security\":\"reality\""),
            ss.replace("2022-blake3-aes-128-gcm", "aes-128-gcm"),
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
}
