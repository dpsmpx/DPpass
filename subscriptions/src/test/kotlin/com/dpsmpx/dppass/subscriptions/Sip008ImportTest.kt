package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class Sip008ImportTest {
    private fun entry(id: Int, extra: String = "") = """
        {"id":"00000000-0000-4000-8000-00000000000$id","remarks":"Test $id",
        "server":"2001:db8::5","server_port":8388,"method":"aes-128-gcm","password":"test:pass@word%"$extra}
    """.trimIndent()

    private fun document(vararg entries: String) = """{"version":1,"servers":[${entries.joinToString(",")}]}"""

    @Test
    fun jsonAndBase64UseSameProfile() {
        val raw = document(entry(1))
        val a = PayloadDecoder.decode(raw.toByteArray(), "s", 10).valueOrNull()!!
        val b = PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 10).valueOrNull()!!
        assertEquals(a.profiles, b.profiles)
        assertEquals(listOf("servers[0]"), a.paths)
        val protocol = assertIs<ProtocolSpec.Shadowsocks>(a.profiles.single().protocol)
        assertEquals(Secret("test:pass@word%"), protocol.password)
        assertEquals("aes-128-gcm", protocol.method.wire)
        assertEquals("Test 1", a.profiles.single().name)
    }

    @Test
    fun partialImportRejectsPluginsUnknownFieldsAndDuplicateUuid() {
        val raw = document(entry(1), entry(2, ",\"plugin\":\"example-plugin\""), entry(1), entry(3, ",\"mode\":\"tcp_only\""), entry(4))
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        val value = result.valueOrNull()!!
        assertEquals(listOf("servers[0]", "servers[4]"), value.paths)
        assertEquals(listOf("servers[1]", "servers[2]", "servers[3]"), result.diagnostics.mapNotNull { it.path })
        assertFalse(result.diagnostics.toString().contains("test:pass@word"))
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 2)
        assertEquals(1, limited.valueOrNull()!!.profiles.size)
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun rootVersionAndIgnoredFieldsAreExplicit() {
        val raw = document(entry(1))
        assertIs<Outcome.Failure>(PayloadDecoder.decode(raw.replace("\"version\":1", "\"version\":2").toByteArray(), "s", 10))
        val extra = raw.dropLast(1) + ",\"bytes_used\":12}"
        val result = PayloadDecoder.decode(extra.toByteArray(), "s", 10)
        assertEquals(1, result.valueOrNull()!!.profiles.size)
        assertTrue(result.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
    }

    @Test
    fun mixedDocumentsKeepSip008PathsAndShareEntryBudget() {
        val socks = """{"type":"socks","server":"192.0.2.1","server_port":1080,"version":"4a"}"""
        val sip = document(entry(1), entry(1), entry(2))
        val raw = "[$socks,$sip,$socks]"
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        val decoded = result.valueOrNull()!!
        assertEquals(listOf("outbounds[0]", "documents[1].servers[0]", "documents[1].servers[2]", "outbounds[2]"), decoded.paths)
        assertTrue(result.diagnostics.any { it.path == "documents[1].servers[1]" })
        assertFalse(result.diagnostics.toString().contains("test:pass@word"))
        assertEquals(decoded, PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 10).valueOrNull())
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 3)
        assertEquals(listOf("outbounds[0]", "documents[1].servers[0]"), limited.valueOrNull()!!.paths)
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun invalidSip008DocumentsAreSkippedWithoutDialectFallback() {
        val valid = document(entry(1))
        val badVersion = valid.replace("\"version\":1", "\"version\":2")
        val badServers = """{"version":1,"servers":{}}"""
        val empty = document()
        val raw = "[$badVersion,$badServers,$empty,$valid,$valid]"
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        assertEquals(listOf("documents[3].servers[0]", "documents[4].servers[0]"), result.valueOrNull()!!.paths)
        assertEquals(listOf("documents[0]", "documents[1]", "documents[2]"), result.diagnostics.mapNotNull { it.path })
    }

    @Test
    fun mixedDocumentFamiliesCannotSelectAnAlternativeDialect() {
        val sip = document(entry(1))
        val socks = """{"type":"socks","server":"192.0.2.1","server_port":1080,"version":"4a"}"""
        val clash = """{"type":"ss","name":"Example","server":"192.0.2.2","port":8388,"cipher":"aes-128-gcm","password":"test"}"""
        val mixed = listOf(
            sip.dropLast(1) + ""","outbounds":[$socks]}""",
            sip.dropLast(1) + ""","endpoints":[]}""",
            sip.dropLast(1) + ""","proxies":[$clash]}""",
            """{"outbounds":[$socks],"proxies":[$clash]}""",
        )
        for (root in mixed) {
            assertIs<Outcome.Failure>(PayloadDecoder.decode(root.toByteArray(), "s", 10))
            assertIs<Outcome.Failure>(PayloadDecoder.decode(Base64.getEncoder().encode(root.toByteArray()), "s", 10))
        }
        val raw = "[${(mixed + sip + socks).joinToString(",")}]"
        val result = PayloadDecoder.decode(raw.toByteArray(), "s", 10)
        assertEquals(listOf("documents[4].servers[0]", "outbounds[5]"), result.valueOrNull()!!.paths)
        assertEquals((0..3).map { "documents[$it]" }, result.diagnostics.mapNotNull { it.path })
        assertEquals(result.valueOrNull(), PayloadDecoder.decode(Base64.getEncoder().encode(raw.toByteArray()), "s", 10).valueOrNull())
        val limited = PayloadDecoder.decode(raw.toByteArray(), "s", 4)
        assertTrue(limited.valueOrNull()!!.profiles.isEmpty())
        assertTrue(limited.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
    }

    @Test
    fun legacyUriPreservesRawPasswordAndIpv6() {
        val authority = "aes-128-gcm:test:pass@word%@[2001:db8::5]:8388"
        val standard = Base64.getEncoder().encodeToString(authority.toByteArray())
        val url = Base64.getUrlEncoder().withoutPadding().encodeToString(authority.toByteArray())
        for (encoded in listOf(standard, url)) {
            val parsed = ShareLinkParser.parse("ss://$encoded#Legacy%20name", "s").valueOrNull()!!
            assertEquals(Secret("test:pass@word%"), assertIs<ProtocolSpec.Shadowsocks>(parsed.protocol).password)
            assertEquals("Legacy name", parsed.name)
            assertEquals(8388, parsed.endpoint.port)
            assertIs<Outcome.Failure>(ShareLinkParser.parse("ss://$encoded?plugin=test", "s"))
        }
        assertIs<Outcome.Failure>(ShareLinkParser.parse("ss://not-base64", "s"))
    }
}
