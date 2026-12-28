package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Secret
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ShadowsocksImportTest {
    private val method = "aes-128-gcm"
    private val valid = """{"type":"ss","name":"test","server":"192.0.2.1","port":8388,"cipher":"$method","password":"test:part@+%"}"""

    @Test
    fun methodIsNeverInterpretedAsPartOfThePassword() {
        val bad = "$method:test-marker"
        val xray = """{"protocol":"shadowsocks","settings":{"address":"192.0.2.1","port":8388,"method":"$bad","password":"test"}}"""
        val sing = """{"type":"shadowsocks","server":"192.0.2.1","server_port":8388,"method":"$bad","password":"test"}"""
        val clash = valid.replace(method, bad)
        val json = """[$xray,$sing,$clash,$valid]"""
        val yaml = "proxies:\n  - $clash\n  - $valid"
        val rejected = listOf("outbounds[0]", "outbounds[1]", "proxies[2]")
        checkPartial(json, rejected, "proxies[3]")
        checkPartial(yaml, listOf("proxies[0]"), "proxies[1]")
    }

    @Test
    fun invalidUnicodeAndControlsNeverTurnIntoOtherCredentials() {
        val broken = "test-marker\\uD800"
        val bad = valid.replace("test:part@+%", broken)
        val uri = """"ss://$method:$broken@192.0.2.1:8388""""
        val control = """"ss://$method:test-marker%00@192.0.2.1:8388""""
        val sip = """
            {"version":1,"servers":[{"id":"00000000-0000-4000-8000-000000000001","remarks":"test",
            "server":"192.0.2.1","server_port":8388,"method":"$method","password":"$broken"}]}
        """.trimIndent()
        checkPartial(
            "[$bad,$uri,$control,$sip,$valid]",
            listOf("proxies[0]", "links[1]", "links[2]", "documents[3].servers[0]"),
            "proxies[4]",
        )
    }

    private fun checkPartial(raw: String, skipped: List<String>, accepted: String) {
        for (body in listOf(raw.toByteArray(), Base64.getEncoder().encode(raw.toByteArray()))) {
            val result = PayloadDecoder.decode(body, "s", 10)
            val payload = result.valueOrNull()!!
            assertEquals(listOf(accepted), payload.paths)
            val protocol = assertIs<ProtocolSpec.Shadowsocks>(payload.profiles.single().protocol)
            assertEquals(Secret("test:part@+%"), protocol.password)
            assertEquals(skipped, result.diagnostics.filter { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }.map { it.path })
            assertFalse("test-marker" in result.diagnostics.toString())
            val limited = PayloadDecoder.decode(body, "s", skipped.size)
            assertTrue(limited.valueOrNull()!!.profiles.isEmpty())
            assertEquals(1, limited.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED && it.path == null })
        }
    }
}
