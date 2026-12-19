package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.VmessCipher
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class VmessImportTest {
    private val id = "00000000-0000-4000-8000-000000000011"

    @Test
    fun modernUriAndBase64Json() {
        val uri = "vmess://$id@example.com:443?security=tls&encryption=aes-128-gcm"
        val parsed = ShareLinkParser.parse(uri, "s").valueOrNull()!!
        assertEquals(VmessCipher.AES_128_GCM, assertIs<ProtocolSpec.Vmess>(parsed.protocol).cipher)
        assertTrue(ConfigValidator.validateProfile(parsed, "p").none { it.isError })
        val json = """{"v":"2","add":"example.com","port":"443","id":"$id","aid":"0","scy":"auto","net":"ws","type":"none","tls":"tls","path":"/ws"}"""
        val link = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray())
        assertIs<ProtocolSpec.Vmess>(ShareLinkParser.parse(link, "s").valueOrNull()!!.protocol)
        assertFalse(ShareLinkParser.parse(uri.replace("tls", "none"), "s").isSuccess)
        assertFalse(ShareLinkParser.parse("$uri&alterId=1", "s").isSuccess)
        assertFalse(ShareLinkParser.parse(uri.replace("aes-128-gcm", "none"), "s").isSuccess)
    }

    @Test
    fun externalDialects() {
        val xray = """
            {"outbounds":[{"protocol":"vmess","settings":{"address":"example.com","port":443,"id":"$id","security":"auto"},
            "streamSettings":{"security":"tls"}}]}
        """.trimIndent()
        val sing = """{"outbounds":[{"type":"vmess","server":"example.com","server_port":443,"uuid":"$id","security":"auto","tls":{"enabled":true}}]}"""
        val clash = """{"proxies":[{"type":"vmess","name":"Test","server":"example.com","port":443,"uuid":"$id","cipher":"auto","alterId":0,"tls":true}]}"""
        for (text in listOf(xray, sing, clash)) {
            val p = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
            assertIs<ProtocolSpec.Vmess>(p.protocol)
            assertTrue(ConfigValidator.validateProfile(p, "p").none { it.isError })
        }
    }
}
