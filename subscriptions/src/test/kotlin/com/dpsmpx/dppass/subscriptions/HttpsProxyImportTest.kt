package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class HttpsProxyImportTest {
    @Test
    fun explicitUriAndExternalFormats() {
        val uri = "https-proxy://synthetic-user:synthetic%3Apass@example.com:443?sni=example.com"
        val xray = """
            {"outbounds":[{"protocol":"http","settings":{"address":"example.com","port":443,"user":"synthetic-user","pass":"synthetic:pass"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}
        """.trimIndent()
        val sing = """
            {"outbounds":[{"type":"http","server":"example.com","server_port":443,"username":"synthetic-user","password":"synthetic:pass",
            "tls":{"enabled":true,"server_name":"example.com"}}]}
        """.trimIndent()
        val clash = """
            {"proxies":[{"type":"http","name":"Test","server":"example.com","port":443,"username":"synthetic-user","password":"synthetic:pass",
            "tls":true,"sni":"example.com"}]}
        """.trimIndent()
        for (text in listOf(uri, xray, sing, clash)) {
            val p = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
            val proxy = assertIs<ProtocolSpec.HttpsProxy>(p.protocol)
            assertEquals("synthetic:pass", proxy.password.reveal())
            assertIs<SecuritySpec.Tls>(p.security)
            assertTrue(ConfigValidator.validateProfile(p, "p").none { it.isError })
        }
        assertFalse(ShareLinkParser.parse("$uri&insecure=1", "s").isSuccess)
        assertFalse(ShareLinkParser.parse("$uri&security=none", "s").isSuccess)
        assertFalse(ShareLinkParser.parse(uri.replace("https-proxy", "socks5"), "s").isSuccess)
    }

    @Test
    fun httpsAlpnPreservesOrderAndRejectsUnsupportedOffers() {
        val uri = "https-proxy://user:pass@192.0.2.10:443?alpn="
        for (value in listOf("h2", "http/1.1", "h2,http/1.1", "http/1.1,h2")) {
            val p = ShareLinkParser.parse(uri + value, "s").valueOrNull()!!
            assertEquals(value.split(','), assertIs<SecuritySpec.Tls>(p.security).alpn)
        }
        for (bad in listOf("", "h3", "h2,", "h2,h2", "h2,http/1.0", "h2&alpn=h2", "h2&allowInsecure=true")) {
            assertFalse(ShareLinkParser.parse(uri + bad, "s").isSuccess)
        }
        val clash = """{"proxies":[{"type":"http","server":"example.com","port":443,"alpn":["h2"]}]}"""
        val sing = """{"outbounds":[{"type":"http","server":"example.com","server_port":443,"tls":{"enabled":false,"alpn":["h2"]}}]}"""
        for (bad in listOf(clash, sing)) {
            assertTrue(PayloadDecoder.decode(bad.toByteArray(), "s", 10).valueOrNull()?.profiles.isNullOrEmpty())
        }
    }
}
