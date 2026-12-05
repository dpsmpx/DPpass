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
}
