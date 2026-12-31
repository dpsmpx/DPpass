package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class ShareLinkApplicabilityTest {
    private val id = "00000000-0000-4000-8000-000000000011"
    private val publicKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

    private fun unsupportedNames(result: Outcome<*>): String {
        assertIs<Outcome.Failure>(result)
        val error = result.errors.single()
        assertEquals(DiagCode.SHARE_LINK_INVALID, error.code)
        return error.causes.single { it.code == DiagCode.SHARE_LINK_PARAM_UNSUPPORTED }.message
    }

    @Test
    fun rejectsKnownButInapplicableTransportFields() {
        val base = "vless://$id@203.0.113.1:443?security=tls"
        for ((suffix, key) in listOf(
            "&type=tcp&host=unused.example.test" to "host",
            "&type=tcp&path=%2Fignored" to "path",
            "&type=ws&serviceName=ignored" to "serviceName",
            "&type=ws&mode=packet-up" to "mode",
            "&type=grpc&serviceName=test&host=unused.example.test" to "host",
        )) {
            val names = unsupportedNames(ShareLinkParser.parse(base + suffix, "s"))
            assertTrue(key in names)
            assertFalse("unused.example.test" in names)
            assertFalse("ignored" in names)
        }
        assertTrue(ShareLinkParser.parse("$base&type=tcp&host=&path=%2F&mode=auto&serviceName=", "s").isSuccess)
        assertTrue(ShareLinkParser.parse("$base&type=grpc&serviceName=test", "s").isSuccess)
        assertTrue(ShareLinkParser.parse("$base&type=ws&host=cdn.example.test&path=%2Fws", "s").isSuccess)
    }

    @Test
    fun rejectsKnownButInapplicableSecurityFields() {
        val base = "vless://$id@203.0.113.1:443?"
        for ((query, key) in listOf(
            "security=tls&pbk=$publicKey" to "pbk",
            "security=tls&sid=0123" to "sid",
            "security=tls&spx=%2Fignored" to "spx",
            "security=none&sni=unused.example.test" to "sni",
            "security=none&fp=chrome" to "fp",
            "security=none&alpn=h2" to "alpn",
            "security=reality&sni=example.test&pbk=$publicKey&alpn=h2" to "alpn",
        )) {
            val names = unsupportedNames(ShareLinkParser.parse(base + query, "s"))
            assertTrue(key in names)
            assertFalse(publicKey in names)
        }
        assertTrue(ShareLinkParser.parse(base + "security=tls&pbk=&sid=&spx=&alpn=h2", "s").isSuccess)
        assertTrue(ShareLinkParser.parse(base + "security=none&sni=&alpn=", "s").isSuccess)
    }

    @Test
    fun tlsVerificationFlagsRequireExplicitSupportedValues() {
        val base = "trojan://test-password@203.0.113.1:443?security=tls"
        for (key in listOf("insecure", "allowInsecure")) {
            for (value in listOf("yes", "TRUE", "2", "")) {
                assertIs<Outcome.Failure>(ShareLinkParser.parse("$base&$key=$value", "s"))
            }
            for (value in listOf("1", "true")) {
                assertEquals(DiagCode.INSECURE_TLS_REJECTED, ShareLinkParser.parse("$base&$key=$value", "s").errors.single().code)
            }
            for (value in listOf("0", "false")) {
                assertTrue(ShareLinkParser.parse("$base&$key=$value", "s").isSuccess)
            }
        }
    }
}
