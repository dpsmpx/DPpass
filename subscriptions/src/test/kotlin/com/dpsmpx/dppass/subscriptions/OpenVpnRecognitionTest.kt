package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class OpenVpnRecognitionTest {
    private fun encodings(text: String) = listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))

    @Test
    fun recognizesCommonDirectiveOrdersWithoutClaimingBackendSupport() {
        for (text in listOf(
            "client\nremote vpn.example.test 1194",
            "# fixture\r\ndev tun\r\nproto udp\r\nremote\tvpn.example.test 1194\r\nclient",
            "; fixture\nproto tcp-client\ndev-type tun\nremote vpn.example.test 443",
            "remote vpn.example.test 443\ntls-client",
            "<ca>\nSYNTHETIC-CERTIFICATE\n</ca>\nclient\nremote vpn.example.test 1194",
        )) {
            for (bytes in encodings(text)) {
                val failure = assertIs<Outcome.Failure>(PayloadDecoder.decode(bytes, "s", 10))
                assertEquals(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, failure.errors.single().code)
                assertTrue("OpenVPN OVPN" in failure.errors.single().message)
                assertFalse("vpn.example.test" in failure.errors.single().message)
                assertFalse("SYNTHETIC-CERTIFICATE" in failure.errors.single().message)
            }
        }
    }

    @Test
    fun ignoresCommentsAndInlineBlockContentsAsFormatEvidence() {
        for (text in listOf(
            "# client\nremote vpn.example.test 1194",
            "client\n# remote vpn.example.test 1194",
            "client\n<ca>\nremote vpn.example.test 1194\n</ca>",
            "<ca>\nclient\nremote vpn.example.test 1194\n</ca>",
            "client\nremote vpn.example.test 1194\n<ca>\nfixture",
            "arbitrary text\nclient\nremote vpn.example.test 1194",
            "remote vpn.example.test 1194",
        )) {
            assertFalse(OpenVpnRecognition.looksLike(text))
            for (bytes in encodings(text)) {
                val failure = assertIs<Outcome.Failure>(PayloadDecoder.decode(bytes, "s", 10))
                assertFalse(failure.diagnostics.any { "OpenVPN OVPN" in it.message })
            }
        }
    }

    @Test
    fun ordinaryJsonAndUriListsRetainTheirFormat() {
        val json = """{"version":1,"servers":[]}"""
        val link = "trojan://synthetic-password@example.test:443#Fixture"
        for (text in listOf(json, link)) {
            assertFalse(OpenVpnRecognition.looksLike(text))
            val plain = PayloadDecoder.decode(text.toByteArray(), "s", 10)
            val wrapped = PayloadDecoder.decode(Base64.getEncoder().encode(text.toByteArray()), "s", 10)
            assertTrue(plain.isSuccess)
            assertEquals(plain.valueOrNull(), wrapped.valueOrNull())
        }
    }
}
