package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StrictUtf8ImportTest {
    @Test
    fun malformedSubscriptionBytesAreRejectedBeforeParsing() {
        val malformed = "trojan://test-".toByteArray() + byteArrayOf(0xc3.toByte(), 0x28) +
            "@192.0.2.1:443?sni=example.com".toByteArray()
        for (body in listOf(malformed, Base64.getEncoder().encode(malformed), Base64.getUrlEncoder().encode(malformed))) {
            val result = PayloadDecoder.decode(body, "s", 10)
            assertIs<Outcome.Failure>(result)
            assertEquals(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, result.errors.single().code)
        }
    }

    @Test
    fun malformedPercentEncodedCredentialsAreRejected() {
        for (encoded in listOf("%FF", "%C3%28", "%C0%AF", "%ED%A0%80", "%F0%9F", "%١٢", "%ＦＦ")) {
            assertNull(ShareLinkParser.percentDecode(encoded))
            assertIs<Outcome.Failure>(ShareLinkParser.parse("trojan://test-$encoded@192.0.2.1:443?sni=example.com", "s"))
            assertIs<Outcome.Failure>(ShareLinkParser.parse("trojan://test@192.0.2.1:443?sni=example.com#$encoded", "s"))
        }
    }

    @Test
    fun validUnicodeAndReplacementCharacterRemainValid() {
        val name = "Тест 👩\u200D💻 �"
        assertEquals(name, strictUtf8(name.toByteArray()))
        assertEquals("�", ShareLinkParser.percentDecode("%EF%BF%BD"))
        assertEquals("👩\u200D💻+", ShareLinkParser.percentDecode("%F0%9F%91%A9%E2%80%8D%F0%9F%92%BB+"))
        val raw = "\uFEFFtrojan://test-password@192.0.2.1:443?sni=example.com#Тест".toByteArray()
        assertTrue(PayloadDecoder.decode(raw, "s", 10).isSuccess)
        assertTrue(PayloadDecoder.decode(Base64.getEncoder().encode(raw), "s", 10).isSuccess)
    }
}
