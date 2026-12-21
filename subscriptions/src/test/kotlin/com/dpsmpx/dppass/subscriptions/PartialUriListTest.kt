package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.diagnostics.DiagCode
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PartialUriListTest {
    private val first = "trojan://synthetic-password@example.com:443#First"
    private val second = "trojan://synthetic-password@example.org:443#Second"
    private fun encodings(text: String) = listOf(text.toByteArray(), Base64.getEncoder().encode(text.toByteArray()))

    @Test
    fun malformedAndUnsupportedRecordsKeepIndexesAndIdentity() {
        val raw = "# title: Fixture\n$first\nbroken-record-secret\ntuic://unsupported\n# comment\n$second"
        val canonical = PayloadDecoder.decode("$first\n$second".toByteArray(), "s", 10).valueOrNull()!!
        for (bytes in encodings(raw)) {
            val result = PayloadDecoder.decode(bytes, "s", 10)
            val payload = result.valueOrNull()!!
            assertEquals(canonical.profiles, payload.profiles)
            assertEquals(listOf("entry[0]", "entry[3]"), payload.paths)
            assertEquals("Fixture", payload.directives["title"])
            assertEquals(
                listOf("entry[1]", "entry[2]"),
                result.diagnostics
                    .filter { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }.map { it.path },
            )
            assertFalse("broken-record-secret" in result.diagnostics.toString())
        }
    }

    @Test
    fun malformedRecordsConsumeEntryBudget() {
        for (bytes in encodings("$first\nmalformed\n$second")) {
            val result = PayloadDecoder.decode(bytes, "s", 2)
            assertEquals(listOf("entry[0]"), result.valueOrNull()!!.paths)
            assertEquals(2, result.diagnostics.count { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED })
        }
    }

    @Test
    fun arbitraryPreamblesAndNonProfileUrlsDoNotSelectListDialect() {
        for (text in listOf(
            "arbitrary text\n$first",
            "https://example.com/sub\nnot a URI",
            "tuic://unsupported\nnot a URI",
            List(51) { "tuic://unsupported" }.joinToString("\n") + "\nnot a URI",
        )) {
            for (bytes in encodings(text)) {
                assertFalse(PayloadDecoder.decode(bytes, "s", 100).isSuccess)
            }
        }
        for (bytes in encodings("tuic://unsupported\n$first")) {
            val result = PayloadDecoder.decode(bytes, "s", 10)
            assertEquals(listOf("entry[1]"), result.valueOrNull()!!.paths)
            assertTrue(result.diagnostics.any { it.path == "entry[0]" })
        }
    }
}
