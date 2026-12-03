package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.DptsMatrixComparison.Counts
import com.dpsmpx.dppass.app.DptsMatrixComparison.Group
import com.dpsmpx.dppass.app.DptsMatrixComparison.Limitation
import com.dpsmpx.dppass.engine.xray.DptsInterruption
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleAttempt
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleProbe
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DptsMatrixComparisonTest {
    private val source = DptsMatrixFixture.csv(true, false)
    private val h1 = Group("https", "h1", "plain")
    private val h2 = Group("https", "h2", "plain")

    @Test fun comparesObservedCountsForOrderedPlanFromTheRealExporter() {
        val repeat = DptsMatrixFixture.csv(false, true).replace("\r\n", "\n")
        val review = DptsMatrixComparison.review(source, repeat)
        assertNull(review.limitation)
        val verified = Counts(1, 1, 1, 1, 1, 1)
        val measured = Counts(1, 1, 0, 0, 0, 0)
        assertEquals(mapOf(h1 to verified, h2 to measured), review.reference?.groups)
        assertEquals(mapOf(h1 to measured, h2 to verified), review.repeat?.groups)
    }

    @Test fun incompleteAndInterruptedRunsKeepPlannedButUnmeasuredRows() {
        val incomplete = DptsMatrixFixture.csv(true)
        val interrupted = DptsMatrixFixture.csv(true, interruption = DptsInterruption.USER_STOP)
        for (repeat in listOf(incomplete, interrupted)) {
            val review = DptsMatrixComparison.review(source, repeat)
            assertEquals(Limitation.UNFINISHED, review.limitation)
            assertEquals(Counts(1, 0, 0, 0, 0, 0), review.repeat?.groups?.get(h2))
        }
    }

    @Test fun onlyMatchingOrderedPlansWithKnownEqualContextProduceDeltas() {
        val differentContext = listOf(
            source.replace(",WIFI,", ",MOBILE,"),
            source.replace(",WIFI,", ",,"),
            source.replace(",www.youtube.com,", ",i.ytimg.com,"),
            source.replace(",abcdef12,", ",abcdef13,"),
            source.replace(",abcdef12,1,", ",abcdef12,2,"),
        )
        differentContext.forEach {
            assertEquals(Limitation.CONTEXT, DptsMatrixComparison.review(source, it).limitation)
        }
        val (header, first, second) = source.lines()
        val reordered = listOf(
            header, second.replace(",1,https,", ",0,https,"), first.replace(",0,https,", ",1,https,"),
        ).joinToString("\n")
        listOf(reordered, source.replace(",5000,", ",6000,")).forEach {
            assertEquals(Limitation.PLAN, DptsMatrixComparison.review(source, it).limitation)
        }
    }

    @Test fun rejectsMalformedSchemaDuplicateStepsAndMixedMetadata() {
        val invalid = listOf(
            source.replaceFirst("handshake_verified", "handshake"),
            source.replace(",1,https,h2,", ",0,https,h2,"),
            source.replace(",h2,plain,", ",h1,plain,"),
            source.replaceFirst(",WIFI,", ",MOBILE,"),
            source.replace(",abcdef12,1,", ",,1,"),
            source.replace(",5000,", ",012000,"),
            source.replace(",5000,", ",12001,"),
            source.replace(",256,", ",9223372036854775808,"),
            source + "\r\n",
            "x".repeat(DptsReportArchive.MAX_FIELD_BYTES + 1),
        )
        invalid.forEach {
            assertEquals(Limitation.INVALID_REPEAT, DptsMatrixComparison.review(source, it).limitation)
        }
        assertEquals(Limitation.INVALID_REFERENCE, DptsMatrixComparison.review("", source).limitation)
    }

    @Test fun refusesContradictoryEvidenceAndUnknownCsvFormats() {
        val invalid = listOf(
            source.replaceFirst(",true,true,true,true", ",false,true,true,true"),
            source.replaceFirst(",true,true,true,true", ",true,true,false,true"),
            source.replace(",www.youtube.com,", ",youtubei.googleapis.com,"),
            source.replaceFirst(",matched,", ",missing,"),
            source.replaceFirst(",complete,,", ",interrupted,unknown,"),
        )
        invalid.forEach {
            assertEquals(Limitation.INVALID_REPEAT, DptsMatrixComparison.review(source, it).limitation)
        }
        assertFalse(DptsMatrixComparison.hasHeader("format,suite,run_state\ndpts_local1,local_acceptance,complete"))
        assertFalse(DptsMatrixComparison.hasHeader(null))
        assertTrue(DptsMatrixComparison.hasHeader(source))
    }

    @Test fun boundsProbeCountAndTotalTimeoutBudget() {
        val (header, row) = source.lines()
        fun matrix(count: Int, timeout: Int): String = buildString {
            appendLine(header)
            repeat(count) { index ->
                appendLine(
                    row.replace(",0,https,", ",$index,https,")
                        .replace(",plain,", ",method-$index,")
                        .replace(",5000,", ",$timeout,"),
                )
            }
        }

        assertNull(DptsMatrixComparison.review(matrix(64, 1_000), matrix(64, 1_000)).limitation)
        assertEquals(Limitation.INVALID_REPEAT, DptsMatrixComparison.review(source, matrix(65, 1_000)).limitation)
        assertEquals(Limitation.INVALID_REPEAT, DptsMatrixComparison.review(source, matrix(21, 12_000)).limitation)
    }
}

internal object DptsMatrixFixture {
    private val plan = DptsScript.compile(
        "dpts 1\nname Comparison\nhost www.youtube.com\nhttps protocols=h1,h2 methods=plain ips=1 attempts=1 timeout_ms=5000",
    )
    private val preparation = Zapret2GoogleProbe("dns_ready", 200, 0, 10, 0, 0, "abcdef12", 1)

    fun csv(vararg confirmed: Boolean, interruption: DptsInterruption? = null): String {
        val observations = confirmed.mapIndexed { index, success ->
            val probe = plan.probes[index]
            val alpn = when {
                !success -> ""
                probe.protocol == "h1" -> "http/1.1"
                else -> "h2"
            }
            Zapret2GoogleAttempt(
                probe.method, probe.attempt,
                Zapret2GoogleProbe(
                    if (success) "ok" else "tls_timeout", if (success) 200 else 0, if (success) 256 else 0,
                    30, 0, 0, "abcdef12", 1, probe.ipIndex, probe.wireProtocol,
                    if (success) "tls_verified" else "clienthello_sent",
                    alpn,
                ),
                probe.target,
            )
        }
        return DptsCsv.render(plan, "WIFI", preparation, observations, interruption)
    }
}
