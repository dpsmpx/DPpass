package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsInterruption
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleProbe
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DptsLocalSuiteTest {
    private fun row(case: DptsLocalCase) = Zapret2GoogleProbe(case.outcome, 0, 0, 10, if (case.method == "plain") 0 else 1, 0)

    @Test fun offlineAdmissionOnlyForFixedLocalOperations() {
        assertEquals(
            DptsLocalSuite.HTTP_COMBINED,
            DptsLocalSuite.fromScript("dpts 1\nhost example.com\nsuite local_http_combined"),
        )
        assertEquals(
            DptsLocalSuite.TLS,
            DptsLocalSuite.fromScript("dpts 1\nhost example.com\nsuite local_tls"),
        )
        assertEquals(null, DptsLocalSuite.fromScript("dpts 1\nhost example.org\nhttps"))
        assertEquals(null, DptsLocalSuite.fromScript("dpts 1\nhost example.com\nlearn observe\nsuite local_tls"))
        assertEquals(null, DptsLocalSuite.fromScript("dpts 1\nhost example.org\nsuite site_https"))
        assertEquals(null, DptsLocalSuite.fromScript("broken"))
        assertFalse(DptsLocalSuite.allowsOfflineProbe("plain", "google_final"))
        assertFalse(DptsLocalSuite.allowsOfflineProbe("fake-5", "local_tls13"))
        assertTrue(DptsLocalSuite.allowsOfflineProbe("http-host-combined", "local_http_hostcase"))
    }

    @Test fun fixedCasesKeepOrderAndEndpoints() {
        assertEquals(listOf("plain", "http-hostcase", "http-hostows"), DptsLocalSuite.HTTP.cases.map { it.method })
        assertEquals(
            listOf("local_tls12", "local_tls12", "local_tls12", "local_tls13", "local_tls13", "local_tls13"),
            DptsLocalSuite.TLS.cases.map { it.target },
        )
    }

    @Test fun completeAndInterruptedReportsAreNeverTrainable() {
        for (suite in DptsLocalSuite.entries) {
            val rows = suite.cases.map(::row)
            val full = suite.report(rows)
            assertTrue(full.contains("RUN: completed; training_eligible=false"))
            assertTrue(full.contains("Verified: ${rows.size}/${rows.size}"))
            assertTrue(full.contains("ACCEPTANCE: PASS"))
            for (reason in DptsInterruption.entries) {
                val partial = suite.report(rows.take(1), reason)
                assertTrue(partial.contains("reason=${reason.wire}; training_eligible=false"))
                assertTrue(partial.contains("Verified: 1/${rows.size}"))
                assertTrue(partial.contains("missing=${rows.size - 1}"))
                assertFalse(suite.report(rows, reason).contains("RUN: completed"))
                assertTrue(suite.report(rows, reason).contains("ACCEPTANCE: NOT_VERIFIED"))
            }
            assertTrue(suite.report(emptyList()).contains("Verified: 0/${rows.size}"))
            assertTrue(suite.report(rows + rows.first()).contains("extra=1"))
        }
    }

    @Test fun unexpectedWireMetadataOrCountersNeverVerify() {
        for (suite in DptsLocalSuite.entries) {
            for (case in suite.cases) {
                val good = row(case)
                assertTrue(case.verified(good))
                for (bad in listOf(
                    good.copy(outcome = "ok"), good.copy(httpStatus = 200),
                    good.copy(bodyBytes = 1), good.copy(appliedDelta = good.appliedDelta + 1),
                    good.copy(skippedDelta = 1), good.copy(elapsedMillis = -1),
                    good.copy(dnsFingerprint = "abcdef12"), good.copy(dnsAnswers = 1),
                    good.copy(protocol = "h1"), good.copy(ipIndex = 1),
                    good.copy(tlsStage = "tls_verified"), good.copy(alpn = "h2"),
                )) {
                    assertFalse(case.verified(bad))
                }
            }
        }
    }

    @Test fun combinedPresetHasTwelveCasesAndCompilerBudgetMatches() {
        val suite = DptsLocalSuite.ACCEPTANCE
        assertEquals(
            listOf(
                "HTTP / plain", "HTTP / http-hostcase", "HTTP / http-hostows",
                "HTTP / http-host-combined", "TLS 1.2 / plain", "TLS 1.2 / multisplit",
                "TLS 1.2 / tlsrec-split", "TLS 1.2 / tlsrec-chain", "TLS 1.3 / plain",
                "TLS 1.3 / multisplit", "TLS 1.3 / tlsrec-split", "TLS 1.3 / tlsrec-chain",
            ),
            suite.cases.map { it.label },
        )
        assertEquals(12, suite.cases.size)
        assertEquals(60_000L, suite.budgetMs)
        assertEquals(3, suite.cases.count { it.method == "plain" })
        for ((id, local) in listOf(
            "local_http_hostcase" to DptsLocalSuite.HTTP,
            "local_http_combined" to DptsLocalSuite.HTTP_COMBINED,
            "local_tls_chain" to DptsLocalSuite.TLS_CHAIN,
            "local_tls" to DptsLocalSuite.TLS, "local_acceptance" to suite,
        )) {
            val plan = DptsScript.compile("dpts 1\nhost example.com\nlearn off\nsuite $id")
            assertEquals(local.budgetMs, plan.budgetMs)
            assertFalse(plan.observeLearning)
        }
        val rows = suite.cases.map(::row)
        val report = suite.report(rows)
        for (part in listOf("HTTP: 4/4", "TLS 1.2: 4/4", "TLS 1.3: 4/4", "ACCEPTANCE: PASS")) {
            assertTrue(report.contains(part))
        }
        val legacy = suite.cases.filterNot { it.method in setOf("http-host-combined", "tlsrec-chain") }.map(::row)
        assertTrue(suite.report(legacy).contains("ACCEPTANCE: NOT_VERIFIED"))
        for (invalid in listOf(
            rows.dropLast(1), rows + rows.first(),
            listOf(rows.first().copy(skippedDelta = 1)) + rows.drop(1),
        )) {
            assertTrue(suite.report(invalid).contains("ACCEPTANCE: NOT_VERIFIED"))
        }
    }

    private fun csvRows(csv: String): List<Map<String, String>> {
        assertTrue(csv.endsWith("\r\n"))
        val lines = csv.removeSuffix("\r\n").split("\r\n")
        val header = lines.first().split(",")
        assertEquals(header.size, header.distinct().size)
        return lines.drop(1).map {
            val fields = it.split(",")
            assertEquals(header.size, fields.size)
            header.zip(fields).toMap()
        }
    }

    @Test fun localCsvExportsAllFixedCasesInOrderWithNoTraining() {
        for (suite in DptsLocalSuite.entries) {
            val rows = csvRows(suite.csv(suite.cases.map(::row)))
            assertEquals(suite.cases.map { it.label }, rows.map { it["label"] })
            assertEquals(suite.cases.indices.map { (it + 1).toString() }, rows.map { it["case_index"] })
            assertTrue(
                rows.all {
                    it["format"] == "dpts_local1" && it["suite"] == suite.name &&
                        it["run_state"] == "completed" && it["verified"] == "true" &&
                        it["acceptance"] == "PASS" && it["training_eligible"] == "false" &&
                        it["physical_network_acceptance"] == "not_measured" &&
                        it["observation"] == "observed" && it["version"] == ""
                },
            )
        }
    }

    @Test fun localCsvDistinguishesMissingFromUnverifiedAndRetainsStopReason() {
        val suite = DptsLocalSuite.ACCEPTANCE
        val good = row(suite.cases.first())
        val rows = csvRows(
            suite.csv(
                listOf(good, row(suite.cases[1]).copy(skippedDelta = 1)),
                DptsInterruption.USER_STOP,
            ),
        )
        assertEquals(12, rows.size)
        assertEquals("true", rows[0]["verified"])
        assertEquals("false", rows[1]["verified"])
        assertEquals("1", rows[1]["skipped_delta"])
        assertTrue(
            rows.drop(2).all {
                it["observation"] == "missing" && it["verified"] == "" &&
                    it["elapsed_ms"] == "" && it["outcome"] == ""
            },
        )
        assertTrue(
            rows.all {
                it["run_state"] == "interrupted" &&
                    it["interruption"] == DptsInterruption.USER_STOP.wire && it["acceptance"] == "NOT_VERIFIED"
            },
        )
    }

    @Test fun localCsvCannotClaimPassWithExtraRowsOrUntrustedOutcome() {
        val suite = DptsLocalSuite.HTTP
        val good = suite.cases.map(::row)
        val extra = csvRows(suite.csv(good + good.first()))
        assertEquals(3, extra.size)
        assertTrue(extra.all { it["extra_rows"] == "1" && it["acceptance"] == "NOT_VERIFIED" })
        val unsafe = csvRows(suite.csv(listOf(good.first().copy(outcome = "=1,2\r\nother")) + good.drop(1)))
        assertEquals("", unsafe.first()["outcome"])
        assertEquals("false", unsafe.first()["verified"])
        assertTrue(unsafe.all { it["acceptance"] == "NOT_VERIFIED" })
    }

    @Test fun localCsvCarriesAvailableBuildMetadataWithoutClaimingNetworkSuccess() {
        val suite = DptsLocalSuite.HTTP
        val file = java.io.File.createTempFile("dpts-local-csv", ".apk")
        try {
            java.util.zip.ZipOutputStream(file.outputStream()).use { zip ->
                zip.putNextEntry(java.util.zip.ZipEntry("lib/arm64-v8a/libdppassxray.so"))
                zip.write(byteArrayOf(1, 2, 3))
                zip.closeEntry()
            }
            val identity = DptsBuildIdentity.capture(file, 0, "0.8.3-rc.12")
            val result = csvRows(suite.csv(suite.cases.map(::row), buildIdentity = identity))
            assertTrue(
                result.all {
                    it["version"] == identity.version &&
                        it["base_apk_sha256"] == identity.baseDigest &&
                        it["apk_arm64_jni_sha256"] == identity.arm64JniDigest &&
                        it["single_apk_identity"] == "true" && it["physical_network_acceptance"] == "not_measured"
                },
            )
        } finally {
            file.delete()
        }
    }

    @Test
    fun timingEvidenceMustFitTheSameSequentialWindowAsTheRunner() {
        for (suite in DptsLocalSuite.entries) {
            val rows = suite.cases.map { row(it).copy(elapsedMillis = 0) }
            fun timed(first: Long, last: Long) = rows.toMutableList().apply {
                this[0] = first().copy(elapsedMillis = first)
                this[lastIndex] = last().copy(elapsedMillis = last)
            }
            val valid = timed(suite.budgetMs - 1, 5000)
            assertTrue(suite.report(valid).contains("ACCEPTANCE: PASS"))
            assertTrue(csvRows(suite.csv(valid)).all { it["acceptance"] == "PASS" })
            for (bad in listOf(timed(suite.budgetMs, 0), timed(suite.budgetMs - 1, 5001), timed(1, Long.MAX_VALUE))) {
                val text = suite.report(bad)
                assertTrue(text.contains("reason=budget_expired"))
                assertTrue(text.contains("ACCEPTANCE: NOT_VERIFIED"))
                assertTrue(csvRows(suite.csv(bad)).all { it["interruption"] == "budget_expired" && it["acceptance"] == "NOT_VERIFIED" })
                assertTrue(suite.report(bad, DptsInterruption.USER_STOP).contains("reason=user_stop"))
            }
        }
    }
}
