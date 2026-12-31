package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
import com.dpsmpx.dppass.config.Hysteria2Backend
import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.XrayUdpMode
import com.dpsmpx.dppass.engine.xray.XrayBackend
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceSelfTestTest {
    @Test fun networkDoesNotWaitForArchiveButTheReportDoes() = runBlocking {
        val archive = CompletableDeferred<Observation>()
        val local = Observation("archive_roundtrip", Result.PASS, "local")
        val response = Observation("google_search", Result.INCONCLUSIVE, "javascript_required")
        var observed = false
        val rows = DeviceSelfTest.finishChecks(
            archive,
            waiting = {
                assertTrue(observed)
                archive.complete(local)
            },
            stable = { true },
        ) {
            assertFalse(archive.isCompleted)
            observed = true
            listOf(response)
        }
        assertEquals(listOf(local, response), rows)
    }

    @Test fun routeChangeWhileArchiveFinishesInvalidatesNetworkEvidence() = runBlocking {
        val archive = CompletableDeferred<Observation>()
        val local = Observation("archive_roundtrip", Result.PASS, "local")
        var stable = true
        val rows = DeviceSelfTest.finishChecks(
            archive,
            waiting = {
                stable = false
                archive.complete(local)
            },
            stable = { stable },
        ) { listOf(Observation("youtube_thumbnail", Result.PASS, "jpeg_header_verified")) }
        assertEquals(listOf(local, Observation("network", Result.SKIPPED, "route_changed")), rows)
    }

    @Test fun cancellationWhileWaitingForArchiveCannotEmitPartialReport() = runBlocking {
        val archive = CompletableDeferred<Observation>()
        assertFailsWith<CancellationException> {
            DeviceSelfTest.finishChecks(archive, { archive.cancel() }, { true }) { emptyList() }
        }
        Unit
    }

    @Test fun connectedTransferNeverImpliesAppOrPlayerCoverage() {
        val status = TunnelStatus.Connected(ProfileId("test"), "VPN", 1L)
        val transfer = Observation("xray_cloudflare", Result.PASS, "https_65536_bytes", 12)
        val rows = DeviceSelfTest.completeCoverage(status, listOf(transfer), true)
        assertEquals(8, rows.size)
        assertEquals(transfer, rows.single { it.check == "xray_cloudflare" })
        assertTrue(
            rows.filter { it.check != transfer.check }.all {
                it.result == Result.SKIPPED && it.stage == "active_session_outbound_only"
            },
        )
        assertEquals(rows.size, rows.map { it.check }.distinct().size)
    }

    @Test fun disconnectedCoveragePreservesActualFailuresAndOptionalPlayer() {
        val failed = Observation("youtube_feed", Result.FAIL, "tls_timeout", 5000)
        val rows = DeviceSelfTest.completeCoverage(TunnelStatus.Idle, listOf(failed), false)
        assertEquals(failed, rows.single { it.check == failed.check })
        assertEquals("no_active_session", rows.single { it.check == "xray_cloudflare" }.stage)
        assertTrue(
            rows.filter { it.check.startsWith("youtube_web_") }.all {
                it.result == Result.SKIPPED && it.stage == "playback_not_requested"
            },
        )
    }

    @Test fun routeChangeDoesNotInventSuccessfulCoverage() {
        val changed = Observation("network", Result.SKIPPED, "route_changed")
        val rows = DeviceSelfTest.completeCoverage(TunnelStatus.Idle, listOf(changed), true)
        assertEquals(9, rows.size)
        assertTrue(rows.all { it.result == Result.SKIPPED && it.stage == "route_changed" })
    }

    @Test fun incompletePlayerRetainsOriginalResultAndMarksMissingStages() {
        val start = Observation("youtube_web_start", Result.INCONCLUSIVE, "player_start_unconfirmed")
        val rows = DeviceSelfTest.completeCoverage(TunnelStatus.Idle, listOf(start), true)
        assertEquals(start, rows.single { it.check == start.check })
        assertTrue(
            rows.filter { it.check == "youtube_web_30s" || it.check == "youtube_web_seek" }.all {
                it.result == Result.SKIPPED && it.stage == "player_stage_not_observed"
            },
        )
    }

    @Test fun syntheticInputsWorkWithoutUserData() = runBlocking {
        assertTrue(DeviceSelfTest.routing())
        assertNotNull(DeviceSelfTest.compiledProbe())
        assertTrue(DeviceSelfTest.wireGuard())
        assertTrue(SelfTestProfiles.rejectsInsecureTls())
        assertTrue(DeviceSelfTest.archive())
    }

    @Test fun busyEngineDoesNotConfirmFullConfigurationValidation() = runBlocking {
        val row = DeviceSelfTest.validateRow("config_test", DeviceSelfTest::compiledProbe) {
            Outcome.Success(Unit, listOf(Diagnostic.info(DiagCode.BACKEND_VALIDATION_PARTIAL, "private-detail")))
        }
        assertEquals(Result.INCONCLUSIVE, row.result)
        assertEquals("partial", row.stage)
        assertFalse("private-detail" in row.toString())
    }

    @Test fun selfTestDistinguishesOutboundImplementationsAndUdpPolicy() {
        val template = assertNotNull(DeviceSelfTest.profileTemplate())
        val samples = SelfTestProfiles.samples
        assertEquals(17, samples.map { it.check }.distinct().size)
        assertTrue(SelfTestProfiles.comparisonPlan(template))
        fun outbound(name: String): JsonObject {
            val compiled = assertNotNull(SelfTestProfiles.compile(samples.single { it.check == name }, template))
            val root = Json.parse(compiled.payloadForEngine()) as JsonObject
            return (root["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
        }
        assertEquals(JsonString("hysteria"), outbound("hysteria2")["protocol"])
        assertEquals(JsonString("dppass:upstream-hysteria2"), outbound("hysteria2_upstream")["protocol"])
        val method = (outbound("shadowsocks_2022")["settings"] as JsonObject)["method"]
        assertEquals(JsonString("2022-blake3-aes-256-gcm"), method)
        val ordinary = samples.single { it.check == "hysteria2" }
        val wrongBackend = SelfTestProfiles.Sample("wrong", ordinary.kind, ordinary.input, hysteria = Hysteria2Backend.UPSTREAM)
        assertNull(SelfTestProfiles.compile(wrongBackend, template))
        val http = samples.single { it.check == "http_proxy" }
        val wrongUdp = SelfTestProfiles.Sample("wrong", ProtocolKind.HTTP_PROXY, http.input, XrayUdpMode.SOCKS_ASSOCIATE)
        assertNull(SelfTestProfiles.compile(wrongUdp, template))
    }

    @Test fun partialValidationKeepsImportEvidenceWithoutCountingNativeSuccess() = runBlocking {
        val template = assertNotNull(DeviceSelfTest.profileTemplate())
        val rows = DeviceSelfTest.validateProfiles(template) {
            Outcome.Success(Unit, listOf(Diagnostic.info(DiagCode.BACKEND_VALIDATION_PARTIAL, "private")))
        }
        assertEquals(
            "profiles_total=17 imported_compiled=17 native_accepted=0 native_partial=17 native_failed=0",
            DeviceSelfTest.profileSummary(rows),
        )
        val mixed = listOf(
            rows.first(),
            DeviceSelfTest.validateRow("invalid", { null }) { error("unexpected native call") },
            DeviceSelfTest.validateRow("ok", DeviceSelfTest::compiledProbe) { Outcome.Success(Unit) },
            DeviceSelfTest.validateRow("rejected", DeviceSelfTest::compiledProbe) { Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "private") },
        )
        assertEquals(
            "profiles_total=4 imported_compiled=3 native_accepted=1 native_partial=1 native_failed=1",
            DeviceSelfTest.profileSummary(mixed),
        )
    }

    @Test fun invalidSampleSkipsNativeCallAndCancellationStopsTheSequence() = runBlocking {
        var called = false
        val failed = DeviceSelfTest.validateRow("config_test", { null }) {
            called = true
            Outcome.Success(Unit)
        }
        assertFalse(called)
        assertEquals(Result.FAIL, failed.result)
        assertEquals("import_compile", failed.stage)
        assertFailsWith<CancellationException> {
            DeviceSelfTest.validateRow("config_test", DeviceSelfTest::compiledProbe) { throw CancellationException() }
        }
        Unit
    }

    @Test fun neverCopyExceptionsOrProfileNames() = runBlocking {
        val secret = "profile-with-token"
        assertEquals("connecting", DeviceSelfTest.state(TunnelStatus.Connecting(secret)))
        val row = DeviceSelfTest.checkRow("local") { error(secret) }
        assertEquals(NetworkComparison.Result.FAIL, row.result)
        assertFalse(row.toString().contains(secret))
        assertEquals(NetworkComparison.Result.FAIL, DeviceSelfTest.checkRow("jni") { throw UnsatisfiedLinkError(secret) }.result)
        assertEquals(NetworkComparison.Result.PASS, DeviceSelfTest.checkRow("next") { true }.result)
    }

    @Test fun cancellationAndFailureAlwaysReleaseNetworkSlot() = runBlocking {
        assertFailsWith<CancellationException> {
            NetworkCheck.selfTest {
                assertNull(NetworkCheck.selfTest { true })
                DeviceSelfTest.checkRow("cancel") { throw CancellationException() }
            }
        }
        assertFailsWith<IllegalStateException> { NetworkCheck.selfTest { error("failure") } }
        assertEquals(true, NetworkCheck.selfTest { true })
    }
}
