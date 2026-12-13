package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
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

    @Test fun syntheticInputsWorkWithoutUserData() = runBlocking {
        assertTrue(DeviceSelfTest.routing())
        assertNotNull(DeviceSelfTest.compiledProbe())
        assertTrue(DeviceSelfTest.wireGuard())
        assertTrue(DeviceSelfTest.archive())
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
