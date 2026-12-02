package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.Quarantine
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ActivationTimingTest {
    @Test fun validBoundsAndOverflow() {
        assertEquals(0L, ActivationTiming.elapsed(-2, -2))
        assertEquals(3_600_000L, ActivationTiming.elapsed(0, 3_600_000))
        assertNull(ActivationTiming.elapsed(3, 2))
        assertNull(ActivationTiming.elapsed(0, 3_600_001))
        assertNull(ActivationTiming.elapsed(Long.MIN_VALUE, Long.MAX_VALUE))
    }

    @Test fun successAndFailureExposeOnlyFixedFields() = runBlocking {
        val clock = ManualClock(0)
        val sink = MemoryLogSink()
        val blobs = InMemoryBlobStore()
        val service = ActivationService(
            MockBackendCompiler(), MockProxyEngine(),
            ActivationStore(blobs, Quarantine(blobs, clock)), clock,
            performanceLog = Logger("core", sink, clock::nowMillis), monotonic = clock,
        )
        val doc = ir("valid-minimal.json")
        assertIs<ActivationResult.Activated>(
            service.activate(
                doc, "private", "private",
                preCheck = PreActivationCheck { _, _ ->
                    clock.advance(123)
                    Outcome.Success(Unit)
                },
            ),
        )
        val first = sink.snapshot().filter { it.event == "activation_timing" }
        assertEquals(
            listOf(
                "WAIT_LOCK", "READ_STATE", "VALIDATION", "CAPABILITY", "COMPILE",
                "BACKEND_VALIDATION", "HEALTH_CHECK", "COMMIT", "TOTAL",
            ),
            first.map { it.fields["phase"] },
        )
        assertEquals("123", first.single { it.fields["phase"] == "HEALTH_CHECK" }.fields["elapsed_ms"])
        assertEquals("ACTIVATED", first.last().fields["outcome"])
        assertEquals("123", first.last().fields["elapsed_ms"])
        val before = service.state.activeConfig
        assertIs<ActivationResult.Rejected>(
            service.activate(
                doc, "private", "private",
                preCheck = PreActivationCheck { _, _ ->
                    clock.advance(7)
                    Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "private")
                },
            ),
        )
        val second = sink.snapshot().filter { it.event == "activation_timing" }.drop(first.size)
        assertEquals("REJECTED", second.last().fields["outcome"])
        assertEquals("7", second.last().fields["elapsed_ms"])
        assertTrue(second.none { it.fields["phase"] == "COMMIT" })
        assertTrue(second.any { it.fields["phase"] == "REJECTION_HISTORY" })
        assertTrue((first + second).all { it.fields.keys == setOf("phase", "elapsed_ms", "outcome") })
        assertEquals(before, service.state.activeConfig)
    }

    @Test fun missingOrStalePhaseDoesNotPretendSuccess() = runBlocking {
        val clock = ManualClock(0)
        val sink = MemoryLogSink()
        val blobs = InMemoryBlobStore()
        val service = ActivationService(
            MockBackendCompiler(), MockProxyEngine(),
            ActivationStore(blobs, Quarantine(blobs, clock)), clock,
            performanceLog = Logger("core", sink, clock::nowMillis), monotonic = clock,
        )
        val expected = service.state
        val doc = ir("valid-minimal.json")
        service.activate(doc, "test", "test")
        val n = sink.snapshot().size
        assertIs<ActivationResult.Rejected>(service.activate(doc, "test", "other", expectedState = expected))
        val events = sink.snapshot().drop(n)
        assertEquals(listOf("WAIT_LOCK", "TOTAL"), events.map { it.fields["phase"] })
        assertEquals("REJECTED", events.last().fields["outcome"])
    }
}
