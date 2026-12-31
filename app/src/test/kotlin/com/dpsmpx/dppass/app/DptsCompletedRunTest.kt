package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsPlan
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleAttempt
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleProbe
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DptsCompletedRunTest {
    private var now = 100L
    private fun capture(
        source: String, plan: DptsPlan, prepared: Zapret2GoogleProbe,
        rows: List<Zapret2GoogleAttempt>, session: DptsSession?,
    ) = DptsCompletedRun.capture(source, plan, prepared, rows, session, 100L) { now }

    @Test fun evidenceIsBoundToSourceSessionAndCompleteRows() {
        val source = "dpts 1\nhost www.youtube.com\nhttps ips=1 attempts=1"
        val plan = DptsScript.compile(source)
        val prepared = Zapret2GoogleProbe("dns_ready", 200, 0, 10, 0, 0, "abcdef12", 1)
        val spec = plan.probes.single()
        val row = Zapret2GoogleAttempt(
            spec.method, spec.attempt,
            Zapret2GoogleProbe(
                "ok", 200, 256, 10, 0, 0, "abcdef12", 1,
                spec.ipIndex, spec.wireProtocol, "tls_verified", "http/1.1",
            ),
            spec.target,
        )
        val rows = mutableListOf(row)
        val run = capture(source, plan, prepared, rows, DptsSession.capture("MOBILE", 10L, 20L, 1L))
        assertNotNull(run)
        val captured = requireNotNull(run)
        assertTrue(captured.matches(source, DptsSession.capture("MOBILE", 10L, 20L, 1L)))
        assertTrue(captured.trainingNetworkSupported)
        for (network in listOf("WIFI", "OTHER", "UNKNOWN")) {
            val other = requireNotNull(
                capture(
                    source, plan, prepared,
                    rows, DptsSession.capture(network, 10L, 20L, 1L),
                ),
            )
            assertTrue(other.matches(source, DptsSession.capture(network, 10L, 20L, 1L)))
            assertTrue(other.trainingNetworkSupported == (network == "WIFI"))
        }
        val session = DptsSession.capture("MOBILE", 10L, 20L, 1L)
        assertFalse(captured.matches(source + "\n# edit", session))
        assertFalse(captured.matches(source, session))
        for (replacement in listOf(
            DptsSession.capture("WIFI", 10L, 20L, 1L),
            DptsSession.capture("MOBILE", 11L, 20L, 1L),
            DptsSession.capture("MOBILE", 10L, 21L, 1L),
            DptsSession.capture("MOBILE", 10L, 20L, 2L),
            DptsSession.capture("MOBILE", null, 20L, 1L),
            DptsSession.capture("MOBILE", 10L, null, 1L),
        )) {
            val check = requireNotNull(capture(source, plan, prepared, rows, session))
            assertFalse(check.matches(source, replacement))
            assertFalse(check.matches(source, session))
        }
        val offline = DptsSession.offline(TunnelState.StatusSnapshot(TunnelStatus.Idle, 1L), 20L)
        assertNull(capture(source, plan, prepared, rows, offline))
        assertNull(capture("invalid", plan, prepared, rows, session))
        assertNull(capture(source, plan.copy(observeLearning = !plan.observeLearning), prepared, rows, session))
        val expiring = requireNotNull(capture(source, plan, prepared, rows, session))
        now = 300099L
        assertTrue(expiring.matches(source, session))
        now++
        assertFalse(expiring.matches(source, session))
        assertNull(capture(source, plan, prepared, rows, session))
        now = 110L
        assertFalse(expiring.matches(source, session))
        val rollback = requireNotNull(capture(source, plan, prepared, rows, session))
        now--
        assertFalse(rollback.matches(source, session))
        now++
        assertFalse(rollback.matches(source, session))
        rows.clear()
        assertTrue(captured.rows.size == 1)
        assertNull(capture(source, plan, prepared, rows, DptsSession.capture("MOBILE", 10L, 20L, 1L)))
        assertNull(capture(source, plan, prepared, listOf(row), DptsSession.capture("MOBILE", 10L, -1L, 1L)))
    }
}
