package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.ui.LocalAutoPresentation
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LocalAutoSessionEvidenceTest {
    private fun vpn(generation: Long, delivered: Long, timedOut: Long = 0L): LocalAutoSnapshot {
        val empty = LocalAutoSnapshot.empty(LocalAutoExecutor.VPN, generation)
        return empty.copy(
            rows = empty.rows.mapIndexed { i, row ->
                if (i == 0) row.copy(delivered = delivered, timedOut = timedOut) else row
            },
        )
    }

    @Test
    fun firstAvailableSnapshotIsBaselineNotSessionEvidence() {
        val evidence = LocalAutoSessionEvidence(null)
        assertNull(evidence.observe(null))
        assertNull(evidence.observe(vpn(1, 10)))
        assertEquals(vpn(1, 2), evidence.observe(vpn(1, 12)))
    }

    @Test
    fun initialSnapshotIsSubtractedFromSubsequentCounters() {
        val evidence = LocalAutoSessionEvidence(vpn(1, 20, 3))
        assertEquals(vpn(1, 2, 1), evidence.observe(vpn(1, 22, 4)))
        assertEquals(vpn(1, 4, 2), evidence.observe(vpn(1, 24, 5)))
    }

    @Test
    fun counterRegressionAboveInitialBaselineIsNotAccepted() {
        val evidence = LocalAutoSessionEvidence(vpn(1, 10, 1))
        assertEquals(vpn(1, 10, 4), evidence.observe(vpn(1, 20, 5)))
        assertNull(evidence.observe(vpn(1, 19, 5)))
        assertNull(evidence.observe(vpn(1, 20, 4)))
        assertEquals(vpn(1, 11, 5), evidence.observe(vpn(1, 21, 6)))
    }

    @Test
    fun newGenerationReplacesEvidenceAndFencesOldGeneration() {
        val evidence = LocalAutoSessionEvidence(vpn(1, 10))
        assertEquals(vpn(1, 5), evidence.observe(vpn(1, 15)))
        assertEquals(vpn(2, 2), evidence.observe(vpn(2, 2)))
        assertNull(evidence.observe(vpn(1, 100)))
        assertNull(evidence.observe(vpn(2, 1)))
        assertEquals(vpn(2, 3), evidence.observe(vpn(2, 3)))
    }

    @Test
    fun missingSnapshotDoesNotLoseHighWaterMark() {
        val evidence = LocalAutoSessionEvidence(vpn(1, 0))
        assertEquals(vpn(1, 5), evidence.observe(vpn(1, 5)))
        assertNull(evidence.observe(null))
        assertNull(evidence.observe(vpn(1, 4)))
        assertEquals(vpn(1, 6), evidence.observe(vpn(1, 6)))
    }

    @Test
    fun incompatibleCatalogueCannotAdvanceGeneration() {
        val evidence = LocalAutoSessionEvidence(vpn(1, 0))
        val next = vpn(2, 2)
        assertNull(evidence.observe(next.copy(rows = next.rows.reversed())))
        assertNull(evidence.observe(next.copy(rows = next.rows.dropLast(1))))
        assertEquals(vpn(1, 5), evidence.observe(vpn(1, 5)))
        assertEquals(next, evidence.observe(next))
    }

    @Test
    fun negativeCountsAndNonpositiveGenerationsAreRejected() {
        val evidence = LocalAutoSessionEvidence(vpn(0, 1))
        assertNull(evidence.observe(vpn(0, 2)))
        assertNull(evidence.observe(vpn(1, -1)))
        assertNull(evidence.observe(vpn(1, 0, -1)))
        assertNull(evidence.observe(vpn(1, 3)))
        assertEquals(vpn(1, 1), evidence.observe(vpn(1, 4)))
    }

    @Test
    fun rootEvidenceCannotBecomeVpnBaselineOrExport() {
        val root = LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, 1).withRootObservations(
            mapOf(RootSocketObservationKey(4, "HTTP", "pass") to RootSocketObservationCounts(delivered = 7)),
        )
        val evidence = LocalAutoSessionEvidence(root)
        assertNull(evidence.observe(root))
        assertNull(evidence.observe(vpn(1, 3)))
        assertEquals(vpn(1, 1), evidence.observe(vpn(1, 4)))
        val csv = LocalAutoPresentation.csv(LocalAutoExecutor.VPN, root)
        assertFalse("observed,7," in csv)
        assertTrue(csv.contains("unobserved,,,false"))
        assertTrue(csv.contains("TLS,split-1,unobserved"))
    }

    @Test
    fun generationChangeStillRequiresMatchingCatalogueAndValidCounters() {
        val baseline = vpn(1, 20)
        val next = vpn(2, 1)
        assertEquals(next, next.since(baseline))
        assertNull(next.copy(rows = next.rows.reversed()).since(baseline))
        assertNull(vpn(2, -1).since(baseline))
        assertNull(next.since(vpn(1, -1)))
    }
}
