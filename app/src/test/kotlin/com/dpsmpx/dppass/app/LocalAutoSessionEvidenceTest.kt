package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.ui.LocalAutoPresentation
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
    fun invalidCatalogueIsNotExportedAsEvidence() {
        val sample = vpn(1, 7)
        val invalid = listOf(
            sample.copy(rows = sample.rows.reversed()),
            sample.copy(rows = sample.rows.dropLast(1)),
            sample.copy(generation = 0),
            vpn(1, -1),
        )
        for (snapshot in invalid) {
            assertFalse(snapshot.validFor(LocalAutoExecutor.VPN))
            assertEquals(
                LocalAutoPresentation.csv(LocalAutoExecutor.VPN, null),
                LocalAutoPresentation.csv(LocalAutoExecutor.VPN, snapshot),
            )
        }
    }

    @Test
    fun rootCountsCannotBeMergedIntoVpnCatalogue() {
        assertFailsWith<IllegalArgumentException> {
            vpn(1, 0).withRootObservations(emptyMap())
        }
    }

    @Test
    fun rootCountsRejectInvalidFamilyTransportMethodAndNegativeValues() {
        val root = LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, 1)
        val valid = RootSocketObservationKey(4, "HTTP", "pass")
        val invalid = listOf(
            valid.copy(family = 5) to RootSocketObservationCounts(1, 0),
            valid.copy(transport = "QUIC") to RootSocketObservationCounts(1, 0),
            valid.copy(method = "unknown") to RootSocketObservationCounts(1, 0),
            valid to RootSocketObservationCounts(-1, 0),
            valid to RootSocketObservationCounts(0, -1),
        )
        for ((key, counts) in invalid) {
            assertFailsWith<IllegalArgumentException> { root.withRootObservations(mapOf(key to counts)) }
        }
    }

    @Test
    fun rootCountersSaturateInsteadOfOverflowing() {
        val root = LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, 1)
        val key = RootSocketObservationKey(4, "HTTP", "pass")
        val almostFull = root.copy(
            rows = root.rows.map { row ->
                if (row.transport == LocalAutoTransport.HTTP && row.method == "pass") {
                    row.copy(delivered = Long.MAX_VALUE - 1, timedOut = Long.MAX_VALUE - 1)
                } else {
                    row
                }
            },
        )
        val snapshot = almostFull.withRootObservations(mapOf(key to RootSocketObservationCounts(2, 2)))
        val row = snapshot.rows.single { it.transport == LocalAutoTransport.HTTP && it.method == "pass" }
        assertEquals(Long.MAX_VALUE, row.delivered)
        assertEquals(Long.MAX_VALUE, row.timedOut)
        assertTrue(snapshot.validFor(LocalAutoExecutor.ROOT_SOCKET))
    }

    private fun wire(snapshot: LocalAutoSnapshot): String = buildString {
        appendLine("1\t${snapshot.generation}")
        for (row in snapshot.rows) {
            appendLine("${row.transport.wire}\t${row.method}\t${row.delivered}\t${row.timedOut}")
        }
    }

    @Test
    fun canonicalWireRoundTripsMaximumCounters() {
        val snapshot = vpn(7, Long.MAX_VALUE, Long.MAX_VALUE)
        assertEquals(snapshot, LocalAutoSnapshot.decodeVpn(wire(snapshot).encodeToByteArray()))
    }

    @Test
    fun decoderRejectsMalformedByteAndOversizedSnapshot() {
        val raw = wire(vpn(7, 1)).encodeToByteArray()
        val invalid = raw.copyOf().also { it[0] = 0xff.toByte() }
        assertNull(LocalAutoSnapshot.decodeVpn(invalid))
        assertNull(LocalAutoSnapshot.decodeVpn(ByteArray(4097) { 10 }))
        assertNull(LocalAutoSnapshot.decodeVpn(raw.copyOf(raw.size - 1)))
    }

    @Test
    fun decoderRejectsNoncanonicalIntegersAndMissingRows() {
        val text = wire(vpn(7, 1))
        assertNull(LocalAutoSnapshot.decodeVpn(text.replaceFirst("1\t7", "1\t07").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(text.replaceFirst("1\t7", "1\t0").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(text.replaceFirst("1\t7", "1\t9223372036854775808").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(text.substringBeforeLast('\n').substringBeforeLast('\n').plus("\n").encodeToByteArray()))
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
