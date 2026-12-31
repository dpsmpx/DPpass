package com.dpsmpx.dppass.network

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class NetworkProbeEpochTest {
    @Test
    fun resultAdmissionAcrossNetworkChanges() {
        val fixture = File(System.getProperty("dppass.repoRoot"), "tests/data/network/probe-epoch.tsv")
        for (row in fixture.readLines().drop(1)) {
            val (scenario, start, changes, end, expected) = row.split('\t')
            val epoch = NetworkProbeEpoch()
            val probe = assertNotNull(epoch.begin { start.toLong() })
            repeat(changes.toInt()) { epoch.changed() }
            assertEquals(NetworkProbeEpoch.Status.valueOf(expected), epoch.status(probe) { end.toLongOrNull() }, scenario)
        }
    }

    @Test
    fun noProbeCanStartWhileNetworkIsDown() {
        assertNull(NetworkProbeEpoch().begin { null })
    }

    @Test
    fun aChangeDuringInitialReadCannotStartEvenOnTheSameHandle() {
        val epoch = NetworkProbeEpoch()
        assertNull(
            epoch.begin {
                epoch.changed()
                101L
            },
        )
        val next = assertNotNull(epoch.begin { 101L })
        assertEquals(NetworkProbeEpoch.Status.CURRENT, epoch.status(next) { 101L })
    }

    @Test
    fun aChangeDuringTheFinalNetworkReadDiscardsTheProbe() {
        val epoch = NetworkProbeEpoch()
        val probe = assertNotNull(epoch.begin { 101L })
        assertEquals(
            NetworkProbeEpoch.Status.NETWORK_CHANGED,
            epoch.status(probe) {
                epoch.changed()
                101L
            },
        )
    }
}
