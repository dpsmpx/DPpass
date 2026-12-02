package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RootPacketMetricsTest {
    @Test fun exactSnapshotsAndIndependentDirections() {
        val raw = "output v1 5 7 0 0\ninput v1 9 10 2 3\n"
        assertEquals(
            mapOf(
                "output" to RootPacketMetrics(5, 7, 0, 0),
                "input" to RootPacketMetrics(9, 10, 2, 3),
            ),
            RootPacketMetrics.parse(raw),
        )
    }

    @Test fun rejectsMalformedOrImpossibleCounters() {
        for (raw in listOf(
            "", "input v1 1 1 0 0", "input v2 1 1 0 0\n",
            "input v1 1 1 2 0\n", "output v1 1 1 1 0\n", "input v1 -1 1 0 0\n",
            "input v1 01 1 0 0\n", "input v1 9223372036854775808 1 0 0\n",
            "input v1 1 1 0 0\ninput v1 1 1 0 0\n", "other v1 1 1 0 0\n",
        )) {
            assertNull(RootPacketMetrics.parse(raw), raw)
        }
    }

    @Test fun logsOnlyChangedMonotonicSnapshots() {
        val cursor = RootPacketMetricsCursor()
        val first = "output v1 5 7 0 0\ninput v1 9 10 2 3\n"
        assertEquals(2, cursor.update(first).size)
        assertTrue(cursor.update(first).isEmpty())
        assertTrue(cursor.update("input v1 8 10 2 3\n").isEmpty())
        assertEquals(setOf("input"), cursor.update("input v1 10 10 3 3\n").keys)
        assertTrue(cursor.update("output v1 6 7 0 0\ninput v1 9 10 2 3\n").isEmpty())
        assertEquals(setOf("output"), cursor.update("output v1 6 7 0 0\n").keys)
    }
}
