package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ConnectionPerformanceTest {
    @Test fun firstSampleIsBaselineEvenWhenAlreadyPositive() {
        val m = ConnectionPerformance.FirstDownstream(100, 200)
        assertNull(m.observe(205, 4096))
        assertNull(m.observe(1205, 4096))
        assertEquals(ConnectionPerformance.FirstDownstream.Sample(2105, 2005), m.observe(2205, 8192))
        assertNull(m.observe(3205, 9000))
    }

    @Test fun zeroBaselineAndIndependentAttempts() {
        val first = ConnectionPerformance.FirstDownstream(0, 100)
        val second = ConnectionPerformance.FirstDownstream(300, 400)
        assertNull(first.observe(100, 0))
        assertNull(second.observe(400, 50))
        assertEquals(ConnectionPerformance.FirstDownstream.Sample(1100, 1000), first.observe(1100, 1))
        assertEquals(ConnectionPerformance.FirstDownstream.Sample(1200, 1100), second.observe(1500, 51))
    }

    @Test fun counterResetInvalidatesInsteadOfCountingNewSession() {
        val m = ConnectionPerformance.FirstDownstream(0, 100)
        assertNull(m.observe(100, 100))
        assertNull(m.observe(1100, 0))
        assertNull(m.observe(2100, 200))
    }

    @Test fun invalidCounterOrClockNeverProducesMeasurement() {
        for ((time, bytes) in listOf(99L to 10L, 200L to -1L, 3_600_001L to 10L)) {
            val m = ConnectionPerformance.FirstDownstream(0, 100)
            assertNull(m.observe(time, bytes))
            assertNull(m.observe(2100, 100))
        }
        val m = ConnectionPerformance.FirstDownstream(0, 100)
        assertNull(m.observe(200, 0))
        assertNull(m.observe(150, 10))
        assertNull(m.observe(300, 20))
    }
}
