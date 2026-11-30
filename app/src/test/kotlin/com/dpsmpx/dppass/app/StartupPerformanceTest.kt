package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class StartupPerformanceTest {
    @Test fun monotonicElapsedAllowsZeroAndNormalDuration() {
        assertEquals(0L, StartupPerformance.elapsed(10, 10))
        assertEquals(150L, StartupPerformance.elapsed(100, 250))
        assertEquals(3_600_000L, StartupPerformance.elapsed(0, 3_600_000))
    }

    @Test fun invalidClockAndImplausibleDurationsAreNotReported() {
        assertNull(StartupPerformance.elapsed(-1, 0))
        assertNull(StartupPerformance.elapsed(100, 99))
        assertNull(StartupPerformance.elapsed(0, 3_600_001))
        assertNull(StartupPerformance.elapsed(Long.MIN_VALUE, Long.MAX_VALUE))
    }
}
