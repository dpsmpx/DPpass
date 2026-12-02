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

    @Test fun firstFrameReportsOnceAndSeparatesProcessAge() {
        val frame = FirstFrameTiming(100, 10)
        assertNull(frame.observe(false, 0, 1_000_000, 120))
        assertEquals(FirstFrameTiming.Sample(50, 16, 140), frame.observe(true, 0, 16_999_999, 150))
        assertNull(frame.observe(true, 0, 10_000_000, 160))
    }

    @Test fun droppedDeliveryAndCloseNeverFabricateFirstFrame() {
        val dropped = FirstFrameTiming(100, 10)
        assertNull(dropped.observe(false, 1, 10_000_000, 120))
        assertNull(dropped.observe(true, 0, 10_000_000, 140))
        val stopped = FirstFrameTiming(100, 10)
        stopped.close()
        assertNull(stopped.observe(true, 0, 10_000_000, 140))
    }

    @Test fun invalidFrameOrTimeIsNotReportedAndUnknownProcessAgeIsOmitted() {
        assertNull(FirstFrameTiming(100, 10).observe(true, 0, -1, 120))
        assertNull(FirstFrameTiming(100, 10).observe(true, 0, 3_600_000_000_001L, 120))
        assertNull(FirstFrameTiming(100, 10).observe(true, 0, 10_000_000, 99))
        assertEquals(
            FirstFrameTiming.Sample(20, 10, null),
            FirstFrameTiming(100, 101).observe(true, 0, 10_000_000, 120),
        )
        assertEquals(
            FirstFrameTiming.Sample(20, 10, null),
            FirstFrameTiming(100, null).observe(true, 0, 10_000_000, 120),
        )
    }
}
