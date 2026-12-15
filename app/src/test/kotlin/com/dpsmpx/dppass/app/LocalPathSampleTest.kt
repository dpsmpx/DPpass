package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.TrafficStats
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class LocalPathSampleTest {
    private fun sample(pu: Long, pd: Long, au: Long, ad: Long) =
        LocalPathSample(TrafficStats(pu, pd), TrafficStats(au, ad))

    @Test fun subtractsStartupBaselineAndSeparatesOtherTraffic() {
        val base = sample(100, 200, 300, 400)
        assertEquals(
            LocalPathDelta(10, 20, 40, 60),
            sample(110, 220, 350, 480).deltaFrom(base),
        )
    }

    @Test fun emptyIntervalIsNotAFailure() {
        val base = sample(1, 2, 3, 4)
        assertEquals(LocalPathDelta(0, 0, 0, 0), base.deltaFrom(base))
    }

    @Test fun rejectsNegativeNativeCountersBeforeSubtraction() {
        val valid = sample(10, 20, 30, 40)
        for (invalid in listOf(
            sample(-1, 0, 0, 0),
            sample(0, -1, 0, 0),
            sample(0, 0, -1, 0),
            sample(0, 0, 0, Long.MIN_VALUE),
        )) {
            assertNull(valid.deltaFrom(invalid))
            assertNull(invalid.deltaFrom(valid))
        }
    }

    @Test fun largeValidCountersDoNotOverflow() {
        val base = sample(0, 0, 0, 0)
        val max = Long.MAX_VALUE
        assertEquals(LocalPathDelta(max, max, 0, 0), sample(max, max, max, max).deltaFrom(base))
        assertEquals(LocalPathDelta(0, 0, max, max), sample(0, 0, max, max).deltaFrom(base))
    }

    @Test fun rejectsResetOrInconsistentSnapshot() {
        assertNull(sample(1, 2, 3, 4).deltaFrom(sample(2, 3, 4, 5)))
        assertNull(sample(10, 20, 9, 19).deltaFrom(sample(0, 0, 0, 0)))
    }
}
