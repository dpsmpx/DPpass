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

    @Test fun rejectsImpossibleAbsolutePartitionEvenIfDeltaLooksValid() {
        val invalid = sample(10, 20, 9, 19)
        assertNull(sample(20, 30, 19, 29).deltaFrom(invalid))
        assertNull(invalid.deltaFrom(invalid))
    }

    @Test fun missingReadPreservesWindowAndItsDuration() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertNull(evidence.window(null, 110))
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(5, 5, 5, 5), 20),
            evidence.window(sample(15, 25, 40, 50), 120),
        )
    }

    @Test fun impossibleIntervalDoesNotBecomeNextBaseline() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertNull(evidence.window(sample(20, 30, 35, 45), 110))
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(15, 15, 5, 5), 20),
            evidence.window(sample(25, 35, 50, 60), 120),
        )
    }

    @Test fun invalidSignedReadDoesNotBecomeNextBaseline() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertNull(evidence.window(sample(-1, 25, 40, 50), 110))
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(5, 5, 5, 5), 20),
            evidence.window(sample(15, 25, 40, 50), 120),
        )
    }

    @Test fun observedResetInvalidatesLaterWindowsAndFinalEvenAfterCountersRecover() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(10, 10, 10, 10), 10),
            evidence.window(sample(20, 30, 50, 60), 110),
        )
        assertNull(evidence.window(sample(15, 25, 45, 55), 120))
        assertNull(evidence.window(sample(50, 60, 90, 100), 130))
        assertNull(evidence.finish(sample(60, 70, 100, 110), 140))
    }

    @Test fun finalUsesOriginalBaselineAndCanOnlyBeConsumedOnce() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(5, 5, 5, 5), 10),
            evidence.window(sample(15, 25, 40, 50), 110),
        )
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(10, 10, 10, 10), 20),
            evidence.finish(sample(20, 30, 50, 60), 120),
        )
        assertNull(evidence.finish(sample(25, 35, 60, 70), 130))
        assertNull(evidence.window(sample(25, 35, 60, 70), 130))
    }

    @Test fun finalCannotIgnoreRegressionSinceLastAcceptedWindow() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        evidence.window(sample(20, 30, 50, 60), 110)
        assertNull(evidence.finish(sample(15, 25, 45, 55), 120))
    }

    @Test fun backwardsTimeDoesNotAdvanceWindow() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertNull(evidence.window(sample(15, 25, 40, 50), 99))
        assertEquals(
            LocalPathSessionEvidence.Measurement(LocalPathDelta(10, 10, 10, 10), 20),
            evidence.window(sample(20, 30, 50, 60), 120),
        )
    }

    @Test fun failedFinalCannotBeRetriedAgainstAnotherSession() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 30, 40), 100)
        assertNull(evidence.finish(null, 110))
        assertNull(evidence.finish(sample(20, 30, 50, 60), 120))
    }

    @Test fun invalidInitialSnapshotCannotAuthorizeMeasurements() {
        val evidence = LocalPathSessionEvidence(sample(10, 20, 9, 19), 100)
        assertNull(evidence.window(sample(20, 30, 50, 60), 110))
        assertNull(evidence.finish(sample(20, 30, 50, 60), 120))
    }

    @Test fun rejectsResetOrInconsistentSnapshot() {
        assertNull(sample(1, 2, 3, 4).deltaFrom(sample(2, 3, 4, 5)))
        assertNull(sample(10, 20, 9, 19).deltaFrom(sample(0, 0, 0, 0)))
    }
}
