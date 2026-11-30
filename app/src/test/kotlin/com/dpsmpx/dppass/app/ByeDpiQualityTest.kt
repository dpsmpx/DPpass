package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull

class ByeDpiQualityTest {
    private fun ByeDpiQuality.feed(text: String, now: Long) {
        val bytes = text.toByteArray()
        accept(bytes, bytes.size, now)
    }

    @Test fun fragmentedLinesAndNativeFreshness() {
        val q = ByeDpiQuality()
        q.feed("DPPASS_TCP_", 10)
        assertNull(q.latest(10))
        q.feed("INFO_V2 12 12000 3000\n", 20)
        assertContentEquals(longArrayOf(12000, 3000), q.latest(6012))
        assertNull(q.latest(6013))
        assertNull(q.latest(11))
    }

    @Test fun invalidOrOversizedLinesNeverProduceSamples() {
        val q = ByeDpiQuality()
        q.feed("DPPASS_TCP_INFO_V2 10 0 1\nDPPASS_TCP_INFO_V2 10 1 60000001\n", 10)
        q.feed("x".repeat(200) + "DPPASS_TCP_INFO_V2 20 1 1\n", 20)
        q.feed("DPPASS_TCP_INFO_V2 30 1 1 extra\n", 30)
        assertNull(q.latest(30))
        q.feed("DPPASS_TCP_INFO_V2 40 50 0\n", 40)
        val first = q.latest(40)!!
        first[0] = 0
        assertContentEquals(longArrayOf(50, 0), q.latest(40))
    }

    @Test fun queuedFutureAndOutOfOrderSamplesCannotRefreshDisplay() {
        val q = ByeDpiQuality()
        q.feed("DPPASS_TCP_INFO_V2 100 100 10\n", 6101)
        q.feed("DPPASS_TCP_INFO_V2 6102 200 20\n", 6101)
        q.feed("DPPASS_TCP_INFO 300 30\n", 6101)
        assertNull(q.latest(6101))
        q.feed("DPPASS_TCP_INFO_V2 6100 400 40\n", 6101)
        q.feed("DPPASS_TCP_INFO_V2 6099 500 50\n", 6102)
        q.feed("DPPASS_TCP_INFO_V2 6100 600 60\n", 6102)
        assertContentEquals(longArrayOf(400, 40), q.latest(6102))
        assertNull(q.latest(12101))
    }
}
