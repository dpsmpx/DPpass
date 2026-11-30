package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull

class ByeDpiQualityTest {
    private fun ByeDpiQuality.feed(text: String, now: Long) {
        val bytes = text.toByteArray()
        accept(bytes, bytes.size, now)
    }

    @Test fun fragmentedLinesAndFreshness() {
        val q = ByeDpiQuality()
        q.feed("DPPASS_TCP_", 10)
        assertNull(q.latest(10))
        q.feed("INFO 12000 3000\n", 20)
        assertContentEquals(longArrayOf(12000, 3000), q.latest(6020))
        assertNull(q.latest(6021))
        assertNull(q.latest(19))
    }

    @Test fun invalidOrOversizedLinesNeverProduceSamples() {
        val q = ByeDpiQuality()
        q.feed("DPPASS_TCP_INFO 0 1\nDPPASS_TCP_INFO 1 60000001\n", 10)
        q.feed("x".repeat(200) + "DPPASS_TCP_INFO 1 1\n", 20)
        q.feed("DPPASS_TCP_INFO 1 1 extra\n", 30)
        assertNull(q.latest(30))
        q.feed("DPPASS_TCP_INFO 50 0\n", 40)
        val first = q.latest(40)!!
        first[0] = 0
        assertContentEquals(longArrayOf(50, 0), q.latest(40))
    }
}
