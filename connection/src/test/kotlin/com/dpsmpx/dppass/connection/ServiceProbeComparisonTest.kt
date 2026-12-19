package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.ServiceStrategy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProbeComparisonTest {
    private val clock = ManualClock(1_000)
    private val book = ServiceProbeComparison(clock)
    private val scope = ServiceComparisonScope(1, 2, NetworkContext(NetworkType.WIFI, RestrictionClass.UNKNOWN), 3, "xray", "1")
    private val target = ServiceComparisonTarget("p", "g", "s", "example.test")
    private val a = ProfileId("a")
    private val b = ProfileId("b")
    private val window = 30 * 60_000L

    private fun sample(id: ProfileId, value: Long, checksum: String = id.value) {
        assertTrue(book.record(scope, target, id, checksum, value, window))
        clock.advance(61_000)
    }
    private fun compare(strategy: ServiceStrategy = ServiceStrategy.LOW_LATENCY, current: ServiceComparisonScope = scope) =
        book.compare(current, target, a, "a", strategy, window)

    @Test
    fun requiresFiveSamplesAndClearLatencyAdvantage() {
        repeat(5) { sample(a, 200L + it) }
        repeat(4) { sample(b, 90L + it) }
        assertNull(compare().suggested)
        sample(b, 95)
        assertEquals(b, compare().suggested)
        assertEquals(202L, compare().candidates.last().medianMillis)
        assertEquals(92L, compare().candidates.first().medianMillis)
        for (strategy in ServiceStrategy.entries.filter { it != ServiceStrategy.LOW_LATENCY }) {
            assertNull(compare(strategy).suggested)
        }
    }

    @Test
    fun overlapDoesNotRecommendAndExactHostIsIsolated() {
        repeat(5) { sample(a, 200L + it) }
        repeat(4) { sample(b, 50L + it) }
        sample(b, 205)
        assertNull(compare().suggested)
        assertTrue(book.compare(scope, target.copy(host = "other.test"), a, "a", ServiceStrategy.LOW_LATENCY, window).candidates.isEmpty())
    }

    @Test
    fun changedConfigurationAndNetworkOrExpiredSamplesNeverCarryForward() {
        sample(a, 200)
        sample(b, 80)
        assertEquals(2, compare().candidates.size)
        assertTrue(compare(current = scope.copy(configurationRevision = 3)).candidates.isEmpty())
        sample(a, 200)
        assertTrue(compare(current = scope.copy(generation = 4)).candidates.isEmpty())
        sample(a, 200)
        clock.advance(window)
        assertTrue(compare().candidates.isEmpty())
    }

    @Test
    fun configChecksumChangeAndRateLimitReplaceSeries() {
        assertTrue(book.record(scope, target, a, "a", 200, window))
        assertFalse(book.record(scope, target, a, "a", 100, window))
        clock.advance(61_000)
        sample(a, 120, "new")
        assertTrue(compare().candidates.isEmpty())
        sample(a, 100)
        assertEquals(1, compare().candidates.single().samples)
    }
}
