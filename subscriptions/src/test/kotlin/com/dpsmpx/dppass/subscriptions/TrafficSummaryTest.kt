package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Secret
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TrafficSummaryTest {
    private fun summary(upload: Long?, download: Long?, total: Long?, expiry: Long? = null): TrafficSummary = TrafficSummary.of(
        Subscription(
            SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret("https://example.test/sub")),
            metadata = SubscriptionMetadata(traffic = TrafficInfo(upload, download, total, expiry)),
        ),
        7_000,
    )

    @Test
    fun exactPercentAndInvalidCounters() {
        assertEquals(99, summary(Long.MAX_VALUE - 1, 0, Long.MAX_VALUE).usedPercent)
        assertEquals(100, summary(Long.MAX_VALUE, null, Long.MAX_VALUE).usedPercent)
        assertEquals(100, summary(101, null, 100).usedPercent)
        assertEquals(0, summary(0, null, 100).usedPercent)
        assertNull(summary(Long.MAX_VALUE, 1, 100).usedBytes)
        assertNull(summary(-1, 1, 100).usedBytes)
        assertNull(summary(null, null, 100).usedPercent)
    }

    @Test
    fun unlimitedIsDistinctFromUnknownAndExpiryIsBounded() {
        assertTrue(summary(1, null, 0).unlimited)
        assertFalse(summary(1, null, null).unlimited)
        assertFalse(summary(1, null, -1).unlimited)
        assertNull(summary(1, null, 0).usedPercent)
        assertNull(summary(null, null, null, Long.MAX_VALUE).expireMillis)
        assertNull(summary(null, null, null, 0).expireMillis)
        assertTrue(summary(null, null, null, 7).expired)
        assertFalse(summary(null, null, null, 8).expired)
    }
}
