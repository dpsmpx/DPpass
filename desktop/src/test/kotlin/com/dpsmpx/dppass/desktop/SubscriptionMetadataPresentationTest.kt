package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.desktop.ui.subscriptionMetadataParts
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionMetadata
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.TrafficInfo
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SubscriptionMetadataPresentationTest {
    private fun parts(traffic: TrafficInfo?): List<String> = subscriptionMetadataParts(
        Subscription(
            SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret("https://example.test/private")),
            metadata = SubscriptionMetadata(traffic = traffic),
        ),
        7_000,
    )

    @Test
    fun displaysQuotaUnlimitedAndMissingCountersSeparately() {
        assertEquals(listOf("трафик: 25 Б / 100 Б (25%)"), parts(TrafficInfo(10, 15, 100, null)))
        assertEquals(listOf("трафик: 25 Б, без лимита"), parts(TrafficInfo(25, null, 0, null)))
        assertEquals(listOf("трафик: 25 Б, лимит неизвестен"), parts(TrafficInfo(25, null, null, null)))
        assertEquals(listOf("лимит: 100 Б, расход неизвестен"), parts(TrafficInfo(Long.MAX_VALUE, 1, 100, null)))
        assertTrue(parts(null).isEmpty())
    }

    @Test
    fun displaysOnlyValidExpiry() {
        assertTrue(parts(TrafficInfo(null, null, null, 7)).single().startsWith("срок истёк:"))
        assertTrue(parts(TrafficInfo(null, null, null, 8)).single().startsWith("действует до"))
        assertTrue(parts(TrafficInfo(null, null, null, Long.MAX_VALUE)).isEmpty())
    }
}
