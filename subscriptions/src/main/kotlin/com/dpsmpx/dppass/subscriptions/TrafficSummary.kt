package com.dpsmpx.dppass.subscriptions

import java.math.BigInteger

/** Read-only projection of provider-reported counters and expiry, shared by both clients. */
data class TrafficSummary(
    val usedBytes: Long?,
    val totalBytes: Long?,
    val usedPercent: Int?,
    val expireMillis: Long?,
    val expired: Boolean,
    val unlimited: Boolean,
) {
    companion object {
        fun of(subscription: Subscription, nowMillis: Long): TrafficSummary {
            val traffic = subscription.metadata.traffic
            val used = traffic?.let(::usedBytes)
            val total = traffic?.totalBytes?.takeIf { it > 0 }
            val expire = ExpiryReminders.expireMillis(subscription)
            return TrafficSummary(
                used, total, usedPercent(used, total), expire,
                expire != null && expire <= nowMillis,
                traffic?.totalBytes == 0L,
            )
        }

        /** Unknown instead of an overflowing or invalid legacy count. */
        private fun usedBytes(traffic: TrafficInfo): Long? {
            if (traffic.uploadBytes == null && traffic.downloadBytes == null) return null
            val upload = traffic.uploadBytes ?: 0L
            val download = traffic.downloadBytes ?: 0L
            if (upload < 0 || download < 0 || upload > Long.MAX_VALUE - download) return null
            return upload + download
        }

        private fun usedPercent(used: Long?, total: Long?): Int? {
            if (used == null || total == null || total <= 0) return null
            if (used >= total) return 100
            return BigInteger.valueOf(used).multiply(BigInteger.valueOf(100L)).divide(BigInteger.valueOf(total)).toInt()
        }
    }
}
