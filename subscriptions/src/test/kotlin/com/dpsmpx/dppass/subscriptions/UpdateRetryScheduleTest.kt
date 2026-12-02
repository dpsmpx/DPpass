package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Secret
import kotlin.test.Test
import kotlin.test.assertEquals

class UpdateRetryScheduleTest {
    private val base = Subscription(SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret("https://example.test/sub")))
    private val interval = 12 * 60 * 60_000L
    private val retry = UpdateSchedule.RETRY_AFTER_FAILURE_MILLIS
    private fun failure(at: Long) = FailedRevision(null, at, Diagnostic.error(DiagCode.SUBSCRIPTION_FETCH_FAILED, "test"))

    private fun check(s: Subscription, now: Long, expected: Long?) {
        assertEquals(expected, UpdateSchedule.waitMillis(s, now))
        assertEquals(expected == 0L, UpdateSchedule.due(s, now))
    }

    @Test
    fun firstFailedFetchHasCooldownEvenWithoutSuccessfulRevision() {
        val s = base.copy(lastFailed = failure(1000))
        check(s, 1000, retry)
        check(s, 1000 + retry - 1, 1)
        check(s, 1000 + retry, 0)
    }

    @Test
    fun failureAtScheduledTimeDelaysNextAttempt() {
        val s = base.copy(lastCheckedMillis = 1000, lastFailed = failure(1000 + interval))
        check(s, 1000 + interval, retry)
        check(s, 1000 + interval + retry, 0)
    }

    @Test
    fun earlierManualFailureCannotShortenRegularInterval() {
        val s = base.copy(lastCheckedMillis = 1000, lastFailed = failure(2000))
        check(s, 2000, interval - 1000)
        check(s, 1000 + interval, 0)
    }

    @Test
    fun subsequentSuccessSupersedesHistoricalFailure() {
        val s = base.copy(lastCheckedMillis = 2000, lastFailed = failure(1000))
        check(s, 2000, interval)
        check(s, 2000 + interval, 0)
    }

    @Test
    fun equalTimestampRetainsConservativeCooldown() {
        val s = base.copy(
            lastCheckedMillis = 1000, lastFailed = failure(1000),
            updatePolicy = UpdatePolicy(intervalMinutes = 1),
        )
        check(s, 1000, retry)
        check(s, 1000 + 60_000, retry - 60_000)
    }

    @Test
    fun legacyRevisionAndDisabledSchedule() {
        val s = base.copy(
            lastSuccessful = SubscriptionRevision(1, "c", 1000, 2),
            lastFailed = failure(1000 + interval),
        )
        check(s, 1000 + interval, retry)
        check(s.copy(updatePolicy = UpdatePolicy(null)), 1000 + interval, null)
    }

    @Test
    fun rollbackAndTimestampOverflowDoNotMakeScheduleImmediatelyDue() {
        val s = base.copy(lastFailed = failure(1000))
        check(s, 500, retry + 500)
        check(base.copy(lastCheckedMillis = Long.MAX_VALUE), Long.MAX_VALUE - 1, interval + 1)
        check(base.copy(lastCheckedMillis = Long.MAX_VALUE), Long.MIN_VALUE, Long.MAX_VALUE)
        check(base.copy(lastCheckedMillis = Long.MIN_VALUE), Long.MAX_VALUE, 0)
    }
}
