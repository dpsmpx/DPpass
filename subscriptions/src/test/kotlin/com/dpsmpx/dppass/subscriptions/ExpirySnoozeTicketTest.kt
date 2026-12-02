package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.SubscriptionId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ExpirySnoozeTicketTest {
    private val a = ExpiryReminder(SubscriptionId("a"), "A", 100_000L, 5, 10_000L)
    private val newer = a.copy(daysBefore = 1, atMillis = 50_000L)
    private val b = a.copy(subscription = SubscriptionId("b"))

    @Test fun ticketRoundTripsAndEachScheduleHasItsOwnIdentity() {
        val one = ExpirySnoozeTicket.issue(a.key)
        val two = ExpirySnoozeTicket.issue(a.key)
        assertEquals(one, ExpirySnoozeTicket.decode(one.encoded))
        assertNotEquals(one, two)
        assertEquals(a.key, two.key)
    }

    @Test fun malformedTicketsAreRejected() {
        val nonce = ExpirySnoozeTicket.issue(a.key).nonce
        for (bad in listOf(
            "", a.key, "bad|$nonce", "a:0:5|$nonce", "a:100:61|$nonce",
            "${a.key}|invalid", "${a.key}|$nonce|extra", "A:100:5|$nonce",
        )) {
            assertNull(ExpirySnoozeTicket.decode(bad))
        }
    }

    @Test fun staleDeliveryCannotConsumeReplacement() {
        val old = ExpirySnoozeTicket.issue(a.key)
        val current = ExpirySnoozeTicket.issue(a.key)
        val other = ExpirySnoozeTicket.issue(b.key)
        val pending = setOf(current.encoded, other.encoded)
        assertNull(ExpirySnoozeTicket.consume(pending, old))
        val remaining = ExpirySnoozeTicket.consume(pending, current)!!
        assertEquals(setOf(other.encoded), remaining)
        assertNull(ExpirySnoozeTicket.consume(remaining, current))
    }

    @Test fun invalidationIsScopedToSubscriptionAndLatestThreshold() {
        val first = ExpirySnoozeTicket.issue(a.key).encoded
        val second = ExpirySnoozeTicket.issue(b.key).encoded
        val pending = setOf(first, second, "corrupt")
        assertEquals(setOf(first, second), ExpirySnoozeTicket.retained(pending, listOf(a, b, newer), 20_000L))
        assertEquals(setOf(second), ExpirySnoozeTicket.retained(pending, listOf(a, b, newer), 60_000L))
        assertTrue(ExpirySnoozeTicket.retained(pending, listOf(a, b, newer), 100_000L).isEmpty())
    }

    @Test fun renewalRemovalAndClockRollbackInvalidatePriorTicket() {
        val pending = setOf(ExpirySnoozeTicket.issue(a.key).encoded)
        assertTrue(ExpirySnoozeTicket.retained(pending, emptyList(), 20_000L).isEmpty())
        assertTrue(ExpirySnoozeTicket.retained(pending, listOf(a.copy(expireMillis = 200_000L)), 20_000L).isEmpty())
        assertTrue(ExpirySnoozeTicket.retained(pending, listOf(a), 5_000L).isEmpty())
    }
}
