package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRunOwnerTest {
    @Test fun ticketIsSingleUseAndExpires() {
        var now = 0L
        val o = PersonalVpnRunOwner { now }
        val first = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertNull(o.offer(51820, "1.1.1.1"))
        assertNull(o.take("wrong"))
        now = 30_000
        assertNull(o.take(first.id))
        val next = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertEquals(next, o.take(next.id))
        assertNull(o.take(next.id))
    }

    @Test fun cancelledStartCannotBecomeReadyAndCleanupRetainsSlot() {
        val o = PersonalVpnRunOwner { 0 }
        val r = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertEquals(r, o.take(r.id))
        o.stop(r.id)
        assertFalse(o.ready(r))
        o.finish(r, cleaned = false, failed = true)
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, o.state.value.phase)
        assertNull(o.offer(51820, "1.1.1.1"))
        assertEquals(r, o.retry(r.id))
        assertNull(o.retry(r.id))
        o.finish(r, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, o.state.value.phase)
    }

    @Test fun staleStopAndFinishCannotRetireNextGeneration() {
        val o = PersonalVpnRunOwner { 0 }
        val r = assertNotNull(o.offer(51820, "1.1.1.1"))
        o.take(r.id)
        assertTrue(o.ready(r))
        o.finish(r, cleaned = true, failed = false)
        val n = assertNotNull(o.offer(51820, "1.1.1.1"))
        o.take(n.id)
        o.stop(r.id)
        o.finish(r, cleaned = true, failed = false)
        assertTrue(o.ready(n))
        assertEquals(n.id, o.state.value.id)
    }
}
