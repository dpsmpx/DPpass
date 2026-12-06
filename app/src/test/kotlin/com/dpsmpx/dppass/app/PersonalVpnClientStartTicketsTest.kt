package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PersonalVpnClientStartTicketsTest {
    private val assignment = PersonalVpnClientConfig.Assignment("server", "client", 2, "192.168.1.12", 51820, "1.1.1.1")

    @Test fun matchingTicketIsOneShotAndWrongIdCannotConsumeIt() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(assignment))
        assertNull(tickets.issue(assignment.copy(port = 51821)))
        assertNull(tickets.take("wrong"))
        tickets.discard("wrong")
        assertEquals(assignment, tickets.take(id))
        assertNull(tickets.take(id))
    }

    @Test fun expiryClockRollbackAndStopRetirePendingTicket() {
        var time = 10L
        val tickets = PersonalVpnClientStartTickets { time }
        val first = assertNotNull(tickets.issue(assignment))
        time += 30_000
        assertNull(tickets.take(first))
        val second = assertNotNull(tickets.issue(assignment))
        time--
        assertNull(tickets.take(second))
        val third = assertNotNull(tickets.issue(assignment))
        tickets.clear()
        assertNull(tickets.take(third))
    }
}
