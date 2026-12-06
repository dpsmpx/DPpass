package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.diagnostics.Secret
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PersonalVpnClientStartTicketsTest {
    private val assignment = PersonalVpnClientConfig.Assignment("server", "client", 2, "192.168.1.12", 51820, "1.1.1.1")

    @Test fun matchingTicketIsOneShotAndWrongIdCannotConsumeIt() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        assertNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment.copy(port = 51821))))
        assertNull(tickets.take("wrong"))
        tickets.discard("wrong")
        assertEquals(assignment, tickets.take(id)?.assignment)
        assertNull(tickets.take(id))
    }

    @Test fun optionalBrokerIsValidatedAndTravelsOnlyWithItsOwnRequest() {
        val token = Secret("A".repeat(42) + "E")
        assertNull(PersonalVpnClientStartTickets.BrokerOptions.create("http://broker.example.test", token))
        assertNull(PersonalVpnClientStartTickets.BrokerOptions.create("https://broker.example.test/path", token))
        assertNull(PersonalVpnClientStartTickets.BrokerOptions.create("https://broker.example.test", Secret("invalid")))
        val broker = assertNotNull(PersonalVpnClientStartTickets.BrokerOptions.create("https://broker.example.test", token))
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment, broker)))
        assertNull(tickets.take("wrong"))
        assertEquals(broker, tickets.take(id)?.broker)
        val next = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        assertNull(tickets.take(next)?.broker)
    }

    @Test fun expiryClockRollbackAndStopRetirePendingTicket() {
        var time = 10L
        val tickets = PersonalVpnClientStartTickets { time }
        val first = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        time += 30_000
        assertNull(tickets.take(first))
        val second = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        time--
        assertNull(tickets.take(second))
        val third = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        tickets.clear()
        assertNull(tickets.take(third))
    }
}
