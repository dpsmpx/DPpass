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

    @Test fun explicitRelayTicketIsOneShotAndSeparateFromBroker() {
        val token = Secret("A".repeat(42) + "E")
        val relay = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create("https://relay.example.test", token))
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create("http://relay.example.test", token))
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create("https://relay.example.test/path", token))
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create("https://relay.example.test", Secret("invalid")))
        val broker = assertNotNull(PersonalVpnClientStartTickets.BrokerOptions.create("https://broker.example.test", token))
        kotlin.test.assertFailsWith<IllegalArgumentException> {
            PersonalVpnClientStartTickets.Request(assignment, broker, relay)
        }
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment, relay = relay)))
        assertNull(tickets.take("wrong"))
        assertEquals(relay, tickets.take(id)?.relay)
        assertNull(tickets.take(id))
        val next = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        assertNull(tickets.take(next)?.relay)
    }

    @Test fun autoRouteRequiresExplicitFreshGrantAndConfirmedStoppedProbe() {
        val clock = com.dpsmpx.dppass.core.ManualClock()
        val token = Secret("A".repeat(42) + "E")
        val auto = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create(
            "https://relay.example.test", token, persistent = true, directFirst = true))
        val ordinary = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create(
            "https://relay.example.test", token))
        val stalled = com.dpsmpx.dppass.diagnostics.DiagCode.PAYLOAD_STALLED
        val stopped = com.dpsmpx.dppass.engine.EngineState.STOPPED
        val running = com.dpsmpx.dppass.engine.EngineState.RUNNING
        val granted = PersonalVpnAutoRoute(auto, clock)
        assertEquals(auto, granted.take(stalled, stopped, true))
        assertNull(granted.take(stalled, stopped, true))
        assertNull(PersonalVpnAutoRoute(ordinary, clock).take(stalled, stopped, true))
        assertNull(PersonalVpnAutoRoute(auto, clock).take(stalled, running, true))
        assertNull(PersonalVpnAutoRoute(auto, clock).take(stalled, null, true))
        assertNull(PersonalVpnAutoRoute(auto, clock).take(stalled, stopped, false))
        assertNull(PersonalVpnAutoRoute(auto, clock).take(com.dpsmpx.dppass.diagnostics.DiagCode.AUTHENTICATION_FAILED, stopped, true))
        assertNull(PersonalVpnAutoRoute(auto, clock).take(com.dpsmpx.dppass.diagnostics.DiagCode.BACKEND_ALREADY_RUNNING, stopped, true))
        val expired = PersonalVpnAutoRoute(auto, clock)
        clock.advance(PersonalVpnAutoRoute.MAX_LOCAL_AGE_MS)
        assertNull(expired.take(stalled, stopped, true))
        val retired = PersonalVpnAutoRoute(auto, clock)
        retired.retire()
        assertNull(retired.take(stalled, stopped, true))
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment, relay = auto)))
        assertEquals(true, tickets.take(id)?.relay?.directFirst)
    }

    @Test fun recoveryCredentialIsOptionalDistinctAndBoundToTheRelayTicket() {
        val token = Secret("A".repeat(42) + "E")
        val recovery = Secret("B".repeat(42) + "E")
        val origin = "https://relay.example.test"
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create(origin, token, recovery = token))
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create(origin, token, recovery = Secret("invalid")))
        val options = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create(origin, token,
            persistent = true, directFirst = true, recovery = recovery))
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment, relay = options)))
        assertNull(tickets.take("wrong"))
        assertEquals(recovery, tickets.take(id)?.relay?.recovery)
        assertNull(tickets.take(id))
        val next = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        assertNull(tickets.take(next)?.relay?.recovery)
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
