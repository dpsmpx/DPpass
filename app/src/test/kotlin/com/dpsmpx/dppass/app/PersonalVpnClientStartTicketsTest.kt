package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnClientStartTicketsTest {
    private val assignment = PersonalVpnClientConfig.Assignment("server", "client", 2, "192.168.1.12", 51820, "1.1.1.1")
    private val idle = TunnelState.StatusSnapshot(TunnelStatus.Idle, 1)
    private fun PersonalVpnClientStartTickets.issue(request: PersonalVpnClientStartTickets.Request, time: Long = 0) =
        issue(PersonalVpnClientStartTickets.Confirmation(request, idle, time), idle)
    private fun PersonalVpnClientStartTickets.take(id: String?) = take(id, idle)

    @Test fun consentAndServiceShareOriginalDeadlineAndRevision() {
        var time = 10L
        val tickets = PersonalVpnClientStartTickets { time }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, time)
        time = 20_000
        val id = assertNotNull(tickets.issue(confirmation, idle))
        time = 30_010
        assertNull(tickets.take(id, idle))
        assertNull(tickets.issue(confirmation, idle))
        val fresh = PersonalVpnClientStartTickets.Confirmation(request, idle, time)
        val replacement = idle.copy(revision = 2)
        assertNull(tickets.issue(fresh, replacement))
        val accepted = assertNotNull(tickets.issue(fresh, idle))
        assertNull(tickets.take(accepted, replacement))
        assertNull(tickets.take(accepted, idle))
        assertNull(tickets.issue(fresh, idle))
        val renewed = PersonalVpnClientStartTickets.Confirmation(request, idle, time)
        val next = assertNotNull(tickets.issue(renewed, idle))
        assertEquals(request, tickets.take(next, idle))
    }

    @Test fun confirmationRequiresIdleAndRejectsClockRollback() {
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 100)
        kotlin.test.assertFalse(confirmation.current(idle, 99))
        kotlin.test.assertFalse(confirmation.current(idle.copy(status = TunnelStatus.Stopping), 100))
        val busy = idle.copy(status = TunnelStatus.Connecting(null))
        kotlin.test.assertFalse(PersonalVpnClientStartTickets.Confirmation(request, busy, 100).current(busy, 100))
    }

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
        val auto = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create("https://relay.example.test", token, persistent = true, directFirst = true))
        val ordinary = assertNotNull(PersonalVpnClientStartTickets.RelayOptions.create("https://relay.example.test", token))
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
        val options = assertNotNull(
            PersonalVpnClientStartTickets.RelayOptions.create(
                origin, token,
                persistent = true, directFirst = true, recovery = recovery,
            ),
        )
        val tickets = PersonalVpnClientStartTickets { 0 }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment, relay = options)))
        assertNull(tickets.take("wrong"))
        assertEquals(recovery, tickets.take(id)?.relay?.recovery)
        assertNull(tickets.take(id))
        val next = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment)))
        assertNull(tickets.take(next)?.relay?.recovery)
    }

    @Test fun directReturnRequiresRecoveryAndIsOneShot() {
        val token = Secret("A".repeat(42) + "E")
        val recovery = Secret("B".repeat(42) + "E")
        val origin = "https://relay.example.test"
        assertNull(PersonalVpnClientStartTickets.RelayOptions.create(origin, token, returnDirect = true))
        val options = assertNotNull(
            PersonalVpnClientStartTickets.RelayOptions.create(
                origin, token,
                recovery = recovery, returnDirect = true,
            ),
        )
        assertEquals(true, options.returnDirect)
        val clock = com.dpsmpx.dppass.core.ManualClock()
        val policy = PersonalVpnDirectReturn(true, clock)
        assertEquals(false, policy.due(0))
        clock.advance(PersonalVpnDirectReturn.MIN_RELAY_MS - 1)
        assertEquals(false, policy.due(0))
        clock.advance(1)
        assertEquals(true, policy.due(0))
        assertEquals(false, policy.take(false, true, false, true))
        assertEquals(false, policy.take(false, true, true, false))
        assertEquals(true, policy.take(false, true, true, true))
        assertEquals(false, policy.due(0))
        assertEquals(false, policy.take(true, false, true, true))
        assertEquals(true, PersonalVpnDirectReturn(true, clock).take(true, false, true, true))
        assertEquals(false, PersonalVpnDirectReturn(false, clock).take(true, true, true, true))
        val stalled = com.dpsmpx.dppass.diagnostics.DiagCode.PAYLOAD_STALLED
        val stopped = com.dpsmpx.dppass.engine.EngineState.STOPPED
        assertEquals(true, PersonalVpnDirectReturn.fallbackAllowed(stalled, stopped, true))
        assertEquals(false, PersonalVpnDirectReturn.fallbackAllowed(stalled, null, true))
        assertEquals(false, PersonalVpnDirectReturn.fallbackAllowed(stalled, stopped, false))
        assertEquals(false, PersonalVpnDirectReturn.fallbackAllowed(com.dpsmpx.dppass.diagnostics.DiagCode.AUTHENTICATION_FAILED, stopped, true))
    }

    @Test fun expiryClockRollbackAndStopRetirePendingTicket() {
        var time = 10L
        val tickets = PersonalVpnClientStartTickets { time }
        val first = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment), time))
        time += 30_000
        assertNull(tickets.take(first))
        val second = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment), time))
        time--
        assertNull(tickets.take(second))
        val third = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment), time))
        tickets.clear()
        assertNull(tickets.take(third))
    }

    @Test
    fun consumedConfirmationCannotIssueAfterSuccessfulTake() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        val id = assertNotNull(tickets.issue(confirmation, idle))
        assertEquals(request, tickets.take(id, idle))
        assertFalse(confirmation.current(idle, 0))
        assertNull(tickets.issue(confirmation, idle))
    }

    @Test
    fun discardedTicketRequiresNewConfirmation() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        val id = assertNotNull(tickets.issue(confirmation, idle))
        tickets.discard(id)
        assertNull(tickets.take(id, idle))
        assertNull(tickets.issue(confirmation, idle))
        assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Confirmation(request, idle, 0), idle))
    }

    @Test
    fun clearDoesNotRestoreConsumedConfirmation() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        val id = assertNotNull(tickets.issue(confirmation, idle))
        tickets.clear()
        assertNull(tickets.take(id, idle))
        assertNull(tickets.issue(confirmation, idle))
    }

    @Test
    fun oneConfirmationCannotBeIssuedByTwoOwners() {
        val first = PersonalVpnClientStartTickets { 0 }
        val second = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        assertNotNull(first.issue(confirmation, idle))
        assertNull(second.issue(confirmation, idle))
    }

    @Test
    fun occupiedTicketDoesNotConsumeUnissuedConfirmation() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val first = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Confirmation(request, idle, 0), idle))
        val next = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        assertNull(tickets.issue(next, idle))
        assertEquals(request, tickets.take(first, idle))
        assertNotNull(tickets.issue(next, idle))
    }

    @Test
    fun issueReadsClockOnceAndDoesNotExtendDeadline() {
        var time = 29_999L
        var reads = 0
        val tickets = PersonalVpnClientStartTickets { reads++; time }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        val id = assertNotNull(tickets.issue(confirmation, idle))
        assertEquals(1, reads)
        time++
        assertNull(tickets.take(id, idle))
        assertEquals(2, reads)
        assertNull(tickets.issue(confirmation, idle))
    }

    @Test
    fun staleRevisionNeverReusesAnIssuedConfirmation() {
        val tickets = PersonalVpnClientStartTickets { 0 }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 0)
        val id = assertNotNull(tickets.issue(confirmation, idle))
        assertNull(tickets.take(id, idle.copy(revision = 2)))
        assertNull(tickets.issue(confirmation, idle))
        assertNull(tickets.take(id, idle))
    }

    @Test
    fun expiredTicketDoesNotBlockFreshExplicitConfirmation() {
        var time = 0L
        val tickets = PersonalVpnClientStartTickets { time }
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val old = PersonalVpnClientStartTickets.Confirmation(request, idle, time)
        val oldId = assertNotNull(tickets.issue(old, idle))
        time = PersonalVpnClientStartTickets.CONFIRMATION_TTL_MS
        val fresh = PersonalVpnClientStartTickets.Confirmation(request, idle, time)
        val newId = assertNotNull(tickets.issue(fresh, idle))
        assertNull(tickets.take(oldId, idle))
        assertEquals(request, tickets.take(newId, idle))
    }

    private fun autoRelay() = assertNotNull(
        PersonalVpnClientStartTickets.RelayOptions.create(
            "https://relay.example.test", Secret("A".repeat(42) + "E"), directFirst = true,
        ),
    )

    @Test
    fun initialRelayGrantRejectsOverflowingClockRollback() {
        var time = Long.MAX_VALUE
        val policy = PersonalVpnAutoRoute(autoRelay(), Clock { time })
        time = Long.MIN_VALUE
        assertNull(policy.take(DiagCode.PAYLOAD_STALLED, EngineState.STOPPED, true))
        time = Long.MAX_VALUE
        assertNull(policy.take(DiagCode.PAYLOAD_STALLED, EngineState.STOPPED, true))
    }

    @Test
    fun initialRelayGrantAcceptsLastMillisecondOnlyOnce() {
        var time = -1_000L
        val options = autoRelay()
        val policy = PersonalVpnAutoRoute(options, Clock { time })
        time += PersonalVpnAutoRoute.MAX_LOCAL_AGE_MS - 1
        assertEquals(options, policy.take(DiagCode.ENDPOINT_UNREACHABLE, EngineState.STOPPED, true))
        assertNull(policy.take(DiagCode.PAYLOAD_STALLED, EngineState.STOPPED, true))
    }

    @Test
    fun initialRelayGrantRetiresAfterUnconfirmedStop() {
        val policy = PersonalVpnAutoRoute(autoRelay(), Clock { 0 })
        assertNull(policy.take(DiagCode.HEALTH_CHECK_FAILED, EngineState.RUNNING, true))
        assertNull(policy.take(DiagCode.HEALTH_CHECK_FAILED, EngineState.STOPPED, true))
    }

    @Test
    fun initialRelayGrantRetiresAfterWrongNetwork() {
        val policy = PersonalVpnAutoRoute(autoRelay(), Clock { 0 })
        assertNull(policy.take(DiagCode.HEALTH_CHECK_FAILED, EngineState.STOPPED, false))
        assertNull(policy.take(DiagCode.HEALTH_CHECK_FAILED, EngineState.STOPPED, true))
    }

    @Test
    fun directReturnClockRollbackRetiresTimedAndNetworkTrials() {
        var time = 100L
        val policy = PersonalVpnDirectReturn(true, Clock { time })
        time += PersonalVpnDirectReturn.MIN_RELAY_MS
        assertTrue(policy.due(100))
        time--
        assertFalse(policy.take(false, true, true, true))
        time++
        assertFalse(policy.due(100))
        assertFalse(policy.take(true, false, true, true))
    }

    @Test
    fun directReturnRejectsFutureConnectionTimestamp() {
        var time = 100L
        val policy = PersonalVpnDirectReturn(true, Clock { time })
        assertFalse(policy.due(101))
        time += PersonalVpnDirectReturn.MIN_RELAY_MS + 1
        assertFalse(policy.due(101))
        assertFalse(policy.take(true, false, true, true))
    }

    @Test
    fun directReturnRejectsOverflowInElapsedTime() {
        val policy = PersonalVpnDirectReturn(true, Clock { Long.MAX_VALUE })
        assertFalse(policy.due(Long.MIN_VALUE))
        assertFalse(policy.take(true, false, true, true))
    }

    @Test
    fun directReturnAllowsNegativeMonotonicOriginAndExactThreshold() {
        var time = -PersonalVpnDirectReturn.MIN_RELAY_MS
        val policy = PersonalVpnDirectReturn(true, Clock { time })
        val connectedAt = time
        time = -1
        assertFalse(policy.due(connectedAt))
        time = 0
        assertTrue(policy.due(connectedAt))
        assertTrue(policy.take(false, true, true, true))
        assertFalse(policy.due(connectedAt))
        assertFalse(policy.take(true, false, true, true))
    }

    @Test
    fun observedExpiredOrRolledBackConfirmationCannotRevive() {
        val request = PersonalVpnClientStartTickets.Request(assignment)
        for (invalidTime in listOf(99L, 199L, 30_100L, Long.MAX_VALUE, Long.MIN_VALUE)) {
            var time = 200L
            val confirmation = PersonalVpnClientStartTickets.Confirmation(request, idle, 100)
            val tickets = PersonalVpnClientStartTickets { time }
            assertTrue(confirmation.current(idle, time))
            time = invalidTime
            assertFalse(confirmation.current(idle, time))
            time = 201L
            assertFalse(confirmation.current(idle, time))
            assertNull(tickets.issue(confirmation, idle))
        }
    }

    @Test
    fun issueCannotRewindAfterConsentObservation() {
        var time = 2_000L
        val confirmation = PersonalVpnClientStartTickets.Confirmation(
            PersonalVpnClientStartTickets.Request(assignment), idle, 100,
        )
        val tickets = PersonalVpnClientStartTickets { time }
        assertTrue(confirmation.current(idle, time))
        time--
        assertNull(tickets.issue(confirmation, idle))
        time += 2
        assertNull(tickets.issue(confirmation, idle))
    }

    @Test
    fun ticketRejectsRollbackWithinOriginalLifetime() {
        var time = 200L
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val tickets = PersonalVpnClientStartTickets { time }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Confirmation(request, idle, 100), idle))
        time--
        assertNull(tickets.take(id, idle))
        time += 2
        assertNull(tickets.take(id, idle))
        val fresh = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Confirmation(request, idle, time), idle))
        assertEquals(request, tickets.take(fresh, idle))
    }

    @Test
    fun wrongTicketIdStillRecordsLatestClockObservation() {
        var time = 200L
        val tickets = PersonalVpnClientStartTickets { time }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Request(assignment), 100))
        time += 100
        assertNull(tickets.take("wrong"))
        time--
        assertNull(tickets.take(id))
        time++
        assertNull(tickets.take(id))
    }

    @Test
    fun pendingTicketNeverExtendsDeadlineThroughRepeatedObservation() {
        var time = 10L
        val request = PersonalVpnClientStartTickets.Request(assignment)
        val tickets = PersonalVpnClientStartTickets { time }
        val id = assertNotNull(tickets.issue(PersonalVpnClientStartTickets.Confirmation(request, idle, time), idle))
        time += PersonalVpnClientStartTickets.CONFIRMATION_TTL_MS - 1
        assertNull(tickets.take("wrong"))
        time++
        assertNull(tickets.take(id))
        time--
        assertNull(tickets.take(id))
    }
}
