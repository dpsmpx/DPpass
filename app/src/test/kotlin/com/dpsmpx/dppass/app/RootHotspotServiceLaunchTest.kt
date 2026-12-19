package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootHotspotServiceLaunchTest {
    private val command = RootHotspotServiceLaunch.Command(RootHotspotAdmission.Mode.VPN) {
        error("ticket store must not invoke factory")
    }

    private val fence = RootHotspotServiceLaunch.Fence(TunnelState.StatusSnapshot(TunnelStatus.Idle, 1), 0)

    @Test fun ticketIsSingleUseAndWrongIdCannotConsumeIt() {
        val tickets = RootHotspotServiceLaunch { 10L }
        val id = checkNotNull(tickets.offer(command, fence))
        assertNull(tickets.offer(command, fence))
        assertNull(tickets.take("wrong", fence))
        assertSame(command, tickets.take(id, fence)?.command)
        assertNull(tickets.take(id, fence))
        assertNotNull(tickets.offer(command, fence))
    }

    @Test fun expirationAndRevocationDoNotAffectReplacement() {
        var time = 0L
        val tickets = RootHotspotServiceLaunch { time }
        val old = checkNotNull(tickets.offer(command, fence))
        time = 30_000L
        val fresh = checkNotNull(tickets.offer(command, fence))
        tickets.revoke(old)
        assertNull(tickets.take(old, fence))
        assertSame(command, tickets.take(fresh, fence)?.command)
        val revoked = checkNotNull(tickets.offer(command, fence))
        tickets.revoke(revoked)
        assertNull(tickets.take(revoked, fence))
    }

    @Test fun tunnelOrOwnerAbaConsumesStaleTicketWithoutFactory() {
        val tickets = RootHotspotServiceLaunch { 10L }
        val id = checkNotNull(tickets.offer(command, fence))
        val changedTunnel = fence.copy(tunnel = fence.tunnel.copy(revision = 2))
        assertNull(tickets.take(id, changedTunnel))
        assertNull(tickets.take(id, fence))
        val next = checkNotNull(tickets.offer(command, fence))
        assertNull(tickets.take(next, fence.copy(ownerEpoch = 1)))
        assertNull(tickets.take(next, fence))
    }

    @Test fun acceptedTicketRetainsOriginalDeadlineWhileQueued() {
        var time = 10L
        val tickets = RootHotspotServiceLaunch { time }
        val id = checkNotNull(tickets.offer(command, fence))
        time = 20_000L
        val accepted = checkNotNull(tickets.take(id, fence))
        assertTrue(accepted.current(fence.tunnel, 30_009L))
        assertFalse(accepted.current(fence.tunnel, 30_010L))
        assertFalse(accepted.current(fence.tunnel, 9L))
        assertFalse(accepted.current(fence.tunnel.copy(revision = 2), 20_000L))
    }

    @Test fun destroyedBeforeWorkerBindingCannotAcquireSession() {
        val lease = RootHotspotServiceLease()
        assertNull(lease.close())
        assertFalse(lease.bind(RootHotspotLifecycle.Request(1, command.mode)))
        assertNull(lease.current())
    }

    @Test fun destructionRetainsOnlyExactRequest() {
        val lease = RootHotspotServiceLease()
        val first = RootHotspotLifecycle.Request(1, command.mode)
        assertTrue(lease.bind(first))
        assertFalse(lease.bind(RootHotspotLifecycle.Request(2, command.mode)))
        assertEquals(first, lease.close())
        assertFalse(lease.bind(RootHotspotLifecycle.Request(3, command.mode)))
    }

    @Test fun refusedBeforeFactoryHasNoResources() {
        assertEquals(RootHotspotLifecycle.StartResult.REFUSED, RootHotspotUnstartedRuntime.start())
        assertEquals(RootHotspotLifecycle.State.IDLE, RootHotspotUnstartedRuntime.snapshot().state)
        assertEquals(RootHotspotLifecycle.StopResult.STOPPED, RootHotspotUnstartedRuntime.stop())
    }
}
