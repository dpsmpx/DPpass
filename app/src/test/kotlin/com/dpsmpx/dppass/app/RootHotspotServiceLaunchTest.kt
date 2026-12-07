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

    @Test fun ticketIsSingleUseAndWrongIdCannotConsumeIt() {
        val tickets = RootHotspotServiceLaunch { 10L }
        val id = checkNotNull(tickets.offer(command))
        assertNull(tickets.offer(command))
        assertNull(tickets.take("wrong"))
        assertSame(command, tickets.take(id))
        assertNull(tickets.take(id))
        assertNotNull(tickets.offer(command))
    }

    @Test fun expirationAndRevocationDoNotAffectReplacement() {
        var time = 0L
        val tickets = RootHotspotServiceLaunch { time }
        val old = checkNotNull(tickets.offer(command))
        time = 30_000L
        val fresh = checkNotNull(tickets.offer(command))
        tickets.revoke(old)
        assertNull(tickets.take(old))
        assertSame(command, tickets.take(fresh))
        val revoked = checkNotNull(tickets.offer(command))
        tickets.revoke(revoked)
        assertNull(tickets.take(revoked))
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
