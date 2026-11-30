package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SubscriptionJobOwnershipTest {
    @Test fun completionIsExactlyOnce() {
        val g = SubscriptionJobOwnership()
        val token = g.begin(1001)
        assertTrue(g.finish(token))
        assertFalse(g.finish(token))
        assertFalse(g.stop(1001))
    }

    @Test fun stoppedOrReplacedRunCannotFinishSuccessor() {
        val g = SubscriptionJobOwnership()
        val old = g.begin(1001)
        assertFalse(g.stop(1002))
        assertTrue(g.stop(1001))
        val next = g.begin(1001)
        assertFalse(g.finish(old))
        assertTrue(g.finish(next))
        val previous = g.begin(1001)
        val latest = g.begin(1001)
        assertFalse(g.finish(previous))
        g.clear()
        assertFalse(g.finish(latest))
    }

    @Test fun subscriptionReconnectRequiresCurrentConnectedNonLocalNonRelayState() {
        val connected = TunnelStatus.Connected(ProfileId("server"), "name", 1L)
        val snapshot = TunnelState.StatusSnapshot(connected, 7L)
        val off = Zapret2Backend.OFF
        assertTrue(SubscriptionReconnectGuard.current(7L, snapshot, off, false))
        assertFalse(SubscriptionReconnectGuard.current(6L, snapshot, off, false))
        assertFalse(SubscriptionReconnectGuard.current(7L, snapshot, off, true))
        for (backend in Zapret2Backend.entries.filter { it != off }) {
            assertFalse(SubscriptionReconnectGuard.current(7L, snapshot, backend, false))
        }
        for (state in listOf(TunnelStatus.Idle, TunnelStatus.Stopping, TunnelStatus.Connecting(null))) {
            assertFalse(SubscriptionReconnectGuard.current(7L, snapshot.copy(status = state), off, false))
        }
    }
}
