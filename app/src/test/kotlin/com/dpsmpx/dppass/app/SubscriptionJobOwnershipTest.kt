package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import kotlinx.coroutines.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

    @Test fun reminderFailureDoesNotPreventSubscriptionReconnect() {
        val events = mutableListOf<String>()
        syncSubscriptionExpiry(
            sync = { events += "sync"; throw SecurityException("private detail") },
            onFailure = { events += "failure" },
        )
        events += "reconnect"
        assertEquals(listOf("sync", "failure", "reconnect"), events)
    }

    @Test fun successfulReminderSyncDoesNotReportFailure() {
        var synced = 0
        var failures = 0
        syncSubscriptionExpiry(sync = { synced++ }, onFailure = { failures++ })
        assertEquals(1, synced)
        assertEquals(0, failures)
    }

    @Test fun cancellationIsNotSwallowedByReminderIsolation() {
        var failures = 0
        assertFailsWith<CancellationException> {
            syncSubscriptionExpiry(
                sync = { throw CancellationException("job stopped") },
                onFailure = { failures++ },
            )
        }
        assertEquals(0, failures)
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
