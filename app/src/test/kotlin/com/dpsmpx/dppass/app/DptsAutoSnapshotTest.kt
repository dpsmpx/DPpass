package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.ui.LocalAutoPresentation
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DptsAutoSnapshotTest {
    @Test
    fun nativeWireRequiresExactlyTheActiveCatalogue() {
        val wire = vpnWire(7)
        val parsed = requireNotNull(LocalAutoSnapshot.decodeVpn(wire.encodeToByteArray()))
        assertEquals(7L, parsed.generation)
        assertEquals(1L, parsed.rows.first().delivered)
        assertEquals(2L, parsed.rows.first().timedOut)

        assertNull(LocalAutoSnapshot.decodeVpn(wire.replace("split-1", "unknown").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(wire.replace("split-1\t1", "split-1\t-1").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(wire.dropLast(1).encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn((wire + "1\tpass\t0\t0\n").encodeToByteArray()))
        assertNull(LocalAutoSnapshot.decodeVpn(vpnWire(0).encodeToByteArray()))
    }

    @Test
    fun baselineAndConnectedOwnerIsolateObservations() {
        val baseline = requireNotNull(LocalAutoSnapshot.decodeVpn(vpnWire(7).encodeToByteArray()))
        val now = requireNotNull(LocalAutoSnapshot.decodeVpn(vpnWire(7).replace("split-1\t1", "split-1\t3").encodeToByteArray()))
        val delta = requireNotNull(now.since(baseline))
        assertEquals(2L, delta.rows.first().delivered)
        assertEquals(0L, delta.rows.first().timedOut)
        assertNull(baseline.since(now))
        assertEquals(baseline.copy(generation = 8), baseline.copy(generation = 8).since(now))

        val vpn = TunnelStatus.Connected(ProfileId("vpn"), "Local", 0L, localBackend = Zapret2Backend.VPN_SERVICE)
        val root = TunnelStatus.Connected(ProfileId("root"), "ROOT", 0L, localBackend = Zapret2Backend.ROOT_SOCKET_AUTO)
        try {
            TunnelState.set(vpn)
            TunnelState.publishLocalAuto(vpn, delta)
            assertEquals(delta, TunnelState.localAutoFor(vpn))
            TunnelState.set(root)
            TunnelState.publishLocalAuto(vpn, delta)
            TunnelState.publishLocalAuto(root, delta)
            assertNull(TunnelState.localAutoFor(root))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun rootCsvCombinesAddressFamiliesAndKeepsMissingRows() {
        val root = LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, 4L).withRootObservations(
            mapOf(
                RootSocketObservationKey(4, "HTTP", "split") to RootSocketObservationCounts(delivered = 2),
                RootSocketObservationKey(6, "HTTP", "split") to RootSocketObservationCounts(delivered = 1, firstReplyTimeouts = 4),
            ),
        )
        val output = LocalAutoPresentation.csv(LocalAutoExecutor.ROOT_SOCKET, root)
        assertTrue("dpts_auto1,root-socket-auto-test,HTTP,split,observed,3,4,false" in output)
        assertTrue("dpts_auto1,root-socket-auto-test,TLS,pass,unobserved,,,false" in output)
        assertFalse("QUIC" in output)
    }

    private fun vpnWire(generation: Int): String = buildString {
        appendLine("1\t$generation")
        for ((index, method) in LocalAutoSnapshot.empty(LocalAutoExecutor.VPN).rows.withIndex()) {
            appendLine("${method.transport.wire}\t${method.method}\t${if (index == 0) 1 else 0}\t${if (index == 0) 2 else 0}")
        }
    }
}
