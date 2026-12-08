package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.engine.SocketProtector
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayPortHandoffTest {
    private val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    @Test fun exactSourceIsConnectedBeforeFirstDatagramAndTransferredOnce() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            var calls = 0
            val h = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { calls++; true }) { true })
            h.use {
                assertNull(h.takeSocket())
                assertFalse(h.relaySocketBound(h.relayPort))
                assertTrue(h.protect(42))
                assertEquals(1, calls)
                assertTrue(h.relaySocketBound(peer.localPort))
                assertFalse(h.relaySocketBound(peer.localPort))
                val bytes = ByteArray(64) { 7 }
                peer.send(DatagramPacket(bytes, bytes.size, loop, h.relayPort))
                assertNotNull(h.takeSocket()).use { socket ->
                    assertNull(h.takeSocket())
                    socket.soTimeout = 2_000
                    val p = DatagramPacket(ByteArray(128), 128)
                    socket.receive(p)
                    assertEquals(64, p.length)
                    assertEquals(peer.localPort, p.port)
                    h.close()
                    assertFalse(socket.isClosed)
                }
            }
        }
    }

    @Test fun staleOrClosedOwnerNeverAdmitsPort() {
        var current = true
        val h = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { false }) { current })
        h.use {
            assertFalse(h.protect(42))
            current = false
            assertFalse(h.relaySocketBound(43123))
            assertNull(h.takeSocket())
            assertFalse(h.protect(42))
        }
        assertFalse(h.relaySocketBound(43123))
        DatagramSocket(InetSocketAddress(loop, h.relayPort)).use { assertEquals(h.relayPort, it.localPort) }
    }
}
