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

    @Test
    fun runtimeRetirementClosesTransferredSocketEvenAfterHandoffClose() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            val h = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { true }) { true })
            h.use {
                assertTrue(h.relaySocketBound(peer.localPort))
                assertNotNull(h.takeSocket()).use { socket ->
                    h.close()
                    assertFalse(socket.isClosed)
                    h.retireRuntimeSocket()
                    h.retireRuntimeSocket()
                    assertTrue(socket.isClosed)
                    assertFalse(h.protect(42))
                    assertNull(h.takeSocket())
                    DatagramSocket(InetSocketAddress(loop, h.relayPort)).use {
                        assertEquals(h.relayPort, it.localPort)
                    }
                }
            }
        }
    }

    @Test
    fun runtimeRetirementBeforeTransferRejectsNativeAdmission() {
        val h = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { true }) { true })
        h.use {
            h.retireRuntimeSocket()
            assertFalse(h.relaySocketBound(43123))
            assertFalse(h.protect(42))
            assertNull(h.takeSocket())
            DatagramSocket(InetSocketAddress(loop, h.relayPort)).use { assertEquals(h.relayPort, it.localPort) }
        }
    }

    @Test
    fun reentrantCloseDuringProtectionCannotReportSuccess() {
        lateinit var handoff: PersonalVpnRelayPortHandoff
        handoff = assertNotNull(
            PersonalVpnRelayPortHandoff.create(SocketProtector { handoff.close(); true }) { true },
        )
        handoff.use {
            assertFalse(handoff.protect(42))
            assertNull(handoff.takeSocket())
        }
    }

    @Test
    fun reentrantCloseDuringPortCheckCannotBindClosedSocket() {
        var callback: () -> Unit = {}
        val handoff = assertNotNull(
            PersonalVpnRelayPortHandoff.create(SocketProtector { true }) {
                callback()
                true
            },
        )
        handoff.use {
            callback = handoff::close
            assertFalse(handoff.relaySocketBound(43123))
            assertNull(handoff.takeSocket())
        }
    }

    @Test
    fun reentrantCloseDuringTransferCannotReturnClosedSocket() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            var callback: () -> Unit = {}
            val handoff = assertNotNull(
                PersonalVpnRelayPortHandoff.create(SocketProtector { true }) {
                    callback()
                    true
                },
            )
            handoff.use {
                assertTrue(handoff.relaySocketBound(peer.localPort))
                callback = handoff::close
                assertNull(handoff.takeSocket())
            }
        }
    }
}
