package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.engine.SocketProtector
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

    @Test
    fun observedLossReleasesReservationAndCannotRevive() {
        var current = true
        var protections = 0
        val handoff = assertNotNull(
            PersonalVpnRelayPortHandoff.create(SocketProtector { protections++; true }) { current },
        )
        handoff.use {
            current = false
            assertFalse(handoff.protect(42))
            current = true
            assertFalse(handoff.protect(42))
            assertFalse(handoff.relaySocketBound(43123))
            assertEquals(0, protections)
            assertNull(handoff.takeSocket())
            DatagramSocket(InetSocketAddress(loop, handoff.relayPort)).use {
                assertEquals(handoff.relayPort, it.localPort)
            }
        }
    }

    @Test
    fun lossDuringRejectedProtectionAlsoRetiresReservation() {
        var current = true
        val handoff = assertNotNull(
            PersonalVpnRelayPortHandoff.create(SocketProtector { current = false; false }) { current },
        )
        handoff.use {
            assertFalse(handoff.protect(42))
            current = true
            assertFalse(handoff.protect(42))
            assertFalse(handoff.relaySocketBound(43123))
            DatagramSocket(InetSocketAddress(loop, handoff.relayPort)).use {
                assertEquals(handoff.relayPort, it.localPort)
            }
        }
    }

    @Test
    fun throwingProtectionRetiresReservation() {
        val handoff = assertNotNull(
            PersonalVpnRelayPortHandoff.create(SocketProtector { error("synthetic protection failure") }) { true },
        )
        handoff.use {
            assertFailsWith<IllegalStateException> { handoff.protect(42) }
            assertFalse(handoff.protect(42))
            assertFalse(handoff.relaySocketBound(43123))
            DatagramSocket(InetSocketAddress(loop, handoff.relayPort)).use {
                assertEquals(handoff.relayPort, it.localPort)
            }
        }
    }

    @Test
    fun throwingGenerationCheckBeforeOrAfterBindClosesSocket() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            for (failOn in 1..2) {
                var checks = 0
                var armed = false
                val handoff = assertNotNull(
                    PersonalVpnRelayPortHandoff.create(SocketProtector { true }) {
                        if (armed && ++checks == failOn) error("synthetic generation failure")
                        true
                    },
                )
                handoff.use {
                    armed = true
                    assertFailsWith<IllegalStateException> { handoff.relaySocketBound(peer.localPort) }
                    armed = false
                    assertFalse(handoff.relaySocketBound(peer.localPort))
                    assertNull(handoff.takeSocket())
                    DatagramSocket(InetSocketAddress(loop, handoff.relayPort)).use {
                        assertEquals(handoff.relayPort, it.localPort)
                    }
                }
            }
        }
    }

    @Test
    fun lossDuringTransferClosesBoundReservation() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            var current = true
            val handoff = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { true }) { current })
            handoff.use {
                assertTrue(handoff.relaySocketBound(peer.localPort))
                current = false
                assertNull(handoff.takeSocket())
                current = true
                assertNull(handoff.takeSocket())
                DatagramSocket(InetSocketAddress(loop, handoff.relayPort)).use {
                    assertEquals(handoff.relayPort, it.localPort)
                }
            }
        }
    }

    @Test
    fun transferredSocketRemainsCallerOwnedOnObservedLoss() {
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            var current = true
            val handoff = assertNotNull(PersonalVpnRelayPortHandoff.create(SocketProtector { true }) { current })
            handoff.use {
                assertTrue(handoff.relaySocketBound(peer.localPort))
                assertNotNull(handoff.takeSocket()).use { socket ->
                    current = false
                    assertFalse(handoff.protect(42))
                    assertFalse(socket.isClosed)
                    handoff.retireRuntimeSocket()
                    assertTrue(socket.isClosed)
                }
            }
        }
    }
}
