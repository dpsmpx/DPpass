package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnServerRelayTest {
    private fun frame(kind: Kind, payload: ByteArray = ByteArray(0)) =
        assertNotNull(PersonalVpnRelayFrames.decode(PersonalVpnRelayFrames.encode(kind, payload)))

    @Test fun lanAdapterRejectsNonLocalOrUnconfirmedAddressBeforeAttach() {
        val transport = object : PersonalVpnRelaySession.Transport {
            override fun attach(): Boolean = error("unconfirmed address must not attach")
            override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = error("unexpected")
        }
        for (ip in listOf("127.0.0.1", "0.0.0.0", "8.8.8.8", "10.214.128.2", "::1", "example.test")) {
            assertNull(PersonalVpnServerRelay.openLan(51820, ip, transport) { true })
        }
        assertNull(PersonalVpnServerRelay.openLan(51820, "192.168.1.12", transport) { false })
    }

    @Test fun fixedWorkerReceivesAndReturnsDatagramsThroughOneAttach() {
        val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(InetSocketAddress(loop, 0)).use { worker ->
            var current = true
            var attaches = 0
            var receives = 0
            val sent = mutableListOf<ByteArray>()
            val transport = object : PersonalVpnRelaySession.Transport {
                override fun attach(): Boolean { attaches++; return true }
                override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = when (kind) {
                    Kind.RECEIVE -> if (receives++ == 0) frame(Kind.DATAGRAM, ByteArray(64) { 1 }) else frame(Kind.UNAVAILABLE)
                    Kind.SEND -> { sent.add(payload.copyOf()); frame(Kind.ACCEPTED) }
                    else -> error("stale worker must not detach")
                }
            }
            assertNull(PersonalVpnServerRelay.open(0, transport) { true })
            val session = assertNotNull(PersonalVpnServerRelay.open(worker.localPort, transport) { current })
            session.use {
                assertEquals(PersonalVpnRelaySession.State.ACTIVE, session.step().state)
                worker.soTimeout = 2_000
                val packet = DatagramPacket(ByteArray(128), 128)
                worker.receive(packet)
                assertEquals(64, packet.length)
                assertEquals(session.localPort, packet.port)
                val response = ByteArray(64) { 2 }
                worker.send(DatagramPacket(response, response.size, loop, packet.port))
                assertEquals(PersonalVpnRelaySession.State.ACTIVE, session.step().state)
                assertTrue(sent.single().contentEquals(response))
                assertEquals(1, attaches)
                current = false
                assertEquals(PersonalVpnRelaySession.State.STALE, session.step().state)
                assertEquals(PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED, session.stop())
            }
        }
    }
}
