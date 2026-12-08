package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.engine.SocketProtector
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayRuntimeOwnerTest {
    private fun reply(kind: Kind, bytes: ByteArray = ByteArray(0)) =
        assertNotNull(PersonalVpnRelayFrames.decode(PersonalVpnRelayFrames.encode(kind, bytes)))

    @Test fun attachesOnceBeforeNativeCallbackAndPumpsExactPeer() = runBlocking {
        val attaches = AtomicInteger()
        val sent = ConcurrentLinkedQueue<Int>()
        val received = AtomicInteger()
        val detach = AtomicInteger()
        val transport = object : PersonalVpnRelaySession.Transport {
            override fun attach(): Boolean { attaches.incrementAndGet(); return true }
            override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = when (kind) {
                Kind.SEND -> { sent.add(payload.size); reply(Kind.ACCEPTED) }
                Kind.RECEIVE -> if (sent.isNotEmpty() && received.compareAndSet(0, 1)) {
                    reply(Kind.DATAGRAM, ByteArray(64) { 9 })
                } else {
                    reply(Kind.UNAVAILABLE)
                }
                Kind.DETACH -> { detach.incrementAndGet(); reply(Kind.ACCEPTED) }
                else -> error("unexpected")
            }
        }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                assertFalse(owner.relaySocketBound(peer.localPort))
                assertTrue(owner.claimRuntime())
                assertFalse(owner.claimRuntime())
                val pump = async { owner.pump() }
                try {
                    assertTrue(owner.relaySocketBound(peer.localPort))
                    val bytes = ByteArray(64) { 8 }
                    peer.send(DatagramPacket(bytes, bytes.size, loop, owner.relayPort))
                    withTimeout(3_000) {
                        while (received.get() == 0) delay(10)
                    }
                    peer.soTimeout = 2_000
                    val packet = DatagramPacket(ByteArray(128), 128)
                    peer.receive(packet)
                    assertEquals(64, packet.length)
                    assertEquals(owner.relayPort, packet.port)
                    assertEquals(1, attaches.get())
                    assertEquals(listOf(64), sent.toList())
                    assertTrue(owner.ready())
                    owner.requestStop()
                    assertEquals(PersonalVpnRelaySession.Cleanup.CONFIRMED, withTimeout(3_000) { pump.await() })
                    assertEquals(1, detach.get())
                    assertFalse(owner.current())
                } finally {
                    owner.close()
                    pump.cancel()
                }
            }
        }
    }

    @Test fun refusedAttachNeverCreatesOwner() {
        val transport = object : PersonalVpnRelaySession.Transport {
            override fun attach() = false
            override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = error("no exchange")
        }
        assertNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
    }
}
