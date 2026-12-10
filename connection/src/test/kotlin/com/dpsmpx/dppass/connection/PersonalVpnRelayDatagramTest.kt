package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayDatagram.Result
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayDatagramTest {
    private val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private fun udp() = DatagramSocket(InetSocketAddress(loop, 0)).apply { soTimeout = 2_000 }
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey

    private fun connect(a: DatagramSocket, b: DatagramSocket) {
        a.connect(loop, b.localPort)
        b.connect(loop, a.localPort)
    }

    private fun send(socket: DatagramSocket, data: ByteArray) {
        socket.send(DatagramPacket(data, data.size, socket.remoteSocketAddress))
    }

    private fun receive(socket: DatagramSocket): ByteArray {
        val p = DatagramPacket(ByteArray(4096), 4096)
        socket.receive(p)
        return p.data.copyOf(p.length)
    }

    @Test fun realUdpDatagramsTravelBothDirectionsThroughPairScopedRelay() {
        PersonalVpnRelay().use { relay ->
            val p = assertNotNull(relay.provision(key(), key()))
            val c = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
            val s = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, p.serverCapability))
            val cx = PersonalVpnRelayExchange(relay, c)
            val sx = PersonalVpnRelayExchange(relay, s)
            udp().use { client ->
                udp().use { clientBridge ->
                    udp().use { server ->
                        udp().use { serverBridge ->
                            connect(client, clientBridge)
                            connect(server, serverBridge)
                            val ca = assertNotNull(
                                PersonalVpnRelayDatagram.create(clientBridge) { kind, payload ->
                                    PersonalVpnRelayFrames.decode(cx.exchange(PersonalVpnRelayFrames.encode(kind, payload)))
                                },
                            )
                            val sa = assertNotNull(
                                PersonalVpnRelayDatagram.create(serverBridge) { kind, payload ->
                                    PersonalVpnRelayFrames.decode(sx.exchange(PersonalVpnRelayFrames.encode(kind, payload)))
                                },
                            )
                            ca.use {
                                sa.use {
                                    assertEquals(Result.IDLE, ca.upload())
                                    assertEquals(Result.IDLE, sa.download())
                                    for (n in listOf(32, 148, 2048)) {
                                        val payload = ByteArray(n) { it.toByte() }
                                        send(client, payload)
                                        assertEquals(Result.FORWARDED, ca.upload())
                                        assertEquals(Result.FORWARDED, sa.download())
                                        assertContentEquals(payload, receive(server))
                                        send(server, payload)
                                        assertEquals(Result.FORWARDED, sa.upload())
                                        assertEquals(Result.FORWARDED, ca.download())
                                        assertContentEquals(payload, receive(client))
                                    }
                                    send(client, ByteArray(2049))
                                    assertEquals(Result.DROPPED, ca.upload())
                                    send(client, ByteArray(31))
                                    assertEquals(Result.DROPPED, ca.upload())
                                    assertEquals(Result.IDLE, sa.download())
                                    udp().use { stranger ->
                                        val wire = ByteArray(64)
                                        stranger.send(DatagramPacket(wire, wire.size, loop, clientBridge.localPort))
                                        assertEquals(Result.IDLE, ca.upload())
                                    }
                                    assertTrue(relay.revoke(p.pair))
                                    // Core frames intentionally conflate revoke and empty.
                                    assertEquals(Result.IDLE, ca.download())
                                }
                            }
                            assertTrue(clientBridge.isClosed)
                            assertTrue(serverBridge.isClosed)
                        }
                    }
                }
            }
        }
    }

    @Test fun ambiguousTransportFailureClosesSocketWithoutRetry() {
        udp().use { peer ->
            udp().use { bridge ->
                assertNull(PersonalVpnRelayDatagram.create(bridge) { _, _ -> null })
                connect(peer, bridge)
                var calls = 0
                val adapter = assertNotNull(PersonalVpnRelayDatagram.create(bridge) { _, _ -> calls++; null })
                send(peer, ByteArray(64))
                assertEquals(Result.FAILED, adapter.upload())
                assertEquals(Result.CLOSED, adapter.upload())
                assertEquals(Result.CLOSED, adapter.download())
                assertEquals(1, calls)
                assertTrue(bridge.isClosed)
                adapter.close()
            }
        }
    }

    @Test fun rejectsWildcardBindAndUnexpectedResponse() {
        DatagramSocket(0).use { wildcard ->
            assertNull(PersonalVpnRelayDatagram.create(wildcard) { _, _ -> null })
        }
        udp().use { peer ->
            udp().use { bridge ->
                connect(peer, bridge)
                val adapter = assertNotNull(
                    PersonalVpnRelayDatagram.create(bridge) { _, _ ->
                        PersonalVpnRelayFrames.decode(PersonalVpnRelayFrames.encode(Kind.ACCEPTED))
                    },
                )
                assertEquals(Result.FAILED, adapter.download())
                assertTrue(bridge.isClosed)
            }
        }
    }

    @Test
    fun malformedTypedRepliesFailClosedWithoutRetry() {
        val cases = listOf(
            Kind.SEND to PersonalVpnRelayFrames.Frame(Kind.ACCEPTED, byteArrayOf(1)),
            Kind.SEND to PersonalVpnRelayFrames.Frame(Kind.UNAVAILABLE, byteArrayOf(1)),
            Kind.RECEIVE to PersonalVpnRelayFrames.Frame(Kind.UNAVAILABLE, byteArrayOf(1)),
            Kind.RECEIVE to PersonalVpnRelayFrames.Frame(Kind.DATAGRAM, ByteArray(31)),
            Kind.RECEIVE to PersonalVpnRelayFrames.Frame(Kind.DATAGRAM, ByteArray(2049)),
            Kind.SEND_RECEIVE to PersonalVpnRelayFrames.Frame(Kind.ACCEPTED, byteArrayOf(1)),
            Kind.SEND_RECEIVE to PersonalVpnRelayFrames.Frame(Kind.UNAVAILABLE, byteArrayOf(1)),
            Kind.SEND_RECEIVE to PersonalVpnRelayFrames.Frame(Kind.ACCEPTED_DATAGRAM, ByteArray(31)),
            Kind.SEND_RECEIVE to PersonalVpnRelayFrames.Frame(Kind.DROPPED_DATAGRAM, ByteArray(2049)),
            Kind.BATCH to PersonalVpnRelayFrames.Frame(Kind.BATCH_RESULT, ByteArray(2)),
            Kind.BATCH to PersonalVpnRelayFrames.Frame(Kind.BATCH_RESULT, ByteArray(PersonalVpnRelayBatch.MAX_PAYLOAD + 1)),
        )
        for ((operation, malformed) in cases) {
            udp().use { peer ->
                udp().use { bridge ->
                    connect(peer, bridge)
                    var calls = 0
                    val adapter = assertNotNull(
                        PersonalVpnRelayDatagram.create(bridge) { kind, _ ->
                            assertEquals(operation, kind)
                            calls++
                            malformed
                        },
                    )
                    adapter.use {
                        if (operation != Kind.RECEIVE) send(peer, ByteArray(64))
                        val result = when (operation) {
                            Kind.SEND -> adapter.upload()
                            Kind.RECEIVE -> adapter.download()
                            Kind.SEND_RECEIVE -> adapter.duplexStep().first
                            Kind.BATCH -> adapter.batchStep().upload
                            else -> error("unexpected operation")
                        }
                        assertEquals(Result.FAILED, result, operation.name)
                        assertTrue(bridge.isClosed, operation.name)
                        assertEquals(Result.CLOSED, adapter.upload())
                        assertEquals(Result.CLOSED, adapter.download())
                        assertEquals(1, calls, operation.name)
                    }
                }
            }
        }
    }

    @Test
    fun validEmptyTypedRepliesKeepExistingSemantics() {
        udp().use { peer ->
            udp().use { bridge ->
                connect(peer, bridge)
                val adapter = assertNotNull(
                    PersonalVpnRelayDatagram.create(bridge) { kind, _ ->
                        PersonalVpnRelayFrames.Frame(
                            if (kind == Kind.RECEIVE) Kind.UNAVAILABLE else Kind.ACCEPTED,
                            ByteArray(0),
                        )
                    },
                )
                adapter.use {
                    send(peer, ByteArray(64))
                    assertEquals(Result.FORWARDED, adapter.upload())
                    assertEquals(Result.IDLE, adapter.download())
                    send(peer, ByteArray(64))
                    assertEquals(Result.FORWARDED to Result.IDLE, adapter.duplexStep())
                }
            }
        }
    }
}
