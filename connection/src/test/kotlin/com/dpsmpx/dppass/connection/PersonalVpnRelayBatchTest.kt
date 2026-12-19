package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.core.ManualClock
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

class PersonalVpnRelayBatchTest {
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
    private fun packets() = List(4) { n -> ByteArray(2048) { n.toByte() } }

    @Test fun codecBoundsAndPartialAcceptancePreserveFifo() {
        val wire = PersonalVpnRelayBatch.request(packets())
        assertEquals(4, assertNotNull(PersonalVpnRelayBatch.parseRequest(wire)).size)
        assertNull(PersonalVpnRelayBatch.parseRequest(wire + byteArrayOf(0)))
        assertNull(PersonalVpnRelayBatch.parseRequest(wire.copyOf(wire.size - 1)))
        assertNull(PersonalVpnRelayBatch.parseRequest(wire.copyOf().also { it[0] = 5 }))
        val clock = ManualClock()
        PersonalVpnRelay(clock).use { relay ->
            val p = assertNotNull(relay.provision(key(), key()))
            val a = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
            val b = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, p.serverCapability))
            repeat(PersonalVpnRelay.MAX_QUEUE - 2) { assertTrue(relay.send(a, ByteArray(64) { 9 })) }
            assertTrue(relay.send(b, ByteArray(64) { 7 }))
            val result = relay.batch(a, packets())
            assertEquals(3, result.accepted)
            assertContentEquals(ByteArray(64) { 7 }, result.incoming.single())
            repeat(PersonalVpnRelay.MAX_QUEUE - 2) { assertContentEquals(ByteArray(64) { 9 }, relay.receive(b)) }
            assertContentEquals(packets()[0], relay.receive(b))
            assertContentEquals(packets()[1], relay.receive(b))
            assertNull(relay.receive(b))
            clock.advance(PersonalVpnRelay.WINDOW_MS)
            repeat(PersonalVpnRelay.MAX_OPERATIONS_PER_WINDOW) { relay.receive(a) }
            assertEquals(0, relay.batch(a, packets()).accepted)
        }
    }

    @Test fun apiOnlyAcceptsBatchOnDedicatedPathAndSessionMovesFourPackets() {
        PersonalVpnRelay().use { relay ->
            val p = assertNotNull(relay.provision(key(), key()))
            val api = PersonalVpnRelayApi(relay)
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            fun udp() = DatagramSocket(InetSocketAddress(loop, 0)).apply { soTimeout = 2_000 }
            fun transport(secret: com.dpsmpx.dppass.diagnostics.Secret) = object : PersonalVpnRelaySession.Transport {
                override val batching = true
                override fun attach() = api.post(PersonalVpnRelayApi.ATTACH, secret, byteArrayOf(1)).status == 200
                override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
                    val path = if (kind == Kind.BATCH) PersonalVpnRelayApi.BATCH else PersonalVpnRelayApi.EXCHANGE
                    val reply = api.post(path, secret, PersonalVpnRelayFrames.encode(kind, payload))
                    return if (reply.status == 200) PersonalVpnRelayFrames.decode(reply.body()) else null
                }
            }
            udp().use { a ->
                udp().use { ab ->
                    udp().use { b ->
                        udp().use { bb ->
                            a.connect(loop, ab.localPort); ab.connect(loop, a.localPort)
                            b.connect(loop, bb.localPort); bb.connect(loop, b.localPort)
                            val client = assertNotNull(PersonalVpnRelaySession.start(ab, transport(p.clientCapability)) { true })
                            val server = assertNotNull(PersonalVpnRelaySession.start(bb, transport(p.serverCapability)) { true })
                            client.use {
                                server.use {
                                    val wire = PersonalVpnRelayFrames.encode(Kind.BATCH, PersonalVpnRelayBatch.request(packets()))
                                    assertEquals(400, api.post(PersonalVpnRelayApi.EXCHANGE, p.clientCapability, wire).status)
                                    assertEquals(
                                        400,
                                        api.post(PersonalVpnRelayApi.BATCH, p.clientCapability, PersonalVpnRelayFrames.encode(Kind.RECEIVE)).status,
                                    )
                                    for (packet in packets()) a.send(DatagramPacket(packet, packet.size, a.remoteSocketAddress))
                                    val uploaded = client.step()
                                    assertEquals(PersonalVpnRelayDatagram.Result.FORWARDED, uploaded.upload)
                                    assertEquals(4, uploaded.sentPackets)
                                    assertEquals(0, uploaded.droppedPackets)
                                    val downloaded = server.step()
                                    assertEquals(PersonalVpnRelayDatagram.Result.FORWARDED, downloaded.download)
                                    assertEquals(4, downloaded.receivedPackets)
                                    for (expected in packets()) {
                                        val received = DatagramPacket(ByteArray(2048), 2048)
                                        b.receive(received)
                                        assertContentEquals(expected, received.data.copyOf(received.length))
                                    }
                                    assertEquals(PersonalVpnRelayDatagram.Result.IDLE, server.step().download)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
