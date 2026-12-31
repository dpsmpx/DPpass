package com.dpsmpx.dppass.engine.xray

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnStunTest {
    private val cookie = 0x2112A442
    private fun ip(vararg octets: Int) = InetAddress.getByAddress(octets.map { it.toByte() }.toByteArray())
    private fun response(request: ByteArray, mapped: InetAddress, port: Int): ByteArray {
        val addr = mapped.address
        val tx = request.copyOfRange(8, 20)
        val mask = ByteBuffer.allocate(16).putInt(cookie).put(tx).array()
        val length = 4 + addr.size
        return ByteBuffer.allocate(24 + length).putShort(0x0101).putShort((4 + length).toShort()).putInt(cookie).put(tx)
            .putShort(0x0020).putShort(length.toShort()).put(0).put((if (addr.size == 4) 1 else 2).toByte())
            .putShort((port xor (cookie ushr 16)).toShort())
            .put(ByteArray(addr.size) { i -> (addr[i].toInt() xor mask[i].toInt()).toByte() }).array()
    }

    @Test fun validatesIpv4AndIpv6TransactionAndLength() {
        val req = PersonalVpnStun.request()
        val address = ip(203, 0, 113, 9)
        val r = response(req.wire(), address, 43123)
        assertEquals(InetSocketAddress(address, 43123), req.decode(r))
        assertNull(PersonalVpnStun.request().decode(r))
        assertNull(req.decode(r.copyOf(r.size - 1)))
        assertNull(req.decode(r.copyOf().apply { this[0] = 2 }))
        val v6 = InetAddress.getByAddress(ByteArray(16).apply { this[0] = 0x20; this[1] = 1; this[15] = 1 })
        assertEquals(InetSocketAddress(v6, 43123), req.decode(response(req.wire(), v6, 43123)))
    }

    @Test fun sameSocketObservesTwoLocalFixtureObserversWithoutPublicNetwork() {
        val bind = ip(127, 0, 0, 1)
        DatagramSocket(0, bind).use { a ->
            DatagramSocket(0, ip(127, 0, 0, 2)).use { b ->
                val mapped = ip(203, 0, 113, 9)
                fun serve(s: DatagramSocket, port: Int) = thread(isDaemon = true) {
                    s.soTimeout = 2_000
                    val p = DatagramPacket(ByteArray(128), 128)
                    s.receive(p)
                    val reply = response(p.data.copyOf(p.length), mapped, port)
                    s.send(DatagramPacket(reply, reply.size, p.socketAddress))
                }
                val ta = serve(a, 43123)
                val tb = serve(b, 43124)
                DatagramSocket(0, bind).use { socket ->
                    val result = assertNotNull(
                        PersonalVpnStun.probe(socket, listOf(a.localSocketAddress as InetSocketAddress, b.localSocketAddress as InetSocketAddress)),
                    )
                    assertEquals(PersonalVpnStun.Mapping.DESTINATION_DEPENDENT, result.mapping)
                    assertTrue(!socket.isConnected)
                }
                ta.join(3_000)
                tb.join(3_000)
            }
        }
    }

    @Test fun oneObserverNeverProvesNatType() {
        val mapped = InetSocketAddress(ip(203, 0, 113, 9), 43123)
        val sample = listOf(PersonalVpnStun.Observation(InetSocketAddress(ip(192, 0, 2, 1), 3478), mapped))
        val r = PersonalVpnStun.classify(ip(100, 64, 0, 2), sample)
        assertTrue(r.carrierRangeObserved)
        assertEquals(PersonalVpnStun.Mapping.INSUFFICIENT_EVIDENCE, r.mapping)
    }

    private fun attribute(type: Int, body: ByteArray): ByteArray =
        ByteBuffer.allocate(4 + ((body.size + 3) and -4)).putShort(type.toShort()).putShort(body.size.toShort()).put(body).array()

    private fun withAttributes(wire: ByteArray, vararg attrs: ByteArray): ByteArray {
        val size = attrs.sumOf { it.size }
        val b = ByteBuffer.allocate(20 + size).put(wire, 0, 20)
        b.putShort(2, size.toShort())
        attrs.forEach { b.put(it) }
        return b.array()
    }

    @Test
    fun paddedOptionalAttributeBeforeMappingIsSkipped() {
        val req = PersonalVpnStun.request()
        val address = ip(203, 0, 113, 9)
        val wire = response(req.wire(), address, 43123)
        val mapping = wire.copyOfRange(20, wire.size)
        val optional = attribute(0x8022, byteArrayOf(1, 2, 3))
        assertEquals(InetSocketAddress(address, 43123), req.decode(withAttributes(wire, optional, mapping)))
    }

    @Test
    fun optionalAttributeAfterMappingIsSkipped() {
        val req = PersonalVpnStun.request()
        val address = ip(203, 0, 113, 9)
        val wire = response(req.wire(), address, 43123)
        val mapping = wire.copyOfRange(20, wire.size)
        assertEquals(InetSocketAddress(address, 43123), req.decode(withAttributes(wire, mapping, attribute(0x8022, byteArrayOf(1)))))
    }

    @Test
    fun duplicateMappingIsRejected() {
        val req = PersonalVpnStun.request()
        val wire = response(req.wire(), ip(203, 0, 113, 9), 43123)
        val mapping = wire.copyOfRange(20, wire.size)
        assertNull(req.decode(withAttributes(wire, mapping, mapping)))
    }

    @Test
    fun unknownRequiredAttributeIsRejected() {
        val req = PersonalVpnStun.request()
        val wire = response(req.wire(), ip(203, 0, 113, 9), 43123)
        assertNull(req.decode(withAttributes(wire, attribute(0x000f, byteArrayOf()), wire.copyOfRange(20, wire.size))))
    }

    @Test
    fun missingMappingIsRejected() {
        val req = PersonalVpnStun.request()
        val wire = response(req.wire(), ip(203, 0, 113, 9), 43123)
        assertNull(req.decode(withAttributes(wire, attribute(0x8022, byteArrayOf(1)))))
    }

    @Test
    fun truncatedAttributeBodyIsRejected() {
        val req = PersonalVpnStun.request()
        val wire = response(req.wire(), ip(203, 0, 113, 9), 43123)
        val truncated = attribute(0x8022, byteArrayOf(1, 2, 3)).copyOf(4)
        assertNull(req.decode(withAttributes(wire, wire.copyOfRange(20, wire.size), truncated)))
    }

    @Test
    fun zeroPortAndUnsupportedFamilyAreRejected() {
        val req = PersonalVpnStun.request()
        assertNull(req.decode(response(req.wire(), ip(203, 0, 113, 9), 0)))
        val wire = response(req.wire(), ip(203, 0, 113, 9), 43123)
        assertNull(req.decode(wire.copyOf().apply { this[25] = 3 }))
    }
}
