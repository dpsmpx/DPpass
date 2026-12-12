package com.dpsmpx.dppass.engine.xray

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.nio.Buffer
import java.nio.ByteBuffer
import java.security.SecureRandom

/** RFC 8489 Binding subset (D-170). No implicit DNS or default servers.
 * A response proves only the observed mapping at the specified observer. */
object PersonalVpnStun {
    private const val COOKIE = 0x2112A442
    private const val MAX = 1024

    class Request internal constructor(private val transaction: ByteArray) {
        fun wire(): ByteArray = ByteBuffer.allocate(20)
            .putShort(1).putShort(0).putInt(COOKIE).put(transaction).array()

        fun decode(response: ByteArray): InetSocketAddress? {
            if (response.size !in 20..MAX) return null
            val b = ByteBuffer.wrap(response)
            // Buffer.position(int) is available on API 26; the covariant ByteBuffer method is not.
            val cursor: Buffer = b
            if (b.short.toInt() != 0x0101) return null
            val size = b.short.toInt() and 65535
            if (size != response.size - 20 || size % 4 != 0 || b.int != COOKIE) return null
            if (!ByteArray(12).also { b.get(it) }.contentEquals(transaction)) return null
            var mapping: InetSocketAddress? = null
            val mask = ByteBuffer.allocate(16).putInt(COOKIE).put(transaction).array()
            while (b.hasRemaining()) {
                if (b.remaining() < 4) return null
                val type = b.short.toInt() and 65535
                val length = b.short.toInt() and 65535
                val padded = (length + 3) and -4
                if (padded > b.remaining()) return null
                val end = b.position() + padded
                if (type == 0x0020) {
                    if (mapping != null || length !in listOf(8, 20) || b.get() != 0.toByte()) return null
                    val family = b.get().toInt()
                    if ((family == 1 && length != 8) || (family == 2 && length != 20) || family !in 1..2) return null
                    val port = (b.short.toInt() and 65535) xor (COOKIE ushr 16)
                    if (port == 0) return null
                    val ip = ByteArray(length - 4)
                    b.get(ip)
                    for (i in ip.indices) ip[i] = (ip[i].toInt() xor mask[i].toInt()).toByte()
                    val address = InetAddress.getByAddress(ip)
                    if (address.isAnyLocalAddress || address.isMulticastAddress || address.isLoopbackAddress) return null
                    mapping = InetSocketAddress(address, port)
                } else if (type < 0x8000 && type != 0x0001) {
                    // Unknown comprehension-required attribute: do not infer a mapping.
                    return null
                }
                cursor.position(end)
            }
            return mapping
        }
    }

    fun request(random: SecureRandom = SecureRandom()): Request = Request(ByteArray(12).also(random::nextBytes))

    data class Observation(val observer: InetSocketAddress, val mapped: InetSocketAddress?)
    enum class Mapping { NO_RESPONSE, INSUFFICIENT_EVIDENCE, STABLE_IN_SAMPLE, DESTINATION_DEPENDENT }
    data class Result(val observations: List<Observation>, val mapping: Mapping, val carrierRangeObserved: Boolean)

    /**
     * Caller supplies and owns a fresh already-bound/protected diagnostic
     * UDP socket. The same socket is used for 1..3 explicitly supplied
     * numeric observers. This must not be a live WireGuard listener.
     * Each observer gets one bounded attempt; no automatic retries.
     */
    fun probe(socket: DatagramSocket, observers: List<InetSocketAddress>, timeoutMillis: Int = 800): Result? {
        if (socket.isClosed || !socket.isBound || socket.isConnected || socket.localAddress.isAnyLocalAddress ||
            observers.size !in 1..3 || observers.distinct().size != observers.size ||
            observers.any { it.isUnresolved || it.port == 0 || it.address.isAnyLocalAddress || it.address.isMulticastAddress } ||
            timeoutMillis !in 100..1500
        ) {
            return null
        }
        val oldTimeout = socket.soTimeout
        val results = ArrayList<Observation>()
        val local = socket.localAddress
        try {
            socket.soTimeout = timeoutMillis
            for (observer in observers) {
                val req = request()
                val wire = req.wire()
                val mapped = try {
                    // Connected socket filters unexpected response sources in the OS;
                    // still check the actual datagram and transaction independently.
                    socket.connect(observer)
                    socket.send(DatagramPacket(wire, wire.size))
                    val packet = DatagramPacket(ByteArray(MAX + 1), MAX + 1)
                    socket.receive(packet)
                    if (packet.socketAddress == observer && packet.length <= MAX) req.decode(packet.data.copyOf(packet.length)) else null
                } catch (_: SocketTimeoutException) {
                    null
                } catch (_: java.io.IOException) {
                    null
                } finally {
                    socket.disconnect()
                }
                results += Observation(observer, mapped)
            }
        } catch (_: java.io.IOException) {
            return null
        } finally {
            if (!socket.isClosed) socket.soTimeout = oldTimeout
        }
        return classify(local, results)
    }

    /** Stable observed mappings are not proof of endpoint-independent NAT.
     * Shared-address range is evidence, not proof of carrier ownership. */
    fun classify(local: InetAddress, observations: List<Observation>): Result {
        val mapped = observations.mapNotNull { it.mapped }
        val mapping = when {
            mapped.isEmpty() -> Mapping.NO_RESPONSE
            mapped.distinct().size > 1 -> Mapping.DESTINATION_DEPENDENT
            observations.filter { it.mapped != null }.map { it.observer.address }.distinct().size < 2 -> Mapping.INSUFFICIENT_EVIDENCE
            else -> Mapping.STABLE_IN_SAMPLE
        }
        val bytes = local.address
        val shared = bytes.size == 4 && (bytes[0].toInt() and 255) == 100 && (bytes[1].toInt() and 0xc0) == 64
        return Result(observations.toList(), mapping, shared)
    }
}
