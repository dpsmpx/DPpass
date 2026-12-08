package com.dpsmpx.dppass.connection

/** Independent bounded batch wire format. Request: count, length/data entries.
 * Reply: outbound count, accepted bitmask, incoming count, length/data entries.
 * Lengths are unsigned big endian. Full decode precedes any queue mutation.
 */
internal object PersonalVpnRelayBatch {
    const val MAX_PACKETS = 4
    const val MAX_PAYLOAD = 3 + MAX_PACKETS * (2 + PersonalVpnRelay.MAX_DATAGRAM_BYTES)
    data class Reply(val count: Int, val accepted: Int, val incoming: List<ByteArray>)

    fun request(packets: List<ByteArray>): ByteArray = encode(byteArrayOf(packets.size.toByte()), packets)
    fun parseRequest(wire: ByteArray): List<ByteArray>? =
        if (wire.isEmpty()) null else parse(wire, 1, wire[0].toInt())

    fun reply(value: Reply): ByteArray {
        require(value.count in 0..MAX_PACKETS && value.accepted in 0 until (1 shl value.count))
        return encode(byteArrayOf(value.count.toByte(), value.accepted.toByte(), value.incoming.size.toByte()), value.incoming)
    }

    fun parseReply(wire: ByteArray): Reply? {
        if (wire.size < 3) return null
        val count = wire[0].toInt()
        val accepted = wire[1].toInt()
        if (count !in 0..MAX_PACKETS || accepted !in 0 until (1 shl count)) return null
        val incoming = parse(wire, 3, wire[2].toInt()) ?: return null
        return Reply(count, accepted, incoming)
    }

    private fun encode(prefix: ByteArray, packets: List<ByteArray>): ByteArray {
        require(
            packets.size <= MAX_PACKETS && packets.all {
                it.size in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES
            },
        )
        val result = ByteArray(prefix.size + packets.sumOf { 2 + it.size })
        prefix.copyInto(result)
        var at = prefix.size
        for (packet in packets) {
            result[at++] = (packet.size ushr 8).toByte()
            result[at++] = packet.size.toByte()
            packet.copyInto(result, at)
            at += packet.size
        }
        return result
    }

    private fun parse(wire: ByteArray, start: Int, count: Int): List<ByteArray>? {
        if (wire.size > MAX_PAYLOAD || count !in 0..MAX_PACKETS) return null
        var at = start
        val packets = ArrayList<ByteArray>(count)
        repeat(count) {
            if (wire.size - at < 2) return null
            val size = ((wire[at].toInt() and 255) shl 8) or (wire[at + 1].toInt() and 255)
            at += 2
            if (size !in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES ||
                wire.size - at < size
            ) {
                return null
            }
            packets.add(wire.copyOfRange(at, at + size))
            at += size
        }
        return packets.takeIf { at == wire.size }
    }
}
