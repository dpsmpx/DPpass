package com.dpsmpx.dppass.engine.xray

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Authenticated dispatcher counters; not proof of a current handshake.
 * Each snapshot is tied to one worker generation by the Android owner. */
data class PersonalVpnTraffic(val slot: Int, val uplink: Long, val downlink: Long) {
    companion object {
        fun decode(bytes: ByteArray): List<PersonalVpnTraffic>? {
            if (bytes.size !in 19..274 || bytes[0] != 1.toByte()) return null
            val count = bytes[1].toInt() and 255
            if (count !in 1..16 || bytes.size != 2 + count * 17) return null
            val input = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            input.position(2)
            val peers = ArrayList<PersonalVpnTraffic>(count)
            repeat(count) {
                val slot = input.get().toInt() and 255
                val up = input.long
                val down = input.long
                if (slot !in 2..17 || up < 0 || down < 0 || peers.any { it.slot == slot }) return null
                peers += PersonalVpnTraffic(slot, up, down)
            }
            return peers.sortedBy { it.slot }
        }
    }
}
