package com.dpsmpx.dppass.engine.xray

import java.nio.ByteBuffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class PersonalVpnTrafficTest {
    @Test fun validatesVersionSlotCountAndMonotonicCounterRange() {
        val b = ByteBuffer.allocate(36).put(1).put(2)
            .put(3).putLong(10).putLong(20).put(2).putLong(0).putLong(8).array()
        assertEquals(listOf(PersonalVpnTraffic(2, 0, 8), PersonalVpnTraffic(3, 10, 20)), PersonalVpnTraffic.decode(b))
        assertNull(PersonalVpnTraffic.decode(b.copyOf(35)))
        assertNull(PersonalVpnTraffic.decode(b.copyOf().apply { this[0] = 2 }))
        assertNull(PersonalVpnTraffic.decode(b.copyOf().apply { this[19] = 3 }))
        assertNull(PersonalVpnTraffic.decode(b.copyOf().apply { this[3] = 0xff.toByte() }))
    }

    private fun snapshot(vararg peers: PersonalVpnTraffic): ByteArray {
        val b = ByteBuffer.allocate(2 + peers.size * 17).put(1).put(peers.size.toByte())
        peers.forEach { b.put(it.slot.toByte()).putLong(it.uplink).putLong(it.downlink) }
        return b.array()
    }

    @Test
    fun singlePeerAtMinimumSlotAndZeroCounters() {
        val peer = PersonalVpnTraffic(2, 0, 0)
        assertEquals(listOf(peer), PersonalVpnTraffic.decode(snapshot(peer)))
    }

    @Test
    fun maximumPeerCountAndCounters() {
        val peers = (2..17).map { PersonalVpnTraffic(it, Long.MAX_VALUE, Long.MAX_VALUE) }
        assertEquals(peers, PersonalVpnTraffic.decode(snapshot(*peers.reversed().toTypedArray())))
    }

    @Test
    fun invalidCountAndTrailingDataAreRejected() {
        assertNull(PersonalVpnTraffic.decode(snapshot()))
        val wire = snapshot(PersonalVpnTraffic(2, 1, 1))
        assertNull(PersonalVpnTraffic.decode(wire + byteArrayOf(0)))
        assertNull(PersonalVpnTraffic.decode(wire.copyOf().apply { this[1] = 2 }))
        assertNull(PersonalVpnTraffic.decode(snapshot(*(2..18).map { PersonalVpnTraffic(it, 0, 0) }.toTypedArray())))
    }

    @Test
    fun outOfRangeSlotAndNegativeDownlinkAreRejected() {
        for (slot in listOf(0, 1, 18, 255)) {
            assertNull(PersonalVpnTraffic.decode(snapshot(PersonalVpnTraffic(slot, 0, 0))))
        }
        assertNull(PersonalVpnTraffic.decode(snapshot(PersonalVpnTraffic(2, 0, -1))))
    }
}
