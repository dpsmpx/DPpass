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
}
