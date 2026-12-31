package com.dpsmpx.dppass.connection

import kotlin.test.Test
import kotlin.test.assertEquals

class PersonalVpnRelayPollPaceTest {
    @Test fun idleBackoffAndBurstRecoveryAreBounded() {
        val pace = PersonalVpnRelayPollPace()
        assertEquals(10, pace.waitMillis)
        repeat(4) { pace.observe(0, 0) }
        assertEquals(20, pace.waitMillis)
        repeat(100) { pace.observe(0, 0) }
        assertEquals(40, pace.waitMillis)
        pace.observe(0, 1)
        assertEquals(10, pace.waitMillis)
        pace.observe(4, 0)
        assertEquals(1, pace.waitMillis)
        pace.observe(0, 4)
        assertEquals(1, pace.waitMillis)
        pace.observe(0, 0)
        assertEquals(10, pace.waitMillis)
    }
}
