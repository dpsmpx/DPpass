package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.ManualClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class PersonalVpnClientRecoveryWindowTest {
    @Test fun unstableNetworkDoesNotConsumeAttemptAndStableOneDoes() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        val choices = listOf(null, "wifi", "mobile", null, "wifi", "wifi", "wifi")
        var index = 0
        assertEquals("wifi", window.await({ choices[index++] }, { true }, { true }))
        assertEquals(6_000L, clock.nowMillis())
        repeat(2) {
            assertEquals("mobile", window.await({ "mobile" }, { true }, { true }))
        }
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test fun noValidatedNetworkTimesOutWithoutSpendingAttempt() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        assertNull(window.await({ "wifi" }, { false }, { true }))
        assertEquals(60_000L, clock.nowMillis())
        assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
    }

    @Test fun stopCancellationAndFrozenClockAreBounded(): Unit = runBlocking {
        val clock = ManualClock()
        var samples = 0
        val frozen = PersonalVpnClientRecoveryWindow(clock) {}
        assertNull(frozen.await({ samples++; "wifi" }, { true }, { true }))
        assertEquals(60, samples)
        assertNull(frozen.await({ error("stopped") }, { true }, { false }))
        val cancelled = PersonalVpnClientRecoveryWindow(clock) { throw CancellationException("fixture") }
        assertFailsWith<CancellationException> { cancelled.await({ "wifi" }, { true }, { true }) }
        Unit
    }
}
