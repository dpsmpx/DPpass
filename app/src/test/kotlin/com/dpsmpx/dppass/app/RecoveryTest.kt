package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Расписание восстановления (D-113): пауза растёт и упирается в предел, уведомление — не с первой попытки. */
class RecoveryTest {
    @Test
    fun delayGrowsAndIsCapped() {
        assertEquals(listOf(5_000L, 10_000L, 20_000L, 40_000L, 60_000L, 60_000L), (0..5).map(Recovery::delayMillis))
        assertEquals(60_000L, Recovery.delayMillis(1_000), "огромное число попыток не переполняет сдвиг")
        assertEquals(5_000L, Recovery.delayMillis(-3))
    }

    @Test
    fun recoveryNeedsAnUninterruptedNetworkEvenIfTheSameHandleReturns() = runBlocking {
        val epoch = NetworkProbeEpoch()
        var handle: Long? = 7L
        val current = { handle }
        suspend fun wait(settle: Boolean, change: () -> Unit): Boolean {
            val network = assertNotNull(epoch.begin(current))
            return Recovery.waitForAttempt(epoch, network, current, settle, failed = 2) { delay ->
                assertEquals(if (settle) 3_000L else 20_000L, delay)
                change()
            }
        }
        assertFalse(wait(true) { epoch.changed() })
        assertFalse(wait(true) { handle = 8L })
        assertTrue(wait(true) {})
        assertFalse(wait(false) { handle = null })
    }

    @Test
    fun successfulRestartWithoutNetworkMustKeepWaiting() {
        assertEquals(
            Recovery.AttemptResult.WAIT_FOR_NETWORK,
            Recovery.afterAttempt(connected = true, blockedFailure = false, networkUp = false),
            "ядро сообщило Connected, но сеть уже пропала",
        )
        assertEquals(
            Recovery.AttemptResult.RESTORED,
            Recovery.afterAttempt(connected = true, blockedFailure = false, networkUp = true),
        )
        assertEquals(
            Recovery.AttemptResult.WAIT_FOR_NETWORK,
            Recovery.afterAttempt(connected = false, blockedFailure = true, networkUp = false),
            "сбой из-за отсутствия сети не засчитывается серверу",
        )
        assertEquals(
            Recovery.AttemptResult.RETRY,
            Recovery.afterAttempt(connected = false, blockedFailure = true, networkUp = true),
        )
        assertEquals(
            Recovery.AttemptResult.STOP,
            Recovery.afterAttempt(connected = false, blockedFailure = false, networkUp = false),
            "если туннеля больше нет, восстановление заканчивается",
        )
    }

    @Test
    fun userIsToldOnlyAfterSeveralFailures() {
        assertTrue(Recovery.NOTIFY_AFTER >= 2, "одна неудача при вернувшейся сети — ещё не повод беспокоить")
        assertTrue(Recovery.SETTLE_MILLIS > 0)
    }
}
