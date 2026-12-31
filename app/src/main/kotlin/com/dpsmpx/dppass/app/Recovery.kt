package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

/**
 * Расписание восстановления соединения (D-113): пропала сеть или выбранный
 * сервер не отвечает, а автопереключение выключено — DPpass держит тот же
 * сервер и пробует снова, с растущей паузой, пока пользователь не решит иначе.
 * Чистая логика — без Android, чтобы расписание проверялось тестом на JVM.
 */
internal object Recovery {
    /** Исход попытки восстановления (D-113): не путать успех ядра с появлением сети. */
    enum class AttemptResult {
        RESTORED,
        WAIT_FOR_NETWORK,
        RETRY,
        STOP,
    }

    /** При отсутствии сети успешное подключение не завершает восстановление. Если TUN закрыт, ждать нечего. */
    fun afterAttempt(connected: Boolean, blockedFailure: Boolean, networkUp: Boolean): AttemptResult = when {
        !connected && !blockedFailure -> AttemptResult.STOP
        !networkUp -> AttemptResult.WAIT_FOR_NETWORK
        connected -> AttemptResult.RESTORED
        else -> AttemptResult.RETRY
    }

    /** D-210. Даже краткая потеря с возвратом того же handle прерывает паузу. */
    suspend fun waitForAttempt(
        epoch: NetworkProbeEpoch,
        network: NetworkProbeEpoch.Snapshot,
        current: () -> Long?,
        settle: Boolean,
        failed: Int,
        pollMillis: Long = Long.MAX_VALUE,
        pause: suspend (Long) -> Unit = { delay(it) },
    ): Boolean {
        require(pollMillis > 0)
        var remaining = if (settle) SETTLE_MILLIS else delayMillis(failed)
        while (remaining > 0) {
            val step = minOf(remaining, pollMillis)
            pause(step)
            currentCoroutineContext().ensureActive()
            val status = epoch.status(network, current)
            currentCoroutineContext().ensureActive()
            if (status != NetworkProbeEpoch.Status.CURRENT) return false
            remaining -= step
        }
        return true
    }

    /** Пауза после возвращения сети: Wi-Fi и мобильная сеть «мигают», переподключаться на первой секунде рано. */
    const val SETTLE_MILLIS = 3_000L

    /** Как часто смотреть, вернулась ли сеть, пока её нет. */
    const val NETWORK_POLL_MILLIS = 2_000L

    /** Как часто смотреть исход попытки подключения. */
    const val STATUS_POLL_MILLIS = 300L

    /** После стольких неудачных попыток при живой сети — уведомление с предложением сменить сервер. */
    const val NOTIFY_AFTER = 3

    private const val FIRST_MILLIS = 5_000L
    private const val MAX_MILLIS = 60_000L

    /** Пауза перед попыткой номер [failed] + 1: 5, 10, 20, 40 с, дальше — раз в минуту. */
    fun delayMillis(failed: Int): Long = (FIRST_MILLIS shl failed.coerceIn(0, 6)).coerceAtMost(MAX_MILLIS)
}
