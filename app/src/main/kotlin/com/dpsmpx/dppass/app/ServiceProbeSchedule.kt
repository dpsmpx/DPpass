package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull

/** D-224. Один наблюдатель на сеанс. Колбэк меняет задание даже во время запроса к ядру. */
internal class ServiceProbeSchedule(private val clock: Clock) {
    class Turn(val route: NetworkProbeEpoch.Snapshot, val due: Long, val attempt: Int)

    private val pending = MutableStateFlow<Turn?>(null)

    fun changed(route: NetworkProbeEpoch.Snapshot?) {
        pending.value = route?.let { Turn(it, clock.nowMillis() + Recovery.SETTLE_MILLIS, 1) }
    }

    /** null означает обычный такт. Смена во время ожидания переносит срок на новую сеть. */
    suspend fun next(quiet: () -> Boolean = { false }): Turn? {
        while (true) {
            val turn = pending.value
            if (turn == null) {
                if (withTimeoutOrNull(INTERVAL_MILLIS) { pending.first { it != null } } == null) return null
                continue
            }
            val remaining = turn.due - clock.nowMillis()
            val wait = when {
                remaining > 0 -> remaining
                // Прерванный замер старой сети оставляет защитную паузу.
                // Ждём её без сетевых обращений, не занимая слот измерений.
                remaining > -INTERVAL_MILLIS && quiet() -> QUIET_POLL_MILLIS
                else -> return turn
            }
            withTimeoutOrNull(wait) { pending.first { it !== turn } }
        }
    }

    fun current(turn: Turn?, route: NetworkProbeEpoch.Snapshot): Boolean =
        pending.value === turn && (turn == null || turn.route == route)

    fun finish(turn: Turn?, retry: Boolean = false) {
        if (turn == null) return
        val next = if (retry && turn.attempt == 1) Turn(turn.route, clock.nowMillis() + RETRY_MILLIS, 2) else null
        pending.compareAndSet(turn, next)
    }

    /** Ограничиваем только ожидание автоматического замера. Отмену владельца не перехватываем. */
    suspend fun beforeAssessment(limitMillis: Long = MAX_WAIT_MILLIS) {
        if (pending.value != null) withTimeoutOrNull(limitMillis) { pending.first { it == null } }
    }

    private companion object {
        const val INTERVAL_MILLIS = 15_000L
        const val QUIET_POLL_MILLIS = 1_000L
        const val RETRY_MILLIS = 2_000L
        const val MAX_WAIT_MILLIS = 12_000L
    }
}
