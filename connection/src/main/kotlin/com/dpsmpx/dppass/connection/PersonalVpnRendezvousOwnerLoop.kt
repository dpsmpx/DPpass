package com.dpsmpx.dppass.connection

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible

/**
 * D-184: owner polling belongs to the running server's caller scope.
 * Only one step at a time; no persistent credentials or independent job.
 * A transport refusal backs off; malformed client challenges do not
 * terminate service. A stale network or owner terminates the loop.
 */
class PersonalVpnRendezvousOwnerLoop(
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    suspend fun run(
        current: () -> Boolean,
        step: () -> PersonalVpnRendezvousOwnerStep.Result,
        report: (PersonalVpnRendezvousOwnerStep.Result) -> Unit = {},
    ) {
        val context = currentCoroutineContext()
        var failures = 0
        while (true) {
            context.ensureActive()
            if (!current()) return
            context.ensureActive()
            val result = runInterruptible(Dispatchers.IO) {
                context.ensureActive()
                val owned = current()
                context.ensureActive()
                if (owned) step() else PersonalVpnRendezvousOwnerStep.Result.STALE
            }
            context.ensureActive()
            if (result == PersonalVpnRendezvousOwnerStep.Result.STALE || !current()) return
            context.ensureActive()
            report(result)
            // Отчёт может синхронно остановить владельца; тогда не ждём backoff.
            context.ensureActive()
            if (!current()) return
            context.ensureActive()
            if (result == PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED) {
                failures = (failures + 1).coerceAtMost(4)
                pause(1_000L shl failures)
            } else {
                failures = 0
                pause(1_000)
            }
        }
    }
}
