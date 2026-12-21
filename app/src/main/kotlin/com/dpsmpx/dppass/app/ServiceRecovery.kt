package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

/** D-113, D-218. Восстановление соединения с сохранённым TUN. */
internal class ServiceRecovery(
    private val probeEpoch: NetworkProbeEpoch,
    private val current: () -> Long?,
    private val restarts: TunnelRestarts,
    private val status: () -> TunnelStatus,
    private val log: Logger,
    private val clear: () -> Unit,
    private val offer: (Diagnostic) -> Unit,
    private val restart: suspend (isLast: () -> Boolean) -> Boolean,
) {
    /** Неподтверждённая очистка движка не доказывает, что TUN удерживает трафик. */
    private fun canRecover(): Boolean = when (val state = status()) {
        is TunnelStatus.Connected -> true
        is TunnelStatus.Failed -> state.trafficBlocked && !state.xrayCleanupPending
        else -> false
    }

    suspend fun run(settleOnStart: Boolean, pause: suspend (Long) -> Unit = { delay(it) }) {
        val context = currentCoroutineContext()
        var route: NetworkProbeEpoch.Snapshot? = null
        var failed = 0
        // После исходного отказа сначала ждём 5 с. Вернувшейся сети даём 3 с,
        // и только её первая неудачная попытка начинает ряд 5, 10, 20… с.
        var backoff = if (settleOnStart) -1 else 0
        var waiting = false

        fun reset() {
            context.ensureActive()
            if (failed >= Recovery.NOTIFY_AFTER) clear()
            failed = 0
            backoff = -1
            route = null
        }

        while (true) {
            context.ensureActive()
            if (!canRecover()) return
            val network = probeEpoch.begin(current)
            context.ensureActive()
            if (network == null) {
                reset()
                if (!waiting) log.info("recovery_waiting_network")
                waiting = true
                pause(Recovery.NETWORK_POLL_MILLIS)
                continue
            }
            waiting = false
            if (route != null && route != network) reset()
            route = network
            // Между попытками колбэк подключённого сеанса может быть уже снят.
            val ready = Recovery.waitForAttempt(
                probeEpoch, network, current, settle = backoff < 0, failed = backoff,
                pollMillis = Recovery.NETWORK_POLL_MILLIS, pause = pause,
            )
            if (!ready) {
                reset()
                continue
            }

            fun sameNetwork(): Boolean {
                val status = probeEpoch.status(network, current)
                context.ensureActive()
                return status == NetworkProbeEpoch.Status.CURRENT
            }

            // Не перечитываем сеть, чтобы угадать причину отказа под замком.
            // Уже следующий опрос может увидеть вернувшийся прежний маршрут.
            var changed = false
            var started = false
            restarts.recover({
                changed = !sameNetwork()
                !changed && canRecover()
            }) { isLast ->
                log.info("recovery_attempt", "n" to failed + 1)
                started = restart(isLast)
            }
            if (changed) {
                reset()
                continue
            }
            if (!started) return

            var result = status()
            while (result is TunnelStatus.Connecting) {
                context.ensureActive()
                pause(Recovery.STATUS_POLL_MILLIS)
                result = status()
            }
            context.ensureActive()
            val outcome = Recovery.afterAttempt(
                connected = result is TunnelStatus.Connected,
                blockedFailure = result is TunnelStatus.Failed && result.trafficBlocked,
                networkUp = sameNetwork(),
            )
            when (outcome) {
                Recovery.AttemptResult.RESTORED -> {
                    log.info("recovery_done", "attempts" to failed + 1)
                    clear()
                    return
                }
                Recovery.AttemptResult.WAIT_FOR_NETWORK -> reset()
                Recovery.AttemptResult.STOP -> return
                Recovery.AttemptResult.RETRY -> {
                    if (!sameNetwork()) {
                        reset()
                        continue
                    }
                    failed++
                    backoff++
                    if (failed == Recovery.NOTIFY_AFTER) offer((result as TunnelStatus.Failed).reason)
                }
            }
        }
    }
}
