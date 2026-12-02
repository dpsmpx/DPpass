package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.network.NetworkChangeChecks
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/**
 * Смена сети ПК под туннелем (D-80, к D-67) — как у сервиса туннеля Android.
 * Пока сеанс идёт, раз в [POLL_MILLIS] — сеть ПК ([DesktopHost.network]:
 * маршрут по умолчанию таблицы `main` на Linux, мимо адаптера DPpass на
 * Windows). Сменилась — режим сессии заново (у новой сети
 * он неизвестен); через паузу [NetworkChangeChecks] — проверка новой сети
 * (D-79), если она не выключена, и режим ещё раз. Что считать сменой, пауза
 * и предел за час — [NetworkChangeChecks], одни на время работы туннеля.
 *
 * Маршрутов и правил смена сети не трогает: сокеты ядра с меткой идут по
 * таблице `main`, и она уже ведёт в новую сеть (D-74); на Windows ядро само
 * привязывает сокеты к новому интерфейсу (`autoOutboundsInterface`, D-97).
 * Зависший после смены сеанс ловит наблюдатель (D-78).
 */
class NetworkWatch(
    private val log: Logger,
    private val check: DesktopNetworkCheck,
    private val changes: NetworkChangeChecks,
    /** «Проверять сеть при её смене»: выключено — только по кнопке (D-79). */
    private val enabled: () -> Boolean,
    /** Режим сессии взят заново: наблюдателю — новый контекст опыта (D-64). */
    private val retaken: (NetworkAssessment?) -> Unit,
) {
    private var known: DesktopNetworkCheck.NetworkSnapshot? = null

    /** One shared observation for the watcher and assessment. Schedule by generation, not route hash. */
    internal fun observe(): DesktopNetworkCheck.NetworkSnapshot? {
        val snapshot = check.observeNetwork()
        val previous = known
        if (previous == snapshot) return null
        known = snapshot
        val from = previous?.type ?: NetworkType.NONE
        log.info("underlying_network", "state" to Safe(if (snapshot.key == null) "lost" else "available"), "type" to snapshot.type)
        if (snapshot.key == null) {
            changes.onNetworkLost()
            if (previous != null) retaken(null)
            return null
        }
        if (!changes.onNetwork(snapshot.generation)) return null
        log.info("network_changed", "from" to from, "to" to snapshot.type)
        retake("network_changed", snapshot)
        return snapshot
    }

    /** A delayed job belongs to the exact observed generation, even if its route returns later. */
    internal suspend fun afterChange(snapshot: DesktopNetworkCheck.NetworkSnapshot, sleep: suspend (Long) -> Unit) {
        if (snapshot.key == null || !check.stillCurrent(snapshot)) return
        val network = snapshot.generation
        while (true) {
            if (!check.stillCurrent(snapshot)) return
            // null — сеть уже другая: её проверит своя смена.
            val wait = changes.waitMillis(network) ?: return
            if (wait == 0L) break
            sleep(wait)
        }
        if (!enabled()) {
            log.info("network_check_skipped", "reason" to Safe("disabled"))
            return
        }
        // Проверка по кнопке только что потратила бюджет (D-14): подождать, а не идти с пропусками.
        sleep(check.readyInMillis())
        val skipped = when {
            !check.stillCurrent(snapshot) || changes.waitMillis(network) == null -> "network_gone"
            !enabled() -> "disabled"
            !changes.tryStart(network) -> "limit"
            else -> null
        }
        if (skipped != null) {
            log.info("network_check_skipped", "reason" to Safe(skipped))
            return
        }
        val result = check.runForNetwork(snapshot)
        if (result == null) {
            // Идёт проверка по кнопке — дождаться только в том же поколении.
            while (check.busy() && check.stillCurrent(snapshot)) sleep(BUSY_POLL_MILLIS)
        }
        if (result !is Outcome.Failure) {
            retake("network_checked", snapshot)
        }
    }

    /** До отмены (остановка сеанса): опрос сети и проверка после каждой смены; новая смена отменяет прежнюю проверку. */
    suspend fun run(sleep: suspend (Long) -> Unit): Unit = coroutineScope {
        var pending: Job? = null
        while (true) {
            val network = observe()
            if (known?.key == null) {
                pending?.cancel()
                pending = null
            } else if (network != null) {
                pending?.cancel()
                pending = launch { afterChange(network, sleep) }
            }
            sleep(POLL_MILLIS)
        }
    }

    /** Режим сессии — по памяти режима для нынешней сети (D-64): белый список или неизвестен. */
    private fun retake(reason: String, snapshot: DesktopNetworkCheck.NetworkSnapshot) {
        check.withCurrentRegime(snapshot) { regime ->
            retaken(regime)
            log.info("network_regime_retaken", "reason" to Safe(reason), "class" to (regime?.restriction ?: RestrictionClass.UNKNOWN))
        }
    }

    companion object {
        /** Сеть — из `/proc/net/route` или таблицы маршрутов Windows: раз в 2 с — дёшево и быстро для смены Wi-Fi. */
        const val POLL_MILLIS: Long = 2_000
        const val BUSY_POLL_MILLIS: Long = 500
    }
}
