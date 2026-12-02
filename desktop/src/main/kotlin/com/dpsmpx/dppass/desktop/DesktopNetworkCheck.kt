package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.connection.RegimeMemory
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.network.NetworkAssessor
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.ProbeBudget
import com.dpsmpx.dppass.network.ProbeOutcome
import com.dpsmpx.dppass.network.ProbePlan
import com.dpsmpx.dppass.network.ProbeResult
import com.dpsmpx.dppass.network.Prober
import com.dpsmpx.dppass.network.QuietWindow
import com.dpsmpx.dppass.network.SocketProber
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Проверка сети на ПК (D-79, к D-60 и D-64): те же пробы и бюджет D-14, что
 * на Android, — мимо туннеля ([LinuxProbeNetwork]; на Windows — только без
 * туннеля, [WindowsProbeNetwork], D-97); по кнопке и после смены
 * сети (D-80, [NetworkWatch]). Одна за раз; итог — в
 * окно и в журнал без адресов, в план — только через память режима (D-64).
 * Пока идёт проверка и [QUIET_AFTER_MILLIS] после, наблюдатель сеанса (D-78)
 * пробы не начинает, а начатую не учитывает: нагрузка проверки — не
 * деградация сервера (T14).
 */
class DesktopNetworkCheck(
    private val log: Logger,
    private val probeNetwork: DesktopProbeNetwork,
    /** Сеть ПК сейчас; null — маршрута по умолчанию нет. */
    private val network: () -> DesktopNetwork? = LinuxNetwork::current,
    private val prober: (DesktopProbeNetwork) -> Prober = { SocketProber(it, Clock.MONOTONIC, SecureRandom()) },
    clock: Clock = Clock.MONOTONIC,
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    /** Кто начал проверку — в журнал (`network_check`), без адресов. */
    enum class Trigger { BUTTON, NETWORK_CHANGE }

    private val checking = AtomicBoolean(false)

    /** Один на процесс: две проверки подряд упираются в предел, а не дают залп (D-14). */
    private val budget = ProbeBudget(clock)
    private val quiet = QuietWindow(clock, QUIET_AFTER_MILLIS)
    private val regime = RegimeMemory(clock)
    private val networkLock = Any()
    internal data class NetworkSnapshot(val key: Long?, val type: NetworkType, val generation: Long)
    private var observed: NetworkSnapshot? = null
    private class ChangedNetwork : RuntimeException()

    // All reads and publications of regime evidence use the same observation
    // lock. A route may change between OS polls; only observed changes are known.
    private fun snapshotLocked(): NetworkSnapshot {
        val n = network()
        val previous = observed
        val key = n?.key
        val type = n?.type ?: NetworkType.NONE
        if (previous != null && previous.key == key && previous.type == type) return previous
        regime.forget()
        return NetworkSnapshot(key, type, (previous?.generation ?: 0L) + 1L)
            .also { observed = it }
    }

    internal fun observeNetwork(): NetworkSnapshot = synchronized(networkLock) { snapshotLocked() }

    internal fun stillCurrent(snapshot: NetworkSnapshot): Boolean =
        synchronized(networkLock) { snapshotLocked() == snapshot }

    private fun requireCurrent(snapshot: NetworkSnapshot) {
        if (!stillCurrent(snapshot)) throw ChangedNetwork()
    }

    fun busy(): Boolean = checking.get()

    /** Через сколько мс полная проверка уложится в бюджет (0 — сейчас). */
    fun readyInMillis(): Long = budget.waitForMillis(ProbePlan.STANDARD.size)

    /** Проба наблюдателя сейчас мерила бы проверку, а не сервер. */
    fun probesQuiet(): Boolean = quiet.active()

    /** Белый список по свежей проверке в нынешней сети; null — режим неизвестен. */
    fun regime(): NetworkAssessment? = synchronized(networkLock) { regime.allowlist(snapshotLocked().key) }

    /** Publish only while the same observed generation is current. Callback must not block. */
    internal fun withCurrentRegime(snapshot: NetworkSnapshot, publish: (NetworkAssessment?) -> Unit) {
        synchronized(networkLock) {
            if (snapshotLocked() == snapshot) publish(regime.allowlist(snapshot.key))
        }
    }

    /** Опровергнут (подключился сервер, который под списком отказывал): режим снова неизвестен. */
    fun forgetRegime() = synchronized(networkLock) { regime.forget() }

    /**
     * Проверить сеть. Отказ — проверке не пустить пробы мимо туннеля
     * (`NETWORK_CHECK_UNAVAILABLE`); null — уже идёт другая проверка.
     */
    suspend fun run(trigger: Trigger = Trigger.BUTTON, onResult: (ProbeResult) -> Unit = {}): Outcome<NetworkAssessment>? =
        runInternal(trigger, onResult, null)

    internal suspend fun runForNetwork(snapshot: NetworkSnapshot): Outcome<NetworkAssessment>? =
        runInternal(Trigger.NETWORK_CHANGE, {}, snapshot)

    private suspend fun runInternal(
        trigger: Trigger, onResult: (ProbeResult) -> Unit,
        expected: NetworkSnapshot?,
    ): Outcome<NetworkAssessment>? = withContext(Dispatchers.IO) {
        if (!checking.compareAndSet(false, true)) return@withContext null
        quiet.begin()
        try {
            assess(trigger, onResult, expected)
        } catch (_: ChangedNetwork) {
            val diagnostic = Diagnostic.error(
                DiagCode.NETWORK_CHECK_UNAVAILABLE,
                "Сеть изменилась во время проверки; результат не применён.",
            )
            log.info("network_check_skipped", "reason" to Safe("network_changed"))
            log.diagnostic(diagnostic)
            Outcome.failure(diagnostic)
        } finally {
            quiet.end()
            checking.set(false)
        }
    }

    private suspend fun assess(
        trigger: Trigger, onResult: (ProbeResult) -> Unit,
        expected: NetworkSnapshot?,
    ): Outcome<NetworkAssessment> {
        val snapshot = expected ?: observeNetwork()
        requireCurrent(snapshot)
        probeNetwork.ready()?.let {
            log.diagnostic(it)
            return Outcome.failure(it)
        }
        requireCurrent(snapshot)
        val type = snapshot.type
        val underlying = if (snapshot.key == null) {
            Prober { ProbeResult(it, ProbeOutcome.UNREACHABLE) }
        } else {
            prober(probeNetwork)
        }
        val probes = Prober { request ->
            requireCurrent(snapshot)
            underlying.probe(request).also { requireCurrent(snapshot) }
        }
        log.info("network_check", "type" to type, "trigger" to trigger)
        val assessment = NetworkAssessor(probes, budget, pause).assess(type) { r ->
            requireCurrent(snapshot)
            log.info("network_probe", "kind" to r.request.kind, "target" to r.request.target, "outcome" to r.outcome, "ms" to r.latencyMillis)
            onResult(r)
        }
        synchronized(networkLock) {
            if (snapshotLocked() != snapshot) throw ChangedNetwork()
            snapshot.key?.let { regime.remember(assessment, it) }
            log.info("network_assessed", "type" to assessment.type, "class" to assessment.restriction, "confidence" to assessment.confidence)
        }
        assessment.evidence.forEach { log.info("network_evidence", "text" to Safe(it)) }
        return Outcome.Success(assessment)
    }

    companion object {
        /** Как у Android: очередь в канале после проб — секунды. */
        const val QUIET_AFTER_MILLIS: Long = 15_000
    }
}
