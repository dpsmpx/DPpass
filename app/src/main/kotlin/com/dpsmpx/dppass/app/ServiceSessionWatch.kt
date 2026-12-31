package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.SessionSupervisor
import com.dpsmpx.dppass.connection.StabilityObservation
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.network.NetworkAssessment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Пробы здоровья и выхода IPv6 одного сеанса Android (D-44, D-66, D-215). */
internal class ServiceSessionWatch(
    private val core: DPpassCore,
    private val engine: XrayProxyEngine,
    private val ir: ConfigIr,
    private val profileId: ProfileId,
    private val owner: EngineSession,
    private val probeTimeout: Int,
    private val checkIpv6: Boolean,
    private val state: Mutex,
    private val window: ServiceProbeWindow,
    private val schedule: ServiceProbeSchedule,
) {
    private val supervisor = core.supervisor(profileId, null)
    private val profile = ir.profiles.firstOrNull { it.id == profileId }
    private var samples = 0
    private var lastFailure: Diagnostic? = null
    private var ipv6Tries = 0

    suspend fun run(degraded: (Diagnostic, NetworkAssessment?) -> Unit) {
        while (currentCoroutineContext().isActive) {
            val turn = schedule.next(NetworkCheck::probesQuiet)
            currentCoroutineContext().ensureActive()
            if (!state.withLock { window.owned() }) return
            val probe = window.begin()
            if (probe == null) {
                schedule.finish(turn)
                val reason = if (NetworkCheck.probesQuiet()) "measurement" else "network_down"
                core.log.info("adaptive_probe_skipped", "profile" to Safe(profileId.value), "reason" to Safe(reason))
                continue
            }
            if (!schedule.current(turn, probe.route)) {
                schedule.finish(turn)
                continue
            }
            val started = Clock.MONOTONIC.nowMillis()
            val result = withContext(Dispatchers.IO) { engine.probeHealth(owner, ir.dns, probeTimeout) }
            currentCoroutineContext().ensureActive()
            val elapsed = (Clock.MONOTONIC.nowMillis() - started).coerceAtLeast(1)
            val failed = result is Outcome.Failure
            if (turn != null && !failed && result.diagnostics.any { it.code == DiagCode.HEALTH_CHECK_SKIPPED }) {
                schedule.finish(turn)
                core.log.info("handover_probe", "attempt" to turn.attempt, "result" to Safe("skipped"))
                continue
            }
            val decision = state.withLock {
                currentCoroutineContext().ensureActive()
                if (!window.accept(probe, supervisor, ::resetIpv6)) return@withLock null
                if (!supervisor.inBadStreak) lastFailure = null
                val stalled = failed && result.errors.any { it.code == DiagCode.PAYLOAD_STALLED }
                supervisor.onObservation(
                    StabilityObservation(success = !failed, rttMillis = elapsed, stalled = stalled, timestampMillis = core.clock.nowMillis()),
                    profile, probe.regime,
                )
            }
            if (decision == null) {
                schedule.finish(turn)
                core.log.info(
                    "adaptive_probe_discarded", "profile" to Safe(profileId.value), "ok" to !failed,
                    "elapsed_ms" to elapsed, "reason" to Safe(window.discardReason()),
                )
                continue
            }
            if (turn != null) {
                val outcome = if (failed) "failed" else "ok"
                core.log.info("handover_probe", "attempt" to turn.attempt, "result" to Safe(outcome), "elapsed_ms" to elapsed)
            }
            if (failed) recordFailure(result.errors.first(), elapsed)
            if (decision != SessionSupervisor.Decision.RECONNECT) schedule.finish(turn, retry = failed)
            if (++samples % PERSIST_EVERY_SAMPLES == 0 || decision == SessionSupervisor.Decision.RECONNECT) {
                withContext(NonCancellable) { core.persistStability() }
            }
            currentCoroutineContext().ensureActive()
            if (decision == SessionSupervisor.Decision.RECONNECT) {
                // Сохранение модели не отменяется и может пережить сеанс или смену сети.
                if (!state.withLock { window.current(probe) }) {
                    schedule.finish(turn)
                    continue
                }
                core.log.warning("adaptive_reconnect", "profile" to Safe(profileId.value))
                val reason = lastFailure ?: Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "пробы через сервер раз за разом отвечают с перебоями")
                degraded(reason, probe.regime)
                schedule.finish(turn)
                return
            }
            if (!failed && ipv6Tries > 0) probeIpv6(probe)
        }
    }

    private fun recordFailure(reason: Diagnostic, elapsed: Long) {
        lastFailure = reason
        core.log.warning(
            "adaptive_probe_failed",
            *listOfNotNull(
                "profile" to Safe(profileId.value),
                "elapsed_ms" to elapsed,
                "code" to Safe(reason.code.name),
                "reason" to reason.message,
                reason.causes.firstNotNullOfOrNull { it.error?.message }?.let { "error" to it },
            ).toTypedArray(),
        )
    }

    private fun resetIpv6() {
        ipv6Tries = if (checkIpv6) IPV6_TRIES else 0
        TunnelState.clearIpv6()
    }

    /** Неподтверждённое наблюдение не расходует попытку и не меняет отметку на экране. */
    private suspend fun probeIpv6(probe: ServiceProbeWindow.Probe) {
        val stamp = state.withLock {
            if (!window.current(probe)) return
            TunnelState.captureIpv6Probe(profileId)
        } ?: return
        val check = withContext(Dispatchers.IO) {
            engine.probeIpv6(owner) { isActive && window.current(probe) }
        }
        currentCoroutineContext().ensureActive()
        state.withLock {
            if (!window.current(probe) || check.results.isEmpty()) return
            val remaining = if (check.egress == Ipv6Egress.UNKNOWN) ipv6Tries - 1 else 0
            if (remaining == 0 && !TunnelState.publishIpv6(stamp, Ipv6Note(profileId, check.egress, core.clock.nowMillis()))) return
            ipv6Tries = remaining
        }
        core.log.info(
            "ipv6_egress",
            "profile" to Safe(profileId.value),
            "result" to check.egress,
            "outcomes" to Safe(check.outcomes.joinToString(",") { it.name }),
            "elapsed_ms" to Safe(check.results.joinToString(",") { it.elapsedMillis.toString() }),
        )
    }

    private companion object {
        const val PERSIST_EVERY_SAMPLES = 8
        const val IPV6_TRIES = 3
    }
}
