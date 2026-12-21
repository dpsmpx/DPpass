package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.SessionSupervisor
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.network.NetworkProbeEpoch

/**
 * D-215. Наблюдатель один на сеанс. Результат DNS и вся цепочка IPv6
 * относятся к снимку сети и режима, полученному до первого запроса.
 */
internal class ServiceProbeWindow(
    private val epoch: NetworkProbeEpoch,
    private val network: () -> Long?,
    private val assessment: (Long) -> NetworkAssessment?,
    private val ownsSession: () -> Boolean,
    private val quiet: () -> Boolean,
) {
    class Probe(val route: NetworkProbeEpoch.Snapshot, val regime: NetworkAssessment?)

    // Обе ссылки принадлежат одной корутине наблюдателя. Системный
    // колбэк меняет только поколение в NetworkProbeEpoch.
    private var started: Probe? = null
    private var accepted: Probe? = null

    fun owned(): Boolean = ownsSession()

    fun discardReason(): String = when {
        !ownsSession() -> "session_retired"
        quiet() -> "measurement"
        network() == null -> "network_down"
        else -> "network_changed"
    }

    fun begin(): Probe? {
        started = null
        if (!ownsSession() || quiet()) return null
        val route = epoch.begin(network)
        // Смена или потеря видна в снимке раньше колбэка. Даже краткое
        // отсутствие сети разрывает серию при возврате прежнего handle.
        if (route != accepted?.route) accepted = null
        if (route == null) return null
        return Probe(route, assessment(route.handle)).also { started = it }
    }

    /** Проверяем владельца и после обращения к системе: оно может задержаться. */
    fun current(probe: Probe): Boolean {
        if (started !== probe) return false
        if (!ownsSession() || quiet()) {
            started = null
            return false
        }
        if (epoch.status(probe.route, network) != NetworkProbeEpoch.Status.CURRENT) {
            started = null
            accepted = null
            return false
        }
        if (assessment(probe.route.handle) !== probe.regime || !ownsSession() || quiet()) {
            started = null
            return false
        }
        return true
    }

    /** Вызывается только наблюдателем под замком состояния, после завершения пробы. */
    fun accept(probe: Probe, supervisor: SessionSupervisor, resetIpv6: () -> Unit): Boolean {
        if (!current(probe)) return false
        val previous = accepted
        val changed = previous?.route != probe.route
        if (changed || previous.regime !== probe.regime) supervisor.changeContext(probe.regime)
        if (changed) resetIpv6()
        accepted = probe
        return true
    }
}
