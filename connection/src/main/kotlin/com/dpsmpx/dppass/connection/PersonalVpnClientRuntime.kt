package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.PersonalVpnOwnedStarter
import com.dpsmpx.dppass.engine.ProxyEngine
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.tunnel.Ipv6Mode
import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelSpec
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/**
 * D-185: explicit ephemeral client execution using the existing core.
 * The platform owns VPN permission, TUN establishment, exclusive runtime
 * lease, physical network guard and eventual session/TUN cleanup.
 * This path never modifies active subscriptions, health history or settings.
 */
class PersonalVpnClientRuntime(
    private val core: DPpassCore,
    private val pairs: PersonalVpnClientPairStore,
) {
    class Prepared internal constructor(
        internal val owner: PersonalVpnClientRuntime,
        internal val snapshot: PersonalVpnClientPairStore.Snapshot,
        internal val ir: ConfigIr,
        val tunnelSpec: TunnelSpec,
        internal val relay: PersonalVpnRelaySession? = null,
        internal val relayOwner: PersonalVpnRelayRuntimeOwner? = null,
    ) {
        internal var consumed = false
        val assignment: PersonalVpnClientConfig.Assignment get() = snapshot.pair.assignment
        val dnsPolicy: com.dpsmpx.dppass.routing.DnsPolicy get() = ir.dns
    }

    /** Pair-generation guard for a caller retaining the initial DIRECT preparation. */
    fun pairCurrent(prepared: Prepared): Boolean = prepared.owner === this && prepared.snapshot.generation === pairs.generationToken()

    fun prepare(expectedServerId: String): Outcome<Prepared> = prepareInternal(expectedServerId, null, null, null)

    /** Experimental entry for a trusted platform owner. Requires exact
     * saved assignment and live one-shot relay. Native socket binding and
     * session pumping remain the owner's responsibility. No auto-fallback. */
    fun prepareRelay(
        expected: PersonalVpnClientConfig.Assignment, relay: PersonalVpnRelaySession,
    ): Outcome<Prepared> = prepareInternal(expected.serverId, expected, relay, null)

    fun prepareRelay(expected: PersonalVpnClientConfig.Assignment, owner: PersonalVpnRelayRuntimeOwner): Outcome<Prepared> =
        prepareInternal(expected.serverId, expected, null, owner)

    private fun prepareInternal(
        expectedServerId: String, expected: PersonalVpnClientConfig.Assignment?, relay: PersonalVpnRelaySession?,
        relayOwner: PersonalVpnRelayRuntimeOwner?,
    ): Outcome<Prepared> {
        val snapshot = when (val loaded = pairs.snapshot()) {
            is Outcome.Failure -> return loaded
            is Outcome.Success -> loaded.value ?: return refused()
        }
        val pair = snapshot.pair
        if (expected != null && pair.assignment != expected) return refused()
        if (relay != null && !relay.runtimeCurrent()) return refused()
        if (relayOwner != null && !relayOwner.current()) return refused()
        val relayPort = relayOwner?.relayPort ?: relay?.localPort
        val config = if (relayPort == null) {
            PersonalVpnClientConfig.runtimeConfig(pair.identity, pair.assignment, expectedServerId)
        } else {
            PersonalVpnClientConfig.relayRuntimeConfig(pair.identity, pair.assignment, expectedServerId, relayPort)
        }
        val ir = when (val built = config) {
            is Outcome.Failure -> return built
            is Outcome.Success -> built.value
        }
        val spec = when (val built = core.tunnelSpecFor(ir)) {
            is Outcome.Failure -> return built
            is Outcome.Success -> built.value.copy(mtu = 1420, ipv6Mode = Ipv6Mode.BLOCKED)
        }
        if (snapshot.generation !== pairs.generationToken()) return refused()
        if (relay != null && !relay.claimRuntime()) return refused()
        if (relayOwner != null && !relayOwner.claimRuntime()) return refused()
        return Outcome.Success(Prepared(this, snapshot, ir, spec, relay, relayOwner))
    }

    private fun current(prepared: Prepared, physicalCurrent: () -> Boolean): Boolean =
        prepared.owner === this && prepared.snapshot.generation === pairs.generationToken() && physicalCurrent() &&
            (prepared.relay?.runtimeCurrent() ?: true) && (prepared.relayOwner?.current() ?: true)

    @Synchronized private fun claim(prepared: Prepared, handle: TunnelHandle, physicalCurrent: () -> Boolean): Boolean {
        if (prepared.consumed || !current(prepared, physicalCurrent) || handle.spec != prepared.tunnelSpec || handle.fd < 0) return false
        prepared.consumed = true
        return true
    }

    /**
     * Exactly one attempt, no fallback. A successful health checker must
     * observe real payload through the selected WG outbound, not just
     * engine RUNNING. It is not a raw handshake-timestamp API.
     * A stale successful session is stopped before returning failure.
     * The caller retains the TUN until stop/cleanup is confirmed.
     */
    suspend fun connect(
        prepared: Prepared,
        handle: TunnelHandle,
        checker: HealthChecker,
        physicalCurrent: () -> Boolean,
    ): Outcome<ConnectionReport> = connect(prepared, handle, checker, {}, physicalCurrent)

    /** Publish the exact engine before any health callback or cancellable
     * return. The platform retains it until STOPPED is confirmed. */
    suspend fun connect(
        prepared: Prepared,
        handle: TunnelHandle,
        checker: HealthChecker,
        onStarted: (EngineSession) -> Unit,
        physicalCurrent: () -> Boolean,
    ): Outcome<ConnectionReport> {
        // A preconnected laboratory socket cannot select the native relay dialer.
        if (prepared.relay != null || !claim(prepared, handle, physicalCurrent)) return refused()
        val profile = prepared.ir.profiles.single()
        val reason = if (prepared.relayOwner == null) "явная сохранённая пара личного VPN" else "явный локальный relay личного VPN"
        val plan = ConnectionPlan(listOf(PlannedAttempt(profile, listOf(reason))), emptyList(), null, null)
        val checked = HealthChecker { session, selected ->
            if (!current(prepared, physicalCurrent)) {
                refused()
            } else {
                val result = checker.check(session, selected)
                if (!current(prepared, physicalCurrent) || prepared.relayOwner?.ready() == false) {
                    refused()
                } else if (result.diagnostics.any { it.code == DiagCode.HEALTH_CHECK_SKIPPED }) {
                    Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "полезная нагрузка личного VPN не проверена")
                } else {
                    result
                }
            }
        }
        val context = currentCoroutineContext()
        var started: EngineSession? = null
        val ownedEngine = object : ProxyEngine by core.engine {
            override suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> = withContext(NonCancellable) {
                context.ensureActive()
                if (!current(prepared, physicalCurrent)) {
                    return@withContext refused()
                }
                fun capture(session: EngineSession) {
                    check(started == null)
                    started = session
                    onStarted(session)
                }
                val engine = core.engine
                val result = if (engine is PersonalVpnOwnedStarter && tun != null) {
                    engine.startPersonal(config, tun, ::capture)
                } else {
                    engine.start(config, tun).also { if (it is Outcome.Success) capture(it.value) }
                }
                context.ensureActive()
                result
            }
        }
        val orchestrator = ConnectionOrchestrator(
            core.compiler, ownedEngine, checked, HealthBook(core.policy), core.clock, core.log, core.policy,
            pause = { error("personal VPN has only one attempt") },
        )
        val input = handle.toTunInput()
        val owner = prepared.relayOwner
        val protector = if (owner == null) {
            com.dpsmpx.dppass.engine.SocketProtector { fd ->
                current(prepared, physicalCurrent) && input.protector.protect(fd) && current(prepared, physicalCurrent)
            }
        } else {
            object : com.dpsmpx.dppass.engine.PersonalVpnRelaySocketProtector {
                override val relayPort: Int get() = owner.relayPort
                override fun protect(socketFd: Int): Boolean =
                    current(prepared, physicalCurrent) && input.protector.protect(socketFd) && owner.protect(socketFd) && current(prepared, physicalCurrent)
                override fun relaySocketBound(sourcePort: Int): Boolean =
                    current(prepared, physicalCurrent) && owner.relaySocketBound(sourcePort) && current(prepared, physicalCurrent)
            }
        }
        val protected = input.copy(protector = protector)
        try {
            val result = orchestrator.connect(prepared.ir, plan, protected)
            context.ensureActive()
            if (result is ConnectionReport.Connected && !current(prepared, physicalCurrent)) {
                withContext(NonCancellable) { result.session.stop() }
                return Outcome.Success(
                    ConnectionReport.Failed(
                        Diagnostic.error(DiagCode.PAIRING_REFUSED, "поколение сети или клиентская пара изменились"),
                        result.attempts, plan,
                    ),
                )
            }
            return Outcome.Success(result)
        } catch (failure: Throwable) {
            withContext(NonCancellable) {
                try {
                    started?.let { if (it.state() != EngineState.STOPPED) it.stop() }
                } catch (cleanup: Throwable) {
                    if (cleanup !== failure) failure.addSuppressed(cleanup)
                }
            }
            throw failure
        }
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "запуск сохранённой пары не подтверждён")
}
