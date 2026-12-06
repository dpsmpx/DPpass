package com.dpsmpx.dppass.app

import android.content.Context
import android.net.ConnectivityManager
import android.os.SystemClock
import com.dpsmpx.dppass.engine.xray.PersonalVpnNative
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayPersistent
import com.dpsmpx.dppass.connection.PersonalVpnServerRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousOwnerLoop
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousOwnerStep
import kotlinx.coroutines.Job
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Lifetime outlives Android Service destruction so uncertain native
 * cleanup cannot release the registry/storage lease prematurely. */
internal object PersonalVpnProcessHost {
    val owner = PersonalVpnRunOwner(SystemClock::elapsedRealtime)
    val state = owner.state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var appContext: Context? = null

    fun start(context: Context, r: PersonalVpnRunOwner.Request) {
        val app = context.applicationContext
        appContext = app
        scope.launch {
            var lease = false
            var attempted = false
            var failed = false
            var brokerJob: Job? = null
            var relayJob: Job? = null
            var relaySession: PersonalVpnRelaySession? = null
            var persistent: PersonalVpnRelayPersistent? = null
            try {
                if (r.cancelled.get()) return@launch
                if (TunnelState.status.value != TunnelStatus.Idle ||
                    !AppGraph.storageRecovery.acquirePersonalVpnServer()
                ) {
                    failed = true
                    return@launch
                }
                lease = true
                val graph = AppGraph.graph(app)
                val artifact = AndroidPersonalVpnArtifact.resolve(app).valueOrNull()
                val targets = PersonalVpnProtectedEgressCompiler.Transport.entries.map {
                    PersonalVpnProtectedEgressCompiler.Target(r.dns, 53, it, dns = true)
                } + r.additionalTargets
                val network = PersonalVpnPhysicalNetwork.select(
                    app.getSystemService(ConnectivityManager::class.java), r.listenIpv4, targets,
                )
                val relayRequested = r.relay != null
                val relayOptions = owner.takeRelay(r)
                if (relayRequested && relayOptions == null) {
                    failed = true
                    return@launch
                }
                val plan = graph.personalVpn.protectedPlan(r.port, targets, r.listenIpv4, relayOnly = relayRequested).valueOrNull()
                val expectedSlots = graph.personalVpn.inspect().valueOrNull()?.peers?.map { it.slot }?.sorted()
                if (artifact == null || network == null || plan == null || expectedSlots.isNullOrEmpty()) {
                    failed = true
                    return@launch
                }
                if (r.cancelled.get()) return@launch
                if (!network.current() || TunnelState.status.value != TunnelStatus.Idle) {
                    failed = true
                    return@launch
                }
                attempted = true
                if (!PersonalVpnNative.start(artifact, plan, network.protector())) {
                    failed = true
                    return@launch
                }
                if (relayOptions != null) {
                    fun relayCurrent() = !r.cancelled.get() && network.current() &&
                        owner.state.value.id == r.id && TunnelState.status.value == TunnelStatus.Idle &&
                        PersonalVpnNative.running()
                    val attached = if (relayOptions.persistent) {
                        val transport = PersonalVpnRelayPersistent.createBound(
                            relayOptions.origin, relayOptions.capability, network::resolveRelay, network::relaySocket, ::relayCurrent,
                        )
                        persistent = transport
                        transport?.let { PersonalVpnServerRelay.open(r.port, it, ::relayCurrent) }
                    } else {
                        val transport = PersonalVpnRelayHttps.createBound(relayOptions.origin, relayOptions.capability, network::openHttps)
                        transport?.let { PersonalVpnServerRelay.open(r.port, it, ::relayCurrent) }
                    }
                    if (attached == null) {
                        failed = true
                        return@launch
                    }
                    relaySession = attached
                    relayJob = launch {
                        try {
                            while (relayCurrent() && attached.step().state == PersonalVpnRelaySession.State.ACTIVE) {
                                // UDP receive is bounded; yield to cancellation between exchanges.
                                delay(1)
                            }
                        } finally { attached.invalidate() }
                    }
                }
                if (!owner.ready(r)) return@launch
                val options = owner.brokerOptions(r)
                val endpoint = r.listenIpv4
                if (options != null && endpoint != null) {
                    val session = PersonalVpnRendezvousBrokerHttps.createBound(
                        options.origin, options.capability, network::openHttps,
                    ).valueOrNull()?.session()
                    if (session == null) owner.brokerStatus(r, PersonalVpnRunOwner.BrokerStatus.UNAVAILABLE)
                    else {
                        val step = PersonalVpnRendezvousOwnerStep(graph.personalVpn)
                        fun current() = !r.cancelled.get() && network.current() &&
                            owner.state.value.id == r.id && owner.state.value.phase == PersonalVpnRunOwner.Phase.READY &&
                            TunnelState.status.value == TunnelStatus.Idle && PersonalVpnNative.running()
                        brokerJob = launch {
                            PersonalVpnRendezvousOwnerLoop().run(
                                ::current,
                                { step.step(session, endpoint, r.port, r.dns, ::current) },
                                { result ->
                                    val status = when (result) {
                                        PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST -> PersonalVpnRunOwner.BrokerStatus.WAITING
                                        PersonalVpnRendezvousOwnerStep.Result.ANSWERED -> PersonalVpnRunOwner.BrokerStatus.ANSWERED
                                        PersonalVpnRendezvousOwnerStep.Result.REFUSED -> PersonalVpnRunOwner.BrokerStatus.REFUSED
                                        PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED,
                                        PersonalVpnRendezvousOwnerStep.Result.STALE -> PersonalVpnRunOwner.BrokerStatus.UNAVAILABLE
                                    }
                                    owner.brokerStatus(r, status)
                                },
                            )
                        }
                    }
                }
                while (!r.cancelled.get()) {
                    if (!network.current() || !PersonalVpnNative.running() || TunnelState.status.value != TunnelStatus.Idle ||
                        (relayRequested && (relayJob?.isActive != true || relaySession?.state != PersonalVpnRelaySession.State.ACTIVE))) {
                        failed = true
                        break
                    }
                    val traffic = PersonalVpnNative.snapshot()
                    if (traffic == null || traffic.map { it.slot } != expectedSlots || !owner.traffic(r, traffic)) {
                        failed = !r.cancelled.get()
                        break
                    }
                    delay(1_000)
                }
            } catch (_: Exception) {
                failed = true
            } finally {
                owner.stopping(r)
                brokerJob?.cancel()
                relaySession?.invalidate()
                persistent?.close()
                withContext(NonCancellable) { relayJob?.cancelAndJoin() }
                val cleaned = !attempted || stopNative()
                if (cleaned && lease) {
                    if (!revokeAfterStop(r)) failed = true
                    AppGraph.storageRecovery.releasePersonalVpnServer()
                }
                owner.finish(r, cleaned, failed)
            }
        }
    }

    private fun stopNative(): Boolean = try {
        PersonalVpnNative.stop()
    } catch (_: Exception) {
        false
    }

    fun stopAndRevoke(id: String?, slot: Int): Boolean = owner.requestRevocation(id, slot)

    private fun revokeAfterStop(r: PersonalVpnRunOwner.Request): Boolean {
        val slot = r.revokeSlot.get()
        if (slot == 0) return true
        val context = appContext ?: return false
        return try {
            AppGraph.graph(context).personalVpn.revokeSlotAfterStop(slot).isSuccess
        } catch (_: Exception) {
            false
        }
    }

    fun stop(id: String?) {
        owner.stop(id)
        val r = owner.retry(id) ?: return
        scope.launch {
            val cleaned = stopNative()
            val revoked = if (cleaned) revokeAfterStop(r) else false
            if (cleaned) AppGraph.storageRecovery.releasePersonalVpnServer()
            owner.finish(r, cleaned, failed = cleaned && !revoked)
        }
    }
}
