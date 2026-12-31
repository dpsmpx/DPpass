package com.dpsmpx.dppass.app

import android.content.Context
import android.net.ConnectivityManager
import android.os.SystemClock
import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayPersistent
import com.dpsmpx.dppass.connection.PersonalVpnRelayRecoveryHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousOwnerLoop
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousOwnerStep
import com.dpsmpx.dppass.connection.PersonalVpnServerBundle
import com.dpsmpx.dppass.connection.PersonalVpnServerRelay
import com.dpsmpx.dppass.engine.xray.PersonalVpnNative
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Lifetime outlives Android Service destruction so uncertain native
 * cleanup cannot release the registry/storage lease prematurely. */
internal object PersonalVpnProcessHost {
    val owner = PersonalVpnRunOwner(SystemClock::elapsedRealtime)
    val state = owner.state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private class PendingWorkers(
        val request: PersonalVpnRunOwner.Request,
        val broker: Job?,
        val relay: Job?,
        val closeRelay: () -> Unit,
    ) {
        suspend fun retire(): Boolean = retirePersonalVpnWorkers(broker, relay, closeRelay)
    }

    @Volatile private var pendingWorkers: PendingWorkers? = null

    @Volatile private var appContext: Context? = null

    fun start(context: Context, r: PersonalVpnRunOwner.Request) {
        if (!owner.claimWorker(r)) return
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
            var generation: PersonalVpnServerGeneration? = null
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
                val manager = app.getSystemService(ConnectivityManager::class.java)
                fun selectNetwork() = PersonalVpnPhysicalNetwork.select(manager, r.listenIpv4, targets)
                val network = selectNetwork()
                val relayRequested = r.relayRequested
                val relayOptions = owner.takeRelay(r)
                if (relayRequested && relayOptions == null) {
                    failed = true
                    return@launch
                }
                val plan = graph.personalVpn.protectedPlan(
                    r.port, targets, r.listenIpv4,
                    relayOnly = relayRequested && !r.dualIngress, dualIngress = r.dualIngress,
                ).valueOrNull()
                val roster = graph.personalVpn.inspect().valueOrNull()
                val expectedSlots = roster?.peers?.map { it.slot }?.sorted()
                if (relayOptions?.assignment?.let { !PersonalVpnServerBundle.matches(it, roster) } == true) {
                    failed = true
                    return@launch
                }
                if (artifact == null || network == null || plan == null || expectedSlots.isNullOrEmpty()) {
                    failed = true
                    return@launch
                }
                var selectedNetwork: PersonalVpnPhysicalNetwork = network
                var selectedOptions = relayOptions
                val recoveryWindow = PersonalVpnClientRecoveryWindow()
                fun owned() = !r.cancelled.get() && owner.state.value.id == r.id &&
                    TunnelState.status.value == TunnelStatus.Idle
                while (owned()) {
                    val physical = selectedNetwork
                    val activeRelay = selectedOptions
                    val attempt = generation ?: PersonalVpnServerGeneration(::owned, physical::current)
                    generation = attempt
                    if (!attempt.current()) {
                        failed = !r.cancelled.get()
                        return@launch
                    }
                    val guardedProtector = physical.protector(attempt)
                    attempted = true
                    if (!PersonalVpnNative.start(artifact, plan, guardedProtector) || !attempt.current()) {
                        failed = !r.cancelled.get()
                        return@launch
                    }
                    if (activeRelay != null) {
                        fun relayCurrent() = attempt.current() && PersonalVpnNative.running() && attempt.current()
                        fun attach(transport: PersonalVpnRelaySession.Transport): PersonalVpnRelaySession? {
                            val lan = r.listenIpv4
                            return if (r.dualIngress) {
                                if (lan == null) null else PersonalVpnServerRelay.openLan(r.port, lan, transport, ::relayCurrent)
                            } else {
                                PersonalVpnServerRelay.open(r.port, transport, ::relayCurrent)
                            }
                        }
                        val attached = if (activeRelay.persistent) {
                            val transport = PersonalVpnRelayPersistent.createBound(
                                activeRelay.origin, activeRelay.capability,
                                { host -> physical.resolveRelay(host, attempt::current) },
                                { physical.relaySocket(attempt::current) },
                                ::relayCurrent,
                            )
                            persistent = transport
                            transport?.let(::attach)
                        } else {
                            val transport = PersonalVpnRelayHttps.createBound(activeRelay.origin, activeRelay.capability) { url ->
                                physical.openHttps(url, attempt::current)
                            }
                            transport?.let { https ->
                                attach(object : PersonalVpnRelaySession.Transport {
                                    override val duplex = true
                                    override fun attach() = https.attach(::relayCurrent)
                                    override fun exchange(kind: PersonalVpnRelayFrames.Kind, payload: ByteArray) =
                                        https.exchange(kind, payload, ::relayCurrent)
                                })
                            }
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
                    if (!attempt.current() || !PersonalVpnNative.running() || !attempt.current()) {
                        failed = !r.cancelled.get()
                        return@launch
                    }
                    if (!owner.ready(r)) return@launch
                    val options = owner.brokerOptions(r)
                    val endpoint = r.listenIpv4
                    if (options != null && endpoint != null) {
                        fun current() = attempt.current() && owner.state.value.phase == PersonalVpnRunOwner.Phase.READY &&
                            PersonalVpnNative.running() && attempt.current()
                        val session = PersonalVpnRendezvousBrokerHttps.createBound(
                            options.origin, options.capability,
                            { url -> physical.openHttps(url, attempt::current) },
                        ).valueOrNull()?.session(::current)
                        if (session == null) {
                            owner.brokerStatus(r, PersonalVpnRunOwner.BrokerStatus.UNAVAILABLE)
                        } else {
                            val step = PersonalVpnRendezvousOwnerStep(graph.personalVpn)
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
                                            PersonalVpnRendezvousOwnerStep.Result.STALE,
                                            -> PersonalVpnRunOwner.BrokerStatus.UNAVAILABLE
                                        }
                                        owner.brokerStatus(r, status)
                                    },
                                )
                            }
                        }
                    }
                    var lostNetwork = false
                    while (!r.cancelled.get()) {
                        val health = attempt.health {
                            PersonalVpnNative.running() &&
                                (!relayRequested || (relayJob?.isActive == true && relaySession?.state == PersonalVpnRelaySession.State.ACTIVE))
                        }
                        if (health != PersonalVpnServerGeneration.Health.ACTIVE) {
                            lostNetwork = health == PersonalVpnServerGeneration.Health.NETWORK_LOST
                            failed = !lostNetwork && !r.cancelled.get()
                            break
                        }
                        val traffic = PersonalVpnNative.snapshot()
                        if (!attempt.current()) {
                            lostNetwork = attempt.networkLost
                            failed = !lostNetwork && !r.cancelled.get()
                            break
                        }
                        if (traffic == null || traffic.map { it.slot } != expectedSlots || !owner.traffic(r, traffic)) {
                            failed = !r.cancelled.get()
                            break
                        }
                        delay(1_000)
                    }
                    if (!owned()) break
                    val grant = activeRelay?.recovery
                    if (!lostNetwork || failed || grant == null) {
                        failed = failed || lostNetwork
                        break
                    }
                    // Never keep a worker using the retired physical generation.
                    attempt.retire()
                    val recovery = owner.beginRecovery(r)
                    if (recovery == null) {
                        failed = !r.cancelled.get()
                        break
                    }
                    val workersRetired = retirePersonalVpnWorkers(brokerJob, relayJob) {
                        try {
                            relaySession?.invalidate()
                        } finally {
                            persistent?.close()
                        }
                    }
                    if (!workersRetired) {
                        // Final cleanup must retry the exact old worker resources.
                        failed = true
                        break
                    }
                    brokerJob = null
                    relaySession = null
                    relayJob = null
                    persistent = null
                    val stopped = stopNative()
                    if (stopped) attempted = false
                    if (!owner.confirmRecovery(recovery, stopped) || !owned()) {
                        failed = !r.cancelled.get()
                        break
                    }
                    val nextId = recoveryWindow.await(
                        { selectNetwork()?.identity },
                        { id -> selectNetwork()?.identity == id }, ::owned,
                    )
                    if (!owned()) break
                    if (nextId == null) {
                        failed = true
                        break
                    }
                    val next = selectNetwork()
                    if (!owned()) break
                    if (next == null || next.identity != nextId) {
                        failed = true
                        break
                    }
                    val nextGeneration = PersonalVpnServerGeneration(::owned, next::current)
                    generation = nextGeneration

                    fun live() = nextGeneration.current() &&
                        owner.state.value.phase == PersonalVpnRunOwner.Phase.STARTING &&
                        graph.personalVpn.inspect().valueOrNull() == roster && nextGeneration.current()
                    delay(PersonalVpnRelay.RENEW_INTERVAL_MS)
                    if (!live()) {
                        failed = true
                        break
                    }
                    val issuer = PersonalVpnRelayRecoveryHttps.createBound(activeRelay.origin, grant) { url ->
                        next.openHttps(url, nextGeneration::current)
                    }
                    val fresh = issuer?.renew(::live)
                    if (fresh == null || !live()) {
                        failed = true
                        break
                    }
                    selectedOptions = PersonalVpnRunOwner.RelayOptions(
                        activeRelay.origin, fresh, activeRelay.persistent, grant, dualIngress = r.dualIngress,
                        assignment = activeRelay.assignment,
                    )
                    selectedNetwork = next
                    // The original artifact, roster, protected egress plan and
                    // exclusive storage lease remain pinned for every generation.
                }
            } catch (_: Exception) {
                failed = true
            } finally {
                generation?.retire()
                owner.stopping(r)
                withContext(NonCancellable) {
                    // Recovery and final teardown share the same worker barrier.
                    val workers = PendingWorkers(r, brokerJob, relayJob) {
                        try {
                            relaySession?.invalidate()
                        } finally {
                            persistent?.close()
                        }
                    }
                    val workersRetired = workers.retire()
                    pendingWorkers = if (workersRetired) null else workers
                    val cleaned = workersRetired && (!attempted || stopNative())
                    if (cleaned && lease) {
                        if (!revokeAfterStop(r)) failed = true
                        AppGraph.storageRecovery.releasePersonalVpnServer()
                    }
                    owner.finish(r, cleaned, failed)
                }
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
        val attempt = owner.retry(id) ?: return
        scope.launch {
            withContext(NonCancellable) {
                val workers = pendingWorkers
                val workersRetired = workers == null || (workers.request === attempt.request && workers.retire())
                if (workersRetired) pendingWorkers = null
                val cleaned = workersRetired && stopNative()
                val revoked = if (cleaned) revokeAfterStop(attempt.request) else false
                if (cleaned) AppGraph.storageRecovery.releasePersonalVpnServer()
                owner.finishRetry(attempt, cleaned, failed = cleaned && !revoked)
            }
        }
    }
}
