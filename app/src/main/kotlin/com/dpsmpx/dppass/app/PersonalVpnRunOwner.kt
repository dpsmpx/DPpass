package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler.Target
import com.dpsmpx.dppass.engine.xray.PersonalVpnTraffic
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.IOException
import java.util.Collections
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** D-164: process-owned session, no secrets or executable in Intent. */
internal class PersonalVpnRunOwner(private val now: () -> Long) {
    enum class Phase { IDLE, PENDING, STARTING, READY, STOPPING, CLEANUP_PENDING, FAILED }
    enum class BrokerStatus { DISABLED, WAITING, ANSWERED, REFUSED, UNAVAILABLE }
    class BrokerOptions(val origin: String, val capability: Secret)
    class RelayOptions(
        val origin: String, val capability: Secret, val persistent: Boolean = false, val recovery: Secret? = null,
        val dualIngress: Boolean = false, val assignment: PersonalVpnClientConfig.Assignment? = null,
    )
    data class Snapshot(
        val phase: Phase, val id: String? = null, val listener: String? = null,
        val traffic: List<PersonalVpnTraffic> = emptyList(),
        val activeSlots: Set<Int> = emptySet(),
        val brokerStatus: BrokerStatus = BrokerStatus.DISABLED,
        val relayEnabled: Boolean = false,
        val dualIngress: Boolean = false,
    )
    class Request internal constructor(
        val id: String, val port: Int, val dns: String, internal val issued: Long,
        val listenIpv4: String?, val additionalTargets: List<Target>,
        internal var broker: BrokerOptions? = null,
        internal var relay: RelayOptions? = null,
    ) {
        internal val relayRequested = relay != null
        internal val dualIngress = relay?.dualIngress == true
        private val recoveryAllowed = relay?.recovery != null
        internal var recoveries = 0
            private set
        internal fun admitRecovery(): Boolean {
            if (!recoveryAllowed || recoveries >= com.dpsmpx.dppass.connection.PersonalVpnRelay.MAX_RENEWALS) return false
            recoveries++
            return true
        }
        internal val cancelled = AtomicBoolean(false)
        internal val revokeSlot = AtomicInteger(0)
    }

    class CleanupAttempt internal constructor(val request: Request)

    class RecoveryAttempt internal constructor(val request: Request)

    private val flow = MutableStateFlow(Snapshot(Phase.IDLE))
    val state = flow.asStateFlow()
    private var current: Request? = null
    private var cleanup: CleanupAttempt? = null
    private var recovery: RecoveryAttempt? = null
    private var pendingObserved = 0L
    private var workerClaimed = false

    @Synchronized
    fun offer(
        port: Int, dns: String, listenIpv4: String? = null, additionalTargets: List<Target> = emptyList(),
        broker: BrokerOptions? = null, relay: RelayOptions? = null,
    ): Request? {
        expirePending()
        if (current != null || port !in 1024..65535 || !PersonalVpnProtectedEgressCompiler.isPublicIpv4(dns) ||
            (listenIpv4 != null && !PersonalVpnProtectedEgressCompiler.isLanIpv4(listenIpv4)) ||
            additionalTargets.size > PersonalVpnProtectedEgressCompiler.MAX_TARGETS - 2
        ) {
            return null
        }
        // DNS занимает два отдельных слота; снимок не зависит от списка вызывающего кода.
        val targets = Collections.unmodifiableList(additionalTargets.toList())
        if (targets.size > PersonalVpnProtectedEgressCompiler.MAX_TARGETS - 2 ||
            targets.any { !PersonalVpnProtectedEgressCompiler.isPublicIpv4(it.ip) || it.port !in 1..65535 || it.port == 53 || it.dns } ||
            targets.distinct().size != targets.size
        ) {
            return null
        }
        if (
            broker != null && (
                listenIpv4 == null ||
                    !PersonalVpnRendezvousBrokerHttps.validConfiguration(broker.origin, broker.capability)
                )
        ) {
            return null
        }
        if (relay != null && (
                (listenIpv4 != null) != relay.dualIngress ||
                    relay.assignment?.let {
                        it.port != port || it.dnsIpv4 != dns ||
                            PersonalVpnClientConfig.encode(it).valueOrNull() == null ||
                            (listenIpv4 != null && it.endpoint != listenIpv4)
                    } == true ||
                    broker != null || PersonalVpnRelayHttps.create(relay.origin, relay.capability) == null ||
                    relay.recovery?.let {
                        it == relay.capability ||
                            !PersonalVpnRendezvousBrokerHttps.validConfiguration(relay.origin, it)
                    } == true
                )
        ) {
            return null
        }
        return Request(UUID.randomUUID().toString(), port, dns, now(), listenIpv4, targets, broker, relay).also {
            pendingObserved = it.issued
            workerClaimed = false
            current = it
            flow.value = Snapshot(Phase.PENDING, it.id)
        }
    }

    @Synchronized fun take(id: String?): Request? {
        expirePending()
        val r = current ?: return null
        if (r.id != id || flow.value.phase != Phase.PENDING) return null
        flow.value = Snapshot(Phase.STARTING, r.id)
        return r
    }

    /** One dispatch per accepted request. Stop between take and dispatch
     * still needs a worker to finish the cancelled request. */
    @Synchronized fun claimWorker(r: Request): Boolean {
        if (current !== r || workerClaimed || cleanup != null ||
            flow.value.phase !in listOf(Phase.STARTING, Phase.STOPPING)
        ) {
            return false
        }
        workerClaimed = true
        return true
    }

    @Synchronized fun stop(id: String?) {
        val r = current ?: return
        if (r.id != id) return
        r.cancelled.set(true)
        recovery = null
        r.broker = null
        r.relay = null
        if (flow.value.phase == Phase.PENDING) {
            current = null
            flow.value = Snapshot(Phase.IDLE)
        } else if (flow.value.phase != Phase.CLEANUP_PENDING) {
            flow.value = Snapshot(Phase.STOPPING, r.id)
        }
    }

    @Synchronized fun ready(r: Request): Boolean {
        if (current !== r || r.cancelled.get() || recovery != null || flow.value.phase != Phase.STARTING) return false
        if (r.relayRequested && r.relay != null) return false
        flow.value = Snapshot(
            Phase.READY, r.id, "${r.listenIpv4 ?: "127.0.0.1"}:${r.port}", brokerStatus = if (r.broker == null) BrokerStatus.DISABLED else BrokerStatus.WAITING,
            relayEnabled = r.relayRequested, dualIngress = r.dualIngress,
        )
        return true
    }

    /** Withdraw READY evidence before retiring the old workers.
     * The same owner and storage lease survive; no new generation is
     * admitted until the exact recovery token confirms native stop.
     */
    @Synchronized fun beginRecovery(r: Request): RecoveryAttempt? {
        if (current !== r || r.cancelled.get() || recovery != null ||
            flow.value.phase != Phase.READY || !r.relayRequested || !r.admitRecovery()
        ) {
            return null
        }
        return RecoveryAttempt(r).also {
            recovery = it
            flow.value = Snapshot(Phase.STARTING, r.id)
        }
    }

    @Synchronized fun confirmRecovery(attempt: RecoveryAttempt, stopped: Boolean): Boolean {
        val r = attempt.request
        if (recovery !== attempt || current !== r || r.cancelled.get() ||
            flow.value.phase != Phase.STARTING || !stopped
        ) {
            return false
        }
        recovery = null
        return true
    }

    /** Consume the server capability once during STARTING; never expose it in state. */
    @Synchronized fun takeRelay(r: Request): RelayOptions? {
        if (current !== r || flow.value.phase != Phase.STARTING || r.cancelled.get()) return null
        val options = r.relay
        r.relay = null
        return options
    }

    @Synchronized fun brokerOptions(r: Request): BrokerOptions? =
        if (current === r && flow.value.phase == Phase.READY && !r.cancelled.get()) r.broker else null

    @Synchronized fun brokerStatus(r: Request, status: BrokerStatus): Boolean {
        if (current !== r || flow.value.phase != Phase.READY || r.cancelled.get() || r.broker == null) return false
        flow.value = flow.value.copy(brokerStatus = status)
        return true
    }

    @Synchronized fun traffic(r: Request, peers: List<PersonalVpnTraffic>): Boolean {
        if (current !== r || flow.value.phase != Phase.READY || r.cancelled.get()) return false
        // Recheck the decoder contract at the owner boundary, before publishing any evidence.
        if (peers.size !in 1..16) return false
        val sample = peers.toList()
        if (sample.size !in 1..16 || sample.any { it.slot !in 2..17 || it.uplink < 0 || it.downlink < 0 }) return false
        if (sample.map { it.slot }.distinct().size != sample.size) return false
        val before = flow.value.traffic
        val ordered = Collections.unmodifiableList(sample.sortedBy { it.slot })
        if (before.isNotEmpty() && (
                before.map { it.slot } != ordered.map { it.slot } ||
                    before.zip(ordered).any { (old, next) -> next.uplink < old.uplink || next.downlink < old.downlink }
                )
        ) {
            return false
        }
        val active = ordered.filter { next ->
            val old = before.firstOrNull { it.slot == next.slot }
            next.uplink > (old?.uplink ?: 0L) || next.downlink > (old?.downlink ?: 0L)
        }.map { it.slot }.toSet()
        flow.value = flow.value.copy(traffic = ordered, activeSlots = Collections.unmodifiableSet(active))
        return true
    }

    @Synchronized fun requestRevocation(id: String?, slot: Int): Boolean {
        val r = current ?: return false
        if (r.id != id || flow.value.phase != Phase.READY ||
            flow.value.traffic.none { it.slot == slot } || !r.revokeSlot.compareAndSet(0, slot)
        ) {
            return false
        }
        stop(id)
        return true
    }

    @Synchronized fun stopping(r: Request) {
        if (current === r && cleanup == null && flow.value.phase in listOf(Phase.STARTING, Phase.READY, Phase.STOPPING)) {
            r.cancelled.set(true)
            recovery = null
            r.broker = null
            r.relay = null
            flow.value = Snapshot(Phase.STOPPING, r.id)
        }
    }

    @Synchronized fun finish(r: Request, cleaned: Boolean, failed: Boolean) {
        if (current !== r || cleanup != null || flow.value.phase !in listOf(Phase.STARTING, Phase.READY, Phase.STOPPING)) return
        finishCurrent(r, cleaned, failed)
    }

    /** Only the exact retry token may publish completion of a retry. */
    @Synchronized fun finishRetry(attempt: CleanupAttempt, cleaned: Boolean, failed: Boolean) {
        if (cleanup !== attempt || current !== attempt.request || flow.value.phase != Phase.STOPPING) return
        cleanup = null
        finishCurrent(attempt.request, cleaned, failed)
    }

    private fun finishCurrent(r: Request, cleaned: Boolean, failed: Boolean) {
        recovery = null
        r.cancelled.set(true)
        r.broker = null
        r.relay = null
        if (!cleaned) {
            flow.value = Snapshot(Phase.CLEANUP_PENDING, r.id)
            return
        }
        current = null
        flow.value = Snapshot(if (failed) Phase.FAILED else Phase.IDLE)
    }

    @Synchronized fun retry(id: String?): CleanupAttempt? {
        val r = current ?: return null
        if (r.id != id || flow.value.phase != Phase.CLEANUP_PENDING || cleanup != null) return null
        return CleanupAttempt(r).also {
            cleanup = it
            flow.value = Snapshot(Phase.STOPPING, r.id)
        }
    }

    @Synchronized fun expirePending() {
        val r = current ?: return
        if (flow.value.phase != Phase.PENDING) return
        val time = now()
        if (time < pendingObserved || time < r.issued || time - r.issued !in 0L until PENDING_TTL_MS) {
            r.cancelled.set(true)
            r.broker = null
            r.relay = null
            current = null
            flow.value = Snapshot(Phase.FAILED)
        } else {
            pendingObserved = time
        }
    }

    companion object {
        const val PENDING_TTL_MS = 30_000L
    }
}

/** One native generation, shared by worker and transport callbacks.
 * An observed loss is sticky even if the same Network becomes available.
 * Only an explicit new attempt creates a new guard. */
internal class PersonalVpnServerGeneration(
    private val owned: () -> Boolean,
    private val physical: () -> Boolean,
) {
    private val retired = AtomicBoolean(false)
    private val lost = AtomicBoolean(false)

    enum class Health { ACTIVE, NETWORK_LOST, UNAVAILABLE }

    val networkLost: Boolean get() = lost.get()

    private fun ownerCurrent(): Boolean {
        if (retired.get() || lost.get()) return false
        try {
            if (!owned()) retired.set(true)
        } catch (failure: RuntimeException) {
            retire()
            throw failure
        }
        return !retired.get() && !lost.get()
    }

    fun current(): Boolean {
        if (!ownerCurrent()) return false
        try {
            if (!physical()) lost.set(true)
        } catch (failure: RuntimeException) {
            // An unavailable predicate is not evidence of physical loss.
            // Retire this generation without granting network recovery.
            retire()
            throw failure
        }
        return ownerCurrent()
    }

    /** Recheck after native/relay sampling: a worker leaving after observed
     * physical loss must not mask bounded recovery as independent failure. */
    fun health(sample: () -> Boolean): Health {
        if (!current()) return unavailable()
        val healthy = try {
            sample()
        } catch (failure: RuntimeException) {
            observeAfterFailure(failure)
            retire()
            throw failure
        }
        if (!current()) return unavailable()
        return if (healthy) Health.ACTIVE else Health.UNAVAILABLE
    }

    private fun unavailable(): Health = if (networkLost) Health.NETWORK_LOST else Health.UNAVAILABLE

    /** Native protection is admitted on the same generation as the pump.
     * A late successful bind cannot restore a retired generation. */
    fun protect(fd: Int, bind: (Int) -> Boolean): Boolean {
        if (fd < 0 || !current()) return false
        val bound = try {
            bind(fd)
        } catch (failure: RuntimeException) {
            // A socket-specific error need not retire a healthy network,
            // but must not hide a change observed during the failed bind.
            observeAfterFailure(failure)
            throw failure
        }
        return current() && bound
    }

    private fun observeAfterFailure(failure: RuntimeException) {
        try {
            current()
        } catch (check: RuntimeException) {
            if (check !== failure) failure.addSuppressed(check)
        }
    }

    fun retire() {
        retired.set(true)
    }
}

/** Check the same admission predicate at the actual physical operation
 * boundary. Never return an acquired resource after a retired generation.
 * Failed calls also sample the network without replacing their exception.
 */
internal fun <T> guardedPersonalVpnPhysicalCall(
    current: () -> Boolean,
    discard: (T) -> Unit = {},
    call: () -> T,
): T {
    if (!current()) throw IOException("physical network changed")
    val result = try {
        call()
    } catch (failure: Exception) {
        try {
            current()
        } catch (check: Exception) {
            if (check !== failure) failure.addSuppressed(check)
        }
        throw failure
    }
    try {
        if (!current()) throw IOException("physical network changed")
        return result
    } catch (failure: Exception) {
        // Discard exactly once without masking the original admission error.
        try {
            discard(result)
        } catch (cleanup: Exception) {
            if (cleanup !== failure) failure.addSuppressed(cleanup)
        }
        throw failure
    }
}
