package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import com.dpsmpx.dppass.engine.ServiceRouteEngineSession
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceStrategy
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import java.util.concurrent.atomic.AtomicBoolean

/** One explicit UI choice tied to the exact reviewed session and revision.
 * No discovered domains, suffix expansion or persistent approvals. */
class ServiceProbeChoice internal constructor(
    val groupName: String,
    val host: String,
    internal val approval: ServiceProbeApproval,
) {
    val candidate: ProfileId get() = approval.key.candidate
    private val used = AtomicBoolean(false)
    internal fun consume(): Boolean = used.compareAndSet(false, true)
    override fun toString(): String = "ServiceProbeChoice"
}

enum class ServiceProbeRequestStatus { RECORDED, UNAVAILABLE, STALE, LIMIT, BUSY, UNVERIFIED }

data class ServiceProbeRequestResult(
    val status: ServiceProbeRequestStatus,
    val elapsedMillis: Long? = null,
    val streamBytes: Int? = null,
)

/** A single-use review of the exact host and compiled candidate set.
 * A batch does not authorize retries, discovered destinations or future
 * sessions. The UI displays all names and the maximum stream budget. */
class ServiceProbeBatch internal constructor(
    val host: String,
    internal val choices: List<ServiceProbeChoice>,
) {
    val candidates: List<ProfileId> get() = choices.map { it.candidate }
    val maxStreamBytes: Int get() = choices.size * ServiceProbeScheduler.MAX_PROBE_BYTES
    val maxIoMillis: Long get() = choices.size * ServiceProbeScheduler.PROBE_DEADLINE_MILLIS
    private val used = AtomicBoolean(false)
    internal fun consume() = used.compareAndSet(false, true)
    override fun toString() = "ServiceProbeBatch(count=${choices.size})"
}

enum class ServiceProbeBatchStatus { COMPLETED, CANCELLED, STALE, BUSY }

data class ServiceProbeBatchRow(val candidate: ProfileId, val result: ServiceProbeRequestResult)

data class ServiceProbeBatchResult(val status: ServiceProbeBatchStatus, val rows: List<ServiceProbeBatchRow>)

/** Review of one fresh recommendation; no arbitrary candidate/tag. */
class ServiceRouteChoice internal constructor(
    internal val approval: ServiceProbeApproval,
    val candidate: ProfileId,
    val maxMillis: Long,
) {
    val host: String get() = approval.host
    private val used = AtomicBoolean(false)
    internal fun consume() = used.compareAndSet(false, true)
    override fun toString() = "ServiceRouteChoice"
}

enum class ServiceRouteApplyStatus { APPLIED, STALE, BUSY, UNAVAILABLE }
data class ServiceRouteApplyResult(val status: ServiceRouteApplyStatus, val ttlMillis: Long = 0)
data class ServiceRouteStatus(
    val host: String, val candidate: ProfileId, val remainingMillis: Long, val removalPending: Boolean, val automatic: Boolean = false,
)

enum class ServiceAutomaticState { OFF, PAUSED, WAITING_FOR_LOCAL_SESSION, ENABLED }

/** Platform owner supplies current network snapshot; UI never starts a
 * core or manufactures a scope. A replacement cannot be retired by an
 * obsolete owner. Hourly budget is shared across owners and UI windows. */
class ServiceProbeController(
    private val profiles: ServiceProfiles,
    private val scheduler: ServiceProbeScheduler,
    private val executor: ServiceProbeExecutor,
    private val transport: ServiceProbeTransport = EngineServiceProbeTransport,
    private val configurationRevision: () -> Long? = { null },
    private val clock: Clock = Clock.MONOTONIC,
) {
    private val comparison = ServiceProbeComparison(clock)
    private data class AppliedRoute(
        val choice: ServiceRouteChoice, val expiresAt: Long,
        val automatic: Boolean, var removalPending: Boolean = false,
    )

    // An automatic cycle samples a single reviewed pair, five times each.
    // No persistent jobs or discovered hosts, and no restarts/renewals.
    private class AutoCycle(
        val main: ServiceProbeChoice, val alternative: ServiceProbeChoice,
        val startedAt: Long,
    ) {
        var attempts = 0
        var verified = 0
        var routeAttempted = false
    }
    private var autoCycle: AutoCycle? = null
    private var autoCursor = 0
    private var lastAutoCycle: Long? = null
    private var lastAutoAttempt: Long? = null

    @Volatile private var autoSuppressedRevision: Long? = null

    @Volatile private var autoClockInvalid = false
    private val routes = LinkedHashMap<String, AppliedRoute>()
    private var routeClock: Long? = null
    private class Binding(val session: EngineSession, val configurationRevision: Long?, val scope: () -> ServiceProbeScope?) {
        @Volatile var networkVersion = 0L
    }

    @Volatile private var owner: Binding? = null
    private val request = Mutex()

    @Synchronized
    fun bind(session: EngineSession, acceptedConfigurationRevision: Long? = configurationRevision(), scope: () -> ServiceProbeScope?) {
        owner?.session?.let { clearOwnedRoutes(it) }
        autoCycle = null
        routes.clear()
        scheduler.invalidateEpoch()
        owner = if ((session as? ServiceProbeEngineSession)?.serviceProbeAvailable() == true) {
            Binding(session, acceptedConfigurationRevision, scope)
        } else {
            comparison.clear()
            null
        }
        val live = current()
        val comparisonScope = live?.let(::comparisonScope)
        if (comparisonScope != null) comparison.enter(comparisonScope) else comparison.clear()
    }

    @Synchronized
    fun unbind(session: EngineSession) {
        if (owner?.session !== session) return
        clearOwnedRoutes(session)
        autoCycle = null
        owner = null
        routes.clear()
        scheduler.invalidateEpoch()
    }

    @Synchronized
    fun networkChanged(session: EngineSession) {
        val b = owner ?: return
        if (b.session !== session) return
        clearOwnedRoutes(session)
        autoCycle = null
        if (b.networkVersion == Long.MAX_VALUE) owner = null else b.networkVersion++
        scheduler.invalidateEpoch()
        comparison.clear()
    }

    @Synchronized
    fun clearObservations() {
        suppressAutomatic()
        profiles.clearLearning()
        val b = owner
        if (b != null) {
            clearOwnedRoutes(b.session)
            if (b.networkVersion == Long.MAX_VALUE) owner = null else b.networkVersion++
        }
        scheduler.invalidateEpoch()
        comparison.clear()
    }

    private fun current(): ServiceProbeSession? {
        val b = owner ?: return null
        if (b.session.state() != EngineState.RUNNING ||
            (b.session as? ServiceProbeEngineSession)?.serviceProbeAvailable() != true
        ) {
            return null
        }
        val scope = b.scope() ?: return null
        return ServiceProbeSession(b.session, scope.copy(ownerNetworkVersion = b.networkVersion)).takeIf { owner === b }
    }

    private fun comparisonScope(live: ServiceProbeSession): ServiceComparisonScope? {
        val binding = owner ?: return null
        val rev = profiles.learningRevision() ?: return null
        val config = configurationRevision() ?: return null
        if (binding.session !== live.session || binding.configurationRevision != config) return null
        val compiled = live.session.compiled
        return ServiceComparisonScope(
            rev, config, live.scope.network, live.scope.generation,
            compiled.backendId, compiled.backendVersion,
        )
    }

    private fun target(approval: ServiceProbeApproval) = ServiceComparisonTarget(
        approval.key.profile, approval.key.group, approval.key.selector, approval.host,
    )

    /** No new probe and no switch: display recent successful HTTPS times
     * only for the exact reviewed endpoint and current configuration. */
    @Synchronized
    fun compare(choice: ServiceProbeChoice): ServiceLatencyComparison {
        val empty = ServiceLatencyComparison(emptyList(), null)
        val approval = choice.approval
        val live = current() ?: return empty
        if (live.session !== approval.session || live.scope != approval.scope ||
            profiles.learningRevision() != approval.revision
        ) {
            return empty
        }
        val scope = comparisonScope(live) ?: return empty
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return empty
        if (intent.profile != approval.key.profile || intent.group != approval.key.group) return empty
        return comparison.compare(
            scope, target(approval), live.session.compiled.profileId, live.session.compiled.checksum,
            intent.strategy, intent.windowMillis,
        )
    }

    @Synchronized
    private fun recordComparison(approval: ServiceProbeApproval, sample: ServiceProbeOutcome) {
        if (sample.result != ServiceProbeResult.VERIFIED_SUCCESS) return
        val elapsed = sample.rttMillis ?: return
        val live = current() ?: return
        if (live.session !== approval.session || live.scope != approval.scope ||
            profiles.learningRevision() != approval.revision
        ) {
            return
        }
        val scope = comparisonScope(live) ?: return
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return
        if (intent.profile != approval.key.profile || intent.group != approval.key.group) return
        comparison.record(scope, target(approval), approval.key.candidate, approval.candidateChecksum, elapsed, intent.windowMillis)
    }

    private fun routeLifetime(approval: ServiceProbeApproval, candidate: ProfileId): Long? {
        val live = current() ?: return null
        if (live.session !== approval.session || live.scope != approval.scope ||
            approval.key.candidate != live.session.compiled.profileId ||
            !profiles.alternativesAllowed(approval.revision)
        ) {
            return null
        }
        val scope = comparisonScope(live) ?: return null
        val engine = live.session as? ServiceProbeEngineSession ?: return null
        if (engine !is ServiceRouteEngineSession) return null
        val compiled = engine.serviceCandidates().singleOrNull { it.profileId == candidate } ?: return null
        val intent = profiles.approvedProbeIntent(approval.revision, approval.host, approval.key.selector) ?: return null
        if (intent.profile != approval.key.profile || intent.group != approval.key.group) return null
        return comparison.leaseMillis(
            scope, target(approval), live.session.compiled.profileId,
            live.session.compiled.checksum, candidate, compiled.checksum, intent.strategy, intent.windowMillis,
        )
            ?.coerceAtMost(ServiceRouteEngineSession.MAX_LEASE_MILLIS)
    }

    /** Advice is rechecked at apply, not stored as permission. */
    @Synchronized
    fun prepareRoute(choice: ServiceProbeChoice): ServiceRouteChoice? {
        val candidate = compare(choice).suggested ?: return null
        val ttl = routeLifetime(choice.approval, candidate) ?: return null
        return ServiceRouteChoice(choice.approval, candidate, ttl)
    }

    @Synchronized
    fun applyRoute(choice: ServiceRouteChoice): ServiceRouteApplyResult = applyRouteLocked(choice, false)

    private fun applyRouteLocked(choice: ServiceRouteChoice, automatic: Boolean): ServiceRouteApplyResult {
        if (!choice.consume() || (automatic && !automaticAllowed(choice.approval.revision))) {
            return ServiceRouteApplyResult(ServiceRouteApplyStatus.STALE)
        }
        reconcileRoutes()
        val ttl = routeLifetime(choice.approval, choice.candidate)?.coerceAtMost(choice.maxMillis)
            ?: return ServiceRouteApplyResult(ServiceRouteApplyStatus.STALE)
        val now = clock.nowMillis()
        if (now < 0 || now > Long.MAX_VALUE - ttl || routeClock?.let { now < it } == true) {
            return ServiceRouteApplyResult(ServiceRouteApplyStatus.STALE)
        }
        routeClock = now
        if (routes[choice.host]?.removalPending == true || (choice.host !in routes && routes.size >= 32)) {
            return ServiceRouteApplyResult(ServiceRouteApplyStatus.BUSY)
        }
        val engine = choice.approval.session as? ServiceRouteEngineSession
            ?: return ServiceRouteApplyResult(ServiceRouteApplyStatus.UNAVAILABLE)
        if (!engine.setServiceRoute(choice.host, choice.candidate, ttl)) {
            return ServiceRouteApplyResult(ServiceRouteApplyStatus.UNAVAILABLE)
        }
        routes[choice.host] = AppliedRoute(choice, now + ttl, automatic)
        if (routeLifetime(choice.approval, choice.candidate) == null ||
            (automatic && !automaticAllowed(choice.approval.revision))
        ) {
            clearOwnedRoutes(choice.approval.session)
            return ServiceRouteApplyResult(ServiceRouteApplyStatus.STALE)
        }
        return ServiceRouteApplyResult(ServiceRouteApplyStatus.APPLIED, ttl)
    }

    /** Called by the session ticker, and before returning status. No I/O
     * when no lease exists; no auto-renewal. Failed removal remains visible
     * and will be retried until the independent native deadline. */
    @Synchronized
    fun reconcileRoutes() {
        if (routes.isEmpty()) return
        val now = clock.nowMillis()
        val invalidClock = now < 0 || routeClock?.let { now < it } == true
        if (!invalidClock) routeClock = now
        val it = routes.entries.iterator()
        while (it.hasNext()) {
            val (host, applied) = it.next()
            if (!invalidClock && now >= applied.expiresAt) {
                it.remove()
                continue
            }
            val approval = applied.choice.approval
            val engine = approval.session as? ServiceRouteEngineSession
            if (invalidClock || applied.removalPending ||
                (applied.automatic && !automaticAllowed(approval.revision)) ||
                routeLifetime(approval, applied.choice.candidate) == null
            ) {
                if (engine?.removeServiceRoute(host) == true || approval.session.state() != EngineState.RUNNING) {
                    it.remove()
                } else {
                    applied.removalPending = true
                }
            }
        }
    }

    private fun clearOwnedRoutes(session: EngineSession): Boolean {
        if (routes.isEmpty()) return true
        val success = (session as? ServiceRouteEngineSession)?.clearServiceRoutes() == true || session.state() != EngineState.RUNNING
        if (success) routes.clear() else routes.values.forEach { it.removalPending = true }
        return success
    }

    @Synchronized
    fun clearRoutes(): Boolean {
        suppressAutomatic()
        return owner?.session?.let(::clearOwnedRoutes) ?: routes.isEmpty()
    }

    private fun suppressAutomatic() {
        autoSuppressedRevision = profiles.automaticRevision()
        autoCycle = null
    }

    private fun automaticAllowed(revision: Long): Boolean =
        profiles.automaticRevision() == revision && autoSuppressedRevision != revision && !autoClockInvalid

    @Synchronized
    fun automaticState(): ServiceAutomaticState {
        val revision = profiles.automaticRevision() ?: return ServiceAutomaticState.OFF
        if (!automaticAllowed(revision)) return ServiceAutomaticState.PAUSED
        val live = current() ?: return ServiceAutomaticState.WAITING_FOR_LOCAL_SESSION
        val engine = live.session as? ServiceProbeEngineSession ?: return ServiceAutomaticState.WAITING_FOR_LOCAL_SESSION
        return if (comparisonScope(live) != null && engine is ServiceRouteEngineSession && engine.serviceCandidates().isNotEmpty()) {
            ServiceAutomaticState.ENABLED
        } else {
            ServiceAutomaticState.WAITING_FOR_LOCAL_SESSION
        }
    }

    /** Cheap ticker gate. No endpoint discovery or networking here. */
    @Synchronized
    fun automaticDue(session: EngineSession): Boolean {
        if (owner?.session !== session) return false
        val revision = profiles.automaticRevision() ?: return false
        if (!automaticAllowed(revision)) return false
        val now = clock.nowMillis()
        if (now < 0 || lastAutoAttempt?.let { now < it } == true || lastAutoCycle?.let { now < it } == true) {
            autoClockInvalid = true
            autoCycle = null
            return false
        }
        if (lastAutoAttempt?.let { now - it < AUTO_INTERVAL_MILLIS } == true) return false
        if (autoCycle == null && lastAutoCycle?.let { now - it < ServiceProbeScheduler.HOUR } == true) return false
        return automaticState() == ServiceAutomaticState.ENABLED
    }

    /** One actual reservation per tick, never two cores or an unreviewed host.
     * The pair is held for five alternating rounds, then a different pair
     * can be selected after an hour. At least two hourly slots remain for
     * explicit user probes (unless already spent by them). */
    suspend fun automaticStep(session: EngineSession): ServiceProbeRequestResult? {
        if (!request.tryLock()) return null
        try {
            val (cycle, choice) = synchronized(this) {
                if (!automaticDue(session)) return null
                val live = current() ?: return null
                val revision = profiles.automaticRevision() ?: return null
                val now = clock.nowMillis()
                lastAutoAttempt = now
                var selected = autoCycle
                if (selected != null && (
                        selected.main.approval.session !== live.session ||
                            selected.main.approval.scope != live.scope || selected.main.approval.revision != revision ||
                            now - selected.startedAt >= AUTO_CYCLE_TIMEOUT
                        )
                ) {
                    autoCycle = null
                    selected = null
                }
                if (selected == null) {
                    if (lastAutoCycle?.let { now - it < ServiceProbeScheduler.HOUR } == true ||
                        scheduler.remainingProbes(live.scope) < AUTO_PAIR_PROBES
                    ) {
                        return null
                    }
                    val pairs = choicesForRevision(revision, automaticOnly = true).filter { choice ->
                        profiles.approvedProbeIntent(revision, choice.host, choice.approval.key.selector)?.strategy == ServiceStrategy.LOW_LATENCY
                    }.flatMap { main -> alternatives(main).map { main to it } }
                    if (pairs.isEmpty()) return null
                    val (main, alternative) = pairs[autoCursor % pairs.size]
                    autoCursor = (autoCursor % pairs.size + 1) % pairs.size
                    selected = AutoCycle(main, alternative, now)
                    autoCycle = selected
                    lastAutoCycle = now
                }
                val next = if (selected.attempts % 2 == 0) selected.main else selected.alternative
                // Hold the next pair for an hour AFTER the last attempt.
                // This caps automatic attempts in any rolling hour even
                // when the current cycle is cancelled or delayed.
                lastAutoCycle = now
                selected to ServiceProbeChoice(next.groupName, next.host, next.approval)
            }
            val measured = runLocked(choice, requireComparison = true, automatic = true)
            synchronized(this) {
                if (autoCycle !== cycle) return measured
                if (measured.status == ServiceProbeRequestStatus.RECORDED ||
                    measured.status == ServiceProbeRequestStatus.UNVERIFIED
                ) {
                    cycle.attempts++
                }
                if (measured.status == ServiceProbeRequestStatus.RECORDED) cycle.verified++
                if (cycle.attempts == AUTO_PAIR_PROBES && cycle.verified == AUTO_PAIR_PROBES &&
                    !cycle.routeAttempted && cycle.main.host !in routes &&
                    automaticAllowed(cycle.main.approval.revision)
                ) {
                    val recommendation = prepareRoute(cycle.main)
                    if (recommendation != null && recommendation.candidate == cycle.alternative.candidate) {
                        cycle.routeAttempted = true
                        applyRouteLocked(recommendation, true)
                    }
                }
                if (cycle.attempts >= AUTO_PAIR_PROBES || measured.status == ServiceProbeRequestStatus.STALE ||
                    measured.status == ServiceProbeRequestStatus.UNAVAILABLE
                ) {
                    autoCycle = null
                }
            }
            return measured
        } finally {
            request.unlock()
        }
    }

    @Synchronized
    fun routeStatuses(): List<ServiceRouteStatus> {
        reconcileRoutes()
        val now = clock.nowMillis()
        return routes.values.map {
            ServiceRouteStatus(
                it.choice.host, it.choice.candidate,
                if (now >= 0) (it.expiresAt - now).coerceIn(0, ServiceRouteEngineSession.MAX_LEASE_MILLIS) else 0,
                it.removalPending, it.automatic,
            )
        }
    }

    fun choices(reviewedRevision: Long): List<ServiceProbeChoice> = choicesForRevision(reviewedRevision, automaticOnly = false)

    private fun choicesForRevision(reviewedRevision: Long, automaticOnly: Boolean): List<ServiceProbeChoice> {
        val live = current() ?: return emptyList()
        val state = profiles.state().valueOrNull() ?: return emptyList()
        if (!state.learningEnabled || state.revision != reviewedRevision) return emptyList()
        val active = state.profiles.single { it.id == state.activeId }
        val choices = ArrayList<ServiceProbeChoice>()
        for (group in active.groups.filter { !automaticOnly || it.strategy == ServiceStrategy.LOW_LATENCY }) {
            for (selector in group.selectors) {
                for (domain in selector.conditions.domains.filterIsInstance<DomainMatcher.Full>()) {
                    if ('.' !in domain.name) continue
                    val approval = executor.approve(live, state.revision, selector.id, domain.name) ?: continue
                    if (approval.key.group != group.id) continue
                    choices += ServiceProbeChoice(group.name, domain.name, approval)
                    if (choices.size >= MAX_CHOICES) return choices
                }
            }
        }
        return choices
    }

    /** Reviewable alternatives in the already running compiled session.
     * No additional connections until a distinct choice is explicitly run. */
    fun alternatives(choice: ServiceProbeChoice): List<ServiceProbeChoice> {
        val approval = choice.approval
        val live = current() ?: return emptyList()
        if (live.session !== approval.session || live.scope != approval.scope ||
            !profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null
        ) {
            return emptyList()
        }
        val engine = live.session as? ServiceProbeEngineSession ?: return emptyList()
        return engine.serviceCandidates().take(4).mapNotNull { candidate ->
            val reviewed = executor.approve(live, approval.revision, approval.key.selector, approval.host, candidate.profileId)
                ?: return@mapNotNull null
            if (reviewed.key.group != approval.key.group || reviewed.key.profile != approval.key.profile) {
                null
            } else {
                ServiceProbeChoice(choice.groupName, choice.host, reviewed)
            }
        }
    }

    /** Review an immutable, distinct set (current server + prepared
     * alternatives). Each slot still consumes its own normal reservation. */
    fun prepareBatch(choice: ServiceProbeChoice): ServiceProbeBatch? {
        val approval = choice.approval
        val live = current() ?: return null
        if (approval.key.candidate != live.session.compiled.profileId ||
            live.session !== approval.session || live.scope != approval.scope ||
            !profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null
        ) {
            return null
        }
        val main = executor.approve(live, approval.revision, approval.key.selector, approval.host) ?: return null
        if (main.key != approval.key || main.candidateChecksum != approval.candidateChecksum) return null
        val options = alternatives(choice).distinctBy { it.candidate }.filterNot { it.candidate == choice.candidate }
        if (options.isEmpty()) return null
        return ServiceProbeBatch(choice.host, listOf(ServiceProbeChoice(choice.groupName, choice.host, main)) + options.take(4))
    }

    /** At most one sample per reviewed candidate. No retries, sleep,
     * persistent job or automatic connection change. Cancellation stops
     * subsequent requests; a native in-flight call finishes by its own
     * deadline. The common request mutex prevents interleaved manual jobs. */
    suspend fun runBatch(
        batch: ServiceProbeBatch,
        shouldStop: () -> Boolean = { false },
        onProgress: suspend (ServiceProbeBatchRow) -> Unit = {},
    ): ServiceProbeBatchResult {
        if (!request.tryLock()) return ServiceProbeBatchResult(ServiceProbeBatchStatus.BUSY, emptyList())
        val rows = mutableListOf<ServiceProbeBatchRow>()
        try {
            if (!batch.consume()) return ServiceProbeBatchResult(ServiceProbeBatchStatus.STALE, emptyList())
            for (choice in batch.choices) {
                currentCoroutineContext().ensureActive()
                if (shouldStop()) return ServiceProbeBatchResult(ServiceProbeBatchStatus.CANCELLED, rows.toList())
                val approval = choice.approval
                val live = current()
                if (live == null || live.session !== approval.session || live.scope != approval.scope ||
                    !profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null
                ) {
                    return ServiceProbeBatchResult(ServiceProbeBatchStatus.STALE, rows.toList())
                }
                val measured = runLocked(choice, requireComparison = true)
                val row = ServiceProbeBatchRow(choice.candidate, measured)
                rows += row
                onProgress(row)
                if (measured.status == ServiceProbeRequestStatus.STALE || measured.status == ServiceProbeRequestStatus.UNAVAILABLE) {
                    return ServiceProbeBatchResult(ServiceProbeBatchStatus.STALE, rows.toList())
                }
                if (measured.status == ServiceProbeRequestStatus.BUSY) {
                    return ServiceProbeBatchResult(ServiceProbeBatchStatus.BUSY, rows.toList())
                }
            }
            return ServiceProbeBatchResult(if (shouldStop()) ServiceProbeBatchStatus.CANCELLED else ServiceProbeBatchStatus.COMPLETED, rows.toList())
        } finally {
            request.unlock()
        }
    }

    suspend fun run(choice: ServiceProbeChoice): ServiceProbeRequestResult {
        if (!request.tryLock()) return result(ServiceProbeRequestStatus.BUSY)
        try {
            return runLocked(choice)
        } finally {
            request.unlock()
        }
    }

    private suspend fun runLocked(
        choice: ServiceProbeChoice, requireComparison: Boolean = false,
        automatic: Boolean = false,
    ): ServiceProbeRequestResult {
        if (!choice.consume()) return result(ServiceProbeRequestStatus.STALE)
        val approval = choice.approval
        val live = current() ?: return result(ServiceProbeRequestStatus.UNAVAILABLE)
        if (live.session !== approval.session || live.scope != approval.scope ||
            profiles.learningRevision() != approval.revision ||
            (automatic && !automaticAllowed(approval.revision)) ||
            (
                (requireComparison || approval.key.candidate != live.session.compiled.profileId) &&
                    (!profiles.alternativesAllowed(approval.revision) || comparisonScope(live) == null)
                )
        ) {
            return result(ServiceProbeRequestStatus.STALE)
        }
        val ticket = synchronized(this) {
            val actual = current()
            if (actual == null || actual.session !== live.session || actual.scope != live.scope) {
                null
            } else {
                scheduler.reserveApproved(approval)
            }
        } ?: return result(ServiceProbeRequestStatus.LIMIT)
        var measurement: ServiceProbeOutcome? = null
        val exactCurrent = {
            current()?.takeIf {
                (!automatic || automaticAllowed(approval.revision)) &&
                    (
                        (!requireComparison && approval.key.candidate == it.session.compiled.profileId) ||
                            (profiles.alternativesAllowed(approval.revision) && comparisonScope(it) != null)
                        )
            }
        }
        val status = executor.execute(
            ticket, approval, exactCurrent,
            ServiceProbeTransport { session, host, bytes, remaining ->
                val sample = if (approval.key.candidate == session.compiled.profileId) {
                    transport.measure(session, host, bytes, remaining)
                } else {
                    EngineServiceProbeTransport.measureCandidate(session, approval.key.candidate, host, bytes, remaining)
                }
                sample.also { measurement = it }
            },
        )
        return when (status) {
            ServiceProbeExecution.RECORDED -> {
                val sample = checkNotNull(measurement)
                recordComparison(approval, sample)
                ServiceProbeRequestResult(ServiceProbeRequestStatus.RECORDED, sample.rttMillis, sample.transferredBytes)
            }
            ServiceProbeExecution.BUSY -> {
                scheduler.abandon(ticket)
                result(ServiceProbeRequestStatus.BUSY)
            }
            ServiceProbeExecution.REJECTED -> {
                val now = exactCurrent()
                if (now == null || now.session !== live.session || now.scope != live.scope ||
                    profiles.learningRevision() != approval.revision
                ) {
                    result(ServiceProbeRequestStatus.STALE)
                } else {
                    result(ServiceProbeRequestStatus.UNVERIFIED)
                }
            }
        }
    }

    private fun result(status: ServiceProbeRequestStatus) = ServiceProbeRequestResult(status)

    companion object {
        const val MAX_CHOICES = 128
        const val AUTO_INTERVAL_MILLIS = 30_000L
        const val AUTO_PAIR_PROBES = 10
        const val AUTO_CYCLE_TIMEOUT = 15 * 60_000L
    }
}
