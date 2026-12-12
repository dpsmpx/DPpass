package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.AppEvidence
import com.dpsmpx.dppass.routing.ClassificationConfidence
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingValidator
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceDecision
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServicePolicy
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.routing.TransportProtocol
import com.dpsmpx.dppass.storage.BlobStore
import java.util.UUID

/** Metadata aggregates only. Executor is a closed enum, never an arbitrary label. */
enum class ServiceExecutor { XRAY, V2FLY, ROOT, LOCAL_PROXY, OTHER }

data class ServiceLearningKey(
    val profileId: String,
    val groupId: String,
    val network: NetworkContext,
    val executor: ServiceExecutor,
)

data class ServiceLearningSummary(
    val key: ServiceLearningKey,
    val observations: Int,
    val lastMillis: Long,
    val responseSamples: Int = 0,
    val meanFirstByteMillis: Double? = null,
    val meanFirstByteVariationMillis: Double = 0.0,
)

/** A review suggestion, not a measured improvement or a network action. */
data class ServiceLearningReview(
    val summary: ServiceLearningSummary,
    val groupName: String,
    val strategy: ServiceStrategy,
    val suggested: Boolean,
)

data class ServiceLearningReport(val revision: Long, val reviews: List<ServiceLearningReview>)

enum class DiscoveryKind { DOMAIN, APP }

data class ServiceDiscoveryCandidate(
    val id: String,
    val kind: DiscoveryKind,
    val value: String,
    val network: NetworkContext,
    val executor: ServiceExecutor,
    val observations: Int,
    val lastMillis: Long,
) {
    override fun toString(): String = "ServiceDiscoveryCandidate(kind=$kind, observations=$observations)"
}

data class ServiceDiscoveryReport(val enabled: Boolean, val candidates: List<ServiceDiscoveryCandidate>)

data class VersionedServiceDecision(val revision: Long, val decision: ServiceDecision)

/**
 * Single process owner, compare-and-set edits. A failed read or write is
 * not treated as an empty book. No quarantine or destructive repair here.
 * Persist user intent in one encrypted BlobStore record; never publish
 * it before the write succeeds. No live engine enforcement in this slice.
 */
class ServiceProfiles(private val blobs: BlobStore, private val clock: Clock) {
    private data class Snapshot(val state: ServiceProfileState, val policy: ServicePolicy)
    private var cached: Snapshot? = null
    private val learning = LinkedHashMap<ServiceLearningKey, ServiceLearningSummary>()
    private var lastClock: Long? = null
    private val dismissed = HashSet<String>()
    private var discoveryEpoch = 0L
    private var discoveryStart: Long? = null
    private data class DiscoveryKey(val kind: DiscoveryKind, val value: String, val network: NetworkContext, val executor: ServiceExecutor)
    private data class DiscoveryEntry(val candidate: ServiceDiscoveryCandidate, val dismissed: Boolean = false)
    private val discovery = LinkedHashMap<DiscoveryKey, DiscoveryEntry>()

    @Synchronized
    fun state(): Outcome<ServiceProfileState> = when (val result = load()) {
        is Outcome.Failure -> result
        is Outcome.Success -> Outcome.Success(copyState(result.value.state))
    }

    /** Cheap consent check for polling loops; no copy or disk write. */
    @Synchronized
    fun learningRevision(): Long? = load().valueOrNull()?.state?.takeIf { it.learningEnabled }?.revision

    @Synchronized
    internal fun alternativesAllowed(revision: Long): Boolean =
        load().valueOrNull()?.state?.let { it.revision == revision && it.learningEnabled && it.alternativeProbesEnabled } == true

    @Synchronized
    internal fun automaticRevision(): Long? =
        load().valueOrNull()?.state?.takeIf { it.learningEnabled && it.alternativeProbesEnabled && it.automaticAdaptationEnabled }?.revision

    /**
     * Authorize scheduling, not networking. Only a selected, explicitly
     * configured service with adaptation enabled can request a probe.
     * The selected selector is independently checked, not supplied by
     * a caller as a claimed classification.
     */
    @Synchronized
    internal fun probeIntent(expectedRevision: Long, observation: ServiceObservation, selectorId: String): ServiceProbeIntent? {
        val s = load().valueOrNull() ?: return null
        if (!s.state.learningEnabled || expectedRevision != s.state.revision) return null
        val d = s.policy.decide(observation)
        val group = d.selectedGroup ?: return null
        if (d.access != ServiceAccess.KEEP_BASE_POLICY || d.confidence != ClassificationConfidence.CONFIRMED_SELECTOR ||
            d.strategy == ServiceStrategy.OFF || selectorId !in d.matchedSelectors
        ) {
            return null
        }
        val profile = s.state.profiles.single { it.id == s.state.activeId }
        val selected = profile.groups.single { it.id == group }.selectors.singleOrNull { it.id == selectorId } ?: return null
        // A port-only or IP-only selector is not a service identity.
        if (selected.conditions.domains.isEmpty() && selected.conditions.apps.isEmpty()) return null
        return ServiceProbeIntent(expectedRevision, profile.id, group, selectorId, d.priority, d.strategy, profile.observationWindowMillis)
    }

    /** A manually reviewed HTTPS endpoint must be an exact domain rule,
     * not a discovered address, suffix expansion or inferred DNS hint. */
    @Synchronized
    internal fun approvedProbeIntent(expectedRevision: Long, host: String, selectorId: String): ServiceProbeIntent? {
        if (Host.normalizeDomain(host) != host) return null
        val observation = ServiceObservation(
            RouteQuery(domain = host, port = 443, protocol = TransportProtocol.TCP),
            DomainEvidence.FLOW_NAME,
        )
        val intent = probeIntent(expectedRevision, observation, selectorId) ?: return null
        val snapshot = load().valueOrNull() ?: return null
        val selected = snapshot.state.profiles.single { it.id == intent.profile }
            .groups.single { it.id == intent.group }.selectors.single { it.id == selectorId }
        if (selected.conditions.domains.none { it is DomainMatcher.Full && it.name == host }) return null
        return intent
    }

    /** Explicit edit: callers pass the revision they actually reviewed. */
    @Synchronized
    fun replace(
        expectedRevision: Long,
        activeId: String,
        profiles: List<AdaptiveConnectionProfile>,
        learningEnabled: Boolean,
        firewallEnabled: Boolean? = null,
        alternativeProbesEnabled: Boolean? = null,
        automaticAdaptationEnabled: Boolean? = null,
    ): Outcome<ServiceProfileState> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val current = checkNotNull(loaded.valueOrNull())
        if (current.state.revision != expectedRevision || expectedRevision >= Long.MAX_VALUE - 1) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "ревизия профилей изменилась; повторите правку")
        }
        val alternatives = learningEnabled && (alternativeProbesEnabled ?: current.state.alternativeProbesEnabled)
        // New/edited rules and profile switches must be reviewed again before
        // automatic networking or routing. Names alone are also a revision.
        val unchanged = activeId == current.state.activeId && profiles == current.state.profiles &&
            (firewallEnabled ?: current.state.firewallEnabled) == current.state.firewallEnabled
        val automatic = alternatives && unchanged && (automaticAdaptationEnabled ?: current.state.automaticAdaptationEnabled)
        val proposed = ServiceProfileState(
            expectedRevision + 1, activeId, profiles, learningEnabled, firewallEnabled ?: current.state.firewallEnabled,
            alternatives, automatic,
        )
        val encoded = ServiceProfileCodec.encode(proposed)
        if (encoded is Outcome.Failure) return encoded
        val bytes = checkNotNull(encoded.valueOrNull())
        // Decode the exact bytes before persistence: defensive snapshot and
        // reject any non-round-trippable input (e.g. duplicate values).
        val canonical = ServiceProfileCodec.decode(bytes)
        if (canonical is Outcome.Failure) return canonical
        val state = checkNotNull(canonical.valueOrNull())
        if (state != proposed) return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "профиль изменился при нормализации")
        val next = Snapshot(state, ServicePolicy.compile(state.profiles.single { it.id == state.activeId }))
        return when (val written = blobs.write(KEY, bytes)) {
            is Outcome.Failure -> written
            is Outcome.Success -> {
                cached = next
                // Consent revocation, profile switch and any selector edit
                // invalidate prior observations. No transfer across revisions.
                learning.clear()
                dismissed.clear()
                stopDiscovery()
                lastClock = null
                Outcome.Success(copyState(state), written.diagnostics)
            }
        }
    }

    /**
     * Separate explicit import of inactive user-authored profiles from an
     * authenticated archive. Callers must hold their disconnected-session
     * gate. Does not select a profile, transfer consent or apply a live policy.
     * Identical IDs are idempotent; conflicting IDs fail by default.
     * With explicit copy consent, stable derived IDs prevent duplicate
     * copies on a repeated import of the exact same profile.
     */
    @Synchronized
    fun importPortableProfiles(
        expectedRevision: Long,
        preview: PortableSubscriptionPreview,
        profileIds: Set<String>,
        copyConflicts: Boolean = false,
    ): Outcome<ServiceProfileState> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val current = checkNotNull(loaded.valueOrNull()).state
        if (expectedRevision != current.revision) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "ревизия профилей изменилась; повторите импорт")
        }
        val ids = profileIds.toSet()
        val incoming = preview.serviceProfileState?.profiles.orEmpty().filter { it.id in ids }
        if (incoming.isEmpty() || incoming.size != ids.size) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор профилей")
        }
        val existing = current.profiles.associateBy { it.id }
        val additions = mutableListOf<AdaptiveConnectionProfile>()
        val incomingIds = incoming.map { it.id }.toSet()
        for (profile in incoming) {
            val previous = existing[profile.id]
            if (previous == profile) continue
            if (previous == null) {
                additions += profile
                continue
            }
            if (!copyConflicts) {
                return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "конфликт идентификаторов профилей")
            }
            val encoded = ServiceProfileCodec.encodePortable(ServiceProfileState(activeId = profile.id, profiles = listOf(profile)))
            if (encoded is Outcome.Failure) return encoded
            val bytes = checkNotNull(encoded.valueOrNull())
            // Content-derived identity is only a local deduplication key,
            // not a signature or security boundary. A collision never overwrites.
            val id = try {
                "p-import-" + UUID.nameUUIDFromBytes(bytes)
            } finally {
                bytes.fill(0)
            }
            val name = if (profile.name.length <= 71) profile.name + " (import)" else "Imported profile " + id.takeLast(8)
            val copy = profile.copy(id = id, name = name)
            if (id in incomingIds || additions.any { it.id == id } ||
                existing[id]?.let { it != copy } == true
            ) {
                return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "конфликт идентификатора копии профиля")
            }
            if (id !in existing) additions += copy
        }
        if (additions.isEmpty()) return Outcome.Success(copyState(current))
        if (current.profiles.size + additions.size > ServiceProfileCodec.MAX_PROFILES) {
            return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "превышен предел профилей")
        }
        return replace(
            expectedRevision, current.activeId, current.profiles + additions,
            current.learningEnabled, current.firewallEnabled, current.alternativeProbesEnabled,
        )
    }

    @Synchronized
    fun decide(observation: ServiceObservation): Outcome<VersionedServiceDecision> =
        when (val loaded = load()) {
            is Outcome.Failure -> loaded
            is Outcome.Success -> Outcome.Success(
                VersionedServiceDecision(
                    loaded.value.state.revision, loaded.value.policy.decide(observation),
                ),
            )
        }

    /**
     * Explicit opt-in; callers cannot supply a claimed classification.
     * Recompute against the current revision. Only verified groups,
     * no weak hints, IP-only classifications, blocks or ambiguous matches.
     * Optional first-byte latency is not network RTT or proof of service success.
     */
    @Synchronized
    fun observe(
        expectedRevision: Long,
        observation: ServiceObservation,
        network: NetworkContext,
        executor: ServiceExecutor,
        firstByteMillis: Long? = null,
        sampledDiscoveryEpoch: Long? = null,
    ): Outcome<Boolean> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val s = checkNotNull(loaded.valueOrNull())
        if (!s.state.learningEnabled || expectedRevision != s.state.revision) return Outcome.Success(false)
        val decision = s.policy.decide(observation)
        val group = decision.selectedGroup
        if (decision.confidence == ClassificationConfidence.UNKNOWN && decision.access == ServiceAccess.KEEP_BASE_POLICY &&
            sampledDiscoveryEpoch != null && sampledDiscoveryEpoch == discoveryEpoch && discoveryActive()
        ) {
            val p = s.state.profiles.single { it.id == s.state.activeId }
            return Outcome.Success(discover(p, observation, network, executor))
        }
        if (group == null || decision.access == ServiceAccess.BLOCK ||
            decision.confidence != ClassificationConfidence.CONFIRMED_SELECTOR
        ) {
            return Outcome.Success(false)
        }
        val now = clock.nowMillis()
        if (now < 0) return Outcome.Success(false)
        val window = s.state.profiles.single { it.id == s.state.activeId }.observationWindowMillis
        prune(now, window)
        val key = ServiceLearningKey(s.state.activeId, group, network, executor)
        val previous = learning[key]
        if (previous != null && now - previous.lastMillis < MIN_SAMPLE_INTERVAL_MILLIS) return Outcome.Success(false)
        if (previous == null && learning.size >= MAX_RECORDS) return Outcome.Success(false)
        val response = firstByteMillis?.takeIf { it in 0..StabilityStats.MAX_RTT_MILLIS }?.toDouble()
        val mean = previous?.meanFirstByteMillis
        val variation = previous?.meanFirstByteVariationMillis ?: 0.0
        learning[key] = ServiceLearningSummary(
            key, ((previous?.observations ?: 0) + 1).coerceAtMost(MAX_COUNT), now,
            ((previous?.responseSamples ?: 0) + if (response != null) 1 else 0).coerceAtMost(MAX_COUNT),
            if (response == null) {
                mean
            } else if (mean == null) {
                response
            } else {
                mean + (response - mean) / 8.0
            },
            if (response == null || mean == null) variation else variation + (kotlin.math.abs(response - mean) - variation) / 4.0,
        )
        return Outcome.Success(true)
    }

    @Synchronized
    fun summaries(): Outcome<List<ServiceLearningSummary>> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val state = checkNotNull(loaded.valueOrNull()).state
        if (!state.learningEnabled) return Outcome.Success(emptyList())
        prune(clock.nowMillis(), state.profiles.single { it.id == state.activeId }.observationWindowMillis)
        return Outcome.Success(learning.values.toList())
    }

    /** Separate process-only consent; fixed lifetime, no persistence. */
    @Synchronized
    fun setDiscovery(expectedRevision: Long, enabled: Boolean): Boolean {
        val s = load().valueOrNull()?.state ?: return false
        if (s.revision != expectedRevision || !s.learningEnabled) return false
        stopDiscovery()
        if (enabled) {
            val now = clock.nowMillis()
            if (now < 0) return false
            discoveryStart = now
        }
        return true
    }

    /** Included in the sampler scope to prevent replay of pre-consent flows. */
    @Synchronized
    fun discoverySamplingEpoch(): Long {
        discoveryActive()
        return discoveryEpoch
    }

    @Synchronized
    fun discoveryReport(expectedRevision: Long): Outcome<ServiceDiscoveryReport> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val s = checkNotNull(loaded.valueOrNull()).state
        if (s.revision != expectedRevision || !s.learningEnabled) return reviewUnavailable()
        val on = discoveryActive()
        val candidates = if (on) {
            discovery.values.filter { !it.dismissed && it.candidate.observations >= MIN_DISCOVERY_OBSERVATIONS }
                .map { it.candidate }.sortedByDescending { it.observations }
        } else {
            emptyList()
        }
        return Outcome.Success(ServiceDiscoveryReport(on, candidates))
    }

    @Synchronized
    fun dismissDiscovery(expectedRevision: Long, id: String): Boolean {
        val report = discoveryReport(expectedRevision).valueOrNull() ?: return false
        if (report.candidates.none { it.id == id }) return false
        val entry = discovery.entries.singleOrNull { it.value.candidate.id == id } ?: return false
        entry.setValue(entry.value.copy(dismissed = true))
        return true
    }

    /** Explicitly persist a reviewed exact identity as OFF / KEEP_BASE_POLICY only. */
    @Synchronized
    fun acceptDiscovery(expectedRevision: Long, id: String, name: String): Outcome<ServiceProfileState> {
        val report = discoveryReport(expectedRevision)
        if (report is Outcome.Failure) return report
        val candidate = report.valueOrNull()?.candidates?.singleOrNull { it.id == id } ?: return reviewUnavailable()
        val s = checkNotNull(load().valueOrNull()).state
        val p = s.profiles.single { it.id == s.activeId }
        if (p.groups.size >= ServicePolicy.MAX_GROUPS || p.groups.sumOf { it.selectors.size } >= ServicePolicy.MAX_SELECTORS ||
            knownIdentity(p, candidate.kind, candidate.value)
        ) {
            return reviewUnavailable()
        }
        val conditions = if (candidate.kind == DiscoveryKind.DOMAIN) {
            Conditions(domains = listOf(DomainMatcher.Full(candidate.value)))
        } else {
            Conditions(apps = listOf(candidate.value))
        }
        val group = ServiceGroup(
            "g-${UUID.randomUUID()}", name.trim(), ServiceKind.CUSTOM,
            selectors = listOf(ServiceSelector("s-${UUID.randomUUID()}", conditions)),
        )
        val profiles = s.profiles.map { if (it.id == p.id) it.copy(groups = it.groups + group) else it }
        return replace(expectedRevision, s.activeId, profiles, s.learningEnabled)
    }

    private fun knownIdentity(p: AdaptiveConnectionProfile, kind: DiscoveryKind, value: String): Boolean =
        p.groups.any { g ->
            g.selectors.any { s ->
                if (kind == DiscoveryKind.DOMAIN) {
                    s.conditions.domains.any { it.matches(value) }
                } else {
                    value in s.conditions.apps
                }
            }
        }

    private fun discover(p: AdaptiveConnectionProfile, observation: ServiceObservation, network: NetworkContext, executor: ServiceExecutor): Boolean {
        val q = observation.query
        val domain = q.domain?.takeIf { observation.domainEvidence == DomainEvidence.FLOW_NAME && it.length <= 253 }
            ?.let(Host::normalizeDomain)?.takeIf { '.' in it && IpAddress.parse(it) == null }
        val app = q.packageName?.takeIf { observation.appEvidence == AppEvidence.FLOW_OWNER && it.length <= 255 && RoutingValidator.isValidPackage(it) }
        val kind = if (domain != null) DiscoveryKind.DOMAIN else DiscoveryKind.APP
        val value = domain ?: app ?: return false
        if (knownIdentity(p, kind, value)) return false
        val now = clock.nowMillis()
        if (!discoveryActive()) return false
        val key = DiscoveryKey(kind, value, network, executor)
        val old = discovery[key]
        if (old?.dismissed == true || (old != null && now - old.candidate.lastMillis < MIN_SAMPLE_INTERVAL_MILLIS)) return false
        if (old == null && discovery.size >= MAX_DISCOVERY_RECORDS) return false
        val candidate = ServiceDiscoveryCandidate(
            old?.candidate?.id ?: UUID.randomUUID().toString(), kind, value, network, executor,
            ((old?.candidate?.observations ?: 0) + 1).coerceAtMost(MAX_COUNT), now,
        )
        discovery[key] = DiscoveryEntry(candidate)
        return true
    }

    private fun discoveryActive(): Boolean {
        val start = discoveryStart ?: return false
        val now = clock.nowMillis()
        if (now < start || now - start >= DISCOVERY_WINDOW_MILLIS) {
            stopDiscovery()
            return false
        }
        return true
    }

    private fun stopDiscovery() {
        discoveryStart = null
        discovery.clear()
        discoveryEpoch++
    }

    /** Keep each network/executor bucket separate. No inferred service identity. */
    @Synchronized
    fun learningReport(expectedRevision: Long): Outcome<ServiceLearningReport> {
        val loaded = load()
        if (loaded is Outcome.Failure) return loaded
        val s = checkNotNull(loaded.valueOrNull()).state
        if (s.revision != expectedRevision || !s.learningEnabled) return reviewUnavailable()
        val p = s.profiles.single { it.id == s.activeId }
        prune(clock.nowMillis(), p.observationWindowMillis)
        val reviews = learning.values.mapNotNull { summary ->
            val g = p.groups.singleOrNull { it.id == summary.key.groupId } ?: return@mapNotNull null
            val suggest = g.kind != ServiceKind.CUSTOM && g.kind != ServiceKind.UNKNOWN &&
                g.access == ServiceAccess.KEEP_BASE_POLICY && g.strategy == ServiceStrategy.OFF &&
                summary.observations >= MIN_REVIEW_OBSERVATIONS && g.id !in dismissed
            ServiceLearningReview(summary, g.name, g.strategy, suggest)
        }.sortedWith(compareByDescending<ServiceLearningReview> { it.suggested }.thenByDescending { it.summary.observations })
        return Outcome.Success(ServiceLearningReport(s.revision, reviews))
    }

    /** Recheck fresh evidence under the same lock as the CAS; no new selectors. */
    @Synchronized
    fun acceptLearningReview(expectedRevision: Long, key: ServiceLearningKey): Outcome<ServiceProfileState> {
        val report = learningReport(expectedRevision)
        if (report is Outcome.Failure) return report
        if (report.valueOrNull()?.reviews?.any { it.summary.key == key && it.suggested } != true) return reviewUnavailable()
        val s = checkNotNull(load().valueOrNull()).state
        val profiles = s.profiles.map { p ->
            if (p.id == s.activeId) {
                p.copy(
                    groups = p.groups.map { g ->
                        if (g.id == key.groupId) g.copy(strategy = ServiceStrategy.BALANCED) else g
                    },
                )
            } else {
                p
            }
        }
        return replace(expectedRevision, s.activeId, profiles, s.learningEnabled)
    }

    @Synchronized
    fun dismissLearningReview(expectedRevision: Long, key: ServiceLearningKey): Boolean {
        val report = learningReport(expectedRevision).valueOrNull() ?: return false
        if (report.reviews.none { it.summary.key == key && it.suggested }) return false
        return dismissed.add(key.groupId)
    }

    private fun reviewUnavailable(): Outcome.Failure =
        Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "наблюдения или ревизия профилей изменились")

    @Synchronized
    fun clearLearning() {
        learning.clear()
        dismissed.clear()
        stopDiscovery()
        lastClock = null
    }

    private fun prune(now: Long, window: Long) {
        val previous = lastClock
        if (now < 0 || (previous != null && now < previous)) {
            learning.clear()
            dismissed.clear()
        } else {
            learning.entries.removeAll { now - it.value.lastMillis >= window }
            dismissed.retainAll(learning.keys.map { it.groupId }.toSet())
        }
        lastClock = now
    }

    private fun load(): Outcome<Snapshot> {
        cached?.let { return Outcome.Success(it) }
        val read = blobs.read(KEY)
        if (read is Outcome.Failure) return read
        val bytes = read.valueOrNull()
        val decoded = if (bytes == null) Outcome.Success(ServiceProfileState()) else ServiceProfileCodec.decode(bytes)
        if (decoded is Outcome.Failure) return decoded
        val state = checkNotNull(decoded.valueOrNull())
        val snapshot = Snapshot(state, ServicePolicy.compile(state.profiles.single { it.id == state.activeId }))
        cached = snapshot
        return Outcome.Success(snapshot)
    }

    // Returned collections must not alias the cached policy or state.
    private fun copyState(state: ServiceProfileState): ServiceProfileState =
        checkNotNull(ServiceProfileCodec.decode(checkNotNull(ServiceProfileCodec.encode(state).valueOrNull())).valueOrNull())

    companion object {
        const val KEY = "adaptive/service-profiles"
        const val MIN_REVIEW_OBSERVATIONS = 10
        const val MIN_DISCOVERY_OBSERVATIONS = 5
        const val MAX_DISCOVERY_RECORDS = 64
        const val DISCOVERY_WINDOW_MILLIS = 30 * 60 * 1_000L
        const val MAX_RECORDS = 256
        const val MAX_COUNT = 100_000
        const val MIN_SAMPLE_INTERVAL_MILLIS = 1_000L
    }
}
