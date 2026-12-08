package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.routing.ServiceStrategy

/** Independent from the session scheduler and the global stability model.
 * Only verified HTTPS response times, never implied reliability/throughput.
 * RAM only; no URLs, socket addresses, payload or raw probe failures. */
data class ServiceLatencyCandidate(
    val profileId: ProfileId,
    val samples: Int,
    val medianMillis: Long,
    val minMillis: Long,
    val maxMillis: Long,
    val incumbent: Boolean,
)

data class ServiceLatencyComparison(
    val candidates: List<ServiceLatencyCandidate>,
    val suggested: ProfileId?,
)

/** Same observed network generation, saved service revision, configuration
 * revision and engine version; not a claim of continuous network identity
 * while disconnected. Exact approved host distinguishes multi-domain rules. */
internal data class ServiceComparisonScope(
    val serviceRevision: Long,
    val configurationRevision: Long,
    val network: NetworkContext,
    val generation: Long,
    val backend: String,
    val backendVersion: String,
)

internal data class ServiceComparisonTarget(val profile: String, val group: String, val selector: String, val host: String)

internal class ServiceProbeComparison(private val clock: Clock = Clock.MONOTONIC) {
    private data class Key(val target: ServiceComparisonTarget, val candidate: ProfileId)
    private data class Sample(val millis: Long, val at: Long)
    private data class Series(val checksum: String, val samples: MutableList<Sample>)
    private var epoch: ServiceComparisonScope? = null
    private var lastTime: Long? = null
    private var clockInvalid = false
    private val book = LinkedHashMap<Key, Series>()

    @Synchronized
    fun enter(scope: ServiceComparisonScope): Boolean {
        return synchronize(scope, now() ?: return false)
    }

    @Synchronized
    fun clear() {
        epoch = null
        book.clear()
    }

    /** At most MAX_SAMPLES per candidate/endpoint; changed compiled config
     * cannot contribute to its old series even with the same profile ID. */
    @Synchronized
    fun record(
        scope: ServiceComparisonScope, target: ServiceComparisonTarget, candidate: ProfileId,
        checksum: String, elapsedMillis: Long, windowMillis: Long,
    ): Boolean {
        val now = now() ?: return false
        if (!synchronize(scope, now) || elapsedMillis !in 1..ServiceProbeScheduler.PROBE_DEADLINE_MILLIS ||
            checksum.isBlank() || checksum.length > 128 || windowMillis <= 0
        ) {
            return false
        }
        prune(now, windowMillis)
        val key = Key(target, candidate)
        val previous = book[key]
        if (previous == null && book.size >= MAX_SERIES) return false
        val series = if (previous != null && previous.checksum == checksum) previous else Series(checksum, mutableListOf())
        if (series.samples.lastOrNull()?.let { now - it.at < ServiceProbeScheduler.PER_KEY_INTERVAL } == true) return false
        if (series.samples.size >= MAX_SAMPLES) series.samples.removeAt(0)
        series.samples += Sample(elapsedMillis, now)
        book[key] = series
        return true
    }

    /** Comparison is advice only. A conservative latency suggestion needs
     * five fresh successes for each candidate and non-overlapping observed
     * ranges, plus >=20% and >=30 ms median improvement. Other strategies
     * must wait for real failure/transfer measurements. */
    @Synchronized
    fun compare(
        scope: ServiceComparisonScope, target: ServiceComparisonTarget, incumbent: ProfileId,
        incumbentChecksum: String, strategy: ServiceStrategy, windowMillis: Long,
    ): ServiceLatencyComparison {
        val empty = ServiceLatencyComparison(emptyList(), null)
        val now = now() ?: return empty
        if (!synchronize(scope, now) || windowMillis <= 0) return empty
        prune(now, windowMillis)
        val currentKey = Key(target, incumbent)
        if (book[currentKey]?.checksum?.let { it != incumbentChecksum } == true) book.remove(currentKey)
        val ranked = book.entries.asSequence().filter { it.key.target == target }.map { (key, series) ->
            val values = series.samples.map { it.millis }.sorted()
            val middle = values.size / 2
            val median = if (values.size % 2 == 0) (values[middle - 1] + values[middle]) / 2 else values[middle]
            ServiceLatencyCandidate(key.candidate, values.size, median, values.first(), values.last(), key.candidate == incumbent)
        }.sortedWith(compareBy<ServiceLatencyCandidate> { it.medianMillis }.thenBy { it.profileId.value }).toList()
        val base = ranked.firstOrNull { it.incumbent && it.samples >= MIN_SAMPLES }
        val best = if (strategy == ServiceStrategy.LOW_LATENCY && base != null) {
            ranked.firstOrNull {
                !it.incumbent && it.samples >= MIN_SAMPLES && it.maxMillis < base.minMillis &&
                    base.medianMillis - it.medianMillis >= MIN_IMPROVEMENT_MILLIS &&
                    it.medianMillis * 5 <= base.medianMillis * 4
            }
        } else {
            null
        }
        return ServiceLatencyComparison(ranked, best?.profileId)
    }

    /** A route lease may use only the exact currently compiled alternative
     * and cannot outlive even the oldest sample supporting the advice. */
    @Synchronized
    fun leaseMillis(
        scope: ServiceComparisonScope, target: ServiceComparisonTarget, incumbent: ProfileId,
        incumbentChecksum: String, candidate: ProfileId, candidateChecksum: String,
        strategy: ServiceStrategy, windowMillis: Long,
    ): Long? {
        val advice = compare(scope, target, incumbent, incumbentChecksum, strategy, windowMillis)
        if (advice.suggested != candidate) return null
        val main = book[Key(target, incumbent)] ?: return null
        val alternate = book[Key(target, candidate)] ?: return null
        if (main.checksum != incumbentChecksum || alternate.checksum != candidateChecksum) return null
        val now = now() ?: return null
        val oldest = minOf(main.samples.first().at, alternate.samples.first().at)
        val remaining = windowMillis.coerceAtMost(MAX_AGE_MILLIS) - (now - oldest)
        return remaining.takeIf { it > 0 }
    }

    private fun synchronize(scope: ServiceComparisonScope, now: Long): Boolean {
        if (scope.serviceRevision < 0 || scope.configurationRevision < 0 || scope.generation < 0) {
            clear()
            return false
        }
        if (epoch != scope) {
            clear()
            epoch = scope
        }
        prune(now, MAX_AGE_MILLIS)
        return true
    }

    private fun prune(now: Long, window: Long) {
        val age = window.coerceAtMost(MAX_AGE_MILLIS)
        book.values.forEach { it.samples.removeAll { sample -> now - sample.at >= age } }
        book.entries.removeAll { it.value.samples.isEmpty() }
    }

    private fun now(): Long? {
        if (clockInvalid) return null
        val now = clock.nowMillis()
        if (now < 0 || lastTime?.let { now < it } == true) {
            clear()
            clockInvalid = true
            return null
        }
        lastTime = now
        return now
    }

    companion object {
        const val MAX_SERIES = 128
        const val MAX_SAMPLES = 12
        const val MIN_SAMPLES = 5
        const val MAX_AGE_MILLIS = 30 * 60_000L
        const val MIN_IMPROVEMENT_MILLIS = 30L
    }
}
