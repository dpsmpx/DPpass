package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.TrafficStats

/** Terminal outbound counters only. Not application content or TUN attribution. */
internal data class LocalPathSample(val proxy: TrafficStats, val all: TrafficStats) {
    fun deltaFrom(before: LocalPathSample): LocalPathDelta? {
        // Reject invalid signed JNI counters before subtraction; subtracting
        // a negative value can overflow or turn a reset into a valid delta.
        if (!valid() || !before.valid()) return null
        val pu = proxy.uplinkBytes - before.proxy.uplinkBytes
        val pd = proxy.downlinkBytes - before.proxy.downlinkBytes
        val au = all.uplinkBytes - before.all.uplinkBytes
        val ad = all.downlinkBytes - before.all.downlinkBytes
        // Independent snapshots may race a counter update. Do not fabricate
        // an exact partition if a reset or inconsistent read is observed.
        if (pu < 0 || pd < 0 || au < pu || ad < pd) return null
        return LocalPathDelta(pu, pd, au - pu, ad - pd)
    }

    internal fun valid(): Boolean = proxy.uplinkBytes >= 0L && proxy.downlinkBytes >= 0L &&
        all.uplinkBytes >= proxy.uplinkBytes && all.downlinkBytes >= proxy.downlinkBytes

    internal fun regressesFrom(before: LocalPathSample): Boolean =
        proxy.uplinkBytes < before.proxy.uplinkBytes || proxy.downlinkBytes < before.proxy.downlinkBytes ||
            all.uplinkBytes < before.all.uplinkBytes || all.downlinkBytes < before.all.downlinkBytes
}
internal data class LocalPathDelta(
    val proxyUp: Long, val proxyDown: Long,
    val otherUp: Long, val otherDown: Long,
)

/** Counter snapshots have no reset generation. Do not join intervals across
 * a detected reset or an impossible partition. Missing reads do not advance
 * the last accepted sample. The final snapshot is single-use.
 */
internal class LocalPathSessionEvidence(private val initial: LocalPathSample, private val startedMillis: Long) {
    private var latest = initial
    private var latestMillis = startedMillis
    private var invalid = !initial.valid()
    private var finished = false

    data class Measurement(val delta: LocalPathDelta, val durationMillis: Long)

    @Synchronized
    fun window(sample: LocalPathSample?, nowMillis: Long): Measurement? {
        if (finished || !accept(sample, nowMillis)) return null
        val current = checkNotNull(sample)
        val delta = checkNotNull(current.deltaFrom(latest))
        val result = Measurement(delta, nowMillis - latestMillis)
        latest = current
        latestMillis = nowMillis
        return result
    }

    @Synchronized
    fun finish(sample: LocalPathSample?, nowMillis: Long): Measurement? {
        if (finished) return null
        finished = true
        if (!accept(sample, nowMillis)) return null
        val delta = checkNotNull(sample).deltaFrom(initial) ?: return null
        return Measurement(delta, nowMillis - startedMillis)
    }

    private fun accept(sample: LocalPathSample?, nowMillis: Long): Boolean {
        if (invalid || sample == null || !sample.valid() || nowMillis < latestMillis) return false
        if (sample.regressesFrom(latest)) {
            invalid = true
            return false
        }
        // Separate native reads can race; never advance the baseline on an
        // impossible interval, even when both individual samples are valid.
        return sample.deltaFrom(latest) != null
    }
}
