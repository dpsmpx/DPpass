package com.dpsmpx.dppass.app

/** Pure one-shot admission for Android FrameMetrics. All time origins are elapsedRealtime. */
internal class FirstFrameTiming(private val activityStarted: Long, private val processStarted: Long?) {
    data class Sample(val callbackMs: Long, val frameMs: Long, val processAgeMs: Long?)
    var finished = false
        private set

    fun observe(firstDraw: Boolean, dropped: Int, frameNanos: Long, callback: Long): Sample? {
        if (finished) return null
        // A dropped delivery could have hidden the original first draw.
        if (dropped != 0) {
            finished = true
            return null
        }
        if (!firstDraw) return null
        finished = true
        if (frameNanos < 0 || frameNanos > 3_600_000_000_000L) return null
        val elapsed = StartupPerformance.elapsed(activityStarted, callback) ?: return null
        val age = processStarted?.takeIf { it > 0 && it <= activityStarted }
            ?.let { StartupPerformance.elapsed(it, callback) }
        return Sample(elapsed, frameNanos / 1_000_000, age)
    }

    fun close() { finished = true }
}
