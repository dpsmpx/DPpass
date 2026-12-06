package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

/**
 * D-187: caller-scoped recovery admission. Waiting for a usable
 * physical network never consumes an engine attempt. A stable network
 * must survive two seconds of observations. Budget is per explicit run,
 * not reset by repeated network changes. No default-network fallback.
 */
internal class PersonalVpnClientRecoveryWindow(
    private val clock: Clock = Clock.MONOTONIC,
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    private var attempts = 0

    suspend fun <T : Any> await(select: () -> T?, current: (T) -> Boolean, active: () -> Boolean): T? {
        if (attempts >= MAX_REATTACHES) return null
        val context = currentCoroutineContext()
        val started = clock.nowMillis()
        var candidate: T? = null
        var since = started
        repeat(MAX_SAMPLES) {
            context.ensureActive()
            if (!active()) return null
            val now = clock.nowMillis()
            if (now - started !in 0L until WAIT_MS) return null
            val selected = select()?.takeIf(current)
            if (selected == null || selected != candidate || now < since) {
                candidate = selected
                since = now
            } else if (now - since >= STABLE_MS && current(selected) && active()) {
                attempts++
                return selected
            }
            pause(POLL_MS)
        }
        return null
    }

    companion object {
        const val MAX_REATTACHES = 3
        const val WAIT_MS = 60_000L
        const val STABLE_MS = 2_000L
        const val POLL_MS = 1_000L
        private const val MAX_SAMPLES = 60
    }
}
