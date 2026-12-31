package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import java.util.concurrent.atomic.AtomicBoolean

/** A pinned physical epoch survives route trials and credential renewal.
 * Pair ownership is checked separately: pair replacement is not network loss.
 * Only explicit recovery may construct a new epoch, even for the same network.
 */
internal class PersonalVpnClientNetworkEpoch<T : Any>(
    val network: T,
    active: () -> Boolean,
    physical: (T) -> Boolean,
) {
    private val guard = PersonalVpnServerGeneration(active) { physical(network) }

    fun current(): Boolean = guard.current()

    val networkLost: Boolean get() = guard.networkLost

    fun protect(fd: Int, bind: (Int) -> Boolean): Boolean = guard.protect(fd, bind)

    fun retire() = guard.retire()
}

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
    private val waiting = AtomicBoolean(false)

    suspend fun <T : Any> await(select: () -> T?, current: (T) -> Boolean, active: () -> Boolean): T? {
        currentCoroutineContext().ensureActive()
        if (!waiting.compareAndSet(false, true)) return null
        return try {
            awaitOwned(select, current, active)
        } finally {
            waiting.set(false)
        }
    }

    private suspend fun <T : Any> awaitOwned(select: () -> T?, current: (T) -> Boolean, active: () -> Boolean): T? {
        if (attempts >= MAX_REATTACHES) return null
        val context = currentCoroutineContext()
        val started = clock.nowMillis()
        var candidate: T? = null
        var since = started
        var previous = started
        fun sampleTime(): Long? {
            val now = clock.nowMillis()
            if (now < previous || now - started !in 0L until WAIT_MS) return null
            previous = now
            return now
        }

        // active is also an external callback: cancellation inside it must
        // not admit a subsequent selector or validation.
        fun admittedTime(): Long? {
            context.ensureActive()
            val owned = active()
            context.ensureActive()
            if (!owned) return null
            val now = sampleTime()
            context.ensureActive()
            return now
        }
        repeat(MAX_SAMPLES) {
            if (admittedTime() == null) return null
            val offered = select()
            if (admittedTime() == null) return null
            val selected = offered?.takeIf(current)
            val observed = admittedTime() ?: return null
            if (selected == null || selected != candidate) {
                candidate = selected
                since = observed
            } else if (observed - since >= STABLE_MS) {
                // A failed final check breaks continuity even if the same network
                // appears on the next poll. No attempt is charged in that case.
                val validated = current(selected)
                if (admittedTime() == null) return null
                if (validated) {
                    attempts++
                    return selected
                }
                candidate = null
            }
            context.ensureActive()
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

/** Admission only, before a credential issuance has been attempted.
 * Cooldown is repeated on a replacement physical epoch; the caller owns
 * the shared reattach budget. Never retry after a RENEW response or failure.
 */
internal suspend fun awaitPersonalVpnRenewalAdmission(
    owned: () -> Boolean,
    current: () -> Boolean,
    networkLost: () -> Boolean,
    recover: suspend () -> Boolean,
    pause: suspend () -> Unit,
): Boolean {
    val context = currentCoroutineContext()
    fun admitted(): Boolean {
        context.ensureActive()
        val live = owned()
        context.ensureActive()
        return live
    }
    for (attempt in 0..PersonalVpnClientRecoveryWindow.MAX_REATTACHES) {
        if (!admitted()) return false
        pause()
        if (!admitted()) return false
        val live = current()
        if (!admitted()) return false
        if (live) return true
        val lost = networkLost()
        if (!admitted() || !lost || attempt == PersonalVpnClientRecoveryWindow.MAX_REATTACHES) return false
        val replaced = recover()
        if (!admitted() || !replaced) return false
    }
    return false
}

internal enum class PersonalVpnPostStopRoute { TERMINAL, NETWORK_LOST, RECHECK }

/** Called only after confirmed native stop. Independent retirement is not
 * evidence of physical network loss or permission for a timed DIRECT trial.
 */
internal fun <T : Any> personalVpnPostStopRoute(
    epoch: PersonalVpnClientNetworkEpoch<T>,
    owned: () -> Boolean,
): PersonalVpnPostStopRoute {
    if (!owned()) return PersonalVpnPostStopRoute.TERMINAL
    val current = epoch.current()
    if (!owned()) return PersonalVpnPostStopRoute.TERMINAL
    return when {
        epoch.networkLost -> PersonalVpnPostStopRoute.NETWORK_LOST
        current -> PersonalVpnPostStopRoute.RECHECK
        else -> PersonalVpnPostStopRoute.TERMINAL
    }
}
