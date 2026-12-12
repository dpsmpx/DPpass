package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.routing.ServiceStrategy

/**
 * D-44 scoring for independently verified probe outcomes, never for a
 * user's ordinary socket close/first byte. A caller must supply scoped
 * stats; missing/insufficient evidence falls back to the existing model.
 * This is a ranking score, not a bandwidth promise or switch command.
 */
object ServiceStrategyScore {
    const val MIN_OBSERVATIONS = 5L

    fun score(strategy: ServiceStrategy, verified: StabilityStats?, baseScore: Double): Double {
        val base = baseScore.takeIf { it.isFinite() }?.coerceIn(0.0, 1.0) ?: StabilityStats.NEUTRAL
        if (strategy == ServiceStrategy.OFF || verified == null || verified.observations < MIN_OBSERVATIONS) return base
        val reliability = verified.reliabilityLcb
        val latency = if (verified.srttMillis > 0) 1.0 / (1.0 + verified.srttMillis / 250.0) else base
        val jitter = if (verified.srttMillis > 0) 1.0 / (1.0 + verified.jitterMillis / 40.0) else base
        val stall = 1.0 - verified.ewmaStall.coerceIn(0.0, 1.0)
        val scoped = when (strategy) {
            ServiceStrategy.OFF -> base
            ServiceStrategy.BALANCED -> verified.stabilityScore()
            ServiceStrategy.LOW_LATENCY -> .45 * reliability + .30 * latency + .20 * jitter + .05 * stall
            ServiceStrategy.STABLE_TRANSFER -> .55 * reliability + .10 * latency + .10 * jitter + .25 * stall
            ServiceStrategy.AVAILABILITY -> .80 * reliability + .05 * latency + .05 * jitter + .10 * stall
        }
        val weight = verified.observations.toDouble() / (verified.observations + 8.0)
        return (weight * scoped + (1 - weight) * base).takeIf { it.isFinite() }?.coerceIn(0.0, 1.0) ?: base
    }
}
