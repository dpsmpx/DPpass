package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.NewFlowFirewallSession
import com.dpsmpx.dppass.engine.ServiceFirewallApplied
import com.dpsmpx.dppass.engine.ServiceFirewallCompiler
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.engine.ServiceFirewallStarter
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Saved revision and native session revision are different namespaces.
 * No addresses, rule payloads or profile names in this status. */
data class ServiceFirewallStatus(
    val savedRevision: Long,
    val appliedSavedRevision: Long?,
    val acknowledged: ServiceFirewallApplied?,
) {
    val synchronizedWithSaved: Boolean
        get() = acknowledged != null && appliedSavedRevision == savedRevision
}

/**
 * Explicit start with a reviewed saved policy. Never enables pending
 * rules merely because an unrelated connection or learning toggle starts.
 * The owner retains responsibility for health checks, session lifetime
 * and TUN retirement. Not used for relay, ROOT or V2Fly.
 */
class ServiceFirewallController(
    private val profiles: ServiceProfiles,
    private val starter: ServiceFirewallStarter?,
) {
    // Only the ordinary orchestrator publishes a health-checked binding.
    @Volatile
    private var active: ServiceFirewallConnection? = null

    internal fun publish(binding: ServiceFirewallConnection?) {
        active = binding
    }

    fun current(): ServiceFirewallConnection? =
        active?.takeIf { it.session.state() == EngineState.RUNNING }

    fun applyCurrent(reviewedRevision: Long): Outcome<ServiceFirewallStatus> {
        val binding = current() ?: return unavailable()
        val state = profiles.state()
        if (state is Outcome.Failure) return state
        val saved = checkNotNull(state.valueOrNull())
        if (saved.revision != reviewedRevision) return staleRevision()
        return binding.applySaved(reviewedRevision, enforce = saved.firewallEnabled)
    }

    suspend fun start(
        config: CompiledConfig,
        tun: TunInput?,
        scope: ServiceFirewallScope,
        reviewedRevision: Long,
    ): Outcome<ServiceFirewallConnection> {
        val supported = starter ?: return unavailable()
        val saved = profiles.state()
        if (saved is Outcome.Failure) return saved
        val state = checkNotNull(saved.valueOrNull())
        if (state.revision != reviewedRevision) return staleRevision()
        val profile = state.profiles.single { it.id == state.activeId }
        val lowered = ServiceFirewallCompiler.compile(profile, scope, 0, 1)
        if (lowered is Outcome.Failure) return lowered
        val update = checkNotNull(lowered.valueOrNull())
        val started = supported.startWithServiceFirewall(config, tun, update)
        if (started is Outcome.Failure) return started
        val session = checkNotNull(started.valueOrNull())
        val firewall = session as? NewFlowFirewallSession
        val expected = ServiceFirewallApplied(scope, update.revision, update.ruleCount)
        if (firewall == null || firewall.lastConfirmedServiceFirewall() != expected) {
            withContext(NonCancellable) { session.stop() }
            return unavailable()
        }
        return Outcome.Success(ServiceFirewallConnection(profiles, session, firewall, state.revision, expected))
    }
}

/**
 * One binding per successfully started engine session. Updates serialize
 * here; the engine itself independently verifies ownership and native CAS.
 * Edits persist independently: a rejected apply keeps the old confirmed
 * revision and status shows pending saved changes, not a false success.
 */
class ServiceFirewallConnection internal constructor(
    private val profiles: ServiceProfiles,
    val session: EngineSession,
    private val firewall: NewFlowFirewallSession,
    private var appliedSavedRevision: Long,
    private var acknowledged: ServiceFirewallApplied,
) {
    @Synchronized
    fun status(): Outcome<ServiceFirewallStatus> {
        val saved = profiles.state()
        if (saved is Outcome.Failure) return saved
        val revision = checkNotNull(saved.valueOrNull()).revision
        val actual = firewall.lastConfirmedServiceFirewall()
        val known = actual == acknowledged
        return Outcome.Success(ServiceFirewallStatus(revision, appliedSavedRevision.takeIf { known }, actual.takeIf { known }))
    }

    /** Apply exactly the revision reviewed by the caller, never silently a newer edit. */
    @Synchronized
    fun applySaved(reviewedRevision: Long, enforce: Boolean = true): Outcome<ServiceFirewallStatus> {
        val saved = profiles.state()
        if (saved is Outcome.Failure) return saved
        val state = checkNotNull(saved.valueOrNull())
        if (state.revision != reviewedRevision) return staleRevision()
        val current = firewall.lastConfirmedServiceFirewall()
        if (current != acknowledged) return unavailable()
        if (state.revision == appliedSavedRevision) return status()
        if (acknowledged.revision == Long.MAX_VALUE) return staleRevision()
        val profile = if (enforce) state.profiles.single { it.id == state.activeId } else AdaptiveConnectionProfile.defaults()
        val lowered = ServiceFirewallCompiler.compile(profile, acknowledged.scope, acknowledged.revision, acknowledged.revision + 1)
        if (lowered is Outcome.Failure) return lowered
        val update = checkNotNull(lowered.valueOrNull())
        val applied = firewall.applyNewFlowFirewall(update)
        if (applied is Outcome.Failure) return applied
        val expected = ServiceFirewallApplied(update.scope, update.revision, update.ruleCount)
        if (firewall.lastConfirmedServiceFirewall() != expected) return unavailable()
        appliedSavedRevision = state.revision
        acknowledged = expected
        // An edit may have occurred while native apply was running. Report
        // the latest saved revision separately from the one actually applied.
        return status()
    }
}

private fun unavailable(): Outcome.Failure =
    Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "подтверждённая сессия фаервола недоступна")

private fun staleRevision(): Outcome.Failure =
    Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "ревизия профилей фаервола изменилась; повторите подтверждение")
