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
import com.dpsmpx.dppass.engine.ServiceFirewallUpdate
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

/** Captured before allocating the comparison TUN. Disabled is distinct from a failed compile. */
class ComparisonFirewallPlan internal constructor(internal val savedRevision: Long, val initial: ServiceFirewallUpdate?)

/**
 * Explicit start with a reviewed saved policy. Never enables pending
 * rules merely because an unrelated connection or learning toggle starts.
 * The owner retains responsibility for health checks, session lifetime
 * and TUN retirement. Not used for relay or ROOT.
 */
class ServiceFirewallController(
    private val profiles: ServiceProfiles,
    private val starter: ServiceFirewallStarter?,
) {
    @Volatile
    private var active: ServiceFirewallBinding? = null

    @Synchronized
    internal fun publish(binding: ServiceFirewallConnection?) {
        active = binding
    }

    fun current(): ServiceFirewallBinding? = active?.takeIf { it.live() }

    fun prepareComparison(): Outcome<ComparisonFirewallPlan> {
        val saved = profiles.state()
        if (saved is Outcome.Failure) return saved
        val state = checkNotNull(saved.valueOrNull())
        if (!state.firewallEnabled) return Outcome.Success(ComparisonFirewallPlan(state.revision, null))
        val profile = state.profiles.single { it.id == state.activeId }
        val lowered = ServiceFirewallCompiler.compile(profile, ServiceFirewallScope.TUN_IP, 0, 1)
        if (lowered is Outcome.Failure) return lowered
        return Outcome.Success(ComparisonFirewallPlan(state.revision, checkNotNull(lowered.valueOrNull())))
    }

    fun comparisonCurrent(plan: ComparisonFirewallPlan): Boolean {
        val saved = profiles.state().valueOrNull() ?: return false
        return saved.revision == plan.savedRevision && saved.firewallEnabled == (plan.initial != null)
    }

    /** Called only by the comparison TUN owner after its network and DNS checks. */
    @Synchronized
    fun publishComparison(plan: ComparisonFirewallPlan, firewall: NewFlowFirewallSession): Boolean {
        if (current() != null) return false
        val expected = plan.initial?.let { ServiceFirewallApplied(it.scope, it.revision, it.ruleCount) }
        if (firewall.lastConfirmedServiceFirewall() != expected || !comparisonCurrent(plan)) return false
        active = expected?.let { ServiceFirewallBinding(profiles, firewall, plan.savedRevision, it) }
        return true
    }

    fun applyCurrent(reviewedRevision: Long, reviewedBinding: ServiceFirewallBinding? = current()): Outcome<ServiceFirewallStatus> {
        val binding = reviewedBinding?.takeIf { it === current() } ?: return unavailable()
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

/** The ordinary orchestrator also owns an EngineSession. Comparison TUNs have a separate stop protocol. */
class ServiceFirewallConnection internal constructor(
    profiles: ServiceProfiles, val session: EngineSession, firewall: NewFlowFirewallSession,
    appliedSavedRevision: Long, acknowledged: ServiceFirewallApplied,
) : ServiceFirewallBinding(profiles, firewall, appliedSavedRevision, acknowledged) {
    internal override fun live(): Boolean = session.state() == EngineState.RUNNING
}

/**
 * One binding per successfully started engine session. Updates serialize
 * here; the engine itself independently verifies ownership and native CAS.
 * Edits persist independently: a rejected apply keeps the old confirmed
 * revision and status shows pending saved changes, not a false success.
 */
open class ServiceFirewallBinding internal constructor(
    private val profiles: ServiceProfiles,
    private val firewall: NewFlowFirewallSession,
    private var appliedSavedRevision: Long,
    private var acknowledged: ServiceFirewallApplied,
) {
    internal open fun live(): Boolean = firewall.lastConfirmedServiceFirewall() != null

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
