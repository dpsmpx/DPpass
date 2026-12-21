package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.NewFlowFirewallSession
import com.dpsmpx.dppass.engine.ServiceFirewallApplied
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.engine.ServiceFirewallStarter
import com.dpsmpx.dppass.engine.ServiceFirewallUpdate
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.mock.MockBackend
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceFirewallControllerTest {
    private val compiled = CompiledConfig("test", "1", ProfileId("p1"), "{}", "synthetic")
    private val scope = ServiceFirewallScope.TUN_IP
    private val profiles = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
    private val starter = Starter()
    private val controller = ServiceFirewallController(profiles, starter)

    private class Session(override val compiled: CompiledConfig, initial: ServiceFirewallUpdate) : EngineSession, NewFlowFirewallSession {
        var confirmation: ServiceFirewallApplied? = ServiceFirewallApplied(initial.scope, initial.revision, initial.ruleCount)
        var fail = false
        var calls = 0

        override fun state(): EngineState = if (confirmation != null) EngineState.RUNNING else EngineState.STOPPED
        override fun stats(): TrafficStats = TrafficStats(0, 0)
        override suspend fun stop() { confirmation = null }
        override fun lastConfirmedServiceFirewall(): ServiceFirewallApplied? = confirmation
        override fun applyNewFlowFirewall(update: ServiceFirewallUpdate): Outcome<Unit> {
            calls++
            if (fail || confirmation?.revision != update.expectedRevision) {
                return Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "synthetic refusal")
            }
            confirmation = ServiceFirewallApplied(update.scope, update.revision, update.ruleCount)
            return Outcome.Success(Unit)
        }
    }

    private class Starter : ServiceFirewallStarter {
        val sessions = mutableListOf<Session>()
        var omitConfirmation = false
        override suspend fun startWithServiceFirewall(
            config: CompiledConfig, tun: TunInput?, initial: ServiceFirewallUpdate,
        ): Outcome<EngineSession> {
            val session = Session(config, initial)
            if (omitConfirmation) session.confirmation = null
            sessions += session
            return Outcome.Success(session)
        }
    }

    private fun save(revision: Long, conditions: Conditions): ServiceProfileState {
        val p = AdaptiveConnectionProfile(
            "p1", "Profile",
            listOf(
                ServiceGroup(
                    "deny", "Deny", ServiceKind.CUSTOM, access = ServiceAccess.BLOCK,
                    selectors = listOf(ServiceSelector("r1", conditions)),
                ),
            ),
        )
        return assertNotNull(profiles.replace(revision, p.id, listOf(p), false).valueOrNull())
    }

    @Test
    fun comparisonPreflightsOnlyEnabledTunRulesAndRejectsChangesDuringProbe() {
        val domain = Conditions(domains = listOf(DomainMatcher.Full("game.example")))
        val saved = save(0, domain)
        val disabled = assertNotNull(controller.prepareComparison().valueOrNull())
        assertNull(disabled.initial)
        val enabled = assertNotNull(ServiceProfileEditor(profiles).firewall(saved, true).valueOrNull())
        assertFalse(controller.comparisonCurrent(disabled))
        assertFalse(controller.prepareComparison().isSuccess)
        val ip = Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr))
        val valid = save(enabled.revision, ip)
        val plan = assertNotNull(controller.prepareComparison().valueOrNull())
        val initial = assertNotNull(plan.initial)
        assertEquals(scope, initial.scope)
        assertEquals(1, initial.ruleCount)
        val session = Session(compiled, initial)
        session.confirmation = null
        assertFalse(controller.publishComparison(plan, session))
        session.confirmation = ServiceFirewallApplied(scope, 1, 0)
        assertFalse(controller.publishComparison(plan, session))
        session.confirmation = ServiceFirewallApplied(scope, 1, 1)
        save(valid.revision, ip)
        assertFalse(controller.publishComparison(plan, session))
        assertNull(controller.current())
    }

    @Test
    fun comparisonPublishesOneOwnerAndNeverReplaysAnOldDialogOnReplacement() = runBlocking {
        val ip = Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr))
        val saved = save(0, ip)
        val enabled = assertNotNull(ServiceProfileEditor(profiles).firewall(saved, true).valueOrNull())
        val plan = assertNotNull(controller.prepareComparison().valueOrNull())
        val initial = assertNotNull(plan.initial)
        val first = Session(compiled, initial)
        val next = Session(compiled, initial)
        assertTrue(controller.publishComparison(plan, first))
        val old = assertNotNull(controller.current())
        assertTrue(assertNotNull(old.status().valueOrNull()).synchronizedWithSaved)
        assertFalse(controller.publishComparison(plan, next))
        first.stop()
        assertNull(controller.current())
        assertTrue(controller.publishComparison(plan, next))
        val binding = assertNotNull(controller.current())
        val incompatible = save(enabled.revision, Conditions(domains = listOf(DomainMatcher.Full("game.example"))))
        assertFalse(controller.applyCurrent(incompatible.revision, binding).isSuccess)
        assertEquals(enabled.revision, binding.status().valueOrNull()?.appliedSavedRevision)
        val disabled = assertNotNull(ServiceProfileEditor(profiles).firewall(incompatible, false).valueOrNull())
        assertFalse(controller.applyCurrent(disabled.revision, old).isSuccess)
        assertEquals(0, next.calls)
        val cleared = assertNotNull(controller.applyCurrent(disabled.revision, binding).valueOrNull())
        assertEquals(ServiceFirewallApplied(scope, 2, 0), cleared.acknowledged)
        next.stop()
        assertTrue(controller.publishComparison(assertNotNull(controller.prepareComparison().valueOrNull()), next))
        assertNull(controller.current())
    }

    @Test
    fun reviewedSavedRevisionIsSeparateFromNativeRevision() = runBlocking {
        val ip = Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr))
        save(0, ip)
        save(1, ip)
        assertFalse(controller.start(compiled, null, scope, 1).isSuccess)
        assertTrue(starter.sessions.isEmpty())
        val binding = assertNotNull(controller.start(compiled, null, scope, 2).valueOrNull())
        assertEquals(ServiceFirewallStatus(2, 2, ServiceFirewallApplied(scope, 1, 1)), binding.status().valueOrNull())
        val session = starter.sessions.single()
        save(2, ip)
        assertFalse(assertNotNull(binding.status().valueOrNull()).synchronizedWithSaved)
        assertFalse(binding.applySaved(2).isSuccess)
        assertEquals(0, session.calls)
        session.fail = true
        assertFalse(binding.applySaved(3).isSuccess)
        assertEquals(ServiceFirewallStatus(3, 2, ServiceFirewallApplied(scope, 1, 1)), binding.status().valueOrNull())
        session.fail = false
        assertEquals(ServiceFirewallStatus(3, 3, ServiceFirewallApplied(scope, 2, 1)), binding.applySaved(3).valueOrNull())
        assertTrue(assertNotNull(binding.applySaved(3).valueOrNull()).synchronizedWithSaved)
        assertEquals(2, session.calls)
        session.stop()
        assertNull(binding.status().valueOrNull()?.acknowledged)
        assertFalse(binding.applySaved(3).isSuccess)
    }

    @Test
    fun unsupportedSavedRulesNeverStartOrReplaceAnExistingPolicy() = runBlocking {
        val binding = assertNotNull(controller.start(compiled, null, scope, 0).valueOrNull())
        save(0, Conditions(domains = listOf(DomainMatcher.Full("game.example"))))
        assertFalse(binding.applySaved(1).isSuccess)
        assertEquals(0, starter.sessions.single().calls)
        assertFalse(controller.start(compiled, null, scope, 1).isSuccess)
        assertEquals(1, starter.sessions.size)
        assertFalse(ServiceFirewallController(profiles, null).start(compiled, null, scope, 1).isSuccess)
    }

    @Test
    fun currentBindingClearsRulesOnlyAfterExplicitApplyOfDisabledRevision() = runBlocking {
        val saved = save(0, Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr)))
        val enabled = assertNotNull(ServiceProfileEditor(profiles).firewall(saved, true).valueOrNull())
        val binding = assertNotNull(controller.start(compiled, null, scope, enabled.revision).valueOrNull())
        controller.publish(binding)
        val disabled = assertNotNull(ServiceProfileEditor(profiles).firewall(enabled, false).valueOrNull())
        assertEquals(1, binding.status().valueOrNull()?.acknowledged?.ruleCount)
        assertFalse(controller.applyCurrent(enabled.revision).isSuccess)
        val applied = assertNotNull(controller.applyCurrent(disabled.revision).valueOrNull())
        assertEquals(0, applied.acknowledged?.ruleCount)
        assertTrue(applied.synchronizedWithSaved)
        binding.session.stop()
        assertNull(controller.current())
        assertFalse(controller.applyCurrent(disabled.revision).isSuccess)
    }

    @Test
    fun orchestratorDoesNotFallBackOrPenalizeServersOnFirewallRefusal() = runBlocking {
        val clock = ManualClock(0)
        val config = ir("valid-multi.json")
        val book = HealthBook()
        val plan = CandidatePlanner.plan(config, MockBackend.FULL, null, book, null, 0)
        assertTrue(plan.attempts.size > 1)
        val engine = MockProxyEngine()
        var checks = 0
        val orch = ConnectionOrchestrator(
            MockBackendCompiler(), engine, { _, _ -> checks++; Outcome.Success(Unit) },
            book, clock, Logger("t", MemoryLogSink(), clock::nowMillis),
        ) { clock.advance(it) }
        val state = save(0, Conditions(domains = listOf(DomainMatcher.Full("game.example"))))
        val denied = assertIs<ConnectionReport.Failed>(
            orch.connect(
                config, plan, null, firewall = ServiceFirewallStartRequest(controller, scope, state.revision),
            ),
        )
        assertEquals(1, denied.attempts.size)
        assertEquals(0, checks)
        assertTrue(starter.sessions.isEmpty())
        assertNull(engine.runningSession())
        assertTrue(plan.attempts.all { book.of(it.profile.id).state == HealthState.UNKNOWN })
    }

    @Test
    fun orchestratorReturnsOnlyHealthCheckedFirewallBinding() = runBlocking {
        val clock = ManualClock(0)
        val config = ir("valid-multi.json")
        val book = HealthBook()
        val plan = CandidatePlanner.plan(config, MockBackend.FULL, null, book, null, 0)
        val engine = MockProxyEngine()
        var checks = 0
        val orch = ConnectionOrchestrator(
            MockBackendCompiler(), engine, { s, _ ->
                checks++
                assertNotNull(assertIs<NewFlowFirewallSession>(s).lastConfirmedServiceFirewall())
                if (checks == 1) {
                    Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, "synthetic")
                } else {
                    Outcome.Success(Unit)
                }
            }, book, clock, Logger("t", MemoryLogSink(), clock::nowMillis),
        ) { clock.advance(it) }
        val state = save(0, Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr)))
        val report = assertIs<ConnectionReport.Connected>(
            orch.connect(
                config, plan, null, firewall = ServiceFirewallStartRequest(controller, scope, state.revision),
            ),
        )
        assertEquals(2, checks)
        assertEquals(2, starter.sessions.size)
        assertNull(starter.sessions.first().confirmation)
        val binding = assertNotNull(report.firewall)
        assertTrue(binding.session === report.session)
        assertTrue(assertNotNull(binding.status().valueOrNull()).synchronizedWithSaved)
        assertNull(engine.runningSession())
        report.session.stop()
    }

    @Test
    fun changedListenerStopsPendingFirewallSession() = runBlocking {
        val clock = ManualClock(0)
        val config = ir("valid-multi.json")
        val book = HealthBook()
        val plan = CandidatePlanner.plan(config, MockBackend.FULL, null, book, null, 0)
        val state = save(0, Conditions(ipCidrs = listOf(Cidr.parse("203.0.113.0/24")!!.cidr)))
        val orch = ConnectionOrchestrator(
            MockBackendCompiler(), MockProxyEngine(), { _, _ -> error("probe") },
            book, clock, Logger("t", MemoryLogSink(), clock::nowMillis),
            listenerProblem = {
                if (starter.sessions.isEmpty()) null else Diagnostic.error(DiagCode.LOCAL_PROXY_UNAVAILABLE, "changed")
            },
        ) { error("retry") }
        val report = orch.connect(config, plan, null, firewall = ServiceFirewallStartRequest(controller, scope, state.revision))
        assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, assertIs<ConnectionReport.Failed>(report).reason.code)
        assertNull(starter.sessions.single().confirmation)
        assertNull(controller.current())
        assertTrue(plan.attempts.all { book.of(it.profile.id).state == HealthState.UNKNOWN })
    }

    @Test
    fun unconfirmedStartDoesNotProduceABinding() = runBlocking {
        starter.omitConfirmation = true
        assertFalse(controller.start(compiled, null, scope, 0).isSuccess)
        assertNull(starter.sessions.single().confirmation)
    }
}
