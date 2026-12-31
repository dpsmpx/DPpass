package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.ProxyEngine
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** D-222. Меняем настройки на точной границе операции без ожидания по таймеру. */
class PreparedListenersTest {
    private val engine = MockProxyEngine()
    private var onValidate = {}
    private var onStart = {}
    private val backend = object : ProxyEngine by engine {
        override suspend fun validate(config: CompiledConfig): Outcome<Unit> = engine.validate(config).also { onValidate() }

        override suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> =
            engine.start(config, tun).also { onStart() }
    }
    private val core = DPpassCore(MockBackendCompiler(), backend, InMemoryBlobStore(), ManualClock(1), "com.dpsmpx.dppass", PlatformTraits(true))
    private val address = IpAddress.parseV4("192.168.43.1")!!
    private val endpoints = listOf(ShareSpec.Endpoint(address, 24))
    private val success = HealthChecker { _, _ -> Outcome.Success(Unit) }

    private suspend fun activate() {
        assertIs<ActivationResult.Activated>(core.activation.activate(ir("valid-multi.json"), PolicyService.OWN_DOCUMENT, "test"))
    }

    private fun snapshot() = PreparedListeners(core.localProxy.current().valueOrNull()!!, core.share.current().valueOrNull(), endpoints)

    @Test
    fun changesInvalidateTheExactPreparation() {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/pending-listeners.tsv")
        for (row in cases.readLines().drop(1)) {
            val (change, code) = row.split('\t')
            check(core.localProxy.setEnabled(true).isSuccess)
            check(core.share.setEnabled(true).isSuccess)
            val guest = core.share.pair("guest", 1).valueOrNull()!!
            val pending = snapshot()
            val result = when (change) {
                "disable" -> core.localProxy.setEnabled(false)
                "rotate" -> core.localProxy.regenerate()
                "reenable" -> {
                    check(core.localProxy.setEnabled(false).isSuccess)
                    core.localProxy.setEnabled(true)
                }
                "revoke" -> core.share.unpair(guest.id)
                "share_off" -> core.share.setEnabled(false)
                "share_rotate" -> core.share.regenerate()
                "share_reenable" -> {
                    check(core.share.setEnabled(false).isSuccess)
                    core.share.setEnabled(true)
                }
                else -> fail(change)
            }
            assertTrue(result.isSuccess)
            assertEquals(code, pending.problem(core.localProxy, core.share)?.code?.name, change)
            assertNull(snapshot().problem(core.localProxy, core.share))
        }
    }

    @Test
    fun modeChangeDuringValidationPreventsStart() = runBlocking {
        activate()
        onValidate = { check(core.localProxy.setEnabled(true).isSuccess) }
        val report = core.connect(null, success, null, listeners = snapshot()) { fail("retry") }
        assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, assertIs<ConnectionReport.Failed>(report).reason.code)
        assertTrue(engine.startedProfiles.isEmpty())
    }

    @Test
    fun rotationInsideStartStopsBeforeProbe() = runBlocking {
        activate()
        check(core.localProxy.setEnabled(true).isSuccess)
        onStart = { check(core.localProxy.regenerate().isSuccess) }
        val report = core.connect(null, { _, _ -> fail("probe") }, null, listeners = snapshot()) { fail("retry") }
        assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, assertIs<ConnectionReport.Failed>(report).reason.code)
        assertEquals(1, engine.startedProfiles.size)
        assertNull(engine.runningSession())
    }

    @Test
    fun revokeDuringHealthCheckStopsSessionAndAllowsFreshAttempt() = runBlocking {
        activate()
        check(core.share.setEnabled(true).isSuccess)
        val guest = core.share.pair("guest", 1).valueOrNull()!!
        val probe = HealthChecker { _, _ ->
            check(core.share.unpair(guest.id).isSuccess)
            Outcome.Success(Unit)
        }
        val report = assertIs<ConnectionReport.Failed>(core.connect(null, probe, null, listeners = snapshot()) { fail("retry") })
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, report.reason.code)
        assertEquals(ServerLearningEvidence.NONE, report.attempts.single().serverLearningEvidence)
        assertTrue(report.plan.attempts.all { core.health.of(it.profile.id).state == HealthState.UNKNOWN })
        assertNull(engine.runningSession())
        val fresh = core.connect(null, success, null, listeners = snapshot()) {}
        assertIs<ConnectionReport.Connected>(fresh).session.stop()
    }

    @Test
    fun staleFailedProbeDoesNotBlameServer() = runBlocking {
        activate()
        val probe = HealthChecker { _, _ ->
            check(core.localProxy.setEnabled(true).isSuccess)
            Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, "test")
        }
        val report = assertIs<ConnectionReport.Failed>(core.connect(null, probe, null, listeners = snapshot()) { fail("retry") })
        assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, report.reason.code)
        assertEquals(HealthState.UNKNOWN, core.health.of(report.attempts.single().profileId).state)
        assertNull(engine.runningSession())
    }

    @Test
    fun changesDuringPacingCancelNextCandidate() = runBlocking {
        activate()
        val failed = HealthChecker { _, _ -> Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, "test") }
        val report = core.connect(null, failed, null, listeners = snapshot()) { check(core.localProxy.setEnabled(true).isSuccess) }
        assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, assertIs<ConnectionReport.Failed>(report).reason.code)
        assertEquals(1, engine.startedProfiles.size)
        assertNull(engine.runningSession())
    }
}
