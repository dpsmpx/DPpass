package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.RuleId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Severity
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.CompiledServiceCandidate
import com.dpsmpx.dppass.engine.ConnNetwork
import com.dpsmpx.dppass.engine.ConnState
import com.dpsmpx.dppass.engine.EngineConnection
import com.dpsmpx.dppass.engine.EngineConnections
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.InboundKind
import com.dpsmpx.dppass.engine.NewFlowFirewallSession
import com.dpsmpx.dppass.engine.PersonalVpnCleanupEvidence
import com.dpsmpx.dppass.engine.RouteKind
import com.dpsmpx.dppass.engine.ServiceEndpointMeasurement
import com.dpsmpx.dppass.engine.ServiceFirewallApplied
import com.dpsmpx.dppass.engine.ServiceFirewallCompiler
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RouteDecision
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingPolicy
import com.dpsmpx.dppass.routing.Rule
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** Мост без библиотеки: отвечает как настоящий (одно ядро, неполная проверка при работе). */
internal class FakeRuntime : XrayRuntime {
    var onStartPayload: ((ByteArray) -> Unit)? = null
    var running = false
    var validateAnswer: XrayResult = XrayResult.Ok
    var startAnswer: XrayResult = XrayResult.Ok
    var stopAnswer: XrayResult = XrayResult.Ok
    var startFailure: Exception? = null
    var stopFailure: Throwable? = null
    var stopLeavesRunning = false
    var nativeRunningOverride: Boolean? = null
    var runningFailure: Exception? = null
    var trafficFailure: Throwable? = null
    var failNextSample = false
    var trafficMissing = false
    var traffic = TrafficStats(0, 0)
    val starts = mutableListOf<Triple<Int, Int, SocketProtector?>>()
    var stops = 0
    var initialAnswer: XrayResult = XrayResult.Failed(XrayFailureKind.CONTRACT, "legacy runtime")
    var firewallAnswer: XrayResult = XrayResult.Ok
    val initialPolicies = mutableListOf<String>()
    val updates = mutableListOf<String>()
    var serviceToken = 0L
    var serviceMeasurement: ServiceEndpointMeasurement? = null
    val serviceCalls = mutableListOf<Long>()
    val candidateCalls = mutableListOf<Pair<Long, Int>>()

    override fun measureServiceCandidate(token: Long, slot: Int, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? {
        candidateCalls += token to slot
        return serviceMeasurement.takeIf { running && token == serviceToken }
    }

    var tokenFailure = false

    override fun serviceProbeToken(): Long {
        check(!tokenFailure)
        return serviceToken
    }

    override fun measureServiceEndpoint(token: Long, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? {
        serviceCalls += token
        return serviceMeasurement.takeIf { running && token == serviceToken }
    }

    override fun version(): String = XrayBackend.VERSION

    override fun validate(config: ByteArray): XrayResult = if (running) XrayResult.Partial else validateAnswer

    override fun start(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?): XrayResult {
        if (running) return XrayResult.Failed(XrayFailureKind.RUNNING, "ядро уже запущено")
        onStartPayload?.invoke(config)
        starts += Triple(tunFd, tunMtu, protector)
        startFailure?.let { throw it }
        if (startAnswer == XrayResult.Ok) running = true
        return startAnswer
    }

    override fun startWithServiceAdmission(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?, policy: ByteArray,
    ): XrayResult {
        initialPolicies += policy.decodeToString()
        if (initialAnswer == XrayResult.Ok) running = true
        return initialAnswer
    }

    override fun setServiceAdmission(policy: ByteArray): XrayResult {
        updates += policy.decodeToString()
        return firewallAnswer
    }

    override fun stop(): XrayResult {
        stops++
        stopFailure?.let { throw it }
        if (!stopLeavesRunning) running = false
        return stopAnswer
    }

    override fun personalRunning(): Boolean {
        runningFailure?.let { throw it }
        return nativeRunningOverride ?: running
    }

    override fun traffic(): TrafficStats? {
        if (failNextSample) {
            failNextSample = false
            error("fixture")
        }
        trafficFailure?.let { throw it }
        return traffic.takeIf { running && !trafficMissing }
    }

    var duringProbe: (() -> Unit)? = null
    var missingGeneration = false

    override fun captureDnsProbe(): SessionDnsProbe? =
        if (missingGeneration) null else SessionDnsProbe(::probeDns)

    val probes = mutableListOf<String>()
    var probeAnswer = DnsProbeResult(DnsProbeOutcome.OK, 40, 512, "")

    override fun probeDns(target: String, timeoutMillis: Int): DnsProbeResult {
        probes += target
        duringProbe?.invoke()
        return if (running) probeAnswer else DnsProbeResult(DnsProbeOutcome.NOT_RUNNING, 0, 0, "ядро не запущено")
    }

    var speedAnswer = SpeedProbeResult(DnsProbeOutcome.OK, listOf(40_000, 50_000, 44_000), 1_000_000, 500_000, "")

    val measurements = mutableListOf<String>()

    override fun speedTest(target: String, pings: Int, maxBytes: Long, maxTimeMillis: Int, timeoutMillis: Int): SpeedProbeResult {
        measurements += "$target $pings $maxBytes $maxTimeMillis $timeoutMillis"
        return if (running) speedAnswer else SpeedProbeResult(DnsProbeOutcome.NOT_RUNNING, emptyList(), 0, 0, "ядро не запущено")
    }

    /** Набор геоданных моста: вид и код → значения, которые в него попадают. */
    var geodata: Map<Pair<GeoKind, String>, Set<String>> = emptyMap()
    var geoFailure: XrayResult.Failed? = null
    val geoAsked = mutableListOf<String>()

    override fun geoMatch(kind: GeoKind, code: String, value: ByteArray): GeoMatchResult {
        val text = if (kind == GeoKind.IP) IpAddress.of(value).toString() else value.decodeToString()
        geoAsked += "${kind.name.lowercase()}:$code $text"
        geoFailure?.let { return it }
        val set = geodata[kind to code] ?: return XrayResult.Failed(XrayFailureKind.CONFIG, "failed to load code ${code.uppercase()} from geo.dat")
        return GeoMatchResult.Answer(text in set)
    }

    var tracking = false
    var snapshot = EngineConnections(enabled = false, skipped = 0, connections = emptyList())

    override fun setConnectionTracking(on: Boolean) {
        tracking = on
    }

    override fun connections(): EngineConnections = snapshot
}

private const val UUID = "00000000-0000-4000-8000-000000000001"

class XrayProxyEngineTest {
    private val ir = ConfigLoader().load(File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText())
        .valueOrNull()!!.ir
    private val compiled: CompiledConfig = XrayCompiler().compile(ir, CompilePlan(ir.profiles[0].id, withTun = true)).valueOrNull()!!

    @Test
    fun transferProbeRequiresExactLiveOwnerAndFullPayload() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        assertNull(engine.captureTransferProbe(compiled.profileId))
        val session = engine.start(compiled, null).valueOrNull()!!
        assertNull(engine.captureTransferProbe(ProfileId("different")))
        val probe = engine.captureTransferProbe(compiled.profileId)!!
        rt.speedAnswer = SpeedProbeResult(DnsProbeOutcome.OK, listOf(50), 65536, 100, "")
        assertEquals(DnsProbeOutcome.OK, probe.measure())
        assertEquals("https://speed.cloudflare.com/__down 1 65536 4000 8000", rt.measurements.single())
        rt.speedAnswer = SpeedProbeResult(DnsProbeOutcome.OK, listOf(50), 1024, 100, "")
        assertEquals(DnsProbeOutcome.BAD_ANSWER, probe.measure())
        rt.speedAnswer = SpeedProbeResult(DnsProbeOutcome.TLS, emptyList(), 0, 0, "private")
        assertEquals(DnsProbeOutcome.TLS, probe.measure())
        session.stop()
        val replacement = engine.start(compiled, null).valueOrNull()!!
        assertNull(probe.measure())
        assertEquals(3, rt.measurements.size)
        replacement.stop()
    }

    @Test
    fun validateAcceptsAndRefusesForeignConfig() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val ok = engine.validate(compiled)
        assertIs<Outcome.Success<Unit>>(ok)
        assertTrue(ok.diagnostics.isEmpty())

        val mock = MockBackendCompiler().compile(ir, CompilePlan(ir.profiles[0].id, withTun = true)).valueOrNull()!!
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, engine.validate(mock).errors.single().code)
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, engine.start(mock, null).errors.single().code)
        assertTrue(rt.starts.isEmpty(), "чужая конфигурация не доходит до ядра")
    }

    @Test
    fun coreTextIsACauseAndIsRedacted() = runBlocking {
        val rt = FakeRuntime().apply {
            validateAnswer = XrayResult.Failed(XrayFailureKind.CONFIG, "infra/conf: invalid user id $UUID at vless://$UUID@203.0.113.10:443/x")
        }
        val d = XrayProxyEngine(Outcome.Success(rt)).validate(compiled).errors.single()
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, d.code)
        val cause = d.causes.single()
        val text = cause.error?.message!!
        assertTrue("infra/conf: invalid user id" in text, text)
        assertFalse(UUID in text, "текст ядра — только после Redactor (D-11): $text")
        assertFalse(UUID in d.message + cause.message)
    }

    @Test
    fun coreTextIsBounded() = runBlocking {
        val rt = FakeRuntime().apply { validateAnswer = XrayResult.Failed(XrayFailureKind.CONFIG, "x".repeat(100_000)) }
        val text = XrayProxyEngine(Outcome.Success(rt)).validate(compiled).errors.single().causes.single().error?.message!!
        assertTrue(text.length <= CORE_TEXT_LIMIT, "длина ${text.length}")
    }

    @Test
    fun startPassesTunAndProtectorAndRunsOneSession() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val protector = SocketProtector { true }
        val s = engine.start(compiled, TunInput(42, XrayBackend.TUN_MTU, protector)).valueOrNull()!!
        assertEquals(EngineState.RUNNING, s.state())
        val (fd, mtu, p) = rt.starts.single()
        assertEquals(42, fd)
        assertEquals(XrayBackend.TUN_MTU, mtu)
        assertSame(protector, p)

        val again = engine.start(compiled, null)
        assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, again.errors.single().code)
        assertEquals(1, rt.starts.size, "второй запуск не доходит до ядра")

        // Проверка при работающем ядре — неполная, и это видно находкой, а не молчанием.
        val v = engine.validate(compiled)
        assertIs<Outcome.Success<Unit>>(v)
        val note = v.diagnostics.single()
        assertEquals(DiagCode.BACKEND_VALIDATION_PARTIAL, note.code)
        assertEquals(Severity.INFO, note.severity)
    }

    @Test
    fun serviceProbeUsesOnlyItsSessionTokenAndValidatedMeasurement() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val legacy = assertIs<ServiceProbeEngineSession>(engine.start(compiled, null).valueOrNull())
        assertFalse(legacy.serviceProbeAvailable())
        assertNull(legacy.measureServiceEndpoint("example.test", 4096, 1000))
        assertTrue(rt.serviceCalls.isEmpty())
        assertIs<EngineSession>(legacy).stop()

        rt.serviceToken = 17
        rt.serviceMeasurement = ServiceEndpointMeasurement(100, 2048)
        val active = assertIs<ServiceProbeEngineSession>(engine.start(compiled, null).valueOrNull())
        assertTrue(active.serviceProbeAvailable())
        assertNull(active.measureServiceEndpoint("https://example.test/", 4096, 1000))
        assertNull(active.measureServiceEndpoint("example.test", 16385, 1000))
        assertEquals(ServiceEndpointMeasurement(100, 2048), active.measureServiceEndpoint("example.test", 4096, 1000))
        rt.serviceMeasurement = ServiceEndpointMeasurement(100, 4097)
        assertNull(active.measureServiceEndpoint("example.test", 4096, 1000))
        assertEquals(listOf(17L, 17L), rt.serviceCalls)
        assertIs<EngineSession>(active).stop()
        rt.serviceToken = 18
        val next = assertIs<ServiceProbeEngineSession>(engine.start(compiled, null).valueOrNull())
        assertFalse(active.serviceProbeAvailable())
        assertNull(active.measureServiceEndpoint("example.test", 4096, 1000))
        assertTrue(next.serviceProbeAvailable())
        assertEquals(listOf(17L, 17L), rt.serviceCalls)
        assertIs<EngineSession>(next).stop()
    }

    @Test
    fun candidateMeasurementUsesOnlyExplicitCompiledSlotAndNeverMainProbe() = runBlocking {
        val rt = FakeRuntime().apply {
            serviceToken = 19L
            serviceMeasurement = ServiceEndpointMeasurement(123, 1024)
        }
        val alternate = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "sha")
        val prepared = CompiledConfig(
            compiled.backendId, compiled.backendVersion, compiled.profileId,
            compiled.payloadForEngine(), compiled.checksum, listOf(alternate),
        )
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = assertIs<ServiceProbeEngineSession>(engine.start(prepared, null).valueOrNull())
        assertEquals(listOf(alternate), session.serviceCandidates())
        assertNull(session.measureServiceCandidate(ProfileId("missing"), "example.test", 4096, 1000))
        assertEquals(ServiceEndpointMeasurement(123, 1024), session.measureServiceCandidate(alternate.profileId, "example.test", 4096, 1000))
        assertTrue(rt.serviceCalls.isEmpty())
        assertEquals(listOf(19L to 0), rt.candidateCalls)
        assertIs<EngineSession>(session).stop()
        assertTrue(session.serviceCandidates().isEmpty())
        assertNull(session.measureServiceCandidate(alternate.profileId, "example.test", 4096, 1000))
        assertEquals(1, rt.candidateCalls.size)
    }

    @Test
    fun serviceProbeWireRequiresExactVerifiedResultAndBounds() {
        fun wire(status: Int, millis: Int, bytes: Int) =
            java.nio.ByteBuffer.allocate(9).put(status.toByte()).putInt(millis).putInt(bytes).array()
        assertEquals(ServiceEndpointMeasurement(100, 42), XrayJni.decodeServiceProbe(wire(0, 100, 42), 42, 100))
        assertNull(XrayJni.decodeServiceProbe(wire(1, 100, 42), 42, 100))
        assertNull(XrayJni.decodeServiceProbe(wire(0, 0, 42), 42, 100))
        assertNull(XrayJni.decodeServiceProbe(wire(0, 100, 43), 42, 100))
        assertNull(XrayJni.decodeServiceProbe(wire(0, 101, 42), 42, 100))
        assertNull(XrayJni.decodeServiceProbe(wire(0, 100, 42) + byteArrayOf(1), 42, 100))
    }

    @Test
    fun initialFirewallNeverFallsBackAndTracksOnlyAcknowledgedRevisions() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val tun = TunInput(42, 1500) { true }
        val scope = ServiceFirewallScope.TUN_IP
        val profile = AdaptiveConnectionProfile.defaults()
        fun update(expected: Long, revision: Long, selectedScope: ServiceFirewallScope = scope) =
            checkNotNull(ServiceFirewallCompiler.compile(profile, selectedScope, expected, revision).valueOrNull())

        assertFalse(engine.startWithServiceFirewall(compiled, tun, update(1, 2)).isSuccess)
        assertTrue(rt.initialPolicies.isEmpty())
        assertFalse(engine.startWithServiceFirewall(compiled, tun, update(0, 1)).isSuccess)
        assertEquals(listOf("v1\t0\t1\ttun"), rt.initialPolicies)
        assertTrue(rt.starts.isEmpty())
        assertFalse(rt.running)

        rt.initialAnswer = XrayResult.Ok
        val first = checkNotNull(engine.startWithServiceFirewall(compiled, tun, update(0, 1)).valueOrNull())
        val firewall = assertIs<NewFlowFirewallSession>(first)
        assertEquals(ServiceFirewallApplied(scope, 1, 0), firewall.lastConfirmedServiceFirewall())
        assertFalse(firewall.applyNewFlowFirewall(update(0, 2)).isSuccess)
        assertFalse(firewall.applyNewFlowFirewall(update(1, 2, ServiceFirewallScope.LOCAL_DESTINATION)).isSuccess)
        assertTrue(rt.updates.isEmpty())

        rt.firewallAnswer = XrayResult.Failed(XrayFailureKind.CONTRACT, "rejected")
        assertFalse(firewall.applyNewFlowFirewall(update(1, 2)).isSuccess)
        assertEquals(ServiceFirewallApplied(scope, 1, 0), firewall.lastConfirmedServiceFirewall())
        rt.firewallAnswer = XrayResult.Ok
        assertTrue(firewall.applyNewFlowFirewall(update(1, 2)).isSuccess)
        assertEquals(ServiceFirewallApplied(scope, 2, 0), firewall.lastConfirmedServiceFirewall())
        assertFalse(engine.startWithServiceFirewall(compiled, tun, update(0, 1)).isSuccess)
        first.stop()
        assertNull(firewall.lastConfirmedServiceFirewall())

        val second = checkNotNull(engine.startWithServiceFirewall(compiled, tun, update(0, 1)).valueOrNull())
        assertFalse(firewall.applyNewFlowFirewall(update(2, 3)).isSuccess)
        assertEquals(ServiceFirewallApplied(scope, 1, 0), assertIs<NewFlowFirewallSession>(second).lastConfirmedServiceFirewall())
        assertEquals(2, rt.updates.size)
        second.stop()
    }

    @Test
    fun hotspotReservationDoesNotTouchNativeEngineAndBlocksNormalStart() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val lease = checkNotNull(engine.reserveHotspot())
        assertEquals(XrayProxyEngine.HotspotState.RESERVED, lease.state())
        assertNull(engine.reserveHotspot())
        assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, engine.start(compiled, null).errors.single().code)
        assertTrue(rt.starts.isEmpty())
        assertTrue(lease.stop())
        assertEquals(0, rt.stops)
        assertFalse(lease.releaseAfterTunClosed(false))
        assertTrue(lease.releaseAfterTunClosed(true))
        assertTrue(engine.start(compiled, null) is Outcome.Success)
    }

    @Test
    fun normalSessionBlocksHotspotReservation() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = engine.start(compiled, null).valueOrNull()!!
        assertNull(engine.reserveHotspot())
        session.stop()
        assertTrue(engine.reserveHotspot() != null)
    }

    @Test
    fun hotspotUsesExactTunAndProtectsOwnerUntilDescriptorRetirement() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val lease = checkNotNull(engine.reserveHotspot())
        val protector = SocketProtector { true }
        assertTrue(lease.start(compiled, TunInput(42, 1500, protector)))
        assertEquals(Triple(42, 1500, protector), rt.starts.single())
        assertEquals(XrayProxyEngine.HotspotState.RUNNING, lease.state())
        assertFalse(lease.releaseAfterTunClosed(true))
        assertTrue(lease.stop())
        assertTrue(lease.stop())
        assertEquals(1, rt.stops)
        assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, engine.start(compiled, null).errors.single().code)
        assertTrue(lease.releaseAfterTunClosed(true))
        assertEquals(XrayProxyEngine.HotspotState.RELEASED, lease.state())
        val next = checkNotNull(engine.reserveHotspot())
        assertFalse(lease.stop())
        assertFalse(lease.releaseAfterTunClosed(true))
        assertEquals(XrayProxyEngine.HotspotState.RESERVED, next.state())
        assertEquals(1, rt.stops)
    }

    @Test
    fun nativeRunningRefusalNeverStopsForeignEngine() = runBlocking {
        val rt = FakeRuntime().apply { running = true }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val lease = checkNotNull(engine.reserveHotspot())
        assertFalse(lease.start(compiled, TunInput(42, 1500) { true }))
        assertTrue(lease.stop())
        assertTrue(lease.releaseAfterTunClosed(true))
        assertTrue(rt.running)
        assertEquals(0, rt.stops)
    }

    @Test
    fun ambiguousNativeStartQuarantinesLease() = runBlocking {
        for (answer in listOf(XrayResult.Partial, XrayResult.Failed(XrayFailureKind.START, "failure"))) {
            val rt = FakeRuntime().apply { startAnswer = answer }
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val lease = checkNotNull(engine.reserveHotspot())
            assertFalse(lease.start(compiled, TunInput(42, 1500) { true }))
            assertEquals(XrayProxyEngine.HotspotState.QUARANTINED, lease.state())
            assertFalse(lease.stop())
            assertFalse(lease.releaseAfterTunClosed(true))
            assertNull(engine.reserveHotspot())
            assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, engine.start(compiled, null).errors.single().code)
            assertEquals(0, rt.stops)
        }
    }

    @Test
    fun failedHotspotStopNeverAdmitsAnotherOwner() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val lease = checkNotNull(engine.reserveHotspot())
        assertTrue(lease.start(compiled, TunInput(42, 1500) { true }))
        rt.stopAnswer = XrayResult.Failed(XrayFailureKind.START, "failure")
        assertFalse(lease.stop())
        assertFalse(lease.stop())
        assertEquals(1, rt.stops)
        assertEquals(XrayProxyEngine.HotspotState.QUARANTINED, lease.state())
        assertFalse(lease.releaseAfterTunClosed(true))
        assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, engine.start(compiled, null).errors.single().code)
    }

    @Test
    fun unavailableEngineCannotReserveHotspot() {
        val engine = XrayProxyEngine(Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "unavailable"))
        assertNull(engine.reserveHotspot())
    }

    @Test
    fun withoutTunNothingIsPassed() = runBlocking {
        val rt = FakeRuntime()
        XrayProxyEngine(Outcome.Success(rt)).start(compiled, null).valueOrNull()!!
        assertEquals(Triple(-1, 0, null), rt.starts.single())
    }

    @Test
    fun statsAndStopLifecycle() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val first = engine.start(compiled, null).valueOrNull()!!
        rt.traffic = TrafficStats(100, 2000)
        assertEquals(TrafficStats(100, 2000), first.stats())
        rt.traffic = TrafficStats(150, 2500)
        first.stop()
        assertEquals(EngineState.STOPPED, first.state())
        assertEquals(TrafficStats(150, 2500), first.stats(), "после остановки — последние счётчики")
        first.stop()
        assertEquals(1, rt.stops, "повторная остановка не трогает ядро")

        val second = engine.start(compiled, null).valueOrNull()!!
        first.stop()
        assertEquals(1, rt.stops, "старая сессия не останавливает новую")
        assertEquals(EngineState.RUNNING, second.state())
        rt.stopAnswer = XrayResult.Failed(XrayFailureKind.START, "close failed")
        second.stop()
        assertEquals(EngineState.FAILED, second.state())
        assertFalse(engine.start(compiled, null).isSuccess)
        assertNull(engine.reserveHotspot())
        rt.stopAnswer = XrayResult.Ok
        second.stop()
        assertEquals(EngineState.STOPPED, second.state())
        assertTrue(engine.start(compiled, null).isSuccess, "после подтверждённой остановки ядро можно запустить снова")
    }

    @Test
    fun ordinaryAmbiguousStartBlocksCompetingOwners() = runBlocking {
        for (answer in listOf(XrayResult.Partial, XrayResult.Failed(XrayFailureKind.CLEANUP, "fixture"))) {
            val rt = FakeRuntime().apply { startAnswer = answer }
            val engine = XrayProxyEngine(Outcome.Success(rt))
            assertFalse(engine.start(compiled, null).isSuccess)
            rt.startAnswer = XrayResult.Ok
            assertFalse(engine.start(compiled, null).isSuccess)
            assertTrue(engine.ordinaryCleanupPending())
            assertFalse(engine.startPersonal(compiled, TunInput(42, 1500) { true }) { error("чужая сессия") }.isSuccess)
            assertNull(engine.reserveHotspot())
            assertEquals(0, rt.stops)
            assertEquals(1, rt.starts.size)
        }
    }

    @Test
    fun ordinaryStartExceptionDoesNotAuthorizeBlindStop() = runBlocking {
        val rt = FakeRuntime().apply { startFailure = IllegalStateException() }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        assertFailsWith<IllegalStateException> { engine.start(compiled, null) }
        rt.startFailure = null
        assertFalse(engine.start(compiled, null).isSuccess)
        assertNull(engine.reserveHotspot())
        assertEquals(0, rt.stops)
    }

    @Test
    fun missingOptionalTokenPreservesOrdinaryOwner() = runBlocking {
        val rt = FakeRuntime().apply { tokenFailure = true }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.start(compiled, null).valueOrNull())
        assertFalse(assertIs<ServiceProbeEngineSession>(session).serviceProbeAvailable())
        assertNull(engine.reserveHotspot())
        session.stop()
        assertEquals(1, rt.stops)
        assertFalse(rt.running)
    }

    @Test
    fun ordinaryFinalStatsFailureDoesNotPreventStop() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.start(compiled, null).valueOrNull())
        rt.traffic = TrafficStats(12, 34)
        val before = session.stats()
        rt.failNextSample = true
        session.stop()
        assertEquals(1, rt.stops)
        assertEquals(before, session.stats())
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun ordinaryStopNeedsExactAcknowledgementAndBothLivenessChecks() = runBlocking {
        for (mode in 0..2) {
            val rt = FakeRuntime()
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val session = checkNotNull(engine.start(compiled, null).valueOrNull())
            val probe = checkNotNull(engine.captureTransferProbe(compiled.profileId))
            when (mode) {
                0 -> rt.stopAnswer = XrayResult.Partial
                1 -> rt.nativeRunningOverride = true
                2 -> {
                    rt.nativeRunningOverride = false
                    rt.stopLeavesRunning = true
                }
            }
            session.stop()
            assertEquals(EngineState.FAILED, session.state())
            assertNull(probe.measure())
            assertTrue(engine.ordinaryCleanupPending())
            assertFalse(engine.start(compiled, null).isSuccess)
            assertNull(engine.reserveHotspot())
            rt.stopAnswer = XrayResult.Ok
            rt.nativeRunningOverride = null
            rt.stopLeavesRunning = false
            session.stop()
            assertEquals(EngineState.STOPPED, session.state())
            assertFalse(engine.ordinaryCleanupPending())
            val next = checkNotNull(engine.start(compiled, null).valueOrNull())
            rt.traffic = TrafficStats(88, 42)
            assertEquals(TrafficStats(0, 0), session.stats())
            session.stop()
            assertEquals(2, rt.stops)
            next.stop()
        }
    }

    @Test
    fun ordinaryStopOrVerificationExceptionRetainsOwner() = runBlocking {
        for (duringStop in listOf(true, false)) {
            val rt = FakeRuntime()
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val session = checkNotNull(engine.start(compiled, null).valueOrNull())
            if (duringStop) rt.stopFailure = IllegalStateException() else rt.trafficFailure = IllegalStateException()
            assertFailsWith<IllegalStateException> { session.stop() }
            assertEquals(1, rt.stops)
            assertEquals(EngineState.FAILED, session.state())
            assertFalse(engine.start(compiled, null).isSuccess)
            rt.trafficFailure = null
            rt.stopFailure = null
            session.stop()
            assertEquals(EngineState.STOPPED, session.state())
        }
    }

    @Test
    fun ordinaryStickyStopFailureCannotBeRetried() = runBlocking {
        for (linkage in listOf(true, false)) {
            val rt = FakeRuntime()
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val session = checkNotNull(engine.start(compiled, null).valueOrNull())
            if (linkage) rt.stopFailure = UnsatisfiedLinkError() else rt.stopAnswer = XrayResult.Failed(XrayFailureKind.CLEANUP, "fixture")
            session.stop()
            rt.stopFailure = null
            rt.stopAnswer = XrayResult.Ok
            session.stop()
            assertEquals(1, rt.stops)
            assertEquals(EngineState.FAILED, session.state())
            assertFalse(engine.start(compiled, null).isSuccess)
            assertNull(engine.reserveHotspot())
        }
    }

    @Test
    fun competingStopsRetireOnlyTheirExactOwner() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.start(compiled, null).valueOrNull())
        List(16) { async(Dispatchers.Default) { session.stop() } }.awaitAll()
        assertEquals(1, rt.stops)
        val next = checkNotNull(engine.start(compiled, null).valueOrNull())
        List(16) { async(Dispatchers.Default) { session.stop() } }.awaitAll()
        assertEquals(1, rt.stops)
        assertEquals(EngineState.RUNNING, next.state())
        next.stop()
    }

    @Test
    fun failureKindsMapToCodes() = runBlocking {
        val cases = mapOf(
            XrayFailureKind.CONFIG to DiagCode.BACKEND_REJECTED_CONFIG,
            XrayFailureKind.START to DiagCode.BACKEND_START_FAILED,
            XrayFailureKind.CONTRACT to DiagCode.BACKEND_START_FAILED,
            XrayFailureKind.RUNNING to DiagCode.BACKEND_ALREADY_RUNNING,
        )
        for ((kind, code) in cases) {
            val rt = FakeRuntime().apply { startAnswer = XrayResult.Failed(kind, "boom") }
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val d = engine.start(compiled, null).errors.single()
            assertEquals(code, d.code, "$kind")
            assertEquals(code, d.causes.single().code, "$kind")
            assertFalse(rt.running)
            rt.startAnswer = XrayResult.Ok
            assertTrue(engine.start(compiled, null) is Outcome.Success, "$kind: неудачный запуск не занимает ядро")
        }
    }

    @Test
    fun unavailableRuntimeAnswersEveryCall() = runBlocking {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "библиотека ядра не загружена")
        val engine = XrayProxyEngine(Outcome.failure(reason))
        val explained = engine.explain(RoutingPolicy(), RouteQuery(domain = "example.org"))
        for (r in listOf(engine.validate(compiled), engine.start(compiled, null), explained)) {
            val d = r.errors.single()
            assertEquals(DiagCode.BACKEND_NOT_AVAILABLE, d.code)
            assertEquals(listOf(reason), d.causes)
        }
    }

    @Test
    fun missingLibraryIsNotAvailable() {
        val thrown = JniXrayRuntime.load({ throw UnsatisfiedLinkError("no dppassxray in java.library.path") }, "/nonexistent")
        assertEquals(DiagCode.BACKEND_NOT_AVAILABLE, thrown.errors.single().code)
        // Загрузчик «ничего не сделал» — первый вызов JNI тоже не находит библиотеку.
        val silent = JniXrayRuntime.load({}, "/nonexistent")
        assertEquals(DiagCode.BACKEND_NOT_AVAILABLE, silent.errors.single().code)
    }

    @Test
    fun bridgeAnswerDecoding() {
        // Договор с tools/xray/jni: статус в первом байте, затем текст UTF-8.
        assertEquals(XrayResult.Ok, XrayJni.decode(byteArrayOf(0)))
        assertEquals(XrayResult.Partial, XrayJni.decode(byteArrayOf(5)))
        val failed = assertIs<XrayResult.Failed>(XrayJni.decode(byteArrayOf(1) + "сбой 🌐".encodeToByteArray()))
        assertEquals(XrayFailureKind.CONFIG, failed.kind)
        assertEquals("сбой 🌐", failed.text)
        assertEquals(XrayFailureKind.CONTRACT, assertIs<XrayResult.Failed>(XrayJni.decode(byteArrayOf(77))).kind)
        assertEquals(XrayFailureKind.CONTRACT, assertIs<XrayResult.Failed>(XrayJni.decode(byteArrayOf())).kind)
        assertEquals(listOf(1, 2, 3, 4, 6), XrayFailureKind.entries.map { it.code }, "коды — договор с bridge.Kind")
        assertEquals(XrayFailureKind.CLEANUP, assertIs<XrayResult.Failed>(XrayJni.decode(byteArrayOf(6))).kind)
        assertNull(XrayFailureKind.of(5))
        assertNull(XrayFailureKind.of(0))
        assertFalse("сбой" in failed.toString(), "toString не печатает текст ядра")

        // Сопоставление с геоданными: статус 0 и байт попадания; отказ — как у остальных.
        assertEquals(GeoMatchResult.Answer(true), XrayJni.decodeGeo(byteArrayOf(0, 1)))
        assertEquals(GeoMatchResult.Answer(false), XrayJni.decodeGeo(byteArrayOf(0, 0)))
        for (broken in listOf(byteArrayOf(0), byteArrayOf(0, 2), byteArrayOf(0, 1, 1), byteArrayOf(5, 1), byteArrayOf())) {
            assertEquals(XrayFailureKind.CONTRACT, assertIs<XrayResult.Failed>(XrayJni.decodeGeo(broken), broken.contentToString()).kind)
        }
        assertEquals(XrayFailureKind.CONFIG, assertIs<XrayResult.Failed>(XrayJni.decodeGeo(byteArrayOf(1) + "нет кода".encodeToByteArray())).kind)
        assertEquals(listOf(1, 2), GeoKind.entries.map { it.code }, "коды — договор с bridge.GeoKind")
    }

    // ---- объяснение решений на геоданных ядра (D-09, D-27) ----

    private val geoPolicy = RoutingPolicy(
        rules = listOf(
            Rule(RuleId("lan"), Conditions(domains = listOf(DomainMatcher.Suffix("home.arpa"))), RouteAction.DIRECT),
            Rule(RuleId("ru-sites"), Conditions(geoSites = listOf("category-ru")), RouteAction.DIRECT),
            Rule(RuleId("ads"), Conditions(geoSites = listOf("split@ads@cn")), RouteAction.BLOCK),
            Rule(RuleId("ru-ips"), Conditions(geoIps = listOf("ru")), RouteAction.DIRECT),
        ),
        defaultAction = RouteAction.PROXY,
    )

    @Test
    fun explanationAsksTheCoreGeodata() {
        val rt = FakeRuntime()
        rt.geodata = mapOf(
            (GeoKind.SITE to "category-ru") to setOf("shop.example.ru"),
            (GeoKind.SITE to "split@ads@cn") to emptySet(),
            (GeoKind.IP to "ru") to setOf("203.0.113.9"),
        )
        val engine = XrayProxyEngine(Outcome.Success(rt))
        fun decide(q: RouteQuery): RouteDecision = assertIs<Outcome.Success<RouteDecision>>(engine.explain(geoPolicy, q)).value

        assertEquals(RuleId("ru-sites"), decide(RouteQuery(domain = "shop.example.ru")).ruleId)
        assertEquals(RuleId("ru-ips"), decide(RouteQuery(ip = IpAddress.parse("203.0.113.9"))).ruleId)
        // Сочетание атрибутов, которого нет ни у одной записи: ядро не применяет его — и объяснение тоже.
        assertEquals(RouteAction.PROXY, decide(RouteQuery(domain = "ads.example")).action)
        assertEquals(
            listOf("site:category-ru shop.example.ru", "ip:ru 203.0.113.9", "site:category-ru ads.example", "site:split@ads@cn ads.example"),
            rt.geoAsked,
        )

        // Правило без геоданных сработало раньше — мост не спрашивается.
        rt.geoAsked.clear()
        assertEquals(RuleId("lan"), decide(RouteQuery(domain = "nas.home.arpa")).ruleId)
        assertTrue(rt.geoAsked.isEmpty(), "спрошены геоданные: ${rt.geoAsked}")
    }

    @Test
    fun explanationIsRefusedWhenGeodataDoesNotAnswer() {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        // Кода нет в наборе: условие не превращается в «не сработало» (D-05).
        val unknown = engine.explain(geoPolicy, RouteQuery(domain = "shop.example.ru")).errors.single()
        assertEquals(DiagCode.GEO_CODE_UNKNOWN, unknown.code)
        assertTrue("geosite:category-ru" in unknown.message, unknown.message)
        assertEquals(DiagCode.GEO_CODE_UNKNOWN, unknown.causes.single().code)

        rt.geoFailure = XrayResult.Failed(XrayFailureKind.CONTRACT, "каталог геоданных не задан (SetAssetDir)")
        val noSet = engine.explain(geoPolicy, RouteQuery(ip = IpAddress.parse("198.51.100.1"))).errors.single()
        assertEquals(DiagCode.GEODATA_UNAVAILABLE, noSet.code)
        assertTrue("geoip:ru" in noSet.message, noSet.message)
    }

    @Test
    fun ipv6ChainDropsPartialEvidenceAndStopsWhenOwnerOrNetworkChanges() = runBlocking {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/network/dns-probe-owner.tsv").readLines().drop(1)
        assertEquals(8, cases.size)
        for (case in cases) {
            val (event, after, requests, results) = case.split('\t')
            val rt = FakeRuntime()
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val first = engine.start(compiled, null).valueOrNull()!!
            rt.probeAnswer = DnsProbeResult(DnsProbeOutcome.UNREACHABLE, 50, 0, "")
            var active = event != "cancel" || after != "0"
            rt.duringProbe = {
                if (rt.probes.size == after.toInt()) {
                    when (event) {
                        "cancel" -> active = false
                        "reconnect" -> runBlocking {
                            first.stop()
                            assertIs<Outcome.Success<EngineSession>>(engine.start(compiled, null))
                        }
                    }
                }
            }
            val check = engine.probeIpv6(first) { active }
            assertEquals(Ipv6Egress.UNKNOWN, check.egress, case)
            assertEquals(requests.toInt(), rt.probes.size, case)
            assertEquals(results.toInt(), check.results.size, case)
        }
    }

    @Test
    fun successfulDnsAnswerCannotCrossReconnectEvenForSameProfile() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val first = engine.start(compiled, null).valueOrNull()!!
        lateinit var replacement: EngineSession
        rt.duringProbe = {
            rt.duringProbe = null
            runBlocking {
                first.stop()
                replacement = engine.start(compiled, null).valueOrNull()!!
            }
        }
        val direct = ir.dns.copy(servers = ir.dns.servers.map { it.copy(route = DnsRoute.DIRECT) })
        assertIs<Outcome.Failure>(engine.probeHealth(first, ir.dns, 1000))
        assertIs<Outcome.Failure>(engine.probeHealth(first, ir.dns, 1000))
        assertIs<Outcome.Failure>(engine.probeServerless(first, direct, 1000))
        assertNull(engine.localRouteControl(first, 1000))
        assertEquals(1, rt.probes.size)
        assertIs<Outcome.Success<Unit>>(engine.probeServerless(replacement, direct, 1000))
        assertIs<Outcome.Success<Unit>>(engine.probeHealth(replacement, ir.dns, 1000))
        assertEquals(3, rt.probes.size)
        replacement.stop()
    }

    @Test
    fun missingGenerationNeverFallsBackToGlobalProbe() = runBlocking {
        val rt = FakeRuntime().apply { missingGeneration = true }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val owner = engine.start(compiled, null).valueOrNull()!!
        rt.missingGeneration = false
        assertIs<Outcome.Failure>(engine.probeHealth(owner, ir.dns, 1000))
        assertTrue(engine.probeIpv6(owner).results.isEmpty())
        assertTrue(rt.probes.isEmpty())
        owner.stop()
    }

    @Test
    fun healthProbeGoesToTunnelDnsServerAndMapsOutcomes() = runBlocking {
        // D-32: проба — к DNS-серверу конфигурации через туннель; исход — код здоровья.
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val owner = assertIs<Outcome.Success<EngineSession>>(engine.start(compiled, null)).value
        assertIs<Outcome.Success<Unit>>(engine.probeHealth(owner, ir.dns, 1000))
        assertEquals(listOf("https://dns.example.net/dns-query"), rt.probes)

        val cases = mapOf(
            DnsProbeOutcome.UNREACHABLE to DiagCode.ENDPOINT_UNREACHABLE,
            DnsProbeOutcome.TLS to DiagCode.TLS_HANDSHAKE_FAILED,
            DnsProbeOutcome.STALLED to DiagCode.PAYLOAD_STALLED,
            DnsProbeOutcome.BAD_ANSWER to DiagCode.HEALTH_CHECK_FAILED,
        )
        for ((outcome, code) in cases) {
            rt.probeAnswer = DnsProbeResult(outcome, 900, 10, "Post \"https://dns.example.net/abc123secret456\": EOF")
            val r = assertIs<Outcome.Failure>(engine.probeHealth(owner, ir.dns, 1000), "$outcome")
            assertEquals(code, r.errors.single().code)
            val text = r.errors.single().renderWithCauses()
            assertFalse("abc123secret456" in text, "личный путь DoH попал в диагностику: $text")
        }
    }

    @Test
    fun ipv6ProbeGoesThroughTheRunningCoreToIpv6LiteralsThenIpv4() {
        // D-66: оба ориентира IPv6 не ответили, IPv4 тут же ответил — сервер не выпускает IPv6.
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val other = XrayProxyEngine(Outcome.Success(FakeRuntime()))
        val foreign = runBlocking { other.start(compiled, null).valueOrNull()!! }
        assertEquals(Ipv6Egress.UNKNOWN, engine.probeIpv6(foreign).egress, "ядро не запущено — не понять")
        val owner = runBlocking { assertIs<Outcome.Success<EngineSession>>(engine.start(compiled, null)).value }
        assertTrue(engine.probeIpv6(foreign).results.isEmpty())
        assertTrue(rt.probes.isEmpty())
        rt.probes.clear()
        assertEquals(Ipv6Egress.FORWARDED, engine.probeIpv6(owner).egress)
        assertEquals(listOf(XrayIpv6.TARGETS[0]), rt.probes)

        rt.probes.clear()
        rt.probeAnswer = DnsProbeResult(DnsProbeOutcome.UNREACHABLE, 5_000, 0, "")
        assertEquals(Ipv6Egress.UNKNOWN, engine.probeIpv6(owner).egress, "IPv4 тоже не ответил — сбой сервера, а не IPv6")
        assertEquals(XrayIpv6.TARGETS + XrayIpv6.CONTROL, rt.probes)

        assertEquals(Ipv6Egress.UNKNOWN, XrayProxyEngine(Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "нет моста")).probeIpv6(owner).egress)
    }

    @Test
    fun connectionSnapshotFollowsTheBridgeContract() {
        // Строки снимка — как у bridge.ConnSnapshot (tools/xray/bridge/conntrack_test.go).
        val text = listOf(
            "v1\t1\t3",
            "2\tudp\ttun-in\t172.19.0.1:5353\t198.51.100.53:53\t\tdns\tdns-out\te\t900\t40\t860\t-1\t60\t0\t1\t0",
            "1\ttcp\ttun-in\t172.19.0.1:40000\t198.51.100.7:443\texample.com\ttls\tproxy\to\t2100\t2100\t2000\t100\t517\t3000\t1\t3",
        ).joinToString("\n")
        val snap = XrayJni.decodeConnections(text.encodeToByteArray())
        assertTrue(snap.enabled)
        assertEquals(3, snap.skipped)
        assertEquals(0, snap.malformed)
        val (dns, web) = snap.connections
        assertEquals(
            EngineConnection(
                id = 1, network = ConnNetwork.TCP, inbound = "tun-in", source = "172.19.0.1:40000", target = "198.51.100.7:443",
                domain = "example.com", protocol = "tls", route = "proxy", state = ConnState.OPEN, ageMillis = 2100, durationMillis = 2100,
                idleMillis = 2000, firstByteMillis = 100, upBytes = 517, downBytes = 3000, upChunks = 1, downChunks = 3,
                routeKind = RouteKind.PROXY, inboundKind = InboundKind.TUN,
            ),
            web,
        )
        assertEquals(ConnState.FAILED, dns.state)
        assertEquals(ConnNetwork.UDP, dns.network)
        assertEquals(-1, dns.firstByteMillis)
        assertEquals("", dns.domain)
        assertEquals(RouteKind.DNS, dns.routeKind)
    }

    @Test
    fun routeAndInboundKindsFollowCompilerTags() {
        assertEquals(RouteKind.NONE, XrayJni.routeKind(""))
        assertEquals(RouteKind.DIRECT, XrayJni.routeKind(XrayBackend.TAG_DIRECT_SPLIT))
        assertEquals(RouteKind.DIRECT, XrayJni.routeKind(XrayBackend.TAG_DIRECT_SHARE))
        assertEquals(RouteKind.BLOCK, XrayJni.routeKind(XrayBackend.TAG_BLOCK))
        assertEquals(RouteKind.OTHER, XrayJni.routeKind("relay-1"))
        assertEquals(InboundKind.SHARE, XrayJni.inboundKind(XrayBackend.SHARE_TAG_PREFIX + 1))
        assertEquals(InboundKind.LOCAL, XrayJni.inboundKind(XrayBackend.TAG_LOCAL))
        assertEquals(InboundKind.OTHER, XrayJni.inboundKind("test-in"))
    }

    @Test
    fun brokenSnapshotLinesAreCountedNotDropped() {
        val good = "1\ttcp\ttun-in\t\t198.51.100.7:443\t\t\t\to\t1\t1\t1\t-1\t0\t0\t0\t0"
        val lines = listOf(
            "v1\t0\t0",
            good,
            "2\tsctp" + good.substringAfter("tcp"),
            "3\ttcp\ttun-in",
            good.replace("\to\t", "\tx\t"),
            good.replace("\t-1\t", "\t-2\t"),
            "0" + good.drop(1),
            "",
        )
        val snap = XrayJni.decodeConnections(lines.joinToString("\n").encodeToByteArray())
        assertFalse(snap.enabled)
        assertEquals(1, snap.connections.size)
        assertEquals(5, snap.malformed, "не по договору — посчитано, а не потеряно молча (D-05)")
        val foreign = XrayJni.decodeConnections("v2\t1\t0\n$good".encodeToByteArray())
        assertTrue(foreign.connections.isEmpty())
        assertEquals(2, foreign.malformed)
    }

    @Test
    fun connectionTrackingGoesToTheBridgeAndIsQuietWithoutIt() {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        engine.setConnectionTracking(true)
        assertTrue(rt.tracking)
        rt.snapshot = EngineConnections(enabled = true, skipped = 0, connections = emptyList())
        assertEquals(rt.snapshot, engine.connections())
        engine.setConnectionTracking(false)
        assertFalse(rt.tracking)
        val none = XrayProxyEngine(Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "нет моста"))
        none.setConnectionTracking(true)
        assertNull(none.connections(), "без моста учёта нет — null, а не пустой снимок")
    }
}

/** D-189: strict session-bound evidence, exercised by the existing PersonalVpn CI filter. */
class PersonalVpnSessionHealthTest {
    private val compiled: CompiledConfig by lazy {
        val client = PersonalVpnIdentity.generate().valueOrNull()!!
        val server = PersonalVpnIdentity.generate().valueOrNull()!!
        val assignment = PersonalVpnClientConfig.Assignment(
            server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1",
        )
        val ir = PersonalVpnClientConfig.runtimeConfig(client, assignment, assignment.serverId).valueOrNull()!!
        XrayCompiler().compile(ir, CompilePlan(ir.profiles.single().id, true)).valueOrNull()!!
    }

    @Test fun exactSessionRequiresRealPayloadAndRetiredSessionCannotProbeReplacement() = runBlocking {
        val client = PersonalVpnIdentity.generate().valueOrNull()!!
        val server = PersonalVpnIdentity.generate().valueOrNull()!!
        val assignment = PersonalVpnClientConfig.Assignment(
            server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1",
        )
        val ir = PersonalVpnClientConfig.runtimeConfig(client, assignment, assignment.serverId).valueOrNull()!!
        val config = XrayCompiler().compile(ir, CompilePlan(ir.profiles.single().id, true)).valueOrNull()!!
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val first = engine.start(config, null).valueOrNull()!!
        try {
            assertFalse(engine.probeSessionHealth(first, ir.dns, 8_001).isSuccess)
            assertFalse(engine.probeSessionHealth(first, ir.dns.copy(servers = emptyList()), 8_000).isSuccess)
            assertTrue(rt.probes.isEmpty())
            rt.probeAnswer = DnsProbeResult(DnsProbeOutcome.OK, 40, 0, "")
            assertFalse(engine.probeSessionHealth(first, ir.dns, 8_000).isSuccess)
            rt.probeAnswer = DnsProbeResult(DnsProbeOutcome.OK, 40, 512, "")
            assertTrue(engine.probeSessionHealth(first, ir.dns, 8_000).isSuccess)
            assertEquals(listOf("udp://1.1.1.1:53", "udp://1.1.1.1:53"), rt.probes)
        } finally { first.stop() }
        val next = engine.start(config, null).valueOrNull()!!
        try {
            assertFalse(engine.probeSessionHealth(first, ir.dns, 8_000).isSuccess)
            assertEquals(2, rt.probes.size)
            assertTrue(engine.probeSessionHealth(next, ir.dns, 8_000).isSuccess)
            assertEquals(3, rt.probes.size)
        } finally { next.stop() }
    }

    @Test
    fun personalStartPublishesExactOwner() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        var captured: EngineSession? = null
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) { captured = it }.valueOrNull())
        assertSame(session, captured)
        assertEquals(EngineState.RUNNING, session.state())
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalFailedStopRetainsOwnerUntilConfirmedRetry() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.stopAnswer = XrayResult.Failed(XrayFailureKind.START, "fixture")
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertFalse(assertIs<PersonalVpnCleanupEvidence>(session).requiresProcessRestart)
        assertNull(engine.reserveHotspot())
        assertFalse(engine.start(compiled, null).isSuccess)
        rt.stopAnswer = XrayResult.Ok
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
        assertEquals(2, rt.stops)
        assertTrue(engine.start(compiled, null).isSuccess)
        session.stop()
        assertEquals(2, rt.stops)
    }

    @Test
    fun personalPartialStopIsNotConfirmation() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.stopAnswer = XrayResult.Partial
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertFalse(engine.start(compiled, null).isSuccess)
    }

    @Test
    fun personalStopWithLiveTrafficIsNotConfirmation() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.stopLeavesRunning = true
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertFalse(engine.start(compiled, null).isSuccess)
        rt.stopLeavesRunning = false
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalStopExceptionRetainsOwner() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.stopFailure = IllegalStateException("fixture")
        assertFailsWith<IllegalStateException> { session.stop() }
        assertEquals(EngineState.FAILED, session.state())
        assertNull(engine.reserveHotspot())
        rt.stopFailure = null
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalNativeCleanupFailurePublishesFailedOwner() = runBlocking {
        val rt = FakeRuntime().apply { startAnswer = XrayResult.Failed(XrayFailureKind.CLEANUP, "fixture") }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        var captured: EngineSession? = null
        val result = engine.startPersonal(compiled, TunInput(42, 1500) { true }) { captured = it }
        assertEquals(DiagCode.BACKEND_NOT_AVAILABLE, result.errors.single().code)
        val session = checkNotNull(captured)
        assertEquals(EngineState.FAILED, session.state())
        assertFalse(engine.start(compiled, null).isSuccess)
        assertTrue(assertIs<PersonalVpnCleanupEvidence>(session).requiresProcessRestart)
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertEquals(0, rt.stops)
    }

    @Test
    fun personalStickyStopFailureCannotBeRetried() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.stopAnswer = XrayResult.Failed(XrayFailureKind.CLEANUP, "fixture")
        session.stop()
        assertTrue(assertIs<PersonalVpnCleanupEvidence>(session).requiresProcessRestart)
        rt.stopAnswer = XrayResult.Ok
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertEquals(1, rt.stops)
        assertFalse(engine.start(compiled, null).isSuccess)
    }

    @Test
    fun personalForeignNativeOwnerNeverAuthorizesStop() = runBlocking {
        val rt = FakeRuntime().apply { running = true }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val result = engine.startPersonal(compiled, TunInput(42, 1500) { true }) { error("foreign owner") }
        assertEquals(DiagCode.BACKEND_ALREADY_RUNNING, result.errors.single().code)
        assertTrue(rt.running)
        assertEquals(0, rt.stops)
    }

    @Test
    fun personalUnknownStartResultQuarantinesWithoutForeignStop() = runBlocking {
        val rt = FakeRuntime().apply { startAnswer = XrayResult.Partial }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        var captured: EngineSession? = null
        assertFalse(engine.startPersonal(compiled, TunInput(42, 1500) { true }) { captured = it }.isSuccess)
        val session = checkNotNull(captured)
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertEquals(0, rt.stops)
        assertFalse(engine.start(compiled, null).isSuccess)
    }

    @Test
    fun personalStartExceptionQuarantinesWithoutForeignStop() = runBlocking {
        val rt = FakeRuntime().apply { startFailure = IllegalStateException("fixture") }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        var captured: EngineSession? = null
        assertFailsWith<IllegalStateException> {
            engine.startPersonal(compiled, TunInput(42, 1500) { true }) { captured = it }
        }
        val session = checkNotNull(captured)
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertEquals(0, rt.stops)
        assertFalse(engine.start(compiled, null).isSuccess)
    }

    @Test
    fun personalMalformedStartAcknowledgementQuarantines() {
        for (answer in listOf(byteArrayOf(), byteArrayOf(77), byteArrayOf(-1), byteArrayOf(0, 1))) {
            assertEquals(XrayFailureKind.CLEANUP, assertIs<XrayResult.Failed>(XrayJni.decodeLifecycle(answer)).kind)
        }
    }

    @Test
    fun personalKnownStartAcknowledgementsKeepWireContract() {
        assertEquals(XrayResult.Ok, XrayJni.decodeLifecycle(byteArrayOf(0)))
        assertEquals(XrayResult.Partial, XrayJni.decodeLifecycle(byteArrayOf(5)))
        for (kind in XrayFailureKind.entries) {
            assertEquals(kind, assertIs<XrayResult.Failed>(XrayJni.decodeLifecycle(byteArrayOf(kind.code.toByte()))).kind)
        }
    }

    @Test
    fun personalNativeDisappearanceIsStickyUntilConfirmedStop() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.running = false
        assertEquals(EngineState.FAILED, session.state())
        rt.running = true
        assertEquals(EngineState.FAILED, session.state())
        assertNull(engine.reserveHotspot())
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalMissingNativeStateDoesNotPublishRunning() = runBlocking {
        val rt = FakeRuntime().apply { runningFailure = IllegalStateException("fixture") }
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        assertEquals(EngineState.FAILED, session.state())
        rt.runningFailure = null
        assertEquals(EngineState.FAILED, session.state())
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalMissingTrafficInvalidatesRunningEvidence() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.traffic = TrafficStats(12, 34)
        assertEquals(rt.traffic, session.stats())
        rt.trafficMissing = true
        session.stats()
        assertEquals(EngineState.FAILED, session.state())
        rt.trafficMissing = false
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalStatsExceptionDoesNotPreventNativeStop() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.trafficFailure = IllegalStateException("fixture")
        session.stats()
        assertEquals(EngineState.FAILED, session.state())
        assertFailsWith<IllegalStateException> { session.stop() }
        assertEquals(1, rt.stops)
        assertEquals(EngineState.FAILED, session.state())
        rt.trafficFailure = null
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalStopRequiresNativeRunningFalseEvenWithAbsentCounters() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        rt.nativeRunningOverride = true
        session.stop()
        assertEquals(EngineState.FAILED, session.state())
        assertNull(engine.reserveHotspot())
        rt.nativeRunningOverride = false
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun personalRetiredSessionCannotReadReplacementNativeState() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val first = checkNotNull(engine.startPersonal(compiled, TunInput(42, 1500) { true }) {}.valueOrNull())
        first.stop()
        val second = checkNotNull(engine.startPersonal(compiled, TunInput(43, 1500) { true }) {}.valueOrNull())
        rt.traffic = TrafficStats(100, 200)
        assertEquals(TrafficStats(0, 0), first.stats())
        assertEquals(EngineState.STOPPED, first.state())
        assertEquals(EngineState.RUNNING, second.state())
        second.stop()
    }

    @Test
    fun ordinarySessionKeepsExistingStateContract() = runBlocking {
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val session = checkNotNull(engine.start(compiled, null).valueOrNull())
        rt.running = false
        assertEquals(EngineState.RUNNING, session.state())
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }
}
