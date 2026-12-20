package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.xray.FakeRuntime
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.engine.xray.XrayFailureKind
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.engine.xray.XrayResult
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RoutingPolicy
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ComparisonLeaseTest {
    private val profile = ServerProfile(
        ProfileId("test"), "Test", Endpoint(Host.parse("192.0.2.1")!!, 443),
        ProtocolSpec.Vmess(Secret("00000000-0000-4000-8000-000000000001")), TransportSpec.Tcp,
        SecuritySpec.Tls("example.test", emptyList(), null),
    )
    private val dns = DnsPolicy(
        listOf(DnsServer("remote", DnsTransport.Udp(Endpoint(Host.parse("192.0.2.53")!!, 53)), DnsRoute.TUNNEL)),
        "remote",
    )
    private val ir = ConfigIr(null, listOf(profile), RoutingPolicy(defaultAction = RouteAction.PROXY), dns)
    private val compile = CompilePlan(profile.id, true)
    private val plan = assertNotNull(ComparisonPlan.prepare(ir, compile).valueOrNull())
    private val tun = TunInput(42, 1500, SocketProtector { true })

    private fun withArtifact(block: (V2FlyArtifact) -> Unit) = withWorkerFixture { dir, _, manifest ->
        block(assertNotNull(V2FlyArtifact.verifyInstalled(manifest, dir, listOf("arm64-v8a"), 35).valueOrNull()))
    }

    @Test
    fun comparisonRequiresTheCommonProfileAndTun() {
        assertFalse(ComparisonPlan.prepare(ir, CompilePlan(profile.id, false)).isSuccess)
        assertFalse(ComparisonPlan.prepare(ir, CompilePlan(ProfileId("missing"), true)).isSuccess)
        val unsupported = profile.copy(security = SecuritySpec.Tls("example.test", listOf("h2"), null))
        assertFalse(ComparisonPlan.prepare(ConfigIr(null, listOf(unsupported), ir.routing, dns), compile).isSuccess)
    }

    @Test
    fun xrayUsesUnmodifiedPayloadAndRetainsSlotUntilTunCloses() = withArtifact { artifact ->
        val rt = FakeRuntime()
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val original = assertNotNull(XrayCompiler().compile(ir, compile).valueOrNull())
        var bytes: ByteArray? = null
        rt.onStartPayload = {
            assertEquals(original.payloadForEngine(), it.decodeToString())
            bytes = it
        }
        // No JNI worker on this runtime. A V2Fly request cannot fall back to Xray.
        assertNull(engine.reserveComparison(ComparisonEngine.V2FLY))
        assertTrue(rt.starts.isEmpty())
        val lease = assertNotNull(engine.reserveComparison(ComparisonEngine.XRAY))
        assertTrue(lease.start(plan, artifact, tun).isSuccess)
        assertTrue(assertNotNull(bytes).all { it == 0.toByte() })
        assertEquals(Triple(tun.fd, tun.mtu, tun.protector), rt.starts.single())
        assertFalse(lease.start(plan, artifact, tun).isSuccess)
        assertTrue(lease.probe().isSuccess)
        assertEquals(listOf("udp://192.0.2.53:53"), rt.probes)
        assertNotNull(lease.stats())
        assertNull(engine.reserveHotspot())
        assertTrue(lease.stop())
        assertFalse(lease.releaseAfterTunClosed(false))
        assertNull(engine.reserveComparison(ComparisonEngine.XRAY))
        assertFalse(runBlocking { engine.start(original, tun) }.isSuccess)
        assertTrue(lease.releaseAfterTunClosed(true))
        val replacement = assertNotNull(engine.reserveComparison(ComparisonEngine.XRAY))
        assertTrue(replacement.start(plan, artifact, tun).isSuccess)
        assertFalse(lease.stop())
        assertFalse(lease.probe().isSuccess)
        assertNull(lease.stats())
        assertTrue(replacement.healthy())
        assertTrue(replacement.stop())
        assertTrue(replacement.releaseAfterTunClosed(true))
        assertEquals(2, rt.stops)
    }

    @Test
    fun failedXrayStartNeverStopsAForeignSession() = withArtifact { artifact ->
        for (kind in XrayFailureKind.entries) {
            val rt = FakeRuntime()
            rt.startAnswer = XrayResult.Failed(kind, "test")
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val lease = assertNotNull(engine.reserveComparison(ComparisonEngine.XRAY))
            assertFalse(lease.start(plan, artifact, tun).isSuccess)
            val clean = kind != XrayFailureKind.CLEANUP
            assertEquals(!clean, lease.restartRequired())
            assertEquals(clean, lease.stop())
            assertEquals(clean, lease.releaseAfterTunClosed(true))
            assertEquals(0, rt.stops)
            assertEquals(clean, engine.reserveHotspot() != null)
        }
    }

    @Test
    fun partialStartOrStickyCleanupNeverReleasesTheSlot() = withArtifact { artifact ->
        for (partial in listOf(true, false)) {
            val rt = FakeRuntime()
            val engine = XrayProxyEngine(Outcome.Success(rt))
            val lease = assertNotNull(engine.reserveComparison(ComparisonEngine.XRAY))
            if (partial) rt.startAnswer = XrayResult.Partial
            assertEquals(!partial, lease.start(plan, artifact, tun).isSuccess)
            rt.stopAnswer = XrayResult.Failed(XrayFailureKind.CLEANUP, "test")
            assertFalse(lease.stop())
            assertTrue(lease.restartRequired())
            assertFalse(lease.stop())
            assertEquals(if (partial) 0 else 1, rt.stops)
            assertFalse(lease.releaseAfterTunClosed(true))
            assertNull(engine.reserveComparison(ComparisonEngine.XRAY))
        }
    }

    @Test
    fun missingDnsGenerationRequiresCleanupAndAnUnconfirmedStopBlocksReuse() = withArtifact { artifact ->
        val rt = FakeRuntime()
        rt.missingGeneration = true
        val engine = XrayProxyEngine(Outcome.Success(rt))
        val lease = assertNotNull(engine.reserveComparison(ComparisonEngine.XRAY))
        assertFalse(lease.start(plan, artifact, tun).isSuccess)
        assertFalse(lease.probe().isSuccess)
        rt.stopLeavesRunning = true
        assertFalse(lease.stop())
        assertFalse(lease.releaseAfterTunClosed(true))
        assertNull(engine.reserveHotspot())
        rt.stopLeavesRunning = false
        assertTrue(lease.stop())
        assertTrue(lease.releaseAfterTunClosed(true))
    }
}
