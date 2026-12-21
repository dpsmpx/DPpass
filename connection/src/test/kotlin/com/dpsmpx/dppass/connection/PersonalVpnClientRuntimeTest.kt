package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.ProxyEngine
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.tunnel.FakeTunnelProvider
import com.dpsmpx.dppass.tunnel.Ipv6Mode
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnClientRuntimeTest {
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val assignment = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1")
    private val pairs = PersonalVpnClientPairStore(
        EncryptingBlobStore(
            InMemoryBlobStore(),
            KeyProvider {
                Outcome.Success(ByteArray(32) { 91 })
            },
        ),
    )
    private val core = DPpassCore(
        MockBackendCompiler(), MockProxyEngine(), InMemoryBlobStore(), ManualClock(),
        "com.dpsmpx.dppass", PlatformTraits(true),
    )
    private val runtime = core.personalVpnClientRuntime(pairs)
    private fun pair() {
        assertTrue(pairs.pair(client, assignment, assignment.serverId).isSuccess)
    }

    @Test fun savedPairPreparationAndSingleAttemptDoNotActivateSubscription() = runBlocking {
        assertFalse(runtime.prepare(assignment.serverId).isSuccess)
        pair()
        assertFalse(runtime.prepare("wrong").isSuccess)
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        assertEquals(Ipv6Mode.BLOCKED, prepared.tunnelSpec.ipv6Mode)
        assertEquals(1420, prepared.tunnelSpec.mtu)
        assertTrue(prepared.tunnelSpec.excludedRoutes.isEmpty())
        val provider = FakeTunnelProvider()
        val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
        try {
            var checks = 0
            val connected = assertIs<ConnectionReport.Connected>(
                runtime.connect(
                    prepared, tun,
                    HealthChecker { _, _ -> checks++; Outcome.Success(Unit) }, { true },
                ).valueOrNull(),
            )
            try {
                assertEquals(1, checks)
                assertEquals(1, connected.attempts.size)
                assertNull(core.activation.state.activeConfig)
                assertFalse(runtime.connect(prepared, tun, HealthChecker { _, _ -> error("reused") }, { true }).isSuccess)
            } finally { connected.session.stop() }
        } finally { tun.close() }
        assertEquals(0, provider.open)
    }

    @Test fun stalePairOrForeignPreparationNeverStartsEngine() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val provider = FakeTunnelProvider()
        val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
        try {
            val noProbe = HealthChecker { _, _ -> error("unexpected health probe") }
            assertFalse(core.personalVpnClientRuntime(pairs).connect(prepared, tun, noProbe, { true }).isSuccess)
            assertFalse(runtime.connect(prepared, tun, noProbe, { false }).isSuccess)
            assertTrue(pairs.forget(client.publicKey, assignment.serverId).isSuccess)
            pair()
            assertFalse(runtime.connect(prepared, tun, noProbe, { true }).isSuccess)
        } finally { tun.close() }
    }

    @Test fun relayPreparationRequiresExactSavedPairAndOneLiveSession() = runBlocking {
        pair()
        val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
            DatagramSocket(InetSocketAddress(loop, 0)).use { socket ->
                socket.connect(loop, peer.localPort)
                val transport = object : PersonalVpnRelaySession.Transport {
                    override fun attach() = true
                    override fun exchange(kind: PersonalVpnRelayFrames.Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? =
                        error("no network operations in preparation")
                }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                session.use {
                    assertFalse(runtime.prepareRelay(assignment.copy(port = 51821), session).isSuccess)
                    val prepared = assertNotNull(runtime.prepareRelay(assignment, session).valueOrNull())
                    assertEquals(assignment, prepared.assignment)
                    assertEquals(assignment, pairs.load().valueOrNull()?.assignment)
                    assertEquals(socket.localPort, prepared.ir.profiles.single().endpoint.port)
                    assertFalse(runtime.prepareRelay(assignment, session).isSuccess)
                    val direct = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
                    assertEquals(assignment.port, direct.ir.profiles.single().endpoint.port)
                    val provider = FakeTunnelProvider()
                    val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
                    try {
                        session.invalidate()
                        assertFalse(
                            runtime.connect(
                                prepared, tun,
                                HealthChecker { _, _ ->
                                    error("retired relay must not start")
                                },
                                { true },
                            ).isSuccess,
                        )
                        assertTrue(socket.isClosed)
                        assertNull(core.activation.state.activeConfig)
                    } finally { tun.close() }
                }
            }
        }
    }

    @Test fun skippedHealthCannotReportConnected() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val provider = FakeTunnelProvider()
        val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
        try {
            val result = runtime.connect(
                prepared, tun,
                HealthChecker { _, _ ->
                    com.dpsmpx.dppass.engine.xray.XrayHealth.skipped()
                },
                { true },
            )
            assertIs<ConnectionReport.Failed>(result.valueOrNull())
            assertNull(core.activation.state.activeConfig)
        } finally { tun.close() }
    }

    @Test fun failedOrStaleHealthCannotReportConnected() = runBlocking {
        pair()
        for (loseNetwork in listOf(false, true)) {
            val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
            val provider = FakeTunnelProvider()
            val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
            var physical = true
            try {
                val result = runtime.connect(
                    prepared, tun,
                    HealthChecker { _, _ ->
                        if (loseNetwork) {
                            physical = false
                            Outcome.Success(Unit)
                        } else {
                            Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "fixture")
                        }
                    },
                    { physical },
                )
                assertIs<ConnectionReport.Failed>(result.valueOrNull())
                assertNull(core.activation.state.activeConfig)
            } finally { tun.close() }
        }
    }

    private fun runtimeWith(engine: ProxyEngine): PersonalVpnClientRuntime = DPpassCore(
        MockBackendCompiler(), engine, InMemoryBlobStore(), ManualClock(),
        "com.dpsmpx.dppass", PlatformTraits(true),
    ).personalVpnClientRuntime(pairs)

    @Test
    fun engineCapturedBeforeHealth() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val tun = assertNotNull(FakeTunnelProvider().establish(prepared.tunnelSpec).valueOrNull())
        var captured: EngineSession? = null
        try {
            val result = assertIs<ConnectionReport.Connected>(
                runtime.connect(
                    prepared, tun,
                    HealthChecker { session, _ ->
                        assertTrue(captured === session)
                        Outcome.Success(Unit)
                    },
                    { captured = it }, { true },
                ).valueOrNull(),
            )
            assertTrue(result.session === captured)
        } finally {
            captured?.stop()
            tun.close()
        }
    }

    @Test
    fun engineCapturedWhenNetworkLostDuringStart() = runBlocking {
        pair()
        val mock = MockProxyEngine()
        var online = true
        val engine = object : ProxyEngine by mock {
            override suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> =
                mock.start(config, tun).also { online = false }
        }
        val clientRuntime = runtimeWith(engine)
        val prepared = assertNotNull(clientRuntime.prepare(assignment.serverId).valueOrNull())
        val tun = assertNotNull(FakeTunnelProvider().establish(prepared.tunnelSpec).valueOrNull())
        var captured: EngineSession? = null
        try {
            assertIs<ConnectionReport.Failed>(
                clientRuntime.connect(
                    prepared, tun, HealthChecker { _, _ -> error("stale health") },
                    { captured = it }, { online },
                ).valueOrNull(),
            )
            assertEquals(EngineState.STOPPED, assertNotNull(captured).state())
        } finally { tun.close() }
    }

    @Test
    fun cancellationDuringStartStillCapturesAndStopsEngine() = runBlocking {
        pair()
        val mock = MockProxyEngine()
        var cancelStart: () -> Unit = {}
        val engine = object : ProxyEngine by mock {
            override suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> =
                mock.start(config, tun).also { cancelStart() }
        }
        val clientRuntime = runtimeWith(engine)
        val prepared = assertNotNull(clientRuntime.prepare(assignment.serverId).valueOrNull())
        val tun = assertNotNull(FakeTunnelProvider().establish(prepared.tunnelSpec).valueOrNull())
        var captured: EngineSession? = null
        try {
            val worker = launch {
                val context = currentCoroutineContext()
                cancelStart = { context.cancel() }
                clientRuntime.connect(
                    prepared, tun, HealthChecker { _, _ -> error("cancelled health") },
                    { captured = it }, { true },
                )
            }
            worker.join()
            assertTrue(worker.isCancelled)
            assertEquals(EngineState.STOPPED, assertNotNull(captured).state())
        } finally { tun.close() }
    }

    @Test
    fun throwingOwnershipCallbackStopsEngine() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val tun = assertNotNull(FakeTunnelProvider().establish(prepared.tunnelSpec).valueOrNull())
        var captured: EngineSession? = null
        try {
            val failure = IllegalStateException("fixture")
            val thrown = assertFailsWith<IllegalStateException> {
                runtime.connect(
                    prepared, tun, HealthChecker { _, _ -> error("unexpected health") },
                    {
                        captured = it
                        throw failure
                    },
                    { true },
                )
            }
            // Coroutine stack-trace recovery may wrap the original
            // exception in an instance of the same type.
            assertTrue(generateSequence<Throwable>(thrown) { it.cause }.any { it === failure })
            assertEquals(EngineState.STOPPED, assertNotNull(captured).state())
        } finally { tun.close() }
    }

    @Test
    fun cancellationInHealthRetainsExactSessionEvidence() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val tun = assertNotNull(FakeTunnelProvider().establish(prepared.tunnelSpec).valueOrNull())
        var captured: EngineSession? = null
        try {
            assertFailsWith<CancellationException> {
                runtime.connect(
                    prepared, tun, HealthChecker { _, _ -> throw CancellationException("fixture") },
                    { captured = it }, { true },
                )
            }
            assertEquals(EngineState.STOPPED, assertNotNull(captured).state())
        } finally { tun.close() }
    }
}
