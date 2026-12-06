package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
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
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnClientRuntimeTest {
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val assignment = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1")
    private val pairs = PersonalVpnClientPairStore(EncryptingBlobStore(InMemoryBlobStore(), KeyProvider {
        Outcome.Success(ByteArray(32) { 91 })
    }))
    private val core = DPpassCore(MockBackendCompiler(), MockProxyEngine(), InMemoryBlobStore(), ManualClock(),
        "com.dpsmpx.dppass", PlatformTraits(true))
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
            val connected = assertIs<ConnectionReport.Connected>(runtime.connect(prepared, tun,
                HealthChecker { _, _ -> checks++; Outcome.Success(Unit) }, { true }).valueOrNull())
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

    @Test fun skippedHealthCannotReportConnected() = runBlocking {
        pair()
        val prepared = assertNotNull(runtime.prepare(assignment.serverId).valueOrNull())
        val provider = FakeTunnelProvider()
        val tun = assertNotNull(provider.establish(prepared.tunnelSpec).valueOrNull())
        try {
            val result = runtime.connect(prepared, tun, HealthChecker { _, _ ->
                com.dpsmpx.dppass.engine.xray.XrayHealth.skipped()
            }, { true })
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
                val result = runtime.connect(prepared, tun, HealthChecker { _, _ ->
                    if (loseNetwork) {
                        physical = false
                        Outcome.Success(Unit)
                    } else Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "fixture")
                }, { physical })
                assertIs<ConnectionReport.Failed>(result.valueOrNull())
                assertNull(core.activation.state.activeConfig)
            } finally { tun.close() }
        }
    }
}
