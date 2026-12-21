package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.ServerlessSettings
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.xray.GeoKind
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.engine.xray.XrayResult
import com.dpsmpx.dppass.engine.xray.XrayRuntime
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.subscriptions.HttpsSubscriptionFetcher
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import kotlin.io.path.createTempDirectory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.fail

/** Реальные DesktopSession и XrayProxyEngine, без JNI, сетевых запросов и прав администратора. */
class DesktopSessionStopTest {
    private class Runtime : XrayRuntime {
        var lostStart = false
        var starts = 0
        var stops = 0
        var running = false

        override fun version() = XrayBackend.VERSION
        override fun validate(config: ByteArray) = XrayResult.Ok
        override fun start(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?): XrayResult {
            starts++
            running = true
            if (lostStart) throw UnsatisfiedLinkError("test")
            return XrayResult.Ok
        }

        override fun stop(): XrayResult {
            if (++stops == 1) return XrayResult.Partial
            running = false
            return XrayResult.Ok
        }

        override fun traffic() = if (running) TrafficStats(0, 0) else null
        override fun probeDns(target: String, timeoutMillis: Int) = fail("системный DNS")
        override fun speedTest(target: String, pings: Int, maxBytes: Long, maxTimeMillis: Int, timeoutMillis: Int) = fail()
        override fun geoMatch(kind: GeoKind, code: String, value: ByteArray) = fail()
        override fun setConnectionTracking(on: Boolean) = Unit
        override fun connections() = fail()
    }

    private class Tunnel : DesktopTunnel {
        override val tunInput = TunInput(42, 1500, SocketProtector { true })
        override val systemTun = null
        var closes = 0
        override fun close() {
            closes++
        }
    }

    @Test
    fun lostStartDoesNotStopUnknownOwnerOrReleaseTunBeforeExit() = scenario { session, runtime, tun ->
        runtime.lostStart = true
        session.connect(null)
        assertEquals(SessionStatus.CleanupRequired.RESTART_ENGINE, session.status.first { it is SessionStatus.CleanupRequired })
        session.disconnect()
        session.connect(null)
        assertEquals(0, tun.closes)
        session.shutdownNow()
        assertEquals(1, runtime.starts)
        assertEquals(0, runtime.stops)
        assertEquals(1, tun.closes)
    }

    @Test
    fun failedStopDuringReconnectBlocksImportAndStartUntilRetry() = scenario { session, runtime, tun ->
        session.connect(null)
        assertIs<SessionStatus.Connected>(session.status.first { it is SessionStatus.Connected || it is SessionStatus.Failed })
        session.reconnectIfConnected()
        assertEquals(SessionStatus.CleanupRequired.RETRY_STOP, session.status.first { it is SessionStatus.CleanupRequired })
        session.connect(null)
        assertIs<Outcome.Failure>(session.withArchiveImport<Unit> { fail("импорт при неполной остановке") })
        assertEquals(1, runtime.starts)
        assertEquals(1, runtime.stops)
        assertEquals(0, tun.closes)
        session.disconnect()
        session.status.first { it == SessionStatus.Disconnected }
        assertIs<Outcome.Success<Unit>>(session.withArchiveImport { Outcome.Success(Unit) })
        assertEquals(1, runtime.starts)
        assertEquals(2, runtime.stops)
        assertEquals(1, tun.closes)
    }

    @Test
    fun missingSelectedDeviceCannotStartServerlessTunnel() = scenario(selectedRelay = "0123456789ab") { session, runtime, tun ->
        session.connect(null)
        val result = session.status.first { it is SessionStatus.Connected || it is SessionStatus.Failed }
        assertEquals(DiagCode.RELAY_NOT_FOUND, assertIs<SessionStatus.Failed>(result).reason.code)
        assertEquals(0, runtime.starts)
        assertEquals(0, tun.closes)
    }

    private fun scenario(selectedRelay: String? = null, check: suspend (DesktopSession, Runtime, Tunnel) -> Unit) = runBlocking {
        withTimeout(10000) {
            val dir = createTempDirectory().toFile()
            val runtime = Runtime()
            val engine = XrayProxyEngine(Outcome.Success(runtime))
            val clock = ManualClock(1000000)
            val sink = MemoryLogSink()
            val core = DPpassCore(XrayCompiler(), engine, InMemoryBlobStore(), clock, DesktopGraph.SELF, PlatformTraits(true), sink)
            val tun = Tunnel()
            val graph = DesktopGraph(
                core, engine, runtime, LinuxHost(SystemLinuxPlatform()), DesktopTunnels { _, _, _ -> Outcome.Success(tun) },
                HttpsSubscriptionFetcher(clock), sink, core.log, DesktopPaths(dir, dir),
                DesktopNetworkCheck(core.log, LinuxProbeNetwork(null) { fail() }, network = { null }),
                null, null, emptyList(),
            )
            val prefs = DesktopPrefs(File(dir, "settings.properties"))
            prefs.selectedRelay = selectedRelay
            prefs.serverless = ServerlessSettings(ServerlessSettings.Rest.SPLIT, ServerlessSettings.Dns.SYSTEM)
            val session = DesktopSession(graph, this, prefs, network = { NetworkType.NONE })
            try {
                check(session, runtime, tun)
            } finally {
                session.shutdownNow()
                dir.deleteRecursively()
            }
        }
    }
}
