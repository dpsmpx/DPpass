package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
import com.dpsmpx.dppass.app.ui.ComparisonPlayback
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.xray.DnsProbeOutcome
import kotlinx.coroutines.runBlocking
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DiagnosticHttpTest {
    private val feed = URI("https://www.youtube.com/?hl=en")

    @Test fun followsOnlyBoundedSameServiceRedirects() {
        val chain = DiagnosticRedirects(feed)
        assertNull(chain.follow("/watch?v=public#ignore"))
        assertEquals(URI("https://www.youtube.com/watch?v=public"), chain.current)
        assertNull(chain.follow("https://m.youtube.com/watch?v=public"))
        assertEquals("redirect_limit", chain.follow("/feed"))
        assertEquals(2, chain.count)
        assertEquals("redirect_loop", chain.follow(feed.toString()))
        assertEquals("m.youtube.com", chain.current.host)
    }

    @Test fun blockedRedirectsNeverChangeTheNextRequestOrDiscloseLocation() {
        for ((location, reason) in listOf(
            null to "invalid",
            "/go?bad=%" to "invalid",
            "x".repeat(4097) to "invalid",
            "https://accounts.google.com/login" to "login",
            "//consent.youtube.com/secret" to "consent",
            "https://consent.google.com/m?continue=private" to "consent",
            "https://www.youtube.com@127.0.0.1/" to "unsafe",
            "http://www.youtube.com/" to "unsafe",
            "https://www.youtube.com:8443/" to "unsafe",
            "https://www.youtube.com.evil.example/" to "external",
            "//[::1]/" to "external",
            "https://www.google.com/" to "external",
            "/sorry/index?token=secret" to "challenge",
        )) {
            val chain = DiagnosticRedirects(feed)
            assertEquals("redirect_$reason", chain.follow(location))
            assertEquals(feed, chain.current)
            assertEquals(0, chain.count)
        }
    }

    @Test fun googleResultNeedsAnActualExampleDomainLink() {
        fun result(url: String) = DiagnosticHttp.evaluateHtml("SEARCH", """<a class="x" href="$url">sample</a>""").first
        assertEquals(Result.PASS, result("https://example.com/"))
        assertEquals(Result.PASS, result("/url?sa=t&amp;q=https%3A%2F%2Fwww.example.com%2F"))
        assertEquals(Result.PASS, result("https://www.google.com/url?url=https://example.com"))
        assertEquals(Result.INCONCLUSIVE, result("https://example.com.evil.example/"))
        assertEquals(Result.INCONCLUSIVE, result("https://example.com@evil.example/"))
        assertEquals(Result.INCONCLUSIVE, result("/url?q=bad%xy"))
        assertEquals(Result.INCONCLUSIVE, result("https://other.example/url?q=https://example.com/"))
        assertEquals(Result.INCONCLUSIVE, result("/url?q=https://example.com/&url=https://other.example/"))
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("SEARCH", """<div href="https://example.com/">""").first)
    }

    @Test fun transferIsDistinctFromDefaultRouteAndNativeDetailsStayPrivate() {
        val state = TunnelStatus.Connected(ProfileId("private"), "private", 1, path = TunnelStatus.Path.XRAY_TUN)
        assertEquals("connected_xray_tun", DeviceSelfTest.state(state))
        assertTrue(NetworkComparison.supportsTransfer(state))
        assertFalse(NetworkComparison.supportsTransfer(state.copy(localBackend = Zapret2Backend.ROOT_PACKET)))
        assertFalse(NetworkComparison.supportsTransfer(state.copy(path = TunnelStatus.Path.PERSONAL_RELAY)))
        assertFalse(NetworkComparison.supportsTransfer(state.copy(path = TunnelStatus.Path.V2FLY)))
        assertEquals(Result.SKIPPED, NetworkComparison.transferRow { null }.result)
        assertEquals(Result.SKIPPED, NetworkComparison.transferRow { DnsProbeOutcome.NOT_RUNNING }.result)
        assertEquals(Result.FAIL, NetworkComparison.transferRow { DnsProbeOutcome.TLS }.result)
        assertEquals(Result.PASS, NetworkComparison.transferRow { DnsProbeOutcome.OK }.result)
    }

    @Test fun connectedOwnerNeverFallsBackToDirectRequests() = runBlocking {
        val state = TunnelStatus.Connected(ProfileId("private"), "private", 1, path = TunnelStatus.Path.XRAY_TUN)
        val rows = NetworkComparison.checkSeries(
            state, { DnsProbeOutcome.TLS }, { error("unexpected player") }, { assertEquals(0, it) }, { true },
        ) { error("unexpected direct request") }
        assertEquals("xray_cloudflare", rows.single().check)
        assertEquals(Result.FAIL, rows.single().result)
        val unavailable = NetworkComparison.checkSeries(state, null, null, {}, { true }) { error("direct") }
        assertEquals("engine_unavailable", unavailable.single().stage)
    }

    @Test fun routeChangeDuringEitherPathDiscardsAllObservations() = runBlocking {
        var same = true
        val engine = NetworkComparison.checkSeries(
            TunnelStatus.Connected(ProfileId("private"), "private", 1, path = TunnelStatus.Path.XRAY_TUN),
            {
                same = false
                DnsProbeOutcome.OK
            },
            null, {}, { same },
        ) { error("direct") }
        assertEquals("route_changed", engine.single().stage)
        same = true
        val app = NetworkComparison.checkSeries(TunnelStatus.Idle, null, null, {}, { same }) {
            if (it == 2) same = false
            Observation("fixture", Result.PASS, "verified")
        }
        assertEquals("route_changed", app.single().stage)
        same = true
        val player = NetworkComparison.checkSeries(
            TunnelStatus.Idle, null,
            { stable ->
                same = false
                assertFalse(stable())
                same = true
                assertFalse(stable())
                emptyList()
            },
            {}, { same },
        ) { Observation("fixture", Result.PASS, "verified") }
        assertEquals("route_changed", player.single().stage)
    }

    @Test fun externalVpnClientCanCollectFourProbesAndIndependentPlayback() = runBlocking {
        val rows = NetworkComparison.checkSeries(
            TunnelStatus.Idle, null,
            { listOf(Observation("youtube_web_start", Result.PASS, "playing")) },
            {}, { true },
        ) { Observation("fixture$it", Result.INCONCLUSIVE, "redirect_consent") }
        assertEquals(4, rows.count { it.result == Result.INCONCLUSIVE })
        assertEquals("youtube_web_start", rows.last().check)
    }

    @Test fun playerOutputOnlyUsesKnownCodes() {
        assertEquals("player_error_153", ComparisonPlayback.safeError("player_error_153"))
        assertEquals("player_error_unknown", ComparisonPlayback.safeError("private_profile"))
        assertEquals("player_error_unknown", ComparisonPlayback.safeError("https://example.org/?token=test"))
    }
}
