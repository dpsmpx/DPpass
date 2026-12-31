package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
import com.dpsmpx.dppass.app.ui.ComparisonPlayback
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.xray.DnsProbeOutcome
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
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
        val baseline = state.copy(path = TunnelStatus.Path.XRAY_COMPARISON)
        assertFalse(NetworkComparison.supportsTransfer(baseline))
        assertEquals("connected_xray_comparison", DeviceSelfTest.state(baseline))
        assertEquals("Xray", baseline.path.comparison?.label)
        assertEquals("V2Fly", TunnelStatus.Path.V2FLY.comparison?.label)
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

    @Test fun networkErrorsUseOnlyTypedCategories() {
        val privateText = "https://private.example.org/?token=secret"
        for ((failure, reason) in listOf(
            IOException(privateText) to "io",
            ConnectException(privateText) to "connect_error",
            NoRouteToHostException(privateText) to "no_route",
            SocketException(privateText) to "socket_error",
            SocketTimeoutException(privateText) to "timeout",
        )) {
            assertEquals(reason, DiagnosticHttp.ioReason(failure))
            assertEquals(reason, DiagnosticHttp.ioReason(IOException(privateText, failure)))
        }
    }

    @Test fun emptyPagesAndDelayedContentStayInconclusive() {
        for ((kind, html, reason) in listOf(
            Triple("SEARCH", "", "content_empty"),
            Triple("SEARCH", "<noscript>/httpservice/retry/enablejs</noscript>", "javascript_required"),
            Triple("SEARCH", """<div id="rso"></div>""", "search_link_missing"),
            Triple("FEED", "<ytm-app></ytm-app>", "feed_shell_only"),
            Triple("FEED", "ytInitialData = {}", "feed_data_only"),
            Triple("COMMENTS", "ytInitialPlayerResponse = {}", "watch_page_only"),
            Triple("COMMENTS", "commentsEntryPointHeaderRenderer", "comments_entry_only"),
        )) {
            assertEquals(Result.INCONCLUSIVE to reason, DiagnosticHttp.evaluateHtml(kind, html))
        }
    }

    @Test fun mobileFeedRequiresAnIdentifiableVideo() {
        val item = """{"videoWithContextRenderer":{"videoId":"M7lc1UVf-VE"}}"""
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("FEED", item).first)
        val feed = "ytInitialData = $item"
        assertEquals(Result.PASS, DiagnosticHttp.evaluateHtml("FEED", feed).first)
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("FEED", feed.replace("M7lc1UVf-VE", "short")).first)
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("COMMENTS", feed).first)
        assertEquals(Result.INCONCLUSIVE to "challenge", DiagnosticHttp.evaluateHtml("FEED", "recaptcha $feed"))
    }

    @Test fun feedMarkersAloneDoNotProveVideoAvailability() {
        val unrelated = """ytInitialData = {"richItemRenderer":{},"videoRenderer":{},"other":{"videoId":"M7lc1UVf-VE"}}"""
        val lockup = """ytInitialData = {"contentId":"M7lc1UVf-VE","contentType":"LOCKUP_CONTENT_TYPE_VIDEO"}"""
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("FEED", unrelated).first)
        assertEquals(Result.PASS, DiagnosticHttp.evaluateHtml("FEED", lockup).first)
        assertEquals(Result.INCONCLUSIVE, DiagnosticHttp.evaluateHtml("FEED", lockup.replace("VIDEO", "CHANNEL")).first)
    }

    @Test fun embedUsesTheInstalledPackageAsOrigin() {
        for (suffix in listOf("", ".personalvpn", ".v2fly")) {
            val name = "com.dpsmpx.dppass$suffix"
            assertEquals("https://$name/", ComparisonPlayback.embedOrigin(name))
        }
        assertNull(ComparisonPlayback.embedOrigin("com.dpsmpx.dppass@youtube.com"))
    }

    @Test fun playerCodesAreBoundedAndNeverCopiedAsFreeText() {
        for (code in listOf("0", "-1", "152", "999")) {
            assertEquals("player_error_$code", ComparisonPlayback.safeError("player_error_$code"))
        }
        for (code in listOf("1000", "153\nprivate", "12?token=abcd", "undefined", "１２", "")) {
            assertEquals("player_error_unknown", ComparisonPlayback.safeError("player_error_$code"))
        }
    }

    @Test fun playerOutputDropsUntrustedText() {
        assertEquals("player_error_153", ComparisonPlayback.safeError("player_error_153"))
        assertEquals("player_error_unknown", ComparisonPlayback.safeError("private_profile"))
        assertEquals("player_error_unknown", ComparisonPlayback.safeError("https://example.org/?token=test"))
    }
}
