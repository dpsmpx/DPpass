package com.dpsmpx.dppass.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.engine.xray.DnsProbeOutcome
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.network.PlatformTls
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.UnknownHostException
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLException

/** An explicit foreground experiment. Each phase has one observed Android route. */
internal object NetworkComparison {
    enum class Mode(val backend: Zapret2Backend?, val vpn: Boolean) {
        DIRECT(null, false),
        VPN_AUTO(Zapret2Backend.VPN_SERVICE, true),
        ROOT_AUTO(Zapret2Backend.ROOT_SOCKET_AUTO, false),
        SUBSCRIPTION(Zapret2Backend.OFF, true),
    }

    enum class Result { PASS, FAIL, INCONCLUSIVE, SKIPPED }
    data class Observation(val check: String, val result: Result, val stage: String, val elapsedMs: Long = 0)
    data class Phase(val mode: Mode, val route: String, val rows: List<Observation>)
    data class Report(val network: String, val phases: List<Phase>) {
        fun text(appVersion: String): String = buildString {
            appendLine("DPpass network comparison 1 · $appVersion")
            appendLine("physical_network=$network")
            appendLine("scope=Android app route · HTTPS/TCP and embedded web player")
            for (phase in phases) {
                appendLine()
                appendLine("${phase.mode.name} · route=${phase.route}")
                phase.rows.forEach { appendLine("${it.check}: ${it.result.name} · ${it.stage} · ${it.elapsedMs} ms") }
            }
        }.trimEnd()
    }

    private val current = AtomicReference<String?>(null)
    private val stopped = AtomicReference<String?>(null)
    val running: Boolean get() = current.get() != null
    fun owns(owner: String): Boolean = current.get() == owner
    fun userStopped(owner: String) { if (owns(owner)) stopped.set(owner) }

    suspend fun run(
        context: Context, includeRoot: Boolean, subscriptionReady: Boolean,
        progress: (Mode) -> Unit, playback: suspend () -> List<Observation>,
    ): Report {
        check(TunnelState.status.value == TunnelStatus.Idle)
        val owner = UUID.randomUUID().toString()
        val manager = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        val initial = NetworkCheck.underlying(context)
        check(current.compareAndSet(null, owner))
        val phases = mutableListOf<Phase>()
        try {
            var clean = true
            for (mode in Mode.entries) {
                progress(mode)
                val physical = NetworkCheck.underlying(context).network
                val skipped = when {
                    stopped.get() == owner -> "stopped_by_user"
                    !clean -> "previous_mode_cleanup_unconfirmed"
                    initial.network == null || initial.network != physical -> "physical_network_changed_or_missing"
                    mode == Mode.ROOT_AUTO && !includeRoot -> "root_not_requested"
                    mode == Mode.ROOT_AUTO && RootDpiExecutor.SOCKET_AUTO.unavailable(context) != null -> "root_executor_unavailable"
                    mode == Mode.SUBSCRIPTION && !subscriptionReady -> "subscription_vpn_unavailable"
                    mode.vpn && VpnService.prepare(context) != null -> "android_vpn_consent_required"
                    else -> null
                }
                if (skipped != null) {
                    phases += Phase(mode, "unverified", listOf(Observation("mode", Result.SKIPPED, skipped)))
                    continue
                }
                var started = false
                try {
                    if (mode.backend != null) {
                        DPpassVpnService.startComparison(context, owner, mode.backend)
                        started = true
                        val status = withTimeoutOrNull(35_000) {
                            TunnelState.status.first { it is TunnelStatus.Connected || it is TunnelStatus.Failed }
                        }
                        if (!matches(status, mode)) {
                            val reason = (status as? TunnelStatus.Failed)?.reason?.let {
                                it.code.name + it.path.orEmpty().takeIf { path -> path.startsWith("root.pidfd.") }.orEmpty().let { path ->
                                    if (path.isEmpty()) "" else "/$path"
                                }
                            } ?: "connection_not_confirmed"
                            phases += Phase(mode, "unverified", listOf(Observation("mode", Result.FAIL, reason)))
                            continue
                        }
                    }
                    val status = TunnelState.status.value
                    val network = withTimeoutOrNull(3_500) {
                        var available: Network? = null
                        while (available == null && status === TunnelState.status.value) {
                            val active = manager.activeNetwork
                            val caps = active?.let(manager::getNetworkCapabilities)
                            if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == mode.vpn) {
                                available = active
                            } else {
                                delay(125)
                            }
                        }
                        available
                    }
                    if (network == null) {
                        phases += Phase(mode, "unverified", listOf(Observation("mode", Result.SKIPPED, "android_route_mismatch")))
                        continue
                    }
                    fun stable(): Boolean = stopped.get() != owner && status === TunnelState.status.value && network == manager.activeNetwork &&
                        initial.network == NetworkCheck.underlying(context).network
                    val rows = mutableListOf<Observation>()
                    for (target in targets) {
                        if (!stable()) break
                        val result = runInterruptible(Dispatchers.IO) { observe(network, target, ::stable) }
                        if (!stable()) break
                        rows += result
                    }
                    if (stable()) {
                        val media = playback()
                        if (stable()) rows += media
                    }
                    if (!stable()) rows += Observation("mode", Result.INCONCLUSIVE, "route_changed")
                    val route = when {
                        mode.vpn -> "android_vpn"
                        mode == Mode.ROOT_AUTO -> {
                            val lifecycle = (status as? TunnelStatus.Connected)?.rootSocketLifecycle
                            if (lifecycle == null) "root_socket_tcp_output" else "root_socket_tcp_output/$lifecycle"
                        }
                        else -> "android_default"
                    }
                    phases += Phase(mode, route, rows)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: IllegalStateException) {
                    phases += Phase(mode, "unverified", listOf(Observation("mode", Result.FAIL, "service_or_player_unavailable")))
                } catch (_: SecurityException) {
                    phases += Phase(mode, "unverified", listOf(Observation("mode", Result.FAIL, "android_permission_denied")))
                } finally {
                    if (started) clean = stop(context, owner)
                }
            }
            if (!clean) phases += Phase(Mode.DIRECT, "unverified", listOf(Observation("cleanup", Result.FAIL, "stop_unconfirmed")))
            return Report(initial.type.name, phases)
        } finally {
            stopped.compareAndSet(owner, null)
            current.compareAndSet(owner, null)
        }
    }

    internal fun matches(status: TunnelStatus?, mode: Mode): Boolean {
        val connected = status as? TunnelStatus.Connected ?: return false
        return when (mode) {
            Mode.DIRECT -> false
            Mode.SUBSCRIPTION -> connected.localBackend == null && connected.profileId != ServerlessPlan.PROFILE_ID
            Mode.VPN_AUTO, Mode.ROOT_AUTO -> connected.localBackend == mode.backend
        }
    }

    private suspend fun stop(context: Context, owner: String): Boolean = withContext(NonCancellable) {
        runCatching { DPpassVpnService.stopComparison(context, owner) }.isSuccess &&
            withTimeoutOrNull(25_000) { TunnelState.status.first { it == TunnelStatus.Idle } } != null
    }

    private enum class Content { SEARCH, FEED, JPEG, COMMENTS }
    private data class Target(val id: String, val host: String, val path: String, val content: Content)
    private val targets = listOf(
        Target("google_search", "www.google.com", "/search?q=site%3Aexample.com+Example+Domain&hl=en", Content.SEARCH),
        Target("youtube_feed", "www.youtube.com", "/?hl=en", Content.FEED),
        Target("youtube_thumbnail", "i.ytimg.com", "/vi/M7lc1UVf-VE/hqdefault.jpg", Content.JPEG),
        Target("youtube_comments", "www.youtube.com", "/watch?v=M7lc1UVf-VE&hl=en", Content.COMMENTS),
    )

    internal data class AppRoute(val active: Network, val physical: Network?, val type: String, val vpn: Boolean)

    internal fun appRoute(context: Context): AppRoute? {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val network = manager.activeNetwork ?: return null
        val caps = manager.getNetworkCapabilities(network) ?: return null
        val underlying = NetworkCheck.underlying(context)
        return AppRoute(network, underlying.network, underlying.type.name, caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
    }

    internal fun supportsTransfer(status: TunnelStatus.Connected): Boolean {
        if (status.localBackend != null) return !status.localBackend.rooted
        return when (status.path) {
            TunnelStatus.Path.XRAY_TUN, TunnelStatus.Path.XRAY_LOCAL_PROXY, TunnelStatus.Path.XRAY_RELAY -> true
            else -> false
        }
    }

    internal fun transferRow(probe: XrayProxyEngine.TransferProbe): Observation {
        val start = Clock.MONOTONIC.nowMillis()
        val outcome = probe.measure()
        val result = when (outcome) {
            null, DnsProbeOutcome.NOT_RUNNING -> Result.SKIPPED
            DnsProbeOutcome.OK -> Result.PASS
            else -> Result.FAIL
        }
        val reason = when (outcome) {
            null -> "session_changed"
            DnsProbeOutcome.OK -> "https_65536_bytes"
            else -> outcome.name.lowercase()
        }
        return Observation("xray_cloudflare", result, reason, Clock.MONOTONIC.nowMillis() - start)
    }

    /** The excluded owner must never retry its engine probe over the app's direct route. */
    internal suspend fun checkCurrentRoute(
        context: Context,
        initial: TunnelState.StatusSnapshot,
        route: AppRoute?,
        transfer: XrayProxyEngine.TransferProbe?,
        playback: (suspend (() -> Boolean) -> List<Observation>)?,
        progress: suspend (Int) -> Unit,
    ): List<Observation> {
        val network = route?.active ?: return skipped("no_network")
        fun stable(): Boolean = !running && initial.revision == TunnelState.snapshot().revision && appRoute(context) == route
        return checkSeries(initial.status, transfer, playback, progress, ::stable) { index ->
            runInterruptible(Dispatchers.IO) { observe(network, targets[index], ::stable) }
        }
    }

    internal suspend fun checkSeries(
        status: TunnelStatus,
        transfer: XrayProxyEngine.TransferProbe?,
        playback: (suspend (() -> Boolean) -> List<Observation>)?,
        progress: suspend (Int) -> Unit,
        stable: () -> Boolean,
        probe: suspend (Int) -> Observation,
    ): List<Observation> {
        if (status != TunnelStatus.Idle && status !is TunnelStatus.Connected) return skipped("transition_or_failure")
        if (running) return skipped("busy")
        return NetworkCheck.selfTest {
            if (!stable()) return@selfTest skipped("route_changed")
            if (status is TunnelStatus.Connected) {
                if (!supportsTransfer(status)) return@selfTest skipped("unsupported_session")
                if (transfer == null) return@selfTest skipped("engine_unavailable")
                progress(0)
                currentCoroutineContext().ensureActive()
                if (!stable()) return@selfTest skipped("route_changed")
                val row = transferRow(transfer)
                return@selfTest if (stable()) listOf(row) else skipped("route_changed")
            }
            val rows = mutableListOf<Observation>()
            val completed = withTimeoutOrNull(75_000) {
                for (index in targets.indices) {
                    if (!stable()) return@withTimeoutOrNull false
                    progress(index + 1)
                    if (!stable()) return@withTimeoutOrNull false
                    val row = probe(index)
                    if (!stable()) return@withTimeoutOrNull false
                    rows += row
                }
                true
            }
            if (!stable() || completed == false) return@selfTest skipped("route_changed")
            if (completed == null) {
                rows += Observation("network", Result.SKIPPED, "timeout")
            } else if (playback != null) {
                val media = try {
                    var lost = false
                    val result = withTimeoutOrNull(75_000) {
                        playback {
                            if (!stable()) lost = true
                            !lost
                        }
                    }
                    if (lost) return@selfTest skipped("route_changed")
                    result
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: RuntimeException) {
                    listOf(Observation("youtube_web_start", Result.INCONCLUSIVE, "player_unavailable"))
                }
                rows += media ?: listOf(Observation("youtube_web_start", Result.INCONCLUSIVE, "player_deadline"))
            }
            if (stable()) rows else skipped("route_changed")
        } ?: skipped("busy")
    }

    private fun skipped(reason: String) = listOf(Observation("network", Result.SKIPPED, reason))

    private fun observe(network: Network, target: Target, stable: () -> Boolean): Observation {
        val start = Clock.MONOTONIC.nowMillis()
        var stage = "dns"
        val redirects = DiagnosticRedirects(URI("https://${target.host}${target.path}"))
        var family = ""
        var response = ""
        fun answer(result: Result, reason: String): Observation {
            val hops = if (redirects.count == 0) "" else "_hops_${redirects.count}"
            return Observation(target.id, result, "$reason$hops$family$response", Clock.MONOTONIC.nowMillis() - start)
        }
        fun remaining(): Int = (18_000 - (Clock.MONOTONIC.nowMillis() - start)).coerceIn(1, 5_000).toInt()
        fun expired() = Clock.MONOTONIC.nowMillis() - start >= 18_000
        try {
            if (!stable()) return answer(Result.SKIPPED, "route_changed")
            val route = NetworkCheck.AndroidProbeNetwork(network, null)
            val addresses = route.resolve(target.host)
            val address = addresses.firstOrNull { it is Inet4Address } ?: addresses.firstOrNull()
                ?: return answer(Result.FAIL, "dns_empty")
            family = if (address is Inet4Address) " probe_ip=v4" else " probe_ip=v6"
            stage = "tcp_socket"
            route.tcpSocket().use { socket ->
                socket.soTimeout = remaining()
                stage = "tcp"
                socket.connect(InetSocketAddress(address, 443), remaining())
                stage = "tls"
                PlatformTls.wrap(socket, target.host, 443).close()
            }
            while (true) {
                if (Thread.currentThread().isInterrupted || !stable()) return answer(Result.SKIPPED, "route_changed")
                if (expired()) return answer(Result.INCONCLUSIVE, "deadline")
                stage = "http"
                val connection = network.openConnection(redirects.current.toURL(), Proxy.NO_PROXY) as HttpURLConnection
                try {
                    connection.requestMethod = "GET"
                    connection.useCaches = false
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = remaining()
                    connection.readTimeout = remaining()
                    connection.setRequestProperty("Accept-Encoding", "identity")
                    val status = connection.responseCode
                    if (status in setOf(301, 302, 303, 307, 308)) {
                        val reason = redirects.follow(connection.getHeaderField("Location"))
                        if (reason != null) return answer(Result.INCONCLUSIVE, "http_${status}_$reason")
                        continue
                    }
                    if (status !in 200..299) {
                        val result = if (status in 300..399 || status == 429 || status == 403) Result.INCONCLUSIVE else Result.FAIL
                        return answer(result, "http_$status")
                    }
                    stage = "content"
                    response = " http=$status"
                    val bytes = connection.inputStream.use { input ->
                        val output = ByteArrayOutputStream()
                        val buffer = ByteArray(4096)
                        while (output.size() < MAX_BYTES && !expired() && !Thread.currentThread().isInterrupted) {
                            val count = input.read(buffer, 0, minOf(buffer.size, MAX_BYTES - output.size()))
                            if (count < 0) break
                            output.write(buffer, 0, count)
                        }
                        output.toByteArray()
                    }
                    val limit = bytes.size == MAX_BYTES
                    response += " bytes=${bytes.size}" + if (limit) " limit=true" else ""
                    if (expired()) return answer(Result.INCONCLUSIVE, "content_deadline")
                    val (result, reason) = if (target.content == Content.JPEG) {
                        if (bytes.size >= 3 && bytes[0] == 0xff.toByte() && bytes[1] == 0xd8.toByte() && bytes[2] == 0xff.toByte()) {
                            Result.PASS to "jpeg_header_verified"
                        } else {
                            Result.FAIL to "unexpected_image"
                        }
                    } else {
                        evaluateHtml(target.content.name, bytes.decodeToString())
                    }
                    return answer(result, if (reason == "content_not_observed" && limit) "content_limit" else reason)
                } finally {
                    connection.disconnect()
                }
            }
        } catch (_: UnknownHostException) {
            return answer(Result.FAIL, "dns_resolution")
        } catch (_: SSLException) {
            return answer(Result.FAIL, "tls_handshake_or_verification")
        } catch (failure: java.io.IOException) {
            return answer(Result.FAIL, "${stage}_${DiagnosticHttp.ioReason(failure)}")
        }
    }

    internal fun evaluateHtml(kind: String, html: String): Pair<Result, String> = DiagnosticHttp.evaluateHtml(kind, html)

    private const val MAX_BYTES = 512 * 1024
}
