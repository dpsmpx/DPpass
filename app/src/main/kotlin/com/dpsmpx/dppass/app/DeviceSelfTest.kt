package com.dpsmpx.dppass.app

import android.content.Context
import android.os.Build
import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.AndroidWorkerPackage
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.storage.PortableArchiveCipher
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Base64

/** D-197. Отчёт не принимает текст журнала, имена профилей, ответы сайтов и сообщения исключений. */
internal object DeviceSelfTest {
    enum class Phase { PACKAGE, ENGINE, IMPORT, ARCHIVE, NETWORK, TRANSFER }

    private const val DOCUMENT = """{"format":"dppass.config","format_version":1,
        "profiles":[{"id":"probe","name":"Synthetic","server":"192.0.2.1","port":443,
        "protocol":{"type":"vless","id":"00000000-0000-4000-8000-000000000001","flow":"vision"},
        "transport":{"type":"tcp"},"security":{"type":"reality","server_name":"www.example.com",
        "public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","short_id":"01234567"}}],
        "routing":{"default":"proxy","rules":[{"id":"deny","action":"block","domain_suffix":["ads.example.com"]}]},
        "dns":{"servers":[{"id":"remote","type":"https","url":"https://dns.example.net/dns-query","route":"tunnel"}],"default":"remote"}}"""

    internal fun profileTemplate() = ConfigLoader().load(DOCUMENT).valueOrNull()?.ir

    internal fun compiledProbe() = profileTemplate()?.let { ir ->
        XrayCompiler().compile(ir, CompilePlan(ir.profiles.single().id, withTun = true)).valueOrNull()
    }

    internal fun routing(): Boolean {
        val ir = profileTemplate() ?: return false
        val routes = RouteEvaluator(ir.routing)
        return routes.decide(RouteQuery(domain = "img.ads.example.com")).action == RouteAction.BLOCK &&
            routes.decide(RouteQuery(domain = "www.example.com")).action == RouteAction.PROXY
    }

    internal fun wireGuard(): Boolean {
        val input = SelfTestProfiles.wireGuard
        fun decode(bytes: ByteArray) = PayloadDecoder.decode(bytes, "test", 1).valueOrNull()?.profiles?.singleOrNull()
        val profile = decode(input.toByteArray()) ?: return false
        return profile.endpoint.toString() == "[2001:db8::1]:51820" &&
            profile == decode(Base64.getEncoder().encode(input.toByteArray())) &&
            decode(input.replace("db8::1", "db8:192.0.2.1::1").toByteArray()) == null
    }

    internal suspend fun archive(timing: (Long, Long) -> Unit = { _, _ -> }): Boolean {
        val password = "DPpass-test-only".toCharArray()
        val sample = DOCUMENT.toByteArray()
        val start = Clock.MONOTONIC.nowMillis()
        try {
            val archive = PortableArchiveCipher.seal(sample, password).valueOrNull() ?: return false
            try {
                currentCoroutineContext().ensureActive()
                val sealed = Clock.MONOTONIC.nowMillis()
                val opened = PortableArchiveCipher.open(archive, password).valueOrNull() ?: return false
                return try {
                    timing(sealed - start, Clock.MONOTONIC.nowMillis() - sealed)
                    sample.contentEquals(opened)
                } finally {
                    opened.fill(0)
                }
            } finally {
                archive.fill(0)
            }
        } finally {
            password.fill(' ')
            sample.fill(0)
        }
    }

    internal suspend fun checkRow(name: String, test: suspend () -> Boolean): Observation {
        val start = Clock.MONOTONIC.nowMillis()
        val success = try {
            test()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
        currentCoroutineContext().ensureActive()
        return Observation(name, if (success) Result.PASS else Result.FAIL, "local", Clock.MONOTONIC.nowMillis() - start)
    }

    internal suspend fun validateRow(
        name: String,
        prepare: () -> CompiledConfig?,
        validate: suspend (CompiledConfig) -> Outcome<Unit>,
    ): Observation {
        currentCoroutineContext().ensureActive()
        var stage = "import_compile"
        var partial = false
        val row = checkRow(name) {
            val config = prepare() ?: return@checkRow false
            currentCoroutineContext().ensureActive()
            stage = "config_only"
            val result = validate(config)
            partial = result.diagnostics.any { it.code == DiagCode.BACKEND_VALIDATION_PARTIAL }
            result.isSuccess
        }
        return if (partial && row.result == Result.PASS) {
            row.copy(result = Result.INCONCLUSIVE, stage = "partial")
        } else {
            row.copy(stage = stage)
        }
    }

    internal suspend fun validateProfiles(template: ConfigIr?, validate: suspend (CompiledConfig) -> Outcome<Unit>): List<Observation> =
        SelfTestProfiles.samples.map { sample ->
            validateRow("config_" + sample.check, { template?.let { SelfTestProfiles.compile(sample, it) } }, validate)
        }

    // Учитываем только серию синтетических профилей. До validate доходят
    // уже собранные конфигурации, даже если само ядро проверит их частично.
    internal fun profileSummary(profiles: List<Observation>): String {
        val compiled = profiles.count { it.stage == "config_only" || it.stage == "partial" }
        val accepted = profiles.count { it.stage == "config_only" && it.result == Result.PASS }
        val partial = profiles.count { it.stage == "partial" && it.result == Result.INCONCLUSIVE }
        return "profiles_total=${profiles.size} imported_compiled=$compiled native_accepted=$accepted native_partial=$partial" +
            " native_failed=${compiled - accepted - partial}"
    }

    /** D-200. Запускаем сеть, пока занят архив. Результат публикуем лишь
     * после обеих проверок и повторной сверки маршрута. */
    internal suspend fun finishChecks(
        archive: Deferred<Observation>,
        waiting: suspend () -> Unit,
        stable: () -> Boolean,
        probe: suspend () -> List<Observation>,
    ): List<Observation> {
        val network = try {
            probe()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            listOf(Observation("network", Result.FAIL, "unavailable"))
        } catch (_: LinkageError) {
            listOf(Observation("network", Result.FAIL, "native_unavailable"))
        }
        if (!archive.isCompleted) waiting()
        val local = archive.await()
        currentCoroutineContext().ensureActive()
        return if (stable()) listOf(local) + network else listOf(local, Observation("network", Result.SKIPPED, "route_changed"))
    }

    private val appChecks = listOf("google_search", "youtube_feed", "youtube_thumbnail", "youtube_comments")
    private val playerChecks = listOf("youtube_web_start", "youtube_web_30s", "youtube_web_seek")

    /** Report absent coverage without initiating traffic on an excluded app route. */
    internal fun completeCoverage(
        status: TunnelStatus,
        observations: List<Observation>,
        playbackRequested: Boolean,
    ): List<Observation> {
        val missing = mutableListOf<Observation>()
        val global = observations.firstOrNull { it.check == "network" }
        val present = observations.mapTo(mutableSetOf()) { it.check }
        fun add(check: String, reason: String) {
            if (present.add(check)) missing += Observation(check, Result.SKIPPED, reason)
        }

        val connected = status is TunnelStatus.Connected
        val appReason = global?.stage ?: if (connected) "active_session_outbound_only" else "not_observed"
        appChecks.forEach { add(it, appReason) }
        val playerReason = when {
            !playbackRequested -> "playback_not_requested"
            global != null -> global.stage
            connected -> "active_session_outbound_only"
            else -> "player_stage_not_observed"
        }
        playerChecks.forEach { add(it, playerReason) }
        add(
            "xray_cloudflare",
            global?.stage ?: if (connected) "transfer_not_observed" else "no_active_session",
        )
        return observations + missing
    }

    suspend fun run(
        context: Context,
        graph: AppGraph.Graph,
        playback: (suspend (() -> Boolean) -> List<Observation>)?,
        progress: suspend (Phase, Int) -> Unit,
    ): String = withContext(Dispatchers.IO) {
        val started = Clock.MONOTONIC.nowMillis()
        val initial = TunnelState.snapshot()
        val route = try {
            NetworkComparison.appRoute(context)
        } catch (_: SecurityException) {
            null
        }
        val rows = mutableListOf<Observation>()
        val job = currentCoroutineContext()
        progress(Phase.PACKAGE, 0)
        val transfer = (initial.status as? TunnelStatus.Connected)
            ?.takeIf(NetworkComparison::supportsTransfer)
            ?.let { graph.engine.captureTransferProbe(it.profileId) }
        val roundtrip = async(Dispatchers.Default) {
            var timing = "local"
            val row = checkRow("archive_roundtrip") {
                archive { seal, open -> timing = "seal_ms=$seal open_ms=$open" }
            }
            row.copy(stage = timing)
        }
        val info = context.applicationInfo
        val identity = DptsBuildIdentity.capture(File(info.sourceDir), info.splitSourceDirs?.size ?: 0, graph.appVersion) { job.ensureActive() }
        rows += checkRow("apk_read") { identity.baseDigest != null }
        rows += checkRow("arm64_jni") { identity.arm64JniDigest != null }
        rows += checkRow("geodata") { graph.geodata != "none" }
        val variant = when (context.packageName) {
            AndroidWorkerPackage.PERSONAL.packageId -> "personal-vpn"
            AndroidWorkerPackage.V2FLY.packageId -> "v2fly"
            AndroidWorkerPackage.UNIFIED_PACKAGE -> "unified"
            else -> "other"
        }
        when (variant) {
            "personal-vpn" -> rows += checkRow("personal_worker") { AndroidPersonalVpnArtifact.resolve(context).isSuccess }
            "v2fly" -> rows += checkRow("v2fly_worker") { AndroidV2FlyArtifact.resolve(context).isSuccess }
        }
        if (variant == "unified") {
            rows += checkRow("unified_apk_layout") {
                AndroidWorkerPackage.checkUnified(File(info.sourceDir), context.packageName, info.splitSourceDirs?.size ?: 0) { job.ensureActive() }
                true
            }
            rows += checkRow("root_socket_assets") { RootDpiExecutor.SOCKET_AUTO.unavailable(context) == null }
            rows += checkRow("root_packet_assets") { RootDpiExecutor.PACKET.unavailable(context) == null }
        }
        progress(Phase.ENGINE, 0)
        rows += checkRow("routing_block") { routing() }
        rows += checkRow("dpts_compile") { DptsScript.compile("dpts 1\nhost example.org\nhttps ips=1 attempts=1").probes.size == 1 }
        rows += validateRow("xray_validate", ::compiledProbe, graph.engine::validate)
        progress(Phase.IMPORT, 0)
        rows += checkRow("wireguard_import") { wireGuard() }
        rows += checkRow("https_proxy_tls_guard") { SelfTestProfiles.rejectsInsecureTls() }
        val template = profileTemplate()
        if (variant == "v2fly") {
            rows += checkRow("v2fly_comparison_plan") { template != null && SelfTestProfiles.comparisonPlan(template) }
        }
        val profiles = validateProfiles(template, graph.engine::validate)
        rows += profiles
        var current = initial
        rows += finishChecks(
            roundtrip, { progress(Phase.ARCHIVE, 0) },
            stable = {
                val sameRoute = try {
                    NetworkComparison.appRoute(context) == route
                } catch (_: SecurityException) {
                    false
                }
                current = TunnelState.snapshot()
                sameRoute && initial.revision == current.revision
            },
        ) {
            NetworkComparison.checkCurrentRoute(context, initial, route, transfer, playback) {
                progress(if (it == 0) Phase.TRANSFER else Phase.NETWORK, it)
            }
        }
        job.ensureActive()
        val scope = when {
            rows.any { it.check == "xray_cloudflare" } -> "xray_outbound"
            rows.any { it.check == "google_search" } -> if (route?.vpn == true) "android_app_vpn" else "android_app_default"
            else -> "unverified"
        }
        val player = when {
            playback == null -> "off"
            rows.any { it.check == "youtube_web_start" && it.result != Result.SKIPPED } -> "webview"
            else -> "skipped"
        }
        val coverage = completeCoverage(initial.status, rows, playback != null)
        buildString {
            appendLine("DPpass self-test v2 | " + identity.version + " | " + variant + " | API " + Build.VERSION.SDK_INT)
            appendLine("apk_sha256=" + (identity.baseDigest ?: "unknown"))
            appendLine("tunnel=" + state(initial.status) + " -> " + state(current.status) + " changed=" + (initial.revision != current.revision))
            appendLine("network=" + (route?.type ?: "unknown") + " app_vpn=" + (route?.vpn ?: "unknown"))
            appendLine("scope=$scope playback=$player root_execution=not_tested")
            appendLine("profiles=synthetic validation_only=true")
            appendLine(profileSummary(profiles))
            appendLine(
                "app_route_evidence=" + when (route?.vpn) {
                    true -> "vpn_transport_observed"
                    false -> "vpn_transport_not_observed"
                    null -> "unknown"
                },
            )
            coverage.forEach { appendLine("${it.check} ${it.result} ${it.stage} ${it.elapsedMs}ms") }
            append(Result.entries.joinToString(" ") { result -> "$result=" + coverage.count { it.result == result } })
            append(" elapsed_ms=" + (Clock.MONOTONIC.nowMillis() - started))
        }
    }

    internal fun state(status: TunnelStatus): String = when (status) {
        TunnelStatus.Idle -> "idle"
        TunnelStatus.Stopping -> "stopping"
        is TunnelStatus.Connecting -> "connecting"
        is TunnelStatus.Failed -> "failed_" + status.reason.code.name
        is TunnelStatus.Connected -> "connected_" + (status.localBackend?.name ?: status.path.name).lowercase()
    }
}
