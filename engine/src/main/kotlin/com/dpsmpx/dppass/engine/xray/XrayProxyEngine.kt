package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.CompiledServiceCandidate
import com.dpsmpx.dppass.engine.DesyncCounters
import com.dpsmpx.dppass.engine.EngineCapabilities
import com.dpsmpx.dppass.engine.EngineConnections
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.NewFlowFirewallSession
import com.dpsmpx.dppass.engine.PersonalVpnCleanupEvidence
import com.dpsmpx.dppass.engine.PersonalVpnOwnedStarter
import com.dpsmpx.dppass.engine.PersonalVpnRelaySocketProtector
import com.dpsmpx.dppass.engine.ProxyEngine
import com.dpsmpx.dppass.engine.ServiceEndpointMeasurement
import com.dpsmpx.dppass.engine.ServiceFirewallApplied
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.engine.ServiceFirewallStarter
import com.dpsmpx.dppass.engine.ServiceFirewallUpdate
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import com.dpsmpx.dppass.engine.ServiceRouteEngineSession
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.engine.Zapret2Stages
import com.dpsmpx.dppass.engine.v2fly.ComparisonEngine
import com.dpsmpx.dppass.engine.v2fly.ComparisonPlan
import com.dpsmpx.dppass.engine.v2fly.V2FlyArtifact
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.RouteDecision
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * [ProxyEngine] поверх моста Xray (D-25). Как и мост, держит одну сессию:
 * второй запуск без остановки — `BACKEND_ALREADY_RUNNING`, а не подмена.
 *
 * [runtime] — `Outcome`: библиотека ядра могла не загрузиться (нет
 * `.so`, другая версия), и тогда каждый вызов честно отвечает
 * `BACKEND_NOT_AVAILABLE` с исходной причиной, а не падает.
 *
 * Вызовы моста блокирующие и короткие (сборка конфигурации, запуск
 * ядра); поток выбирает вызывающий.
 */
class XrayProxyEngine(private val runtime: Outcome<XrayRuntime>) : ProxyEngine, ServiceFirewallStarter, PersonalVpnOwnedStarter {
    override val capabilities: EngineCapabilities = XrayBackend.CAPABILITIES

    private val lock = Any()
    private var current: Session? = null
    private var hotspot: HotspotLease? = null
    private var candidate: ComparisonLease? = null

    override suspend fun validate(config: CompiledConfig): Outcome<Unit> {
        foreign<Unit>(config)?.let { return it }
        val rt = when (runtime) {
            is Outcome.Failure -> return unavailable()
            is Outcome.Success -> runtime.value
        }
        return when (val r = rt.validate(config.payloadForEngine().encodeToByteArray())) {
            XrayResult.Ok -> Outcome.Success(Unit)
            XrayResult.Partial -> Outcome.Success(
                Unit,
                listOf(
                    Diagnostic.info(
                        DiagCode.BACKEND_VALIDATION_PARTIAL,
                        "ядро запущено: проверены сборка конфигурации и политика входов, полная проверка — при запуске (D-25)",
                    ),
                ),
            )
            is XrayResult.Failed -> failed(r, "ядро Xray отвергло конфигурацию")
        }
    }

    override suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> =
        startOrdinary(config, tun, null)

    /** Explicit ordinary Xray start with admission installed before core.Start.
     * Unsupported legacy libraries refuse; no unprotected retry. */
    override suspend fun startWithServiceFirewall(
        config: CompiledConfig, tun: TunInput?, initial: ServiceFirewallUpdate,
    ): Outcome<EngineSession> {
        if (initial.expectedRevision != 0L) {
            return Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "начальная ревизия фаервола должна начинаться с нуля")
        }
        return startOrdinary(config, tun, initial)
    }

    override suspend fun startPersonal(
        config: CompiledConfig, tun: TunInput, onOwned: (EngineSession) -> Unit,
    ): Outcome<EngineSession> {
        if (tun.fd < 0 || tun.mtu !in 576..1500) {
            return Outcome.failure(DiagCode.BACKEND_START_FAILED, "неверный TUN личного VPN")
        }
        return startOrdinary(config, tun, null, onOwned)
    }

    private fun startOrdinary(
        config: CompiledConfig, tun: TunInput?, initial: ServiceFirewallUpdate?,
        onOwned: ((EngineSession) -> Unit)? = null,
    ): Outcome<EngineSession> {
        foreign<EngineSession>(config)?.let { return it }
        val rt = when (runtime) {
            is Outcome.Failure -> return unavailable()
            is Outcome.Success -> runtime.value
        }
        val relay = tun?.protector as? PersonalVpnRelaySocketProtector
        if (relay != null && (initial != null || relay.relayPort !in 1024..65535)) {
            return Outcome.failure(DiagCode.BACKEND_START_FAILED, "неверный владелец личного relay")
        }
        synchronized(lock) {
            if (current != null || hotspot != null || candidate != null) {
                return Outcome.failure(DiagCode.BACKEND_ALREADY_RUNNING, "ядро уже запущено; сначала stop()")
            }
            val payload = config.payloadForEngine().encodeToByteArray()
            fun retainUncertain() {
                val session = Session(
                    config, rt, null, 0, personal = onOwned != null, canStop = false, initialState = EngineState.FAILED,
                )
                current = session
                onOwned?.invoke(session)
            }
            val r = try {
                if (relay != null) {
                    rt.startPersonalRelay(payload, tun.fd, tun.mtu, relay)
                } else if (onOwned != null && tun != null) {
                    rt.startPersonal(payload, tun.fd, tun.mtu, tun.protector)
                } else if (initial == null) {
                    rt.start(payload, tun?.fd ?: NO_TUN, tun?.mtu ?: 0, tun?.protector)
                } else {
                    rt.startWithServiceAdmission(payload, tun?.fd ?: NO_TUN, tun?.mtu ?: 0, tun?.protector, initial.bytes())
                }
            } catch (failure: Throwable) {
                // No native ownership acknowledgement: never issue a
                // potentially foreign Stop. Quarantine until process exit.
                try {
                    retainUncertain()
                } catch (ownershipFailure: Throwable) {
                    if (ownershipFailure !== failure) failure.addSuppressed(ownershipFailure)
                }
                throw failure
            } finally {
                payload.fill(0)
            }
            if (r is XrayResult.Failed) {
                if (r.kind == XrayFailureKind.CLEANUP) retainUncertain()
                return failed(r, "ядро Xray не запустилось")
            }
            if (r != XrayResult.Ok) {
                retainUncertain()
                return Outcome.failure(DiagCode.BACKEND_START_FAILED, "запуск ядра не подтверждён")
            }
            // D-199. Отказ необязательной пробы после Start не должен потерять владельца.
            val token = try {
                if (onOwned == null) rt.serviceProbeToken() else 0
            } catch (_: Exception) {
                0L
            } catch (_: LinkageError) {
                0L
            }
            val session = Session(
                config, rt, initial?.let { ServiceFirewallApplied(it.scope, it.revision, it.ruleCount) },
                token,
                personal = onOwned != null,
            )
            current = session
            onOwned?.invoke(session)
            return Outcome.Success(session)
        }
    }

    /** D-199. Старт или ранняя проверка могли завершиться без выдачи
     * сессии сервису. Сигнал не даёт прав на глобальный Stop. */
    fun ordinaryCleanupPending(): Boolean = synchronized(lock) {
        val owned = current
        owned != null && !owned.personal && owned.state() == EngineState.FAILED
    }

    /** Reserve the shared app engine before acquiring a private hotspot TUN.
     * The same AppGraph engine instance must be used by both callers.
     * No JNI calls, config changes, or automatic takeover here. */
    fun reserveHotspot(): HotspotLease? = synchronized(lock) {
        if (current != null || hotspot != null || candidate != null || runtime !is Outcome.Success) {
            null
        } else {
            HotspotLease(runtime.value).also { hotspot = it }
        }
    }

    /** Both owners call this under the engine lock after checking session identity. */
    private fun applyAdmission(
        rt: XrayRuntime, confirmed: ServiceFirewallApplied?, update: ServiceFirewallUpdate, acknowledge: (ServiceFirewallApplied) -> Unit,
    ): Outcome<Unit> {
        if (update.expectedRevision != (confirmed?.revision ?: 0L) || (confirmed != null && update.scope != confirmed.scope)) {
            return Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "устаревшая или несовместимая ревизия фаервола")
        }
        val payload = update.bytes()
        val result = try {
            rt.setServiceAdmission(payload)
        } finally {
            payload.fill(0)
        }
        return when (result) {
            XrayResult.Ok -> {
                acknowledge(ServiceFirewallApplied(update.scope, update.revision, update.ruleCount))
                Outcome.Success(Unit)
            }
            XrayResult.Partial -> Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "фаервол не применён полностью")
            is XrayResult.Failed -> failed(result, "правила фаервола не применены")
        }
    }

    /** Explicit experimental reservation, exclusive with ordinary VPN and ROOT. */
    fun reserveComparison(engine: ComparisonEngine): ComparisonLease? = synchronized(lock) {
        val rt = (runtime as? Outcome.Success)?.value ?: return@synchronized null
        if (engine == ComparisonEngine.V2FLY && rt !is JniXrayRuntime) return@synchronized null
        if (current != null || hotspot != null || candidate != null) {
            null
        } else {
            ComparisonLease(rt, engine).also { candidate = it }
        }
    }

    inner class ComparisonLease internal constructor(private val rt: XrayRuntime, val engine: ComparisonEngine) :
        NewFlowFirewallSession {
        private var confirmedFirewall: ServiceFirewallApplied? = null
        private var phase = HotspotState.RESERVED
        private var canStop = false
        private var startupProbe: V2FlyStartupProbe? = null

        fun restartRequired(): Boolean = synchronized(lock) {
            candidate === this && phase == HotspotState.QUARANTINED && !canStop
        }

        fun state(): HotspotState = synchronized(lock) { phase }

        fun start(
            plan: ComparisonPlan, artifact: V2FlyArtifact, tun: TunInput, initial: ServiceFirewallUpdate? = null,
        ): Outcome<Unit> = synchronized(lock) {
            if (candidate !== this || phase != HotspotState.RESERVED || tun.fd < 0 || tun.mtu !in 576..1500) {
                return@synchronized Outcome.failure(DiagCode.BACKEND_START_FAILED, "${engine.label}: неверный владелец или TUN")
            }
            if (initial != null && (initial.scope != ServiceFirewallScope.TUN_IP || initial.expectedRevision != 0L || initial.revision != 1L)) {
                return@synchronized Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "неверная начальная политика фаервола TUN")
            }
            val config = plan.config
            val policy = initial?.bytes()
            phase = HotspotState.QUARANTINED
            val result = try {
                when (engine) {
                    ComparisonEngine.XRAY -> {
                        val payload = config.baselinePayloadForEngine().encodeToByteArray()
                        try {
                            if (policy == null) {
                                rt.start(payload, tun.fd, tun.mtu, tun.protector)
                            } else {
                                rt.startWithServiceAdmission(payload, tun.fd, tun.mtu, tun.protector, policy)
                            }
                        } finally {
                            payload.fill(0)
                        }
                    }
                    ComparisonEngine.V2FLY -> try {
                        (rt as JniXrayRuntime).startV2FlyCandidate(
                            config, artifact.executable, artifact.digestForEngine(), tun.fd, tun.mtu, tun.protector, policy,
                        )
                    } catch (_: UnsatisfiedLinkError) {
                        // Missing entry point: no native owner and no retry without admission.
                        phase = HotspotState.STOPPED
                        return@synchronized Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "нет поддержки запуска V2Fly")
                    }
                }
            } finally {
                policy?.fill(0)
            }
            if (result is XrayResult.Failed && result.kind == XrayFailureKind.RUNNING) {
                phase = HotspotState.STOPPED
                return@synchronized failed(result, "ядро занято")
            }
            // A failed worker may still require retirement. On the ordinary
            // path only an acknowledged successful start grants Stop. Never
            // release an ambiguous or cleanup-failed native start.
            if (engine == ComparisonEngine.XRAY && result is XrayResult.Failed && result.kind != XrayFailureKind.CLEANUP) {
                phase = HotspotState.STOPPED
            }
            canStop = result == XrayResult.Ok || (engine == ComparisonEngine.V2FLY && result is XrayResult.Failed)
            when (result) {
                XrayResult.Ok -> {
                    startupProbe = V2FlyStartupProbe.capture(plan.dns, rt.captureDnsProbe())
                        ?: return@synchronized Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "${engine.label}: нет DNS активной сессии")
                    confirmedFirewall = initial?.let { ServiceFirewallApplied(it.scope, it.revision, it.ruleCount) }
                    phase = HotspotState.RUNNING
                    Outcome.Success(Unit)
                }
                is XrayResult.Failed -> failed(result, "${engine.label}: запуск не подтверждён")
                XrayResult.Partial -> Outcome.failure(DiagCode.BACKEND_START_FAILED, "${engine.label}: неполный запуск")
            }
        }

        fun healthy(): Boolean = synchronized(lock) {
            candidate === this && phase == HotspotState.RUNNING && rt.running()
        }

        override fun lastConfirmedServiceFirewall(): ServiceFirewallApplied? = synchronized(lock) {
            confirmedFirewall?.takeIf { healthy() }
        }

        override fun applyNewFlowFirewall(update: ServiceFirewallUpdate): Outcome<Unit> = synchronized(lock) {
            val confirmed = lastConfirmedServiceFirewall()
                ?: return@synchronized Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "сессия фаервола не активна")
            applyAdmission(rt, confirmed, update) { confirmedFirewall = it }
        }

        fun stats(): TrafficStats? = synchronized(lock) {
            if (candidate === this && phase == HotspotState.RUNNING && rt.running()) rt.traffic() else null
        }

        fun probe(): Outcome<Unit> = synchronized(lock) {
            startupProbe?.check(::healthy)
                ?: Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "${engine.label}: нет DNS активной сессии")
        }

        /** Retain the exact reservation and TUN after an uncertain stop. */
        fun stop(): Boolean = synchronized(lock) {
            if (candidate !== this) return@synchronized false
            if (phase == HotspotState.RESERVED || phase == HotspotState.STOPPED) {
                phase = HotspotState.STOPPED
                return@synchronized true
            }
            if (!canStop) return@synchronized false
            phase = HotspotState.QUARANTINED
            val result = rt.stop()
            if (result is XrayResult.Failed && result.kind == XrayFailureKind.CLEANUP) canStop = false
            if (result != XrayResult.Ok || rt.running() || rt.traffic() != null) return@synchronized false
            phase = HotspotState.STOPPED
            canStop = false
            true
        }

        fun releaseAfterTunClosed(verifiedClosed: Boolean): Boolean = synchronized(lock) {
            if (candidate !== this || phase != HotspotState.STOPPED || !verifiedClosed) return@synchronized false
            phase = HotspotState.RELEASED
            candidate = null
            true
        }
    }

    enum class HotspotState { RESERVED, RUNNING, STOPPED, QUARANTINED, RELEASED }

    /**
     * One-shot exclusive lease. A failed native start other than RUNNING
     * may have touched the TUN; a failed native stop is not proof of closure.
     * No retry of a possibly foreign native stop, and no force release.
     * Only the trusted app owner may confirm descriptor retirement.
     */
    inner class HotspotLease internal constructor(private val rt: XrayRuntime) {
        private var phase = HotspotState.RESERVED
        private var attempted = false

        fun state(): HotspotState = synchronized(lock) { phase }

        fun start(config: CompiledConfig, tun: TunInput): Boolean = synchronized(lock) {
            check(hotspot === this && phase == HotspotState.RESERVED && !attempted)
            require(tun.fd >= 0 && tun.mtu in 576..1500)
            if (foreign<Unit>(config) != null) return@synchronized false
            attempted = true
            // Native start can have effects before throwing. Conservatively
            // retain ownership on every ambiguous response.
            phase = HotspotState.QUARANTINED
            val payload = config.payloadForEngine().encodeToByteArray()
            val result = try {
                rt.start(payload, tun.fd, tun.mtu, tun.protector)
            } finally {
                payload.fill(0)
            }
            when {
                result == XrayResult.Ok -> {
                    phase = HotspotState.RUNNING
                    true
                }
                result is XrayResult.Failed && result.kind == XrayFailureKind.RUNNING -> {
                    // Native bridge explicitly rejected a competing owner.
                    // Do not call its global stop or use its stats.
                    phase = HotspotState.STOPPED
                    false
                }
                else -> false
            }
        }

        /** The bridge's traffic snapshot is a liveness observation only. */
        fun healthy(): Boolean = synchronized(lock) {
            hotspot === this && phase == HotspotState.RUNNING && rt.traffic() != null
        }

        /** Only a positively started exact lease is allowed to stop. */
        fun stop(): Boolean = synchronized(lock) {
            if (hotspot !== this) return@synchronized false
            when (phase) {
                HotspotState.RESERVED -> {
                    phase = HotspotState.STOPPED
                    true
                }
                HotspotState.STOPPED -> true
                HotspotState.RUNNING -> {
                    phase = HotspotState.QUARANTINED
                    if (rt.stop() != XrayResult.Ok || rt.traffic() != null) {
                        false
                    } else {
                        phase = HotspotState.STOPPED
                        true
                    }
                }
                HotspotState.QUARANTINED, HotspotState.RELEASED -> false
            }
        }

        /** The caller must close its exact TUN and independently verify
         * retirement first. This cannot clear a quarantined native start
         * or stop, and a stale handle cannot release a new owner. */
        fun releaseAfterTunClosed(verifiedClosed: Boolean): Boolean = synchronized(lock) {
            if (hotspot !== this || phase != HotspotState.STOPPED || !verifiedClosed) {
                return@synchronized false
            }
            phase = HotspotState.RELEASED
            hotspot = null
            true
        }
    }

    /**
     * D-189: mandatory payload evidence for the exact caller-owned session.
     * Hold the engine ownership lock through the bounded native DNS probe:
     * neither stop nor a replacement start can redirect it to another
     * session. This is not a raw WireGuard handshake timestamp.
     */
    fun probeSessionHealth(session: EngineSession, dns: DnsPolicy, timeoutMillis: Int): Outcome<Unit> = synchronized(lock) {
        if (current !== session || session.state() != EngineState.RUNNING || timeoutMillis !in 1..8_000) {
            return@synchronized Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "сессия проверки не подтверждена")
        }
        val rt = (runtime as? Outcome.Success)?.value
            ?: return@synchronized unavailable<Unit>()
        val (server, target) = XrayHealth.target(dns)
            ?: return@synchronized Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "нет DNS через туннель для обязательной пробы")
        val evidence = rt.probeDns(target, timeoutMillis)
        if (current !== session || session.state() != EngineState.RUNNING ||
            (evidence.outcome == DnsProbeOutcome.OK && evidence.receivedBytes <= 0)
        ) {
            return@synchronized Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "ответ активной сессии не подтверждён")
        }
        XrayHealth.outcome(server, evidence)
    }

    private fun ordinaryOwner(owner: EngineSession): Session? = synchronized(lock) {
        current?.takeIf { it === owner && !it.personal && it.state() == EngineState.RUNNING }
    }

    // D-209. Stop может пройти во время обмена. Поколение внутри моста
    // исключает подмену ядра между проверкой владельца и входом в JNI.
    private fun ask(owner: EngineSession, target: String, timeoutMillis: Int): DnsProbeResult? {
        val probe = ordinaryOwner(owner)?.dnsProbe ?: return null
        val answer = probe.ask(target, timeoutMillis)
        return answer.takeIf { ordinaryOwner(owner) != null && it.outcome != DnsProbeOutcome.NOT_RUNNING }
    }

    private fun unconfirmedDns() = Outcome.failure(DiagCode.HEALTH_CHECK_FAILED, "проба действующего сеанса не подтверждена")

    /** Проверка здоровья через сервер профиля (D-32). */
    fun probeHealth(owner: EngineSession, dns: DnsPolicy, timeoutMillis: Int): Outcome<Unit> {
        if (ordinaryOwner(owner) == null) return unconfirmedDns()
        val (server, target) = XrayHealth.target(dns) ?: return XrayHealth.skipped()
        val answer = ask(owner, target, timeoutMillis) ?: return unconfirmedDns()
        return XrayHealth.outcome(server, answer)
    }

    /** Прямой DNS (D-73). Системный резолвер не пробуется. */
    fun probeServerless(owner: EngineSession, dns: DnsPolicy, timeoutMillis: Int): Outcome<Unit> {
        if (ordinaryOwner(owner) == null) return unconfirmedDns()
        val (server, target) = XrayHealth.serverlessTarget(dns) ?: return Outcome.Success(Unit)
        val answer = ask(owner, target, timeoutMillis) ?: return unconfirmedDns()
        return XrayHealth.outcome(server, answer, via = XrayHealth.VIA_DIRECT)
    }

    /** Фиксированная проверка диспетчера Xray в режиме без сервера. */
    fun localRouteControl(owner: EngineSession, timeoutMillis: Int): DnsProbeResult? =
        ask(owner, "local-control://google", timeoutMillis)

    /** Не более трёх запросов в одном сеансе и одной сети (D-66). */
    fun probeIpv6(owner: EngineSession, active: () -> Boolean = { true }): Ipv6Check =
        XrayIpv6.probe { target ->
            if (!active()) null else ask(owner, target, XrayIpv6.TIMEOUT_MILLIS)?.takeIf { active() }
        }

    /**
     * Замер через туннель запущенной сессии (D-61): пинг, jitter и скорость
     * загрузки через сервер профиля ([XraySpeed]). Блокирует поток до
     * [XraySpeed.TIMEOUT_MILLIS].
     */
    fun speedTest(): Outcome<SpeedReport> {
        val rt = when (runtime) {
            is Outcome.Failure -> return unavailable()
            is Outcome.Success -> runtime.value
        }
        return XraySpeed.report(rt.speedTest(XraySpeed.TARGET, XraySpeed.PINGS, XraySpeed.MAX_BYTES, XraySpeed.MAX_TIME_MILLIS, XraySpeed.TIMEOUT_MILLIS))
    }

    /** D-198. Capture this exact engine owner, including across reconnects to the same profile.
     * As for probeSessionHealth, do not allow a replacement during the bounded JNI call.
     * Only the fixed D-61 destination is admitted. No native text crosses this boundary. */
    fun captureTransferProbe(profile: ProfileId): TransferProbe? = synchronized(lock) {
        val owner = current ?: return@synchronized null
        if (owner.compiled.profileId != profile || owner.state() != EngineState.RUNNING || owner.personal) return@synchronized null
        val rt = runtime.valueOrNull() ?: return@synchronized null
        TransferProbe {
            synchronized(lock) {
                if (current !== owner || owner.state() != EngineState.RUNNING) {
                    null
                } else {
                    val bytes = 64L * 1024
                    val result = rt.speedTest(XraySpeed.TARGET, 1, bytes, 4_000, 8_000)
                    when {
                        current !== owner || owner.state() != EngineState.RUNNING -> null
                        result.outcome != DnsProbeOutcome.OK -> result.outcome
                        result.pingMicros.size != 1 || result.receivedBytes != bytes -> DnsProbeOutcome.BAD_ANSWER
                        else -> DnsProbeOutcome.OK
                    }
                }
            }
        }
    }

    fun interface TransferProbe {
        fun measure(): DnsProbeOutcome?
    }

    /**
     * Объяснение решения (D-09) на наборе геоданных ядра ([XrayGeoResolver],
     * D-27). Ядро не запускается и не трогается; запущенному не мешает.
     */
    override fun explain(policy: RoutingPolicy, query: RouteQuery): Outcome<RouteDecision> {
        val rt = when (runtime) {
            is Outcome.Failure -> return unavailable()
            is Outcome.Success -> runtime.value
        }
        val geo = XrayGeoResolver(rt)
        val decision = RouteEvaluator(policy, geo).decide(query)
        return geo.failure?.let { Outcome.failure(it) } ?: Outcome.Success(decision)
    }

    /** Отказ моста → диагностика с кодом по виду отказа и текстом ядра в причине. */
    private fun <T> failed(r: XrayResult.Failed, message: String): Outcome<T> {
        val code = when (r.kind) {
            XrayFailureKind.CONFIG -> DiagCode.BACKEND_REJECTED_CONFIG
            XrayFailureKind.RUNNING -> DiagCode.BACKEND_ALREADY_RUNNING
            XrayFailureKind.START, XrayFailureKind.CONTRACT -> DiagCode.BACKEND_START_FAILED
            XrayFailureKind.CLEANUP -> DiagCode.BACKEND_NOT_AVAILABLE
        }
        return Outcome.failure(Diagnostic.error(code, message).withCause(r.cause(code)))
    }

    private fun <T> unavailable(): Outcome<T> {
        val reasons = (runtime as Outcome.Failure).errors
        return Outcome.failure(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "ядро Xray недоступно").copy(causes = reasons))
    }

    private fun <T> foreign(config: CompiledConfig): Outcome<T>? = when {
        config.backendId != capabilities.backendId ->
            Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "конфигурация для ${config.backendId}, а ядро — ${capabilities.backendId}")
        config.backendVersion != capabilities.backendVersion ->
            Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "конфигурация для Xray ${config.backendVersion}, а ядро — ${capabilities.backendVersion} (D-18)")
        else -> null
    }

    /** Учёт соединений моста (D-106); библиотека не загружена — нечего включать. */
    override fun setConnectionTracking(on: Boolean) {
        (runtime as? Outcome.Success)?.value?.setConnectionTracking(on)
    }

    override fun connections(): EngineConnections? = (runtime as? Outcome.Success)?.value?.connections()

    override fun desyncCounters(): DesyncCounters? = (runtime as? Outcome.Success)?.value?.desyncStats()

    override fun zapret2Stages(): Zapret2Stages? = (runtime as? Outcome.Success)?.value?.zapret2Stages()

    private inner class Session(
        override val compiled: CompiledConfig,
        private val rt: XrayRuntime,
        private var confirmedFirewall: ServiceFirewallApplied?,
        private val probeToken: Long,
        val personal: Boolean = false,
        private val canStop: Boolean = true,
        initialState: EngineState = EngineState.RUNNING,
    ) : EngineSession, NewFlowFirewallSession, ServiceProbeEngineSession, ServiceRouteEngineSession, PersonalVpnCleanupEvidence {
        val dnsProbe = try {
            if (personal || !canStop) null else rt.captureDnsProbe()
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }

        @Volatile
        override var requiresProcessRestart = !canStop
            private set

        @Volatile
        private var state = initialState

        @Volatile
        private var last = TrafficStats(0, 0)

        // A missing native core is terminal for this exact personal owner.
        // Never revive it merely because a later observation reports running.
        override fun state(): EngineState {
            if (!personal) return state
            return synchronized(lock) {
                if (state == EngineState.RUNNING && (current !== this || !nativeRunning())) state = EngineState.FAILED
                state
            }
        }

        private fun nativeRunning(): Boolean = try {
            rt.running()
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }

        override fun stats(): TrafficStats {
            return synchronized(lock) {
                if (current !== this || state() != EngineState.RUNNING) return@synchronized last
                if (!personal) {
                    rt.traffic()?.let { last = it }
                    return@synchronized last
                }
                val sample = try {
                    rt.traffic()
                } catch (_: Exception) {
                    null
                } catch (_: LinkageError) {
                    null
                }
                if (sample == null || !nativeRunning()) {
                    state = EngineState.FAILED
                } else {
                    last = sample
                }
                last
            }
        }

        override fun serviceProbeAvailable(): Boolean = synchronized(lock) {
            probeToken > 0 && current === this && state == EngineState.RUNNING
        }

        override fun setServiceRoute(host: String, candidate: ProfileId, ttlMillis: Long): Boolean = synchronized(lock) {
            if (!serviceProbeAvailable() || !validRouteHost(host) ||
                ttlMillis !in 1..ServiceRouteEngineSession.MAX_LEASE_MILLIS
            ) {
                return@synchronized false
            }
            val slot = compiled.serviceProbeCandidates.indexOfFirst { it.profileId == candidate }
            if (slot !in 0..3 || compiled.serviceProbeCandidates[slot].tag != "dppass:service-probe:$slot") return@synchronized false
            rt.setServiceRoute(probeToken, host, slot, ttlMillis.toInt())
        }

        override fun removeServiceRoute(host: String): Boolean = synchronized(lock) {
            serviceProbeAvailable() && validRouteHost(host) && rt.setServiceRoute(probeToken, host, -1, 0)
        }

        override fun clearServiceRoutes(): Boolean = synchronized(lock) {
            serviceProbeAvailable() && rt.clearServiceRoutes(probeToken)
        }

        private fun validRouteHost(host: String) = host.length in 1..253 && '.' in host && Host.normalizeDomain(host) == host

        override fun serviceCandidates(): List<CompiledServiceCandidate> =
            if (serviceProbeAvailable()) compiled.serviceProbeCandidates.toList() else emptyList()

        override suspend fun measureServiceEndpoint(host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement? =
            measureService(host, maxBytes, timeoutMillis, null)

        override suspend fun measureServiceCandidate(candidate: ProfileId, host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement? {
            val slot = compiled.serviceProbeCandidates.indexOfFirst { it.profileId == candidate }
            if (slot !in 0..3 || compiled.serviceProbeCandidates[slot].tag != "dppass:service-probe:$slot") return null
            return measureService(host, maxBytes, timeoutMillis, slot)
        }

        private suspend fun measureService(host: String, maxBytes: Int, timeoutMillis: Long, slot: Int?): ServiceEndpointMeasurement? {
            if (host.length !in 1..253 || '.' !in host || Host.normalizeDomain(host) != host ||
                maxBytes !in 1..ServiceProbeEngineSession.MAX_BYTES || timeoutMillis !in 1..ServiceProbeEngineSession.MAX_TIME_MILLIS
            ) {
                return null
            }
            return withContext(Dispatchers.IO) {
                if (!serviceProbeAvailable()) return@withContext null
                val result = if (slot == null) {
                    rt.measureServiceEndpoint(probeToken, host, maxBytes, timeoutMillis.toInt())
                } else {
                    rt.measureServiceCandidate(probeToken, slot, host, maxBytes, timeoutMillis.toInt())
                }
                result?.takeIf {
                    serviceProbeAvailable() && it.elapsedMillis in 1..timeoutMillis && it.streamBytes in 1..maxBytes
                }
            }
        }

        override fun lastConfirmedServiceFirewall(): ServiceFirewallApplied? = synchronized(lock) {
            confirmedFirewall.takeIf { current === this && state == EngineState.RUNNING }
        }

        override fun applyNewFlowFirewall(update: ServiceFirewallUpdate): Outcome<Unit> = synchronized(lock) {
            if (current !== this || state != EngineState.RUNNING) {
                return@synchronized Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "сессия фаервола не активна")
            }
            applyAdmission(rt, confirmedFirewall, update) { confirmedFirewall = it }
        }

        override suspend fun stop() {
            synchronized(lock) {
                // D-199. Повтор Stop допустим только для того же владельца.
                if (current !== this || state == EngineState.STOPPING || requiresProcessRestart) return
                val sample = !personal && state == EngineState.RUNNING
                state = EngineState.STOPPING
                try {
                    if (sample) {
                        try {
                            rt.traffic()?.let { last = it }
                        } catch (_: Exception) {
                            // Оставляем последний снимок. Сбой статистики не отменяет Stop.
                        } catch (_: LinkageError) {
                            // Отсутствие метода статистики не исключает доступности Stop.
                        }
                    }
                    val result = rt.stop()
                    if (result is XrayResult.Failed && result.kind == XrayFailureKind.CLEANUP) requiresProcessRestart = true
                    if (result == XrayResult.Ok && !rt.running() && rt.traffic() == null) {
                        state = EngineState.STOPPED
                        current = null
                    }
                } catch (_: LinkageError) {
                    requiresProcessRestart = true
                } finally {
                    if (state == EngineState.STOPPING) state = EngineState.FAILED
                }
            }
        }
    }

    private companion object {
        const val NO_TUN = -1
    }
}
