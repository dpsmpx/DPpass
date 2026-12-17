package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.config.LoadedConfig
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.RuleId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.DiagnosticReport
import com.dpsmpx.dppass.diagnostics.LogHistory
import com.dpsmpx.dppass.diagnostics.LogSink
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.engine.BackendCompiler
import com.dpsmpx.dppass.engine.CapabilityChecker
import com.dpsmpx.dppass.engine.DesyncTrick
import com.dpsmpx.dppass.engine.EngineCapabilities
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.LocalProxySpec
import com.dpsmpx.dppass.engine.ProxyEngine
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.engine.ServiceFirewallStarter
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.SystemTun
import com.dpsmpx.dppass.engine.TunInput
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.routing.AppPolicy
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RouteDecision
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingPolicy
import com.dpsmpx.dppass.routing.Rule
import com.dpsmpx.dppass.routing.SiteEntry
import com.dpsmpx.dppass.routing.SiteListKind
import com.dpsmpx.dppass.routing.SiteLists
import com.dpsmpx.dppass.routing.SiteListsChange
import com.dpsmpx.dppass.routing.SplitSites
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine
import com.dpsmpx.dppass.storage.StorageRecovery
import com.dpsmpx.dppass.subscriptions.FilterResult
import com.dpsmpx.dppass.subscriptions.ProfileFilter
import com.dpsmpx.dppass.subscriptions.RoutingBinding
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionCandidate
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.tunnel.PlatformTraits
import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelSpec
import com.dpsmpx.dppass.tunnel.TunnelSpecBuilder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.time.ZoneId

/**
 * Поднятый TUN → вход ядра: fd, MTU спецификации и защита сокетов ядра
 * от этого же TUN (D-25). `tunnel` и `engine` друг о друге не знают —
 * встречаются здесь.
 */
fun TunnelHandle.toTunInput(): TunInput = TunInput(fd, spec.mtu, SocketProtector(::protect))

/**
 * Фильтр серверов подписки по возможностям ядра: исключение — всегда с
 * предупреждением, путь — место записи в теле подписки (`entry[k]`).
 */
class EngineProfileFilter(private val caps: EngineCapabilities) : ProfileFilter {
    override fun filter(profiles: List<ServerProfile>, paths: List<String>): FilterResult {
        require(paths.size == profiles.size) { "путь — у каждого профиля" }
        val usable = mutableListOf<ServerProfile>()
        val notes = mutableListOf<Diagnostic>()
        for ((i, p) in profiles.withIndex()) {
            val problems = CapabilityChecker.checkProfile(p, caps, paths[i])
            if (problems.any { it.isError }) {
                notes += Diagnostic.warning(DiagCode.PROFILE_EXCLUDED_UNSUPPORTED, "сервер «${p.name}» исключён: ядро его не поддерживает", paths[i])
                    .copy(causes = problems)
            } else {
                usable += p
            }
        }
        return FilterResult(usable, notes)
    }
}

/**
 * Сборка ядра DPpass: один объект, через который `app/` (Android) и
 * `cli` (JVM) делают одно и то же. Платформенное — снаружи: ядро
 * прокси, хранилище, часы, приёмник журнала, черты платформы.
 *
 * Здесь нет ничего про Android и ничего про конкретное ядро.
 */
class DPpassCore(
    val compiler: BackendCompiler,
    val engine: ProxyEngine,
    store: BlobStore,
    val clock: Clock,
    private val selfPackage: String,
    private val platform: PlatformTraits,
    val logSink: LogSink = MemoryLogSink(),
    val policy: ConnectionPolicy = ConnectionPolicy(),
    /** Сброс хранилища, которое не читается (на Android — `StorageReset`); null — оболочка его не даёт. */
    private val storageRecovery: StorageRecovery? = null,
    /**
     * Что ещё оболочка знает о ядре — строки раздела «Engine» отчёта: на
     * Android — из чего собран набор геоданных (D-27).
     */
    private val engineDetails: List<Pair<String, String>> = emptyList(),
    /** Часовой пояс суток и расчётного периода учёта трафика (D-92): у оболочки — системный. */
    zone: () -> ZoneId = ZoneId::systemDefault,
) {
    val log: Logger = Logger("core", logSink, clock::nowMillis)
    private val quarantine = Quarantine(store, clock)
    val activation: ActivationService = ActivationService(compiler, engine, ActivationStore(store, quarantine), clock, performanceLog = log)
    val health: HealthBook = HealthBook(policy)

    /** Задержка до серверов по последнему замеру (D-41). */
    val latency: LatencyBook = LatencyBook()

    /** Серверы, не принявшие разбитый ClientHello (D-69): до перезапуска процесса. */
    val splitMemory: SplitMemory = SplitMemory()

    /** Хранение адаптивной модели (D-44). */
    private val stabilityStore = StabilityBook(store, quarantine)

    /** Адаптивная модель устойчивости (D-44): читается из хранилища один раз. */
    val stability: StabilityModel = stabilityStore.load().also { it.diagnostics.forEach(log::diagnostic) }.valueOrNull() ?: StabilityModel()
    private val loader = ConfigLoader()

    /** Сохранённые подписки: загрузка, идентификатор устройства, применение (D-33, D-36, D-39, D-42). */
    val subscriptions: SubscriptionService = SubscriptionService(SubscriptionBook(store, quarantine), this, clock)

    /** Политика пользователя: маршрутизация, DNS, приложения (D-38). */
    val userPolicy: PolicyService = PolicyService(PolicyStore(store, quarantine), this)

    /** Раздача туннеля другим устройствам (D-51): включена ли, порт, логин и пароль. */
    val share: ShareService = ShareService(ShareStore(store, quarantine))

    /** Доверенные устройства раздачи — подключение через другой DPpass (D-55). */
    val relays: RelayService = RelayService(RelayStore(store, quarantine), clock)

    /** Учёт трафика через сервер (D-92): сутки и расчётный период по сетям, порог мобильной сети. */
    val usage: UsageService = UsageService(UsageStore(store, quarantine), clock, zone)

    /** Подключение без VPN (D-95): локальный прокси с паролем на 127.0.0.1. */
    val localProxy: LocalProxyService = LocalProxyService(LocalProxyStore(store, quarantine))

    /** Анализатор соединений ядра и журнал уникальных соединений (D-106). */
    val analyzer: ConnectionAnalyzer = ConnectionAnalyzer(engine, store, quarantine, clock)

    /** B3 saved service policy intent and opt-in ephemeral aggregates. */
    val serviceProfiles = ServiceProfiles(store, clock)

    /** Explicit service-policy session binding; does not change ordinary starts by itself. */
    val serviceFirewall = ServiceFirewallController(serviceProfiles, engine as? ServiceFirewallStarter)

    /** In-memory scheduler and explicit session-bound executor; no automatic transport registered. */
    val serviceProbes = ServiceProbeScheduler(serviceProfiles)
    val serviceProbeExecutor = ServiceProbeExecutor(serviceProfiles, serviceProbes)
    val serviceProbeController = ServiceProbeController(
        serviceProfiles, serviceProbes, serviceProbeExecutor,
        configurationRevision = { activation.state.active?.revision },
    )

    fun restore(): List<Diagnostic> = activation.restore().also { it.forEach(log::diagnostic) }

    /** Android startup awaits ongoing activation, rather than reporting a transient race as fatal. */
    suspend fun restoreAwaitingActivation(): List<Diagnostic> =
        activation.restoreAwaitingActivation().also { it.forEach(log::diagnostic) }

    /**
     * Сброс хранилища — только действием пользователя (D-19), когда
     * сохранённое не прочитать: прежде всего `STORAGE_DATA_KEY_LOST`. Всё
     * сохранённое откладывается как есть, ключ данных создаётся заново,
     * состояние начинается с пустого; исходники — у пользователя.
     * Результат — куда отложено.
     */
    fun resetStorage(): Outcome<String> {
        val recovery = storageRecovery ?: return Outcome.failure(DiagCode.INTERNAL_ERROR, "сброс хранилища в этой оболочке не подключён")
        return when (val r = recovery.reset()) {
            is Outcome.Failure -> r.also { it.diagnostics.forEach(log::diagnostic) }
            is Outcome.Success -> {
                log.info("storage.reset", "moved_to" to r.value)
                Outcome.Success(r.value, restore())
            }
        }
    }

    /**
     * Активная конфигурация документом текущего формата (D-11); null —
     * активной нет. По умолчанию секреты заменены меткой: такой документ
     * можно показать, но не активировать. [ConfigWriter.Mode.FULL] — только
     * явным действием пользователя («экспорт с секретами»).
     */
    fun export(mode: ConfigWriter.Mode = ConfigWriter.Mode.REDACTED): String? = activation.state.activeConfig?.let { ConfigWriter.write(it, mode) }

    /**
     * Разбор документа. Отвергнутый импорт не сохраняется: исходник —
     * у пользователя (он его и передал); карантин — только для того,
     * что DPpass сам хранил и не смог прочитать.
     */
    fun load(text: String): Outcome<LoadedConfig> = loader.load(text).also { r ->
        r.diagnostics.forEach(log::diagnostic)
    }

    /** Документ пользователя → активная конфигурация (или отказ с сохранённой прежней). */
    suspend fun importAndActivate(text: String, preCheck: PreActivationCheck? = null): Outcome<ActivationResult> {
        val loaded = when (val l = load(text)) {
            is Outcome.Failure -> return l
            is Outcome.Success -> l.value
        }
        val r = activation.activate(loaded.ir, PolicyService.OWN_DOCUMENT, loaded.sourceChecksum, preCheck = preCheck)
        logActivation(r)
        return Outcome.Success(r)
    }

    /**
     * Кандидат подписки → активация. Маршрутизация и DNS — пользователя
     * (базовая конфигурация), если подписка не привязана к маршрутизации
     * поставщика явно. Подписка получает новую удачную ревизию только
     * после успешной активации.
     */
    suspend fun activateSubscription(
        base: ConfigIr, candidate: SubscriptionCandidate,
        expectedState: ActivationState? = null,
        relatedCommit: (() -> Outcome<Unit>)? = null,
        relatedBookBytes: ByteArray? = null,
        allowPartial: Boolean = false,
    ): Pair<Subscription, ActivationResult> {
        val ir = base.copy(
            profiles = candidate.profiles,
            routing = candidate.providerRouting ?: base.routing,
            dns = candidate.providerDns ?: base.dns,
        )
        val r = activation.activate(
            ir, "subscription:${candidate.subscription.id}#${candidate.revision.number}", candidate.revision.checksum,
            expectedState = expectedState, relatedCommit = relatedCommit, relatedBookBytes = relatedBookBytes,
            allowPartial = allowPartial,
        )
        logActivation(r)
        val sub = when (r) {
            is ActivationResult.Activated -> candidate.subscription.recordSuccess(candidate.revision, candidate.metadata)
            is ActivationResult.Rejected -> candidate.subscription.recordFailure(
                com.dpsmpx.dppass.subscriptions.FailedRevision(candidate.revision.checksum, clock.nowMillis(), r.diagnostics.first()),
            )
        }
        return sub to r
    }

    fun profileFilter(): ProfileFilter = EngineProfileFilter(compiler.capabilities)

    /**
     * План подключения; [preferred] — сервер, выбранный пользователем: первым
     * в плане (D-34). [regime] — режим сети по свежей проверке (D-64): только
     * порядок, без исключений.
     */
    fun plan(assessment: NetworkAssessment?, preferred: ProfileId? = null, regime: NetworkAssessment? = null): ConnectionPlan? {
        val ir = activation.state.activeConfig ?: return null
        return CandidatePlanner.plan(
            ir, compiler.capabilities, assessment, health, health.lastGood(), clock.nowMillis(), policy, preferred, latency::millis, stability, regime,
        )
    }

    /**
     * Серверы, которые под режимом [regime] чаще отказывали, чем работали
     * (D-64). Подключение к одному из них опровергает режим: белый список,
     * скорее всего, выключили.
     */
    fun failingUnder(regime: NetworkAssessment): Set<ProfileId> = stability.failingIn(NetworkContext.of(regime))

    suspend fun connect(
        assessment: NetworkAssessment?,
        checker: HealthChecker,
        tun: TunInput?,
        preferred: ProfileId? = null,
        /** Раздача туннеля другим устройствам (D-51); null — без раздачи. */
        share: ShareSpec? = null,
        /** Режим сети по свежей проверке (D-64): порядок плана и контекст опыта попыток. */
        regime: NetworkAssessment? = null,
        /** Разбивать ClientHello к серверу (D-68): выбор пользователя, по умолчанию — нет. */
        splitClientHello: Boolean = false,
        /** Сайты напрямую с разбиением (D-72): список пользователя, по умолчанию пуст. */
        splitSites: SplitSites = SplitSites.NONE,
        /** Подключение без VPN (D-95): локальный прокси вместо [tun]; null — через VPN. */
        local: LocalProxySpec? = null,
        /** TUN, который создаёт само ядро (Windows, D-97): вместо [tun]. */
        systemTun: SystemTun? = null,
        /**
         * Жёсткий выбор (D-113): подключаться только к [preferred], без запасных
         * кандидатов плана. Автопереключение выключено — сервер не меняется сам,
         * и отказ выбранного — отказ подключения, а не тихий переход на другой.
         */
        pinned: Boolean = false,
        /**
         * Optional local ordering of ALREADY eligible candidates. The
         * user-selected/pinned path never consults this extension.
         * Used by Android's generated server MLP; no server is added,
         * no excluded/backoff candidate can be revived.
         */
        rerank: ((ConnectionPlan) -> ConnectionPlan)? = null,
        pause: suspend (Long) -> Unit,
    ): ConnectionReport? {
        val configuration = activation.state
        val ir = configuration.activeConfig ?: return null
        val full = plan(assessment, preferred, regime) ?: return null
        val plan = if (pinned && preferred != null) {
            pinTo(full, preferred)
        } else {
            // Explicit user choice and allowlist-specific evidence retain
            // the original planner order. The optional model can only
            // permute equivalent adjacent slots, not replace profiles.
            val candidate = if (preferred == null &&
                (assessment ?: regime)?.restriction != com.dpsmpx.dppass.network.RestrictionClass.ALLOWLIST_LIKE
            ) {
                rerank?.invoke(full) ?: full
            } else {
                full
            }
            if (ServerAutoOrdering.accepts(full, candidate, health::of, health.lastGood())) {
                candidate
            } else {
                full
            }
        }
        val orchestrator = ConnectionOrchestrator(compiler, engine, checker, health, clock, log, policy, stability, assessment ?: regime, splitMemory, pause)
        val saved = serviceProfiles.state()
        if (saved is Outcome.Failure) return ConnectionReport.Failed(saved.errors.first(), emptyList(), plan)
        val serviceState = checkNotNull(saved.valueOrNull())
        val firewall = if (serviceState.firewallEnabled) {
            val scope = when {
                tun != null || systemTun != null -> ServiceFirewallScope.TUN_IP
                local != null -> ServiceFirewallScope.LOCAL_DESTINATION
                else -> return ConnectionReport.Failed(
                    Diagnostic.error(DiagCode.BACKEND_REJECTED_CONFIG, "нет поддерживаемого входа фаервола"), emptyList(), plan,
                )
            }
            ServiceFirewallStartRequest(serviceFirewall, scope, serviceState.revision)
        } else {
            null
        }
        val candidates = if (serviceState.alternativeProbesEnabled && serviceState.learningEnabled &&
            local != null && share == null && tun == null && systemTun == null && !splitClientHello && splitSites.isEmpty
        ) {
            compiler.eligibleServiceProbeCandidates(ir, full.attempts.map { it.profile.id })
        } else {
            emptyList()
        }
        val report = orchestrator.connect(ir, plan, tun, share, splitClientHello, splitSites, local, systemTun, firewall, candidates)
        if (report is ConnectionReport.Connected) {
            serviceFirewall.publish(report.firewall)
            return report.copy(configurationRevision = configuration.active?.revision)
        }
        return report
    }

    /**
     * Замер А/Б эксперимента с началом соединения (D-116): попытки — ядром
     * без TUN, поэтому только при выключенном туннеле (ядро одно на процесс).
     * Порядок попыток — криптографическая случайность (D-21).
     */
    fun desyncTrial(): DesyncTrial = DesyncTrial(compiler, engine, clock, log, SecureRandom()::nextInt)

    /** Наблюдатель сессии (D-44): Android-слой кормит его пробами (D-32). */
    fun supervisor(profileId: ProfileId, assessment: NetworkAssessment?): SessionSupervisor =
        SessionSupervisor(stability, profileId, NetworkContext.of(assessment))

    /**
     * Подтверждённая деградация сессии на [profileId] (D-44, D-58). Отказ —
     * в журнал здоровья: сервер перестаёт быть «последним удачным» и уходит
     * на паузу, и план без выбора пользователя начнёт с другого кандидата.
     *
     * Выбранный пользователем сервер ([preferred], D-34) молча не
     * заменяется (D-05): замена — первый кандидат плана без выбора, а
     * переход — с согласия пользователя; [autoSwitch] — согласие заранее.
     * [declined] — серверы, о которых пользователь ответил «Остаться».
     */
    fun degraded(
        profileId: ProfileId,
        reason: Diagnostic,
        preferred: ProfileId?,
        autoSwitch: Boolean,
        declined: Set<ProfileId> = emptySet(),
        /** Режим сети (D-64): замена — первая в плане по тому же режиму. */
        regime: NetworkAssessment? = null,
    ): Degradation {
        health.recordFailure(profileId, reason.code, clock.nowMillis())
        // Устройство раздачи (D-55) в активной конфигурации не значится — его не заменяют.
        val from = activation.state.activeConfig?.profiles?.firstOrNull { it.id == profileId }
        if (from == null || profileId != preferred || profileId in declined) return Degradation.Reconnect(reason)
        val to = plan(null, regime = regime)?.attempts?.firstOrNull { it.profile.id != profileId }?.profile ?: return Degradation.Reconnect(reason)
        return if (autoSwitch) Degradation.Switch(from, to, reason) else Degradation.Ask(from, to, reason)
    }

    /** План только из [id] (D-113); выбранного нет в плане — пустой с причиной, а не чужой сервер. */
    private fun pinTo(full: ConnectionPlan, id: ProfileId): ConnectionPlan {
        val only = full.attempts.filter { it.profile.id == id }
        if (only.isNotEmpty()) return full.copy(attempts = only)
        val why = full.excluded.firstOrNull { it.profileId == id }?.reason ?: "выбранный сервер сейчас не годится"
        return full.copy(
            attempts = emptyList(),
            verdict = full.verdict ?: DiagCode.NO_VIABLE_CANDIDATE,
            verdictMessage = "$why; другой сервер без вашего согласия не подставляется (D-113)",
        )
    }

    /**
     * Замена для [profileId], которую можно предложить пользователю (D-113):
     * первый кандидат плана без выбора, кроме него самого; null — предложить
     * нечего. Ничего не записывает: это вопрос, а не переход.
     */
    fun alternativeTo(profileId: ProfileId, regime: NetworkAssessment? = null): ServerProfile? =
        plan(null, regime = regime)?.attempts?.firstOrNull { it.profile.id != profileId }?.profile

    /** Сохранить адаптивную модель (D-44): вызывает сервис при остановке и периодически. */
    fun persistStability(): Outcome<Unit> = synchronized(stability) { stabilityStore.save(stability) }

    /** UI hint only: export revalidates the snapshot at execution time. */
    fun portableAdvisorExportAvailable(): Boolean = stability.portableAdvisor(clock.nowMillis()) != null

    /** UI hint only: import rechecks freshness and both local stores. */
    fun portableAdvisorIsFresh(preview: PortableSubscriptionPreview): Boolean =
        preview.advisorIsFresh(clock.nowMillis())

    /** Explicit offline import; callers must hold the platform archive gate. */
    fun importPortableAdvisor(preview: PortableSubscriptionPreview): Outcome<Unit> {
        val model = preview.advisor
            ?: return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "в архиве нет совместимой модели")
        return stability.importPortableAdvisor(model, clock.nowMillis(), stabilityStore::savePortableIfAbsent)
    }

    fun tunnelSpec(): Outcome<TunnelSpec>? = activation.state.activeConfig?.let(::tunnelSpecFor)

    fun tunnelSpecFor(ir: ConfigIr): Outcome<TunnelSpec> = TunnelSpecBuilder.build(ir, selfPackage, platform)

    /** Explicit personal VPN runtime, isolated from the active subscription. */
    fun personalVpnClientRuntime(pairs: PersonalVpnClientPairStore): PersonalVpnClientRuntime = PersonalVpnClientRuntime(this, pairs)

    /**
     * Конфигурация подключения через устройство раздачи (D-55): единственный
     * сервер — само устройство по найденному адресу [at]; маршрутизация и DNS
     * — те же, что у подписки (свой документ, если он действует, иначе
     * политика пользователя). Активация не меняется: устройство живёт в своём
     * списке, а подписки и свой документ — в своих.
     */
    fun relayConfig(device: RelayDevice, at: IpAddress): ConfigIr = userPolicy.baseFor(activation.state).copy(profiles = listOf(device.profile(at)))

    /**
     * Подключение через устройство раздачи (D-55): план из одного кандидата —
     * его выбрал пользователь, поэтому пауза после прошлого отказа его не
     * откладывает. Отказ устройства — отказ подключения: другие серверы
     * молча не подставляются (D-05) — пользователь просил именно это
     * устройство.
     */
    suspend fun connectVia(
        device: RelayDevice,
        at: IpAddress,
        checker: HealthChecker,
        tun: TunInput?,
        share: ShareSpec? = null,
        /** Без VPN (D-95): локальный прокси вместо [tun]. */
        local: LocalProxySpec? = null,
        /** TUN, который создаёт ядро (Windows, D-97), — вместо [tun]; сокеты ядра — к сети устройства (D-102). */
        systemTun: SystemTun? = null,
        pause: suspend (Long) -> Unit,
    ): ConnectionReport {
        val target = relays.checkTarget(device, at)
        if (target is Outcome.Failure) {
            val reason = target.errors.first()
            return ConnectionReport.Failed(reason, emptyList(), ConnectionPlan(emptyList(), emptyList(), reason.code, reason.message))
        }
        val ir = relayConfig(device, at)
        val plan = CandidatePlanner.plan(
            ir, compiler.capabilities, null, health, health.lastGood(), clock.nowMillis(), policy, device.profileId, latency::millis, stability,
        )
        log.info("relay_connect", "device" to Safe(device.id), "port" to device.port)
        val orchestrator = ConnectionOrchestrator(compiler, engine, checker, health, clock, log, policy, stability, null, pause = pause)
        val report = orchestrator.connect(ir, plan, tun, share, local = local, systemTun = systemTun)
        // Вход раздачи ответил, а данные не пошли (D-59): сбоит туннель того телефона, а не сервер.
        val failure = (report as? ConnectionReport.Failed)?.attempts?.singleOrNull()?.failure
        if (report !is ConnectionReport.Failed || failure == null || failure.code !in RELAY_HEALTH_CODES) return report
        val d = Diagnostic.error(
            DiagCode.RELAY_UPSTREAM_FAILED,
            "устройство раздачи приняло логин и пароль, но данные через него не идут: у DPpass на раздающем телефоне нет связи со своим сервером — проверьте подключение там",
        ).withCause(failure)
        log.diagnostic(d)
        return report.copy(reason = d)
    }

    /**
     * Почему соединение пошло бы так (D-09): решение по активной
     * конфигурации на геоданных ядра (D-27). null — активной конфигурации
     * нет; отказ — геоданные ядра не ответили. Блокирует поток: первое
     * обращение к коду geosite или geoip читает файл набора.
     */
    fun explain(query: RouteQuery): Outcome<RouteDecision>? = activation.state.activeConfig?.let { engine.explain(it.routing, query) }

    /** Список «Напрямую с разбиением» (D-72) против ядра: коды geosite — по набору геоданных (D-27). */
    fun checkSplitSites(sites: SplitSites): List<Diagnostic> = compiler.checkSplitSites(sites)

    /** Запись своего списка с geosite или geoip (D-93) — против набора ядра; null — код есть (или проверять нечем). */
    fun checkGeoEntry(entry: SiteEntry, path: String): Diagnostic? = when (entry) {
        is SiteEntry.GeoSite -> compiler.checkGeoCodes(listOf(entry.code), emptyList(), path).firstOrNull()
        is SiteEntry.GeoIp -> compiler.checkGeoCodes(emptyList(), listOf(entry.code), path).firstOrNull()
        else -> null
    }

    /** Профиль маршрутизации Happ (D-93) → что добавится в свои списки и что нет; коды geosite/geoip — против набора ядра. */
    fun parseHappRouting(text: String): Outcome<HappRoutingImport> = HappRouting.parse(text) { e -> checkGeoEntry(e, "happ")?.message }

    /** Профиль маршрутизации поставщика (D-94) → списки; коды geosite/geoip — против набора ядра, как у своих. */
    fun parseProviderProfile(text: String): Outcome<HappRoutingImport> = HappRouting.provider(text) { e -> checkGeoEntry(e, "provider")?.message }

    /** Списки поставщика, которые действуют у [sub], когда она применена (D-94): только с согласия и только разобранные. */
    fun providerListsOf(sub: Subscription): SiteLists {
        if (!sub.useProviderLists) return SiteLists.NONE
        return sub.providerProfile?.let { parseProviderProfile(it.text).valueOrNull()?.lists } ?: SiteLists.NONE
    }

    /** Подписка, чья ревизия применена сейчас; null — действует свой документ или ничего (D-94). */
    fun appliedSubscription(): Subscription? {
        val source = activation.state.active?.source ?: return null
        val st = subscriptions.state().valueOrNull() ?: return null
        return st.activeId?.let(st::find)?.takeIf { source.substringBefore('#') == "subscription:${it.id}" }
    }

    /**
     * Действуют ли маршрутизация и DNS поставщика (D-98): применённая
     * подписка к ним привязана, и её последняя принятая ревизия — документ
     * DPpass. null — действуют свои (политика или свой документ).
     */
    fun providerPolicyInEffect(): ProviderPolicyState? = appliedSubscription()
        ?.takeIf { it.binding == RoutingBinding.PROVIDER_ROUTING && it.providerPolicyOffered }
        ?.let(::ProviderPolicyState)

    /** Что с маршрутизацией и DNS поставщика у подписки [sub] (D-98) — для окна у неё. */
    fun providerPolicyStatus(sub: Subscription): ProviderPolicyStatus = when {
        sub.binding != RoutingBinding.PROVIDER_ROUTING -> ProviderPolicyStatus.OFF
        appliedSubscription()?.id != sub.id -> ProviderPolicyStatus.NOT_APPLIED
        !sub.providerPolicyOffered -> ProviderPolicyStatus.NOT_OFFERED
        else -> ProviderPolicyStatus.IN_USE
    }

    /** Действующие списки поставщика (D-94): у применённой подписки, если пользователь их включил. */
    fun activeProviderLists(): SiteLists = appliedSubscription()?.let(::providerListsOf) ?: SiteLists.NONE

    /** Списки поставщика подписки [sub] для экрана (D-94); null — поставщик профиля не присылал. */
    fun providerLists(sub: Subscription): ProviderListsView? {
        val current = sub.providerProfile ?: return null
        val parsed = parseProviderProfile(current.text)
        val previous = sub.previousProviderProfile?.let { parseProviderProfile(it.text).valueOrNull() }
        val now = parsed.valueOrNull()
        return ProviderListsView(
            subscription = sub.id,
            profile = now,
            problem = (parsed as? Outcome.Failure)?.errors?.first(),
            receivedAtMillis = current.receivedAtMillis,
            change = if (now != null && previous != null) SiteListsChange.between(previous.lists, now.lists) else null,
            previousAtMillis = sub.previousProviderProfile?.receivedAtMillis,
            inUse = sub.useProviderLists,
            applied = appliedSubscription()?.id == sub.id,
        )
    }

    /** Свои списки (D-93) — против набора ядра: все записи с кодом, которого нет. */
    fun checkSiteLists(lists: SiteLists): List<Diagnostic> = SiteListKind.entries.flatMap { kind ->
        lists[kind].entries.mapNotNull { checkGeoEntry(it, "${PolicyBuilder.LISTS_PATH}.${kind.wire}") }
    }

    /**
     * Попадает ли соединение в список «Напрямую с разбиением» (D-72): тот же
     * смысл, что у правила ядра — домен с поддоменами или список geosite на
     * наборе геоданных ядра (D-27). Для «Проверить маршрут»: список сильнее
     * документа и проверяется раньше него.
     */
    fun matchesSplitSites(query: RouteQuery, sites: SplitSites, apps: AppPolicy? = activation.state.activeConfig?.routing?.apps): Outcome<Boolean> {
        if (sites.isEmpty || query.domain == null) return Outcome.Success(false)
        // Приложение вне туннеля до ядра не доходит — списку там нечего решать.
        val pkg = query.packageName
        if (pkg != null && apps != null && !apps.includes(pkg)) return Outcome.Success(false)
        val probe = RoutingPolicy(rules = listOf(Rule(SPLIT_SITES_RULE, sites.conditions(), RouteAction.DIRECT)), defaultAction = RouteAction.PROXY)
        return engine.explain(probe, query.copy(packageName = null)).map { it.ruleId == SPLIT_SITES_RULE }
    }

    /**
     * Без сервера (D-73): серверов нет (ни подписки, ни своего документа),
     * устройство раздачи не выбрано, и туннелю есть что делать. Есть
     * серверы — подключение только через них: их отказ на этот режим не
     * переключает (D-05).
     */
    fun serverlessReady(sites: SplitSites, settings: ServerlessSettings, relaySelected: Boolean): Boolean =
        activation.state.activeConfig == null && !relaySelected && ServerlessMode.useful(sites, settings)

    /** Конфигурация режима без сервера — для TUN и «Проверить маршрут». */
    fun serverlessConfig(settings: ServerlessSettings, ipv4Only: Boolean = false): ConfigIr =
        ServerlessMode.config(settings, userPolicy.currentOrDefault(), ipv4Only)

    /**
     * Подключение без сервера (D-73): компиляция, проверка ядром, запуск и
     * [check] — проба DNS напрямую (с системным резолвером пробовать
     * нечего). Отказ пробы останавливает ядро: туннель, в котором имена не
     * резолвятся, хуже, чем его отсутствие. Отмена посреди пробы — тоже.
     */
    suspend fun connectServerless(
        tun: TunInput?,
        sites: SplitSites,
        settings: ServerlessSettings,
        /** TUN, который создаёт само ядро (Windows, D-97): вместо [tun]. */
        systemTun: SystemTun? = null,
        desync: DesyncTrick? = null,
        forceQuicTcp: Boolean = false,
        catchAllHttps: Boolean = false,
        byeDpiPort: Int? = null,
        byeDpiToken: String? = null,
        ipv4Only: Boolean = false,
        check: suspend (EngineSession, DnsPolicy) -> Outcome<Unit>,
    ): Outcome<EngineSession> {
        val plan = ServerlessMode.plan(settings, sites, userPolicy.currentOrDefault(), desync, forceQuicTcp, catchAllHttps, byeDpiPort, byeDpiToken, ipv4Only)
        log.info(
            "serverless",
            "rest" to Safe(settings.rest.wire),
            "dns" to Safe(settings.dns.wire),
            "apps" to Safe(settings.apps.wire),
            "n" to sites.size,
            "local_desync" to Safe(desync?.label ?: "off"),
            "local_backend" to Safe(
                if (byeDpiPort != null) {
                    "byedpi"
                } else if (desync != null) {
                    "zapret2"
                } else {
                    "serverless"
                },
            ),
            "dns_ipv4_only" to ipv4Only,
            "quic_force_tcp" to forceQuicTcp,
            "https_unmatched" to catchAllHttps,
        )
        require(tun == null || systemTun == null) { "TUN платформы и TUN ядра вместе (D-97)" }
        val compiled = when (val c = compiler.compileServerless(plan.copy(withTun = tun != null || systemTun != null, systemTun = systemTun))) {
            is Outcome.Failure -> return c
            is Outcome.Success -> c.also { it.diagnostics.forEach(log::diagnostic) }.value
        }
        (engine.validate(compiled) as? Outcome.Failure)?.let { return it }
        val session = when (val s = engine.start(compiled, tun)) {
            // TUN ядра не встал (D-97) — с той же причиной, что и с сервером.
            is Outcome.Failure -> return if (systemTun != null && s.errors.first().code == DiagCode.BACKEND_START_FAILED) {
                Outcome.failure(systemTunFailed(s.errors.first()))
            } else {
                s
            }
            is Outcome.Success -> s.value
        }
        val checked = try {
            check(session, plan.dns)
        } catch (e: CancellationException) {
            withContext(NonCancellable) { session.stop() }
            throw e
        }
        val failure = (checked as? Outcome.Failure)?.errors?.first() ?: return Outcome.Success(session)
        session.stop()
        return Outcome.failure(
            Diagnostic.error(
                failure.code,
                "без сервера DoH напрямую не ответил — имена не резолвятся; можно выбрать системный DNS: «Настройки» → «Без сервера» → «DNS»",
            ).withCause(failure),
        )
    }

    fun subscriptionNotes(result: UpdateResult): List<Diagnostic> = result.diagnostics.also { it.forEach(log::diagnostic) }

    /** Локальный отчёт (D-12): собирается на устройстве, наружу не отправляется. */
    fun report(extra: List<Diagnostic> = emptyList()): DiagnosticReport {
        val s = activation.state
        val logEvents = (logSink as? LogHistory)?.snapshot().orEmpty()
        return DiagnosticReport.Builder("DPpass diagnostic report")
            .section(
                "Engine",
                "backend" to compiler.capabilities.backendId,
                "version" to compiler.capabilities.backendVersion,
                *engineDetails.toTypedArray(),
            )
            .section(
                "Activation",
                "active_revision" to (s.active?.revision?.toString() ?: "none"),
                "active_profile" to (s.active?.profileId ?: "none"),
                "previous_revision" to (s.previous?.revision?.toString() ?: "none"),
                "history" to s.history.joinToString { "${it.revision}:${it.status}${it.failedStep?.let { st -> "@$st" } ?: ""}" },
            )
            .diagnostics(extra)
            .log(logEvents)
            .build()
    }

    private companion object {
        /** Отказы проверки здоровья (D-32): данные не пришли, «замерзли», проба не уложилась в срок. */
        val RELAY_HEALTH_CODES = setOf(DiagCode.ENDPOINT_UNREACHABLE, DiagCode.PAYLOAD_STALLED, DiagCode.HEALTH_CHECK_FAILED, DiagCode.TLS_HANDSHAKE_FAILED)

        /** Правило-проба списка «Напрямую с разбиением» (D-72): живёт только внутри [matchesSplitSites]. */
        val SPLIT_SITES_RULE = RuleId("split-sites")
    }

    internal fun logActivation(r: ActivationResult) {
        when (r) {
            is ActivationResult.Activated -> log.info("activated", "revision" to r.record.revision, "source" to Safe(r.record.source.substringBefore('#')))
            is ActivationResult.Rejected -> {
                log.warning("rejected", "revision" to r.record.revision, "step" to r.record.failedStep)
                r.diagnostics.forEach(log::diagnostic)
            }
        }
    }
}
