package com.dpsmpx.dppass.app

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.service.quicksettings.TileService
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.ui.Formats
import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.connection.ConnectionReport
import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.Degradation
import com.dpsmpx.dppass.connection.HealthChecker
import com.dpsmpx.dppass.connection.NetworkContext
import com.dpsmpx.dppass.connection.PersonalVpnClientRuntime
import com.dpsmpx.dppass.connection.PersonalVpnRecoveryCoordinator
import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayPersistent
import com.dpsmpx.dppass.connection.PersonalVpnRelayRecoveryHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayRuntimeOwner
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.connection.ServerlessSettings
import com.dpsmpx.dppass.connection.ServiceExecutor
import com.dpsmpx.dppass.connection.ServiceFlowSampler
import com.dpsmpx.dppass.connection.ServiceProbeScope
import com.dpsmpx.dppass.connection.SessionSupervisor
import com.dpsmpx.dppass.connection.StabilityObservation
import com.dpsmpx.dppass.connection.UsageMeter
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.connection.Zapret2Hostlist
import com.dpsmpx.dppass.connection.toTunInput
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.Ids
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.DesyncTrick
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.PersonalVpnCleanupEvidence
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.Zapret2Stages
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.engine.xray.XrayResult
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.network.NetworkChangeChecks
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.SplitSites
import com.dpsmpx.dppass.tunnel.Ipv6Mode
import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelOwner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection

/**
 * Сервис туннеля в процессе приложения (D-17, D-30): foreground с типом
 * `specialUse`, TUN по `TunnelSpec`, ядро Xray на его fd.
 *
 * Запуск: активная конфигурация → `AndroidTunnelProvider.establish` →
 * `toTunInput()` → `DPpassCore.connect`. Кандидаты перебираются по плану
 * (D-15), сервер, выбранный пользователем, — первым (D-34); каждый
 * проверяется по полезной нагрузке — запросом DNS через сервер профиля к
 * DNS-серверу конфигурации (D-32). Ни один не прошёл — TUN закрывается и
 * сервис останавливается с причиной: TUN без ядра «съел» бы весь трафик
 * устройства.
 *
 * Жизненный цикл (D-40): пока туннель нужен — `START_STICKY`, и после
 * гибели процесса система запускает сервис заново без интента; always-on
 * VPN запускает его действием `android.net.VpnService`. В обоих случаях
 * поднимается последняя активная конфигурация (D-07). Остановка
 * пользователем — `START_NOT_STICKY`.
 *
 * Пока туннель поднят: сеть под ним — `setUnderlyingNetworks` по сети без
 * VPN, выбранной [NetworkCheck.underlying] (система и приложения видят её
 * тип и тарификацию); счётчики
 * ядра раз в секунду → [TunnelState.traffic], уведомление — реже и только
 * при включённом экране ([NotificationPace]).
 *
 * Раздача другим устройствам (D-51), если пользователь её включил: входы
 * ядра на адресах интерфейсов раздачи ([TetherInterfaces]); пока туннель
 * поднят, набор интерфейсов опрашивается, и при смене туннель
 * переподключается с новыми входами.
 *
 * Остановка — сначала ядро, потом fd TUN (fd принадлежит платформе, D-25):
 * действием [ACTION_STOP], при `onRevoke` (пользователь отозвал VPN или
 * включил другой) и в `onDestroy`. [ACTION_RECONNECT] — остановка и новый
 * запуск: другой выбранный сервер, новая конфигурация.
 *
 * Сбой выбранного сервера (D-58): ответы на вопрос [ServerSwitch] —
 * [ACTION_SWITCH] (замена становится выбранной, переподключение) и
 * [ACTION_KEEP] («Остаться»: не спрашивать о нём до остановки туннеля).
 *
 * Смена сети под туннелем (D-67): режим сети сессии берётся заново, а через
 * паузу новая сеть проверяется — если пользователь не выключил это в
 * настройках ([AppPrefs.checkOnNetworkChange]).
 */
class DPpassVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** Состояние туннеля меняется только под этим замком: запуск и остановка не пересекаются. */
    private val state = Mutex()

    /**
     * Остановка и запуск — по очереди, целиком: следующее переподключение
     * начинается, когда прежнее закончилось. Журнал 19.10.2026: пользователь
     * выбирал серверы один за другим, новое подключение начиналось, пока
     * прежнее ещё стояло в пробе здоровья, — и все его попытки получили
     * «ядро уже запущено». Порядок замков: этот — снаружи, [state] — внутри.
     */
    private val lifecycle = Mutex()

    /**
     * Переподключения в очереди [lifecycle]: пока ждут, новых выборов может
     * прийти несколько — подключается только последний, промежуточные лишь
     * останавливают прежнее.
     */
    private val restarts = AtomicInteger()

    // Only the isolated developer package uses this owner. An abandoned
    // owner stays in the process slot for an explicit Stop retry.
    @Volatile private var personalStopping = false

    @Volatile private var personalRevoked = false
    private var candidateOwner: V2FlyTunOwner? = null
    private var connecting: Job? = null

    @Volatile private var session: EngineSession? = null

    // Включает интервал от запроса Start до передачи точной сессии из ядра.
    @Volatile private var ordinaryXray = false
    private var rootRuntime: RootRuntimeHandle? = null
    private var rootWatch: Job? = null

    private val tunnel = TunnelOwner()
    private var ticker: Job? = null

    // Keep a short-session diagnostic baseline outside the 30-second ticker.
    // Shutdown records it before stopping Xray; no destination information.
    private data class Zapret2FinalState(
        val session: EngineSession,
        val counters: Zapret2FinalCounter,
        val startedMillis: Long,
        val initialStages: Zapret2Stages?,
    )

    @Volatile private var zapret2FinalState: Zapret2FinalState? = null
    private data class LocalPathState(
        val session: EngineSession, val backend: String,
        val startedMillis: Long, val baseline: LocalPathSample,
    )

    @Volatile private var localPathState: LocalPathState? = null
    private var supervisor: Job? = null
    private var shareWatch: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    /** Пауза после смены сети и проверка новой (D-67); новая смена отменяет прежнюю. */
    @Volatile
    private var changeCheck: Job? = null

    /**
     * Смены сети (D-67) — на всё время работы сервиса, а не одной сессии:
     * переподключение посреди паузы после смены (наблюдатель, раздача) не
     * отменяет проверку новой сети и не делает её «сетью подключения».
     * Сервис уходит — уходит и ожидающая проверка (`scope.cancel`).
     */
    private var changes: NetworkChangeChecks? = null

    /** Тип последней сети под туннелем — для `network_changed from=…` и после переподключения. */
    @Volatile
    private var underlyingType = NetworkType.NONE

    /**
     * Режим сети сессии (D-64): берётся при подключении и заново — при смене
     * сети и после проверки новой (D-67). Пишут колбэк сети и проверка,
     * читает наблюдатель сессии.
     */
    @Volatile
    private var sessionRegime: SessionNetworkRegime? = null

    private data class SessionNetworkRegime(val handle: Long?, val assessment: NetworkAssessment?)
    private val probeEpoch = NetworkProbeEpoch()

    /**
     * Сервер, который держит сессия при выключенном автопереключении (D-113),
     * если пользователь не выбрал свой: тот, к которому подключились. Сбрасывается
     * выбором пользователя и остановкой сервиса.
     */
    @Volatile
    private var pinned: ProfileId? = null

    /** Подключение через устройство раздачи (D-55): сеть под ним — своя, «сеть пропала» к нему не относится. */
    @Volatile
    private var viaRelay = false

    /** Восстановление после пропажи сети или отказа (D-113): ждёт сеть, переподключает тем же сервером. */
    @Volatile
    private var recovery: Job? = null

    /** Серверы, о которых пользователь ответил «Остаться» (D-58): до остановки туннеля, то есть этого сервиса. */
    private val declined: MutableSet<ProfileId> = Collections.synchronizedSet(HashSet())

    private var recoveryPermit = false
    private var comparisonOwner: String? = null

    override fun onCreate() {
        super.onCreate()
        recoveryPermit = if (PersonalVpnAndroidService.enabled(this)) {
            AppGraph.storageRecovery.acquirePersonalVpnClient()
        } else {
            xrayCleanup.pending() == null && AppGraph.storageRecovery.acquireTunnel()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!recoveryPermit) {
            val slot = if (PersonalVpnAndroidService.enabled(this)) personalCleanup else xrayCleanup
            val pending = if (intent?.action == ACTION_STOP) slot.pending() else null
            if (pending != null) {
                AppGraph.scope.launch {
                    try {
                        slot.retry(pending)
                    } finally {
                        stopSelf(startId)
                    }
                }
            } else {
                stopSelf(startId)
            }
            return START_NOT_STICKY
        }
        val freshRequest = (flags and (START_FLAG_REDELIVERY or START_FLAG_RETRY)) == 0
        if (packageName == "com.dpsmpx.dppass.personalvpn") {
            if (!PersonalVpnAndroidService.enabled(this)) {
                stopSelf(startId)
                return START_NOT_STICKY
            }
            return personalClientCommand(intent, freshRequest, startId)
        }
        if (packageName == "com.dpsmpx.dppass.v2fly") {
            return candidateCommand(intent?.action, freshRequest, startId)
        }
        val comparisonId = intent?.getStringExtra(EXTRA_COMPARISON_OWNER)
        val comparisonStart = intent?.action == ACTION_COMPARISON_START
        if ((comparisonId != null && !NetworkComparison.owns(comparisonId)) || (comparisonStart && (!freshRequest || comparisonId == null))) {
            if (!TunnelState.status.value.busy) stopSelf(startId)
            return START_NOT_STICKY
        }
        if (NetworkComparison.running && comparisonId == null && intent?.action != ACTION_STOP) {
            if (!TunnelState.status.value.busy) stopSelf(startId)
            return START_NOT_STICKY
        }
        if (comparisonStart) {
            if (TunnelState.status.value != TunnelStatus.Idle) {
                if (!TunnelState.status.value.busy) stopSelf(startId)
                return START_NOT_STICKY
            }
            comparisonOwner = comparisonId
        }
        val backend = if (comparisonStart) {
            Zapret2Backend.of(intent.getStringExtra(EXTRA_COMPARISON_BACKEND))
        } else {
            AppPrefs(this).zapret2Backend
        }
        val restartPolicy = if (backend.rooted || comparisonOwner != null) START_NOT_STICKY else START_STICKY
        when (intent?.action) {
            ACTION_SWITCH -> {
                ServerSwitch.clear(this)
                if (!admitStart(backend, requestedRoot = null)) return restartPolicy
                // Выбор пользователя — новый сервер: прежнее восстановление и закрепление ни к чему (D-113).
                cancelRecovery()
                pinned = null
                val to = intent.getStringExtra(EXTRA_PROFILE)?.takeIf(Ids::isValid)?.let(::ProfileId)
                if (!startInForeground(TunnelStatus.Connecting(null))) return START_NOT_STICKY
                restarts.incrementAndGet()
                scope.launch {
                    val core = AppGraph.core(this@DPpassVpnService)
                    if (core.activation.state.activeConfig == null) core.restoreAwaitingActivation()
                    // Конфигурация могла смениться, пока вопрос висел: замена — только из действующей,
                    // иначе — переподключение с прежним выбором (пользователь просил рабочее соединение).
                    if (to != null && core.activation.state.activeConfig?.profiles?.any { it.id == to } == true) {
                        AppPrefs(this@DPpassVpnService).selectedServer = to
                        core.log.info("server_switched", "to" to Safe(to.value), "by" to Safe("user"))
                    } else {
                        core.log.info("server_switch_stale")
                    }
                    restart(backend)
                }
                return START_STICKY
            }
            ACTION_KEEP -> {
                ServerSwitch.clear(this)
                intent.getStringExtra(EXTRA_PROFILE)?.takeIf(Ids::isValid)?.let { id ->
                    declined += ProfileId(id)
                    DeviceLog.log.info("server_switch_declined", "profile" to Safe(id))
                }
                if (TunnelState.status.value.busy) return restartPolicy
                // Ответ пришёл, когда туннеля уже нет: сервису нечего делать.
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_STOP -> {
                if (comparisonId == null) comparisonOwner?.let(NetworkComparison::userStopped)
                DeviceLog.log.info("service_stop_requested")
                cancelRecovery()
                TunnelState.set(TunnelStatus.Stopping)
                announce()
                scope.launch {
                    lifecycle.withLock {
                        if (shutdown()) {
                            TunnelState.set(TunnelStatus.Idle)
                            announce()
                            stopSelf()
                        } else {
                            reportShutdownFailure()
                        }
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_RECONNECT -> {
                // Переподключение по выбору пользователя (сервер, «Автоматически») — прежнее закрепление не действует (D-113).
                val byUser = intent.getBooleanExtra(EXTRA_BY_USER, false)
                if (intent.hasExtra(EXTRA_SUBSCRIPTION_REVISION) || intent.hasExtra(EXTRA_SUBSCRIPTION_TICKET)) {
                    val snapshot = TunnelState.snapshot()
                    val revision = intent.getLongExtra(EXTRA_SUBSCRIPTION_REVISION, -1L)
                    val nonce = intent.getStringExtra(EXTRA_SUBSCRIPTION_TICKET)
                    val eligible = freshRequest && !byUser && SubscriptionReconnectGuard.current(
                        revision, snapshot, backend, AppPrefs(this).selectedRelay != null,
                    )
                    // Consume only the matching command, even if the tunnel or
                    // active configuration changed after dispatch.
                    val config = if (eligible) AppGraph.core(this).activation.state.activeConfig else null
                    if (!subscriptionReconnectTickets.consume(nonce, revision, config) || !eligible) {
                        DeviceLog.log.info("subscription_reconnect_stale")
                        // A delayed update must not start a new stopped session.
                        if (!snapshot.status.busy && snapshot.status != TunnelStatus.Stopping) {
                            stopSelf(startId)
                            return START_NOT_STICKY
                        }
                        return restartPolicy
                    }
                }
                val requestedRoot = if (byUser && freshRequest) intent.getStringExtra(EXTRA_ROOT_BACKEND) else null
                if (!admitStart(backend, requestedRoot)) return restartPolicy
                if (byUser) {
                    cancelRecovery()
                    pinned = null
                }
                DeviceLog.log.info("service_reconnect", "by" to Safe(if (byUser) "user" else "service"))
                if (!startInForeground(TunnelStatus.Connecting(null))) return START_NOT_STICKY
                restarts.incrementAndGet()
                scope.launch { restart(backend) }
                return restartPolicy
            }
        }
        // Свой запуск, always-on (действие VpnService) или перезапуск после гибели процесса (интента нет).
        if (comparisonStart && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && (isAlwaysOn || isLockdownEnabled)) {
            if (startInForeground(TunnelStatus.Connecting(null))) {
                fail(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.local_backend_root_always_on)))
            }
            return START_NOT_STICKY
        }
        val requestedRoot = intent?.takeIf { freshRequest && (it.action == ACTION_START || comparisonStart) }?.getStringExtra(EXTRA_ROOT_BACKEND)
        if (!admitStart(backend, requestedRoot)) return restartPolicy
        DeviceLog.log.info("service_start", "by" to Safe(if (intent == null) "restart" else intent.action ?: "app"))
        if (!startInForeground(TunnelStatus.Connecting(null))) return START_NOT_STICKY
        scope.launch { lifecycle.withLock { start(backend) } }
        return restartPolicy
    }

    /** D-186: isolated opt-in debug package; no ordinary start, sticky restart or fallback. */
    private fun personalClientCommand(intent: Intent?, fresh: Boolean, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                if (personalStopping && TunnelState.status.value == TunnelStatus.Stopping) return START_NOT_STICKY
                personalStopping = true
                personalClientTickets.clear()
                TunnelState.set(TunnelStatus.Stopping)
                announce()
                scope.launch {
                    lifecycle.withLock {
                        if (shutdownPersonalConfirmed()) {
                            TunnelState.set(TunnelStatus.Idle)
                            announce()
                            stopSelf()
                        } else {
                            reportPersonalCleanupFailure()
                        }
                    }
                }
            }
            ACTION_PERSONAL_CLIENT -> {
                val before = TunnelState.snapshot()
                val expected = if (fresh) personalClientTickets.take(intent.getStringExtra(EXTRA_PERSONAL_CLIENT), before) else null
                if (expected == null || before.status != TunnelStatus.Idle) {
                    if (!TunnelState.status.value.busy && TunnelState.status.value != TunnelStatus.Stopping && !tunnel.present) stopSelf(startId)
                    return START_NOT_STICKY
                }
                personalStopping = false
                personalRevoked = false
                if (!startInForeground(TunnelStatus.Connecting(null))) return START_NOT_STICKY
                if (!TunnelState.setIfCurrent(before, TunnelStatus.Connecting(null))) {
                    if (!TunnelState.status.value.busy && TunnelState.status.value != TunnelStatus.Stopping && !tunnel.present) stopSelf(startId)
                    return START_NOT_STICKY
                }
                announce()
                scope.launch {
                    lifecycle.withLock {
                        if (personalStopping || TunnelState.status.value !is TunnelStatus.Connecting) return@withLock
                        state.withLock {
                            connecting = scope.launch {
                                try {
                                    connectPersonalClient(expected)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (_: Exception) {
                                    personalClientFailure(
                                        Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.personal_vpn_client_start_failed)),
                                    )
                                }
                            }
                        }
                    }
                }
            }
            else -> if (!TunnelState.status.value.busy && !tunnel.present) stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun personalClientFailure(reason: Diagnostic) {
        val before = TunnelState.snapshot()
        if (personalStopping || before.status == TunnelStatus.Stopping) return
        val failed = personalFailureStatus(reason)
        if (!TunnelState.failPersonal(before, failed)) return
        AppGraph.core(this).log.diagnostic(reason)
        announce()
        if (failed.busy) startInForeground(failed) else stopSelf()
    }

    private fun beginPersonalRecovery(expected: TunnelState.StatusSnapshot): TunnelState.StatusSnapshot? {
        val next = TunnelState.beginPersonalRecovery(
            expected, TunnelStatus.Connecting(getString(R.string.personal_vpn_client_recovering)),
        ) ?: return null
        announce()
        startInForeground(next.status)
        return next
    }

    /** Withdraw CONNECTED before a terminal stop, not after a possibly
     * blocking native call. Only the exact failed revision may be finalized. */
    private suspend fun terminatePersonalRoute(expected: TunnelState.StatusSnapshot, owned: EngineSession, reason: Diagnostic) {
        if (personalStopping || session !== owned) return
        val pending = TunnelState.beginPersonalFailure(
            expected,
            TunnelStatus.Failed(
                reason,
                trafficBlocked = tunnel.present && !tunnel.closeUncertain && !personalRevoked,
                personalCleanup = PersonalCleanup.RETRY,
            ),
        ) ?: return
        announce()
        startInForeground(pending.status)
        val stopped = stopPersonalRoute(owned)
        if (personalStopping) return
        val failed = personalFailureStatus(reason, stopFailed = !stopped)
        if (!TunnelState.finishPersonalFailure(pending, failed)) return
        AppGraph.core(this).log.diagnostic(failed.reason)
        announce()
        if (failed.busy) startInForeground(failed) else stopSelf()
    }

    private suspend fun stopPersonalRoute(owned: EngineSession): Boolean = withContext(NonCancellable) {
        state.withLock {
            if (session !== owned) return@withLock false
            val stopped = try {
                owned.stop()
                owned.state() == EngineState.STOPPED
            } catch (_: Exception) {
                false
            }
            if (stopped) session = null
            stopped
        }
    }

    /**
     * One coroutine owns initial connection and every reattach. The TUN
     * is established once; only a confirmed STOPPED session may be
     * replaced. Stop/revoke cancels and joins this job before TUN close.
     */
    private suspend fun connectPersonalClient(request: PersonalVpnClientStartTickets.Request) {
        var expected = request.assignment
        fun refused() = personalClientFailure(Diagnostic.error(DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_client_start_failed)))
        fun lost() = personalClientFailure(Diagnostic.error(DiagCode.PAYLOAD_STALLED, getString(R.string.personal_vpn_client_network_lost)))
        if (personalStopping || VpnService.prepare(this) != null ||
            (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && (isAlwaysOn || isLockdownEnabled)) ||
            processRootRuntimeCoordinator.prepareForConnection().isFailure
        ) {
            refused()
            return
        }
        val graph = AppGraph.graph(this)
        val runtime = graph.core.personalVpnClientRuntime(graph.personalVpnClient)
        val job = currentCoroutineContext().job
        fun active() = job.isActive && !personalStopping
        val manager = getSystemService(ConnectivityManager::class.java)
        fun current(network: Network): Boolean = try {
            val caps = manager.getNetworkCapabilities(network)
            active() && caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                NetworkCheck.underlying(this).network == network
        } catch (_: Exception) { false }

        val network = NetworkCheck.underlying(this).network
        if (network == null || !current(network)) {
            refused()
            return
        }
        var epoch = PersonalVpnClientNetworkEpoch(network, ::active, ::current)
        val initial = runtime.prepare(expected.serverId).valueOrNull()
        if (initial == null || initial.assignment != expected) {
            refused()
            return
        }
        var prepared: PersonalVpnClientRuntime.Prepared = initial
        val handle = withContext(NonCancellable) {
            val opened = if (epoch.current()) {
                AndroidTunnelProvider(this@DPpassVpnService, network).establish(initial.tunnelSpec).valueOrNull()
            } else {
                null
            }
            if (opened != null) tunnel.replace(opened)
            opened
        }
        if (handle == null) {
            refused()
            return
        }
        val relay = request.relay
        if (relay != null && !relay.directFirst) {
            connectPersonalRelay(runtime, initial, relay, handle, epoch, ::current, ::active)
            return
        }
        val auto = PersonalVpnAutoRoute(relay)
        val window = PersonalVpnClientRecoveryWindow()
        while (active()) {
            currentCoroutineContext().ensureActive()
            val attempt = epoch
            val physical = attempt.network
            val candidate = prepared
            val before = TunnelState.snapshot()
            if (before.status !is TunnelStatus.Connecting || !attempt.current() ||
                candidate.assignment != expected || candidate.tunnelSpec != handle.spec
            ) {
                lost()
                return
            }
            val bound = object : TunnelHandle by handle {
                override fun protect(socketFd: Int): Boolean =
                    attempt.protect(socketFd) { fd ->
                        handle.protect(fd) && RelayNetworks.bind(physical, fd)
                    }
            }
            // Capture ownership at native start, before any health callback.
            // Personal shutdown joins this worker before reading session.
            var probed: EngineSession? = null
            val result = runtime.connect(
                candidate, bound,
                HealthChecker { owned, _ ->
                    withContext(Dispatchers.IO) { graph.engine.probeSessionHealth(owned, candidate.dnsPolicy, 8_000) }
                },
                { owned ->
                    probed = owned
                    check(session == null)
                    session = owned
                },
                attempt::current,
            ).valueOrNull()
            val connected = when (result) {
                is ConnectionReport.Connected -> {
                    auto.retire()
                    result
                }
                is ConnectionReport.Failed -> {
                    val tested = probed
                    val stopped = tested?.state()
                    if (tested != null && stopped == EngineState.STOPPED && session === tested) session = null
                    val exactFailure = result.attempts.singleOrNull()?.failure?.code
                    val fresh = runtime.prepare(expected.serverId).valueOrNull()
                    val fallback = auto.take(
                        exactFailure, stopped,
                        attempt.current() && runtime.pairCurrent(candidate) && TunnelState.snapshot() == before &&
                            session == null && fresh != null && fresh.assignment == expected && fresh.tunnelSpec == handle.spec,
                    )
                    if (fallback != null && attempt.current() && TunnelState.snapshot() == before && session == null) {
                        connectPersonalRelay(runtime, candidate, fallback, handle, attempt, ::current, ::active)
                        return
                    }
                    personalClientFailure(result.reason)
                    return
                }
                null -> {
                    auto.retire()
                    refused()
                    return
                }
            }
            val owned = connected.session
            val connectedStatus = withContext(NonCancellable) {
                state.withLock {
                    if (!active() || !attempt.current() || !runtime.pairCurrent(candidate) ||
                        owned.state() != EngineState.RUNNING || !attempt.current() || session !== owned
                    ) {
                        null
                    } else {
                        session = owned
                        TunnelState.publishPersonalConnected(
                            before,
                            TunnelStatus.Connected(
                                connected.profileId, getString(R.string.personal_vpn_client_direct_active),
                                graph.core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(),
                                path = TunnelStatus.Path.PERSONAL_DIRECT,
                            ),
                        )
                    }
                }
            }
            if (connectedStatus == null) {
                withContext(NonCancellable) {
                    state.withLock {
                        if (session == null) session = owned
                        owned.stop()
                        if (session === owned && owned.state() == EngineState.STOPPED) session = null
                    }
                }
                if (active()) lost()
                return
            }
            if (!active()) return
            announce()
            startInForeground(TunnelState.status.value)
            val meter = TrafficMeter(averageMillis = 5_000)
            val pace = NotificationPace()
            while (active() && session === owned && TunnelState.snapshot() == connectedStatus &&
                attempt.current() && runtime.pairCurrent(candidate) && owned.state() == EngineState.RUNNING
            ) {
                val traffic = meter.sample(owned.stats(), Clock.MONOTONIC.nowMillis())
                if (!active() || !attempt.current() || !runtime.pairCurrent(candidate) ||
                    session !== owned || owned.state() != EngineState.RUNNING || !TunnelState.personalTraffic(connectedStatus, traffic)
                ) {
                    break
                }
                if (pace.tick(getSystemService(PowerManager::class.java).isInteractive) && TunnelState.snapshot() == connectedStatus) {
                    startInForeground(connectedStatus.status, traffic)
                }
                delay(1_000)
            }
            if (!active()) return
            val oldStatus = connectedStatus
            if (TunnelState.snapshot() != oldStatus || session !== owned) return
            // Retry only after explicit network loss and a confirmed old
            // session stop. Worker failure on a live network is terminal.
            attempt.current()
            val networkLost = attempt.networkLost
            attempt.retire()
            if (!networkLost || !runtime.pairCurrent(candidate)) {
                terminatePersonalRoute(
                    oldStatus, owned,
                    Diagnostic.error(DiagCode.PAYLOAD_STALLED, getString(R.string.personal_vpn_client_network_lost)),
                )
                return
            }
            val recovering = beginPersonalRecovery(oldStatus) ?: return
            val stopped = stopPersonalRoute(owned)
            if (!active()) return
            if (!stopped || !runtime.pairCurrent(candidate)) {
                lost()
                return
            }
            if (TunnelState.snapshot() != recovering) return
            val next = window.await({ NetworkCheck.underlying(this).network }, ::current, ::active)
            if (!active()) return
            if (next == null) {
                lost()
                return
            }
            val nextEpoch = PersonalVpnClientNetworkEpoch(next, ::active, ::current)
            if (!nextEpoch.current() || !setUnderlyingNetworks(arrayOf(next)) || !nextEpoch.current()) {
                lost()
                return
            }
            epoch = nextEpoch
            val physicalNext = nextEpoch.network
            val previous = runtime.prepare(expected.serverId).valueOrNull()
            if (previous == null || previous.assignment != expected || previous.tunnelSpec != handle.spec) {
                refused()
                return
            }
            val broker = request.broker
            if (broker != null) {
                val beforeRefresh = TunnelState.snapshot()
                if (beforeRefresh.status !is TunnelStatus.Connecting || !nextEpoch.current()) {
                    lost()
                    return
                }
                fun refreshCurrent() = nextEpoch.current() && TunnelState.snapshot() == beforeRefresh
                val session = PersonalVpnRendezvousBrokerHttps.createBound(broker.origin, broker.capability) { url ->
                    guardedPersonalVpnPhysicalCall(::refreshCurrent, HttpsURLConnection::disconnect) {
                        physicalNext.openConnection(url) as? HttpsURLConnection ?: throw IOException("HTTPS required")
                    }
                }.valueOrNull()?.session(::refreshCurrent)
                if (session == null) {
                    refused()
                    return
                }
                val coordinator = PersonalVpnRecoveryCoordinator(graph.personalVpnClient)
                val generation = coordinator.beginNetwork()
                val updated = try {
                    coordinator.refresh(generation, session, ::refreshCurrent)
                } finally { coordinator.stop() }
                if (!active()) return
                val assignment = updated.valueOrNull()?.assignment
                if (assignment == null || assignment.copy(endpoint = expected.endpoint, port = expected.port) != expected ||
                    !refreshCurrent()
                ) {
                    personalClientFailure(Diagnostic.error(DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_client_auto_refresh_failed)))
                    return
                }
                expected = assignment
            }
            val refreshed = runtime.prepare(expected.serverId).valueOrNull()
            if (refreshed == null || refreshed.assignment != expected || refreshed.tunnelSpec != handle.spec) {
                refused()
                return
            }
            prepared = refreshed
            // Same TUN fd, newly bound socket protector; no ordinary
            // profile or new credentials can be substituted.
        }
    }

    private enum class PersonalRouteExit { TERMINAL, NETWORK_LOST, RECHECK, NEED_RELAY }

    /** Retain the same TUN and pair across bounded break-before-make
     * route trials. Fresh recovery authorization is mandatory for each
     * subsequent relay attempt. No parallel engines or blind retry.
     */
    private suspend fun connectPersonalRelay(
        runtime: PersonalVpnClientRuntime,
        pinned: PersonalVpnClientRuntime.Prepared,
        options: PersonalVpnClientStartTickets.RelayOptions,
        handle: TunnelHandle,
        initialEpoch: PersonalVpnClientNetworkEpoch<Network>,
        current: (Network) -> Boolean,
        active: () -> Boolean,
    ) {
        fun refused() = personalClientFailure(
            Diagnostic.error(
                DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_relay_failed),
            ),
        )
        val window = PersonalVpnClientRecoveryWindow()
        val returnPolicy = PersonalVpnDirectReturn(options.returnDirect)
        var epoch = initialEpoch
        var selected = options
        suspend fun recover(): Boolean {
            val before = TunnelState.snapshot()
            if (before.status !is TunnelStatus.Connecting) return false
            fun owned() = active() && runtime.pairCurrent(pinned) &&
                session == null && TunnelState.snapshot() == before
            if (!owned()) return false
            epoch.retire()
            val next = window.await(
                { NetworkCheck.underlying(this).network },
                { n -> current(n) && owned() }, ::owned,
            )
            if (next == null || !owned()) return false
            val replacement = PersonalVpnClientNetworkEpoch(next, active, current)
            var retained = false
            try {
                if (!replacement.current() || !owned() ||
                    !setUnderlyingNetworks(arrayOf(next)) || !replacement.current() || !owned()
                ) {
                    return false
                }
                epoch = replacement
                retained = true
                return true
            } finally {
                if (!retained) replacement.retire()
            }
        }
        while (active() && runtime.pairCurrent(pinned)) {
            var exit = connectPersonalRelayAttempt(
                runtime, pinned.assignment, selected, handle, epoch,
                { runtime.pairCurrent(pinned) }, active, returnPolicy,
            )
            if (exit == PersonalRouteExit.TERMINAL || !active()) return
            val grant = options.recovery
            if (grant == null || !runtime.pairCurrent(pinned)) {
                refused()
                return
            }
            if (exit == PersonalRouteExit.NETWORK_LOST && !recover()) {
                if (active()) refused()
                return
            }
            if (returnPolicy.take(
                    exit == PersonalRouteExit.NETWORK_LOST, exit == PersonalRouteExit.RECHECK,
                    session == null,
                    active() && epoch.current() && runtime.pairCurrent(pinned) &&
                        TunnelState.status.value is TunnelStatus.Connecting,
                )
            ) {
                exit = connectPersonalDirectReturn(runtime, pinned, handle, epoch, active)
                if (exit == PersonalRouteExit.TERMINAL || !active()) return
                if (exit == PersonalRouteExit.NETWORK_LOST && !recover()) {
                    if (active()) refused()
                    return
                }
            }
            val before = TunnelState.snapshot()
            if (before.status !is TunnelStatus.Connecting || session != null) {
                refused()
                return
            }
            fun renewalOwned() = active() && runtime.pairCurrent(pinned) &&
                session == null && TunnelState.snapshot() == before
            // No issuance has occurred yet. A network change during the
            // cooldown may consume the existing bounded reattach budget,
            // but never repeat an already issued RENEW request.
            if (!awaitPersonalVpnRenewalAdmission(
                    ::renewalOwned, { epoch.current() }, { epoch.networkLost },
                    ::recover, { delay(PersonalVpnRelay.RENEW_INTERVAL_MS) },
                )
            ) {
                if (active()) refused()
                return
            }
            val renewalEpoch = epoch
            val next = renewalEpoch.network
            fun live() = renewalOwned() && renewalEpoch.current() && renewalOwned()
            if (!live()) {
                if (active()) refused()
                return
            }
            val issuer = PersonalVpnRelayRecoveryHttps.createBound(options.origin, grant) { url ->
                guardedPersonalVpnPhysicalCall(::live, HttpsURLConnection::disconnect) {
                    next.openConnection(url) as? HttpsURLConnection ?: throw IOException("HTTPS required")
                }
            }
            val fresh = withContext(Dispatchers.IO) { issuer?.renew(::live) }
            if (!active()) return
            val replacement = fresh?.let {
                PersonalVpnClientStartTickets.RelayOptions.create(
                    options.origin, it,
                    options.persistent, recovery = grant, returnDirect = options.returnDirect,
                )
            }
            if (!live() || replacement == null) {
                refused()
                return
            }
            selected = replacement
        }
        if (active()) refused()
    }

    /** A single DIRECT trial uses the original saved endpoint, exact pair
     * generation and a fresh engine claim, on the already owned TUN.
     */
    private suspend fun connectPersonalDirectReturn(
        runtime: PersonalVpnClientRuntime,
        pinned: PersonalVpnClientRuntime.Prepared,
        handle: TunnelHandle,
        epoch: PersonalVpnClientNetworkEpoch<Network>,
        active: () -> Boolean,
    ): PersonalRouteExit {
        val physical = epoch.network
        fun live() = active() && epoch.current() && runtime.pairCurrent(pinned)
        fun refused() = personalClientFailure(
            Diagnostic.error(
                DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_relay_failed),
            ),
        )
        val before = TunnelState.snapshot()
        val prepared = runtime.prepare(pinned.assignment.serverId).valueOrNull()
        if (!live() || prepared == null || prepared.assignment != pinned.assignment ||
            prepared.tunnelSpec != handle.spec || before.status !is TunnelStatus.Connecting || session != null
        ) {
            refused()
            return PersonalRouteExit.TERMINAL
        }
        val graph = AppGraph.graph(this)
        val bound = object : TunnelHandle by handle {
            override fun protect(socketFd: Int): Boolean =
                live() && epoch.protect(socketFd) { fd ->
                    handle.protect(fd) && RelayNetworks.bind(physical, fd)
                } && live()
        }
        var probed: EngineSession? = null
        val result = runtime.connect(
            prepared, bound,
            HealthChecker { owned, _ ->
                withContext(Dispatchers.IO) { graph.engine.probeSessionHealth(owned, prepared.dnsPolicy, 8_000) }
            },
            { owned ->
                probed = owned
                check(session == null)
                session = owned
            },
            ::live,
        ).valueOrNull()
        val connected = result as? ConnectionReport.Connected
        if (connected == null) {
            val tested = probed
            val stopped = tested?.state()
            if (tested != null && stopped == EngineState.STOPPED && session === tested) session = null
            if (result is ConnectionReport.Failed &&
                PersonalVpnDirectReturn.fallbackAllowed(
                    result.attempts.singleOrNull()?.failure?.code, stopped,
                    live() && session == null && TunnelState.snapshot() == before,
                )
            ) {
                return PersonalRouteExit.NEED_RELAY
            }
            if (result is ConnectionReport.Failed) personalClientFailure(result.reason) else refused()
            return PersonalRouteExit.TERMINAL
        }
        val owned = connected.session
        val connectedStatus = withContext(NonCancellable) {
            state.withLock {
                if (!live() || owned.state() != EngineState.RUNNING || !live() || session !== owned) {
                    null
                } else {
                    session = owned
                    TunnelState.publishPersonalConnected(
                        before,
                        TunnelStatus.Connected(
                            connected.profileId, getString(R.string.personal_vpn_client_direct_active),
                            graph.core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(),
                            path = TunnelStatus.Path.PERSONAL_DIRECT,
                        ),
                    )
                }
            }
        }
        if (connectedStatus == null) {
            withContext(NonCancellable) {
                state.withLock {
                    if (session == null) session = owned
                    owned.stop()
                    if (session === owned && owned.state() == EngineState.STOPPED) session = null
                }
            }
            if (active()) refused()
            return PersonalRouteExit.TERMINAL
        }
        announce()
        startInForeground(TunnelState.status.value)
        val meter = TrafficMeter(averageMillis = 5_000)
        val pace = NotificationPace()
        while (live() && session === owned && TunnelState.snapshot() == connectedStatus && owned.state() == EngineState.RUNNING) {
            val traffic = meter.sample(owned.stats(), Clock.MONOTONIC.nowMillis())
            if (!live() || session !== owned || owned.state() != EngineState.RUNNING ||
                !TunnelState.personalTraffic(connectedStatus, traffic)
            ) {
                break
            }
            if (pace.tick(getSystemService(PowerManager::class.java).isInteractive) && TunnelState.snapshot() == connectedStatus) {
                startInForeground(connectedStatus.status, traffic)
            }
            delay(1_000)
        }
        if (!active()) return PersonalRouteExit.TERMINAL
        val oldStatus = connectedStatus
        if (TunnelState.snapshot() != oldStatus || session !== owned) return PersonalRouteExit.TERMINAL
        epoch.current()
        val networkLost = epoch.networkLost
        if (!networkLost || !runtime.pairCurrent(pinned)) {
            terminatePersonalRoute(
                oldStatus, owned,
                Diagnostic.error(DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_relay_failed)),
            )
            return PersonalRouteExit.TERMINAL
        }
        val recovering = beginPersonalRecovery(oldStatus) ?: return PersonalRouteExit.TERMINAL
        val stopped = stopPersonalRoute(owned)
        if (!active()) return PersonalRouteExit.TERMINAL
        if (!stopped || !runtime.pairCurrent(pinned)) {
            refused()
            return PersonalRouteExit.TERMINAL
        }
        if (TunnelState.snapshot() != recovering) return PersonalRouteExit.TERMINAL
        return PersonalRouteExit.NETWORK_LOST
    }

    private suspend fun connectPersonalRelayAttempt(
        runtime: PersonalVpnClientRuntime,
        expected: com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig.Assignment,
        options: PersonalVpnClientStartTickets.RelayOptions,
        handle: TunnelHandle,
        epoch: PersonalVpnClientNetworkEpoch<Network>,
        pairCurrent: () -> Boolean,
        active: () -> Boolean,
        returnPolicy: PersonalVpnDirectReturn,
    ): PersonalRouteExit = coroutineScope {
        val physical = epoch.network
        fun live() = active() && epoch.current() && pairCurrent()
        fun refused() = personalClientFailure(
            Diagnostic.error(
                DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_relay_failed),
            ),
        )
        val graph = AppGraph.graph(this@DPpassVpnService)
        val https = PersonalVpnRelayHttps.createBound(options.origin, options.capability) { url ->
            guardedPersonalVpnPhysicalCall(::live, HttpsURLConnection::disconnect) {
                physical.openConnection(url) as? HttpsURLConnection ?: throw IOException("HTTPS required")
            }
        }
        val persistent = if (options.persistent) {
            PersonalVpnRelayPersistent.createBound(
                options.origin, options.capability,
                { host -> PersonalVpnPhysicalNetwork.resolveRelayOrigin(physical, host, ::live) },
                {
                    guardedPersonalVpnPhysicalCall(::live, Socket::close) {
                        physical.socketFactory.createSocket()
                    }
                }, ::live,
            )
        } else {
            null
        }
        if (https == null || !live() || (options.persistent && persistent == null)) {
            persistent?.close()
            refused()
            return@coroutineScope PersonalRouteExit.TERMINAL
        }
        val transport = persistent ?: object : PersonalVpnRelaySession.Transport {
            override val duplex = true
            override fun attach() = https.attach(::live)
            override fun exchange(kind: PersonalVpnRelayFrames.Kind, payload: ByteArray) = https.exchange(kind, payload, ::live)
        }
        var owner: PersonalVpnRelayRuntimeOwner? = null
        var pump: Job? = null
        try {
            // Publish ownership inside the noncancellable block: cancellation
            // during dispatch back to the caller must not leak the reservation.
            withContext(NonCancellable + Dispatchers.IO) {
                owner = PersonalVpnRelayRuntimeOwner.create(
                    transport,
                    SocketProtector { fd ->
                        live() && fd >= 0
                    },
                    ::live,
                )
            }
            val relay = owner
            if (relay == null || !live()) {
                refused()
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            val prepared = runtime.prepareRelay(expected, relay).valueOrNull()
            val before = TunnelState.snapshot()
            if (prepared == null || prepared.tunnelSpec != handle.spec || before.status !is TunnelStatus.Connecting) {
                refused()
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            pump = launch(Dispatchers.IO) { relay.pump() }
            val bound = object : TunnelHandle by handle {
                // The runtime wrapper calls this before the owner admits the
                // local socket. Do not bind a loopback socket to the modem.
                override fun protect(socketFd: Int): Boolean =
                    live() && epoch.protect(socketFd, handle::protect) && live()
            }
            var probed: EngineSession? = null
            val result = runtime.connect(
                prepared, bound,
                HealthChecker { owned, _ ->
                    withContext(Dispatchers.IO) { graph.engine.probeSessionHealth(owned, prepared.dnsPolicy, 8_000) }
                },
                { owned ->
                    probed = owned
                    check(session == null)
                    session = owned
                },
                ::live,
            ).valueOrNull()
            val connected = result as? ConnectionReport.Connected
            if (connected == null) {
                val tested = probed
                if (tested != null && tested.state() == EngineState.STOPPED && session === tested) session = null
                if (result is ConnectionReport.Failed) personalClientFailure(result.reason) else refused()
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            val owned = connected.session
            val connectedStatus = withContext(NonCancellable) {
                state.withLock {
                    if (!live() || !relay.isReady() || owned.state() != EngineState.RUNNING || !live() || session !== owned) {
                        null
                    } else {
                        session = owned
                        TunnelState.publishPersonalConnected(
                            before,
                            TunnelStatus.Connected(
                                connected.profileId, getString(R.string.personal_vpn_client_relay_active),
                                graph.core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(),
                                path = TunnelStatus.Path.PERSONAL_RELAY,
                            ),
                        )
                    }
                }
            }
            if (connectedStatus == null) {
                withContext(NonCancellable) {
                    state.withLock {
                        // Retain a possibly live engine for the ordinary
                        // shutdown path if stop cannot be confirmed.
                        if (session == null) session = owned
                        owned.stop()
                        if (session === owned && owned.state() == EngineState.STOPPED) session = null
                    }
                }
                if (active()) refused()
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            announce()
            startInForeground(TunnelState.status.value)
            val connectedAt = Clock.MONOTONIC.nowMillis()
            val meter = TrafficMeter(averageMillis = 5_000)
            val pace = NotificationPace()
            while (live() && relay.isReady() && session === owned && TunnelState.snapshot() == connectedStatus &&
                owned.state() == EngineState.RUNNING && !returnPolicy.due(connectedAt)
            ) {
                val traffic = meter.sample(owned.stats(), Clock.MONOTONIC.nowMillis())
                if (!live() || !relay.isReady() || session !== owned || owned.state() != EngineState.RUNNING ||
                    !TunnelState.personalTraffic(connectedStatus, traffic)
                ) {
                    break
                }
                if (pace.tick(getSystemService(PowerManager::class.java).isInteractive) && TunnelState.snapshot() == connectedStatus) {
                    startInForeground(connectedStatus.status, traffic)
                }
                delay(1_000)
            }
            if (!active()) return@coroutineScope PersonalRouteExit.TERMINAL
            val oldStatus = connectedStatus
            if (TunnelState.snapshot() != oldStatus || session !== owned) return@coroutineScope PersonalRouteExit.TERMINAL
            val timed = live() && relay.isReady() && owned.state() == EngineState.RUNNING && returnPolicy.due(connectedAt) && live()
            epoch.current()
            val networkLost = epoch.networkLost
            if ((!networkLost && !timed) || options.recovery == null || !pairCurrent()) {
                terminatePersonalRoute(
                    oldStatus, owned,
                    Diagnostic.error(DiagCode.PAIRING_REFUSED, getString(R.string.personal_vpn_relay_failed)),
                )
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            val recovering = beginPersonalRecovery(oldStatus) ?: return@coroutineScope PersonalRouteExit.TERMINAL
            val stopped = stopPersonalRoute(owned)
            if (!active()) return@coroutineScope PersonalRouteExit.TERMINAL
            if (!stopped || !pairCurrent()) {
                refused()
                return@coroutineScope PersonalRouteExit.TERMINAL
            }
            if (TunnelState.snapshot() != recovering) return@coroutineScope PersonalRouteExit.TERMINAL
            // Network may have changed while native stop was in flight.
            // Reclassify before a timed DIRECT trial can consume its grant.
            when (
                personalVpnPostStopRoute(epoch) {
                    active() && pairCurrent() && session == null && TunnelState.snapshot() == recovering
                }
            ) {
                PersonalVpnPostStopRoute.TERMINAL -> PersonalRouteExit.TERMINAL
                PersonalVpnPostStopRoute.NETWORK_LOST -> PersonalRouteExit.NETWORK_LOST
                PersonalVpnPostStopRoute.RECHECK -> PersonalRouteExit.RECHECK
            }
        } finally {
            val retired = retirePersonalVpnWorkers(null, pump) {
                try {
                    owner?.close()
                } finally {
                    persistent?.close()
                }
            }
            if (!retired) throw IOException("personal relay retirement failed")
        }
    }

    private fun candidateCommand(action: String?, fresh: Boolean, startId: Int): Int {
        if (action == ACTION_STOP) {
            TunnelState.set(TunnelStatus.Stopping)
            announce()
            scope.launch {
                ticker?.cancelAndJoin()
                ticker = null
                candidateLifecycle.withLock {
                    if (stopCandidate(processCandidateOwner)) {
                        TunnelState.set(TunnelStatus.Idle)
                        announce()
                        stopSelf()
                    } else {
                        candidateFailure("V2Fly: остановка не подтверждена; повторите остановку")
                    }
                }
            }
        } else if (action == ACTION_START && fresh && !TunnelState.status.value.busy &&
            TunnelState.status.value != TunnelStatus.Stopping && processCandidateOwner == null
        ) {
            if (!startInForeground(TunnelStatus.Connecting(null))) return START_NOT_STICKY
            TunnelState.set(TunnelStatus.Connecting(null))
            announce()
            scope.launch {
                candidateLifecycle.withLock {
                    try {
                        connectCandidate()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        candidateFailure("V2Fly: экспериментальное подключение не выполнено")
                    }
                }
            }
        } else if (!TunnelState.status.value.busy && processCandidateOwner == null) {
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private suspend fun connectCandidate() {
        if (processCandidateOwner != null || (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                    (isAlwaysOn || isLockdownEnabled)
                ) || VpnService.prepare(this) != null
        ) {
            candidateFailure("V2Fly: требуется явное согласие VPN и свободный движок")
            return
        }
        val graph = AppGraph.graph(this)
        val core = graph.core
        val prefs = AppPrefs(this)
        if (core.activation.state.activeConfig == null) core.restoreAwaitingActivation()
        val ir = core.activation.state.activeConfig
        val profile = ir?.profiles?.firstOrNull { it.id == prefs.selectedServer }
        if (ir == null || profile == null || prefs.zapret2Backend != Zapret2Backend.OFF ||
            prefs.selectedRelay != null || core.localProxy.current().valueOrNull()?.enabled != false ||
            core.share.current().valueOrNull()?.enabled != false || !prefs.splitSites().isEmpty
        ) {
            candidateFailure("V2Fly: выберите один профиль, отключите локальный прокси, раздачу и локальные режимы")
            return
        }
        val dns = ir.dns.server(ir.dns.defaultServerId)
        if (dns?.route != DnsRoute.TUNNEL || dns.transport !is DnsTransport.Udp) {
            candidateFailure("V2Fly: для приёмки нужен UDP DNS через туннель")
            return
        }
        val artifact = AndroidV2FlyArtifact.resolve(this).valueOrNull()
        val spec = core.tunnelSpecFor(ir).valueOrNull()
        if (artifact == null || spec == null) {
            candidateFailure("V2Fly: бинарник или политика TUN не прошли проверку")
            return
        }
        if (processRootRuntimeCoordinator.prepareForConnection().isFailure) {
            candidateFailure("V2Fly: ROOT-ресурсы заняты")
            return
        }
        val lease = graph.engine.reserveV2FlyCandidate()
        if (lease == null) {
            candidateFailure("V2Fly: движок занят")
            return
        }
        val owner = V2FlyTunOwner(lease::stop, lease::releaseAfterTunClosed)
        candidateOwner = owner
        processCandidateOwner = owner
        val underlying = NetworkCheck.underlying(this).network
        // Establish/attach and native start are a single cancellable boundary:
        // publish the exact owner before either can acquire resources.
        val started = withContext(NonCancellable) {
            val handle = AndroidTunnelProvider(this@DPpassVpnService, underlying).establish(spec).valueOrNull()
                ?: return@withContext false
            owner.attach(handle)
            val result = lease.start(ir, CompilePlan(profile.id, true), artifact, handle.toTunInput())
            result.isSuccess && lease.probe(ir.dns, 8_000).isSuccess && lease.healthy()
        }
        currentCoroutineContext().ensureActive()
        if (!started) {
            if (stopCandidate(owner)) {
                candidateFailure("V2Fly: запуск или DNS-проба отклонены")
            } else {
                candidateFailure("V2Fly: очистка не подтверждена")
            }
            return
        }
        progress(TunnelStatus.Connected(profile.id, profile.name, core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(), path = TunnelStatus.Path.V2FLY))
        watchCandidate(lease, owner, underlying?.networkHandle)
    }

    private fun watchCandidate(lease: XrayProxyEngine.V2FlyLease, owner: V2FlyTunOwner, network: Long?) {
        ticker = scope.launch {
            val meter = TrafficMeter(averageMillis = 5_000)
            while (isActive && processCandidateOwner === owner) {
                val stats = lease.stats()
                if (stats == null || NetworkCheck.underlying(this@DPpassVpnService).network?.networkHandle != network) {
                    candidateLifecycle.withLock {
                        if (processCandidateOwner === owner) {
                            // Retire the worker immediately; leave the TUN owned until
                            // explicit Stop. Never allow a changed network to silently
                            // keep a live session under the old status.
                            val stopped = lease.stop()
                            candidateFailure(
                                if (stopped) {
                                    "V2Fly: worker или физическая сеть изменились; остановите тест"
                                } else {
                                    "V2Fly: остановка worker не подтверждена; повторите остановку"
                                },
                            )
                        }
                    }
                    break
                }
                val traffic = meter.sample(stats, Clock.MONOTONIC.nowMillis())
                TunnelState.traffic(traffic)
                (TunnelState.status.value as? TunnelStatus.Connected)?.let { startInForeground(it, traffic) }
                delay(NotificationPace.TICK_MILLIS)
            }
        }
    }

    private fun candidateFailure(message: String) {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, message)
        AppGraph.core(this).log.diagnostic(reason)
        val pending = processCandidateOwner != null
        TunnelState.set(TunnelStatus.Failed(reason, trafficBlocked = pending))
        announce()
        if (pending) startInForeground(TunnelState.status.value) else stopSelf()
    }

    private fun stopCandidate(owner: V2FlyTunOwner?): Boolean {
        if (owner == null) return true
        if (processCandidateOwner !== owner) return true
        if (!runCatching { owner.stop() }.getOrDefault(false)) return false
        processCandidateOwner = null
        if (candidateOwner === owner) candidateOwner = null
        return true
    }

    /** Фоновый или устаревший запрос не должен останавливать текущую сессию. */
    private fun admitStart(backend: Zapret2Backend, requestedRoot: String?): Boolean {
        val unavailable = when {
            !RootDpiPreflight.matchesStartRequest(backend, requestedRoot) -> R.string.local_backend_root_start_required
            backend.rooted && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                (isAlwaysOn || isLockdownEnabled) -> R.string.local_backend_root_always_on
            else -> RootDpiExecutor.of(backend)?.unavailable(this)
        } ?: return true
        val status = TunnelState.status.value
        if (!status.busy && status != TunnelStatus.Stopping && startInForeground(TunnelStatus.Connecting(null))) {
            fail(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(unavailable)))
        }
        return false
    }

    /** Остановить прежнее и подключиться заново — если за этим запросом не ждёт ещё один. */
    private suspend fun restart(backend: Zapret2Backend) {
        lifecycle.withLock {
            // Switching from VpnService to root must release the old TUN;
            // otherwise packets stay trapped in an inactive Android VPN.
            val cleaned = shutdown(keepTunnel = !backend.rooted)
            val remaining = restarts.decrementAndGet()
            if (!cleaned) {
                if (remaining == 0) reportShutdownFailure()
            } else if (remaining == 0) {
                start(backend)
            } else {
                DeviceLog.log.info("service_reconnect_superseded")
            }
        }
    }

    private suspend fun start(backend: Zapret2Backend) {
        state.withLock {
            if (connecting?.isActive == true || session != null || rootRuntime != null) {
                DeviceLog.log.info("service_already_running")
                return
            }
            TunnelState.set(TunnelStatus.Connecting(null))
            announce()
            val performance = ConnectionPerformance(Clock.MONOTONIC.nowMillis())
            ordinaryXray = !backend.rooted
            connecting = scope.launch { connectOrFail(backend, performance) }
        }
    }

    /**
     * Неожиданная ошибка внутри подключения — отказ с причиной (D-22), а не
     * «Подключение…» навсегда: у корутины на SupervisorJob исключение гасло
     * молча, и экран ждал (путь подключения на API 26, 31.10.2026). Отмена —
     * не отказ; нехватка памяти и прочие сбои машины — дальше, как были.
     */
    private suspend fun connectOrFail(backend: Zapret2Backend, performance: ConnectionPerformance) {
        try {
            // Do not begin another connection while a previous service
            // still owns ROOT resources. Only abandoned owners may be retried.
            if (processRootRuntimeCoordinator.prepareForConnection().onFailure {
                    DeviceLog.log.diagnostic(
                        Diagnostic.fromThrowable(
                            DiagCode.BACKEND_NOT_AVAILABLE, "не удалось снять оставшиеся ROOT-правила", it,
                        ),
                    )
                }.isFailure
            ) {
                currentCoroutineContext().ensureActive()
                reportRootCleanupFailure()
                return
            }
            currentCoroutineContext().ensureActive()
            connect(backend, performance)
        } catch (e: CancellationException) {
            throw e
        } catch (e: VirtualMachineError) {
            throw e
        } catch (e: Throwable) {
            fail(Diagnostic.fromThrowable(DiagCode.INTERNAL_ERROR, "подключение прервала неожиданная ошибка", e))
        }
    }

    private suspend fun connect(backend: Zapret2Backend, performance: ConnectionPerformance) {
        val graph = AppGraph.graph(this)
        val core = graph.core
        if (core.activation.state.activeConfig == null) core.restoreAwaitingActivation()
        // Zapret2 не использует профили Xray или внешние серверы; никогда не
        // подменяем обычную подписку без явного выбора в настройках.
        when (backend) {
            Zapret2Backend.OFF -> Unit
            Zapret2Backend.ROOT_SOCKET_AUTO, Zapret2Backend.ROOT_PACKET -> {
                connectRoot(core, checkNotNull(RootDpiExecutor.of(backend)), performance)
                return
            }
            Zapret2Backend.VPN_SERVICE -> {
                // Отдельный локальный TUN: Xray выполняет только перенос пакетов,
                // DPI-приём делает собственный Go dialer, без внешнего сервера.
                val p = AppPrefs(this)
                val hosts = Zapret2Hostlist.parse(p.zapret2HostlistText)
                if (hosts.isFailure) {
                    fail(
                        Diagnostic.error(
                            DiagCode.BACKEND_NOT_AVAILABLE,
                            "Zapret2: некорректный список доменов: " + hosts.exceptionOrNull()?.message,
                        ),
                    )
                    return
                }
                val list = hosts.getOrThrow()
                val sites = if (list.isEmpty) {
                    SplitSites.NONE
                } else {
                    when (val parsed = SplitSites.parse(list.format())) {
                        is Outcome.Success -> parsed.value
                        is Outcome.Failure -> {
                            fail(parsed.errors.first())
                            return
                        }
                    }
                }
                // A nonempty allowlist limits desync to matching sites.
                // Without a list the local TCP/UDP trick applies to all destinations.
                val settings = p.serverless.copy(
                    rest = if (sites.isEmpty) ServerlessSettings.Rest.SPLIT else ServerlessSettings.Rest.DIRECT,
                    apps = ServerlessSettings.Apps.ALL,
                )
                connectServerless(
                    graph, sites, settings, performance, DesyncTrick.Auto,
                    getString(R.string.local_backend_auto), p.zapret2VpnForceTcp, p.zapret2VpnCatchAllHttps,
                )
                return
            }
        }
        // Устройство раздачи (D-55): выбрано — подключение только через него, по сети, где оно ответило.
        val relay = AppPrefs(this).selectedRelay?.let(core.relays::find)
        viaRelay = relay != null
        val target = relay?.let { d ->
            when (val t = withContext(Dispatchers.IO) { RelayNetworks.locate(this@DPpassVpnService, d) }) {
                is Outcome.Failure -> {
                    fail(t.errors.first())
                    return
                }
                is Outcome.Success -> t.value.also { core.log.info("relay_found", "medium" to Safe(it.medium.name), "auto" to (d.address == null)) }
            }
        }
        // Без VPN (D-95): локальный прокси вместо TUN; порт занят — новый, свободного нет — отказ до серверов.
        val local = when (val l = withContext(Dispatchers.IO) { core.localProxy.prepare() }) {
            is Outcome.Failure -> {
                fail(l.errors.first())
                return
            }
            is Outcome.Success -> l.value.also { l.diagnostics.forEach(core.log::diagnostic) }
        }
        // Без сервера (D-73): серверов нет, устройство раздачи не выбрано, а сайтам списка нужен туннель.
        val prefs = AppPrefs(this)
        val sites = prefs.splitSites()
        val serverless = prefs.serverless
        if (core.serverlessReady(sites, serverless, relaySelected = relay != null)) {
            if (local != null) {
                val why = "серверов нет, а режим без сервера (D-73) работает только через VPN — без VPN подключаться не к чему"
                fail(Diagnostic.error(DiagCode.PROFILES_EMPTY, why))
                return
            }
            connectServerless(graph, sites, serverless, performance)
            return
        }
        val ir = if (relay != null && target != null) core.relayConfig(relay, target.address) else core.activation.state.activeConfig
        if (ir == null) {
            fail(Diagnostic.error(DiagCode.PROFILES_EMPTY, "нет активной конфигурации — туннель не поднимается"))
            return
        }
        // Через VPN — TUN по политике приложений; без VPN (D-95) TUN нет, и выбор приложений не действует.
        val tunSpec = if (local != null) {
            null
        } else {
            when (val spec = core.tunnelSpecFor(ir)) {
                is Outcome.Failure -> {
                    fail(spec.errors.first())
                    return
                }
                is Outcome.Success -> spec.value
            }
        }
        val handle = tunSpec?.let { spec ->
            when (val t = AndroidTunnelProvider(this).establish(spec)) {
                is Outcome.Failure -> {
                    t.errors.drop(1).forEach(core.log::diagnostic)
                    fail(t.errors.first())
                    return
                }
                is Outcome.Success -> t.value
            }
        }
        tunnel.replace(handle)
        if (tunSpec != null) {
            core.log.info("tunnel_up", "routes" to tunSpec.routes.size, "apps" to Safe(tunSpec.apps::class.simpleName ?: "?"))
        } else {
            core.log.info("local_proxy_up", "port" to local?.port)
        }
        // Проба здоровья (D-32) блокирует поток — не дольше своего срока, меньше срока плана.
        val probeTimeout = (core.policy.healthTimeoutMillis - PROBE_MARGIN_MILLIS).toInt()
        val checker = HealthChecker { _, profile ->
            progress(TunnelStatus.Connecting(profile.name))
            withContext(Dispatchers.IO) { graph.engine.probeHealth(ir.dns, probeTimeout) }
        }
        // Автопереключение выключено (D-113): сервер, который сессия держит, не меняется сам — только он и пробуется.
        val strictId = if (relay == null) pinTarget(core) else null
        val preferred = strictId ?: prefs.selectedServer
        val autoProviderSelection = relay == null && preferred == null
        val serverAutoNetwork = NetworkCheck.underlying(this)
        val serverAutoHandle = serverAutoNetwork.network?.networkHandle
        val networkForServerAuto = serverAutoNetwork.type
        if (strictId != null) core.log.info("server_pinned", "profile" to Safe(strictId.value))
        // Белый список по свежей проверке в этой сети (D-64): порядок плана и опыт попыток — его.
        // Через устройство раздачи (D-55) путь идёт по своей сети — режим оператора ни при чём.
        val regime = if (relay == null) NetworkCheck.regimeForNetwork(serverAutoHandle) else null
        regime?.let { core.log.info("network_regime", "class" to it.restriction, "age_s" to (NetworkCheck.regimeAgeMillis() ?: 0) / 1000) }
        val failingUnderRegime = regime?.let(core::failingUnder).orEmpty()
        // Раздача (D-51): входы — на адресах интерфейсов раздачи, если пользователь её включил.
        val shareSettings = core.share.current().also { r -> r.diagnostics.forEach(core.log::diagnostic) }.valueOrNull()
        val share = if (shareSettings?.enabled == true) shareSettings.spec(tetherForConnect()) else null
        val job = currentCoroutineContext().job
        val serverAutoMode = prefs.serverAutoMode
        val serverLearningToken = if (autoProviderSelection && serverAutoHandle != null) {
            ServerAutoModel.beginLearning()
        } else {
            null
        }
        val report = try {
            val tun = handle?.toTunInput()?.let { base ->
                // Сокеты ядра — в сеть устройства раздачи: с Bluetooth- и USB-модема путь к нему не по умолчанию.
                if (target == null) {
                    base
                } else {
                    base.copy(protector = SocketProtector { fd -> base.protector.protect(fd) && RelayNetworks.bind(target.network, fd) })
                }
            }
            if (relay != null && target != null) {
                core.connectVia(relay, target.address, checker, tun, share, local) { delay(it) }
            } else {
                // Разбиение ClientHello к серверу (D-68) — выбор пользователя; к устройству раздачи — нет.
                val split = prefs.splitClientHello
                core.log.info("client_hello_split", "on" to split)
                // Сайты напрямую с разбиением (D-72): в журнал — число записей, не сами сайты.
                core.log.info("split_sites", "n" to sites.size)
                core.connect(
                    null, checker, tun, preferred, share, regime, split, sites, local,
                    pinned = strictId != null,
                    rerank = serverLearningToken?.let { token ->
                        { plan ->
                            val current = NetworkCheck.underlying(this)
                            if (current.network?.networkHandle == serverAutoHandle &&
                                current.type == networkForServerAuto
                            ) {
                                ServerAutoModel.rerank(
                                    this, plan, core, networkForServerAuto,
                                    core.clock.nowMillis(), token, serverAutoMode,
                                )
                            } else {
                                plan
                            }
                        }
                    },
                ) { delay(it) }
            }
        } catch (e: Throwable) {
            // The orchestrator stops a session cancelled during health checks.
            // Never retain this connection's pre-outcome training batch.
            serverLearningToken?.let(ServerAutoModel::finishLearning)
            throw e
        }
        // План и исходы попыток — для «Почему этот сервер» (D-15), и при отказе тоже.
        try {
            report?.let {
                TunnelState.plan(PlanSnapshot(core.clock.nowMillis(), it.attempts, it.plan.excluded, viaRelay = relay != null))
                if (serverLearningToken != null && job.isActive) {
                    val current = NetworkCheck.underlying(this)
                    if (current.network?.networkHandle == serverAutoHandle &&
                        current.type == networkForServerAuto
                    ) {
                        ServerAutoModel.observe(this, it, core, serverLearningToken)
                    }
                }
            }
        } finally {
            serverLearningToken?.let(ServerAutoModel::finishLearning)
        }
        when (report) {
            is ConnectionReport.Connected -> withContext(NonCancellable) {
                val accepted = state.withLock {
                    // После отмены владелец нужен shutdown() для подтверждённого Stop.
                    session = report.session
                    !job.isCancelled
                }
                if (accepted) {
                    core.log.info("connected", "profile" to Safe(report.profileId.value), "attempts" to report.attempts.size)
                    // Автопереключение выключено: держим именно этот сервер, пока пользователь не выберет другой (D-113).
                    // With the separately generated server AUTO model, choosing
                    // "Automatically" explicitly allows a fresh comparison at
                    // the next connection. An explicitly selected server is
                    // still pinned and never replaced by ML.
                    if (relay == null && !AppPrefs(this@DPpassVpnService).autoSwitch &&
                        (
                            AppPrefs(this@DPpassVpnService).selectedServer != null ||
                                !Zapret2NeuralModel.isInstalled(this@DPpassVpnService, Zapret2NeuralModel.Kind.SERVER)
                            )
                    ) {
                        pinned = report.profileId
                    } else {
                        pinned = null
                    }
                    // Подключился сервер, который под белым списком только отказывал: список, скорее всего,
                    // выключили — режим снова неизвестен, порядок и опыт — общие (D-64).
                    val contradicted = regime != null && report.profileId in failingUnderRegime
                    if (contradicted) {
                        NetworkCheck.forgetRegime()
                        core.log.info("network_regime_dropped", "reason" to Safe("contradicted"), "profile" to Safe(report.profileId.value))
                    }
                    // Вопрос был о другом сервере (пользователь выбрал сам, подключение через устройство) — снят.
                    TunnelState.offer.value?.takeIf { it.fromId != report.profileId }?.let { ServerSwitch.clear(this@DPpassVpnService) }
                    val name = ir.profiles.firstOrNull { it.id == report.profileId }?.name ?: report.profileId.value
                    // Без VPN (D-95): адрес прокси — на экране подключения и в уведомлении.
                    TunnelState.localProxy(local)
                    val path = when {
                        local != null -> TunnelStatus.Path.XRAY_LOCAL_PROXY
                        relay != null -> TunnelStatus.Path.XRAY_RELAY
                        else -> TunnelStatus.Path.XRAY_TUN
                    }
                    progress(TunnelStatus.Connected(report.profileId, name, core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(), path = path))
                    // Режим сессии — до того, как колбэк сети может взять его заново (D-67).
                    sessionRegime = SessionNetworkRegime(serverAutoHandle, if (contradicted) null else regime)
                    watchNetwork(target?.network)
                    val mode = when {
                        local != null -> ConnectionPerformance.Mode.LOCAL_PROXY
                        relay != null -> ConnectionPerformance.Mode.RELAY
                        else -> ConnectionPerformance.Mode.SUBSCRIPTION
                    }
                    if (relay == null && local != null) {
                        val owned = report.session
                        core.serviceProbeController.bind(owned, report.configurationRevision) {
                            val net = NetworkCheck.underlying(this@DPpassVpnService)
                            val handle = net.network?.networkHandle ?: return@bind null
                            if (TunnelState.status.value !is TunnelStatus.Connected) return@bind null
                            val regimeNow = sessionRegime?.takeIf { it.handle == handle }?.assessment
                            ServiceProbeScope(NetworkContext(net.type, regimeNow?.restriction ?: RestrictionClass.UNKNOWN), handle, ServiceExecutor.XRAY)
                        }
                    }
                    startTicker(report.session, timing = performance.ready(mode))
                    // IPv6 через сервер (D-66): только когда TUN его берёт и путь — свой сервер, а не устройство раздачи.
                    val checkIpv6 = relay == null && tunSpec?.ipv6Mode == Ipv6Mode.TUNNELED
                    startSupervisor(
                        core, graph.engine, ir, report.profileId, report.session,
                        relayHandle = target?.network?.networkHandle,
                        checkIpv6 = checkIpv6,
                    )
                    if (shareSettings?.enabled == true) {
                        // Ядро с входами раздачи не запустилось — туннель без неё (D-51).
                        // Опрос сравнивает с предложенными адресами: тот же набор — без
                        // переподключения по кругу; набор сменился — новая попытка.
                        val offered = share?.endpoints.orEmpty()
                        val refused = report.shareRefused != null
                        TunnelState.share(if (refused) emptyList() else offered, refused)
                        core.log.info("share", "endpoints" to offered.size, "refused" to refused)
                        startShareWatch(core, offered)
                    }
                }
            }
            is ConnectionReport.Failed -> {
                fail(report.reason)
                // TUN остаётся (D-111) — VPN не отключаем: ждём сеть и пробуем снова тем же сервером (D-113).
                if (tunnel.present && relay == null) startRecovery(core, report.reason)
            }
            null -> {
                fail(Diagnostic.error(DiagCode.PROFILES_EMPTY, "нет активной конфигурации — подключаться не к чему"))
            }
        }
    }

    /** Запуск заранее выбранного ROOT-исполнителя без Android TUN. */
    private suspend fun connectRoot(core: DPpassCore, executor: RootDpiExecutor, performance: ConnectionPerformance) {
        val name = getString(executor.label)
        progress(TunnelStatus.Connecting(name))
        val runtime = executor.create(applicationContext)
        val root = processRootRuntimeCoordinator.bind(runtime)
        // Capture the original job before entering NonCancellable.
        // Startup and registration/rollback form one ownership transaction.
        val job = currentCoroutineContext().job
        val result = root.startAndAccept(
            accept = {
                state.withLock {
                    if (job.isCancelled) {
                        false
                    } else {
                        rootRuntime = root
                        true
                    }
                }
            },
            onRollbackFailure = { error ->
                // Even a declined/cancelled start can leave ROOT state behind.
                // Shutdown joins the connecting job before retrying cleanup.
                state.withLock { rootRuntime = root }
                DeviceLog.log.diagnostic(
                    Diagnostic.fromThrowable(
                        DiagCode.BACKEND_NOT_AVAILABLE, "не удалось снять ROOT-правила после запуска", error,
                    ),
                )
            },
        ) ?: return
        job.ensureActive()
        if (result.isFailure) {
            val error = result.exceptionOrNull()
            if (error is RootCleanupRequired) {
                reportRootCleanupFailure()
                return
            }
            if (error is RootPidfdUnavailable) {
                fail(Diagnostic.error(DiagCode.ROOT_PIDFD_UNAVAILABLE, getString(error.failure.explanation), "root.pidfd.${error.failure.wire}"))
                return
            }
            fail(
                Diagnostic.error(
                    DiagCode.BACKEND_NOT_AVAILABLE,
                    name + ": " + (
                        error?.message?.let { message ->
                            if (message.contains("Permission denied") && message.contains("su")) {
                                "root-доступ недоступен: Android отказал в запуске su"
                            } else {
                                message
                            }
                        } ?: "движок недоступен"
                        ),
                ),
            )
            return
        }
        val owner = TunnelStatus.Connected(
            ProfileId(executor.profileId), name,
            core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(), executor.backend,
            rootSocketLifecycle = (runtime as? RootSocketRuntime)?.lifecycleMode,
        )
        progress(owner)
        performance.ready(
            when (executor) {
                RootDpiExecutor.SOCKET_AUTO -> ConnectionPerformance.Mode.ROOT_SOCKET_AUTO
                RootDpiExecutor.PACKET -> ConnectionPerformance.Mode.ROOT_PACKET
            },
        )
        rootWatch = scope.launch {
            while (isActive) {
                delay(5_000L)
                val healthy = root.alive()
                currentCoroutineContext().ensureActive()
                if (executor == RootDpiExecutor.SOCKET_AUTO) {
                    TunnelState.publishLocalAuto(owner, if (healthy) (runtime as RootSocketRuntime).autoSnapshot else null)
                }
                if (!healthy) {
                    val stopped = root.stopForCleanup().onFailure { error ->
                        DeviceLog.log.diagnostic(
                            Diagnostic.fromThrowable(
                                DiagCode.BACKEND_NOT_AVAILABLE, "не удалось снять ROOT-правила после сбоя", error,
                            ),
                        )
                    }
                    // A cancelled observer must not publish a stale failure
                    // after shutdown has begun.
                    currentCoroutineContext().ensureActive()
                    state.withLock {
                        currentCoroutineContext().ensureActive()
                        if (rootRuntime === root) {
                            if (stopped.isSuccess) rootRuntime = null
                            if (stopped.isSuccess) {
                                fail(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, name + ": процесс больше не работает"))
                            } else {
                                reportRootCleanupFailure()
                            }
                        }
                    }
                    break
                }
            }
        }
    }

    /** Локальный TUN без профиля сервера (D-73). */
    private suspend fun connectServerless(
        graph: AppGraph.Graph,
        sites: SplitSites,
        settings: ServerlessSettings,
        performance: ConnectionPerformance,
        desync: DesyncTrick? = null,
        label: String? = null,
        forceQuicTcp: Boolean = false,
        catchAllHttps: Boolean = false,
    ) {
        val core = graph.core
        val name = label ?: getString(R.string.serverless_name)
        // RC3 field evidence: the local mobile adapter repeatedly dials
        // unreachable IPv6 peers while IPv4 controls work. Do not advertise
        // AAAA to applications in this experimental mobile mode. Keep IPv6
        // TUN routes to avoid silently bypassing the VPN.
        val initialUnderlying = if (desync != null) NetworkCheck.underlying(this) else null
        val ipv4Only = initialUnderlying?.type == NetworkType.MOBILE
        val tunSpec = when (val spec = core.tunnelSpecFor(core.serverlessConfig(settings, ipv4Only))) {
            is Outcome.Failure -> {
                fail(spec.errors.first())
                return
            }
            is Outcome.Success -> spec.value
        }
        // Both local modes start with the same physical network used for the
        // DNS family decision; watchNetwork still handles subsequent handoffs.
        if (initialUnderlying != null) {
            core.log.info(
                "local_initial_network",
                "type" to initialUnderlying.type,
                "available" to (initialUnderlying.network != null),
                "validated" to (initialUnderlying.caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true),
            )
        }
        val handle = when (val t = AndroidTunnelProvider(this, initialUnderlying?.network).establish(tunSpec)) {
            is Outcome.Failure -> {
                t.errors.drop(1).forEach(core.log::diagnostic)
                fail(t.errors.first())
                return
            }
            is Outcome.Success -> t.value
        }
        tunnel.replace(handle)
        if (desync != null) {
            core.log.info("zapret2_planner", "mode" to Safe("in_process"))
            // Go stores only user-selected destinations, not traffic logs;
            // changing the selection never interrupts an existing TLS flow.
            val targets = AppPrefs(this).zapret2AdaptiveTargetsText
            when (val chosen = JniXrayRuntime.configureZapret2AdaptiveHosts(targets)) {
                is XrayResult.Failed -> {
                    fail(
                        Diagnostic.error(
                            DiagCode.BACKEND_NOT_AVAILABLE,
                            "Некорректный список адресов автоподбора Zapret2: " + chosen.text.take(160),
                        ),
                    )
                    return
                }
                else -> {
                    val automaticTcp = desync == DesyncTrick.Auto
                    core.log.info(
                        "zapret2_adaptive_enabled",
                        "all_tcp" to automaticTcp,
                        "selected" to targets.lines().count { it.isNotBlank() },
                        "quic_trials_enabled" to (automaticTcp && !forceQuicTcp),
                    )
                    // AUTO means adaptive *TCP*. A previously saved QUIC→TCP
                    // preference may still block all QUIC Initials. Do not
                    // override the user's switch: report the effective scope.
                    if (automaticTcp && forceQuicTcp) {
                        core.log.warning(
                            "zapret2_auto_quic_blocked",
                            "reason" to Safe("force_tcp_enabled"),
                        )
                    }
                }
            }
            // Locally generated MLP is optional. Reuse learned scenario
            // weights from private storage rather than a downloaded seed.
            val networkClass = when (NetworkCheck.underlying(this).type) {
                NetworkType.MOBILE -> "MOBILE"
                NetworkType.WIFI -> "WIFI"
                else -> "OTHER"
            }
            JniXrayRuntime.configureZapret2NeuralNetwork(networkClass)
            val modelBytes = Zapret2NeuralModel.readVerified(this)
            when (val configured = JniXrayRuntime.configureZapret2NeuralModel(modelBytes ?: ByteArray(0))) {
                is XrayResult.Failed -> core.log.warning(
                    "zapret2_neural_model_rejected",
                    "reason" to Safe("invalid_model"),
                )
                else -> {
                    core.log.info(
                        "zapret2_neural_model",
                        "installed" to (modelBytes != null), "mode" to Safe("local_only"),
                    )
                    // Distinguish a persisted empty model from a lost or rejected one.
                    if (modelBytes != null) {
                        runCatching {
                            val loaded = org.json.JSONObject(modelBytes.decodeToString())
                            core.log.info(
                                "zapret2_neural_loaded",
                                "observations" to loaded.optInt("observations", 0),
                                "sparse" to (loaded.optJSONObject("sparse")?.length() ?: 0),
                                "parameters" to loaded.optLong("parameters", 0),
                                "bytes" to modelBytes.size,
                            )
                        }
                    }
                }
            }
        }
        core.log.info("tunnel_up", "routes" to tunSpec.routes.size, "apps" to Safe(tunSpec.apps::class.simpleName ?: "?"))
        progress(TunnelStatus.Connecting(name))
        val probeTimeout = (core.policy.healthTimeoutMillis - PROBE_MARGIN_MILLIS).toInt()
        val job = currentCoroutineContext().job
        val result = try {
            core.connectServerless(
                handle.toTunInput(), sites, settings,
                desync = desync, forceQuicTcp = forceQuicTcp, catchAllHttps = catchAllHttps,
                ipv4Only = ipv4Only,
            ) { _, dns ->
                withContext(Dispatchers.IO) {
                    val health = graph.engine.probeServerless(dns, probeTimeout)
                    if (health is Outcome.Success && desync != null) {
                        // One bounded, public Google control, using the virtual DNS
                        // route and regular dispatcher. No user URLs or IPs logged.
                        runCatching { JniXrayRuntime.localRouteControl(6_000) }
                            .onSuccess { r ->
                                core.log.info(
                                    "local_route_control",
                                    "scope" to Safe("dispatcher_not_android_tun"),
                                    "outcome" to r.outcome,
                                    "stage" to Safe(
                                        if (r.outcome == com.dpsmpx.dppass.engine.xray.DnsProbeOutcome.OK) {
                                            "http_200"
                                        } else {
                                            r.text.takeIf { it.matches(Regex("[a-z_]{1,40}")) } ?: "unknown"
                                        },
                                    ),
                                    "ms" to r.elapsedMillis, "body_bytes" to r.receivedBytes,
                                )
                            }
                    }
                    health
                }
            }
        } catch (e: CancellationException) {
            throw e
        }
        when (result) {
            is Outcome.Failure -> {
                fail(result.errors.first())
            }
            is Outcome.Success -> withContext(NonCancellable) {
                val session = result.value
                val accepted = state.withLock {
                    // После отмены владелец нужен shutdown() для подтверждённого Stop.
                    this@DPpassVpnService.session = session
                    !job.isCancelled
                }
                if (accepted) {
                    core.log.info(
                        "connected", "profile" to Safe(ServerlessPlan.PROFILE_ID.value),
                        "attempts" to 1, "local_desync" to (desync != null),
                        "local_backend" to Safe(if (desync != null) "zapret2" else "serverless"),
                        "content_verified" to false,
                        "zapret2_planner" to Safe(if (desync != null) "in_process" else "off"),
                    )
                    val backend = Zapret2Backend.VPN_SERVICE.takeIf { desync != null }
                    progress(
                        TunnelStatus.Connected(ServerlessPlan.PROFILE_ID, name, core.clock.nowMillis(), Clock.MONOTONIC.nowMillis(), backend),
                    )
                    watchNetwork(strategySession = backend == Zapret2Backend.VPN_SERVICE)
                    val mode = when (backend) {
                        Zapret2Backend.VPN_SERVICE -> ConnectionPerformance.Mode.LOCAL_VPN
                        else -> ConnectionPerformance.Mode.SERVERLESS
                    }
                    startTicker(session, backend, performance.ready(mode))
                }
            }
        }
    }

    /**
     * Счётчики ядра → скорость и итоги (D-40). Раз в секунду, пока экран
     * включён; уведомление — реже: каждое обновление стоит батареи.
     */
    // Aggregate counters only. They do not identify an app or certify
    // DNS, TLS handshake completion, HTTP response, or media playback.
    private fun logZapret2Stages(event: String, s: Zapret2Stages) {
        AppGraph.core(this).log.info(
            event,
            "scope" to Safe("experimental_outbounds"),
            "tcp_dial_ok" to s.tcpDialOk,
            "tcp_dial_timeout" to s.tcpDialTimeout,
            "tcp_dial_refused" to s.tcpDialRefused,
            "tcp_dial_unreachable" to s.tcpDialUnreachable,
            "tcp_dial_other" to s.tcpDialOther,
            "tcp_dial_ok_ipv4" to s.tcpDialOkV4,
            "tcp_dial_ok_ipv6" to s.tcpDialOkV6,
            "tcp_dial_ok_unknown" to s.tcpDialOkUnknown,
            "tcp_unreachable_ipv4" to s.tcpDialUnreachableV4,
            "tcp_unreachable_ipv6" to s.tcpDialUnreachableV6,
            "tcp_unreachable_unknown" to s.tcpDialUnreachableUnknown,
            "tcp_clienthello_sent" to s.tcpHelloSent,
            "tcp_clienthello_failed" to s.tcpHelloFailed,
            "tcp_first_reply" to s.tcpFirstReply,
            "tcp_closed_no_reply" to s.tcpClosedNoReply,
            "tcp_tls_alert" to s.tcpFirstTlsAlert,
            "tcp_read_timeout" to s.tcpReadTimeout,
            "quic_initial_sent" to s.udpInitialSent,
            "quic_initial_failed" to s.udpInitialFailed,
            "udp_first_reply" to s.udpFirstReply,
            "udp_closed_no_reply" to s.udpClosedNoReply,
            "native_tls_encoded" to s.nativeTlsEncoded,
            "native_tls_reference_fallback" to s.nativeTlsReferenceFallback,
        )
    }

    private fun localPathSample(session: EngineSession): LocalPathSample? = runCatching {
        val proxy = session.stats()
        JniXrayRuntime.displayTraffic()?.let { LocalPathSample(proxy, it) }
    }.getOrNull()

    private fun logLocalPath(
        event: String, backend: String, before: LocalPathSample,
        after: LocalPathSample, durationMillis: Long,
    ) {
        val d = after.deltaFrom(before)
        if (d == null) {
            DeviceLog.log.warning("local_path_counter_reset", "backend" to Safe(backend))
            return
        }
        DeviceLog.log.info(
            event, "backend" to Safe(backend),
            "scope" to Safe("terminal_outbounds_after_control"),
            "duration_ms" to durationMillis.coerceAtLeast(0L),
            "proxy_up" to d.proxyUp, "proxy_down" to d.proxyDown,
            "other_up" to d.otherUp, "other_down" to d.otherDown,
        )
    }

    private fun startTicker(
        session: EngineSession, localBackend: Zapret2Backend? = null,
        timing: ConnectionPerformance.Ready? = null,
    ) {
        ticker?.cancel()
        val diagnosticEnabled = localBackend == Zapret2Backend.VPN_SERVICE
        val backendName = when (localBackend) {
            Zapret2Backend.VPN_SERVICE -> "zapret2"
            else -> null
        }
        // Establish the baseline after the startup dispatcher control. Keep
        // the actual session backend, not the mutable selection preference.
        localPathState = backendName?.let { name ->
            localPathSample(session)?.let { LocalPathState(session, name, Clock.MONOTONIC.nowMillis(), it) }
        }
        val pathState = localPathState
        val initialCounters = if (diagnosticEnabled) AppGraph.graph(this).engine.desyncCounters() else null
        val initialStages = if (diagnosticEnabled) AppGraph.graph(this).engine.zapret2Stages() else null
        val autoOwner = (TunnelState.status.value as? TunnelStatus.Connected)
            ?.takeIf { it.localBackend == Zapret2Backend.VPN_SERVICE && diagnosticEnabled }
        val initialAuto = autoOwner?.let { localAutoSnapshot() }
        val diagnostic = if (diagnosticEnabled) {
            Zapret2FinalCounter(initialCounters?.applied ?: 0L, initialCounters?.skipped ?: 0L)
        } else {
            null
        }
        zapret2FinalState = diagnostic?.let { Zapret2FinalState(session, it, Clock.MONOTONIC.nowMillis(), initialStages) }
        ticker = scope.launch {
            val meter = TrafficMeter(averageMillis = 5_000)
            var quality: LongArray? = null
            var qualityTick = 0
            val pace = NotificationPace()
            val power = getSystemService(PowerManager::class.java)
            val core = AppGraph.core(this@DPpassVpnService)
            // Учёт трафика (D-92) — и с выключенным экраном: приращения сеанса, сеть — та, что под туннелем.
            val usage = UsageMeter()
            val firstDownstream = timing?.let { ConnectionPerformance.FirstDownstream(it.started, it.at) }
            val graph = AppGraph.graph(this@DPpassVpnService)
            val owners = graph.owners
            val serviceSampler = ServiceFlowSampler(core.serviceProfiles)
            var diagUp = 0L
            var diagDown = 0L
            var lastLocalPath = pathState?.baseline
            var lastLocalAt = pathState?.startedMillis ?: 0L
            // Xray desync counters are process-wide; baselines must start at
            // this VPN session, unlike per-session traffic counters.
            var diagApplied = initialCounters?.applied ?: 0L
            var diagSkipped = initialCounters?.skipped ?: 0L
            var lastStages = initialStages
            var autoBaseline = initialAuto
            var ticks = 0L
            var automaticProbe: Job? = null
            while (isActive) {
                core.serviceProbeController.reconcileRoutes()
                if (automaticProbe?.isActive != true && core.serviceProbeController.automaticDue(session)) {
                    // A child of the owning ticker; no blocking the stats/
                    // notification loop and no detached background worker.
                    automaticProbe = launch(Dispatchers.IO) { core.serviceProbeController.automaticStep(session) }
                }
                val stats = session.stats()
                firstDownstream?.observe(Clock.MONOTONIC.nowMillis(), stats.downlinkBytes)?.let { sample ->
                    timing.reportDownstream(sample)
                }
                core.usage.record(usage.delta(stats), underlyingType)?.let { UsageAlerts.show(this@DPpassVpnService, core, it) }
                // Журнал уникальных соединений (D-106) пополняется и с закрытым экраном: закрытые ядро держит
                // 5 минут, опроса раз в 10 с хватает. Без журнала опрашивать незачем — таблицу опрашивает её экран.
                if (ticks++ % ANALYZER_EVERY_TICKS == 0L) {
                    val settings = core.analyzer.settings()
                    val learning = settings.enabled && localBackend == null && !viaRelay && core.serviceProfiles.learningRevision() != null
                    if (learning) {
                        val u = NetworkCheck.underlying(this@DPpassVpnService)
                        val handle = u.network?.networkHandle
                        if (handle != null) {
                            val regime = sessionRegime?.takeIf { it.handle == handle }?.assessment
                            val context = NetworkContext(u.type, regime?.restriction ?: RestrictionClass.UNKNOWN)
                            core.analyzer.poll(owners) { snapshot ->
                                serviceSampler.sample(snapshot, owners, context, handle, ServiceExecutor.XRAY, Clock.MONOTONIC.nowMillis())
                            }
                        } else {
                            serviceSampler.reset()
                            if (settings.keepUnique) core.analyzer.poll(owners)
                        }
                    } else {
                        serviceSampler.reset()
                        if (settings.enabled && settings.keepUnique) core.analyzer.poll(owners)
                    }
                }
                // A successful DoH probe cannot prove that YouTube feed/CDN
                // payloads arrived. Periodic privacy-safe transport counters
                // make "connected but feed stalls" measurable in device logs.
                if (pathState != null && (ticks == 5L || ticks == 15L || ticks % 30L == 0L)) {
                    val sample = localPathSample(session)
                    val before = lastLocalPath
                    if (sample != null && before != null) {
                        val now = Clock.MONOTONIC.nowMillis()
                        logLocalPath("local_path_window", pathState.backend, before, sample, now - lastLocalAt)
                        lastLocalPath = sample
                        lastLocalAt = now
                    }
                }
                if (ticks % 30L == 0L && diagnosticEnabled) {
                    val stats = session.stats()
                    val probes = graph.engine.desyncCounters()
                    core.log.info(
                        "zapret2_transfer_window",
                        "up_bytes" to (stats.uplinkBytes - diagUp).coerceAtLeast(0),
                        "down_bytes" to (stats.downlinkBytes - diagDown).coerceAtLeast(0),
                        "applied_delta" to ((probes?.applied ?: diagApplied) - diagApplied).coerceAtLeast(0),
                        "skipped_delta" to ((probes?.skipped ?: diagSkipped) - diagSkipped).coerceAtLeast(0),
                        "applied_total" to (probes?.applied ?: 0L),
                        "skipped_total" to (probes?.skipped ?: 0L),
                    )
                    diagUp = stats.uplinkBytes
                    diagDown = stats.downlinkBytes
                    if (probes != null) {
                        diagApplied = probes.applied
                        diagSkipped = probes.skipped
                    }
                    val nowStages = graph.engine.zapret2Stages()
                    if (lastStages != null && nowStages != null) {
                        logZapret2Stages("zapret2_stage_window", nowStages.delta(lastStages))
                    }
                    lastStages = nowStages
                    // Export only modified bounded weights. No network request
                    // and no domain names are written to this private file.
                    withContext(Dispatchers.IO) { persistStrategyLearning() }
                }
                val interactive = power.isInteractive
                val notify = pace.tick(interactive)
                if (autoOwner != null && interactive && ticks % 2L == 0L) {
                    val sample = localAutoSnapshot()
                    val baseline = autoBaseline
                    if (baseline == null) autoBaseline = sample
                    val evidence = if (baseline == null) null else sample?.since(baseline)
                    TunnelState.publishLocalAuto(autoOwner, evidence)
                }
                if (interactive) {
                    if (qualityTick++ % 2 == 0) {
                        quality = runCatching { JniXrayRuntime.passiveQuality() }.getOrNull()
                    }
                    val displayStats = runCatching { JniXrayRuntime.displayTraffic() }.getOrNull() ?: session.stats()
                    val traffic = meter.sample(displayStats, Clock.MONOTONIC.nowMillis()).copy(pingMicros = quality?.get(0), jitterMicros = quality?.get(1))
                    TunnelState.traffic(traffic)
                    if (notify) (TunnelState.status.value as? TunnelStatus.Connected)?.let { startInForeground(it, traffic) }
                } else {
                    // Экран выключен: никто не смотрит — отсчёт скорости заново после включения.
                    meter.reset()
                    quality = null
                    qualityTick = 0
                }
                delay(NotificationPace.TICK_MILLIS)
            }
        }
    }

    private fun localAutoSnapshot(): LocalAutoSnapshot? =
        runCatching { LocalAutoSnapshot.decodeVpn(JniXrayRuntime.snapshotLocalAuto()) }.getOrNull()

    /**
     * Наблюдатель сессии (D-44): раз в [SUPERVISION_INTERVAL_MILLIS] проба
     * здоровья (D-32), наблюдение в адаптивную модель и, при подтверждённой
     * деградации (гистерезис, не один сбой — T14), переподключение. Модель
     * периодически сохраняется, чтобы опыт пережил перезапуск процесса.
     *
     * Переподключение идёт через [ACTION_RECONNECT] — проверенный путь
     * жизненного цикла. Сбоивший сервер к этому моменту получил отказ в
     * журнале здоровья (D-58), и план без выбора пользователя начнёт с
     * другого кандидата; выбранный пользователем заменяется только с его
     * согласия — вопросом [ServerSwitch] или тумблером «Автопереключение».
     *
     * Опыт сессии — в контексте её режима сети ([sessionRegime], D-64); сеть
     * сменилась — режим взят заново, и следующая проба идёт в новый (D-67).
     */
    private fun startSupervisor(
        core: com.dpsmpx.dppass.connection.DPpassCore,
        engine: com.dpsmpx.dppass.engine.xray.XrayProxyEngine,
        ir: com.dpsmpx.dppass.config.ConfigIr,
        profileId: com.dpsmpx.dppass.core.ProfileId,
        owner: EngineSession,
        relayHandle: Long?,
        /** Проверить, выпускает ли сервер IPv6 (D-66): после удачной пробы в этой сети. */
        checkIpv6: Boolean,
    ) {
        supervisor?.cancel()
        TunnelState.ipv6(null)
        supervisor = scope.launch {
            var applied = sessionRegime?.assessment
            val sup = core.supervisor(profileId, applied)
            val profile = ir.profiles.firstOrNull { it.id == profileId }
            val probeTimeout = (core.policy.healthTimeoutMillis - PROBE_MARGIN_MILLIS).toInt()
            var samples = 0
            var lastFailure: Diagnostic? = null
            var ipv6Tries = if (checkIpv6) IPV6_TRIES else 0
            var observedNetwork: NetworkProbeEpoch.Snapshot? = null
            val currentNetwork = { relayHandle ?: NetworkCheck.underlying(this@DPpassVpnService).network?.networkHandle }
            while (isActive) {
                delay(SUPERVISION_INTERVAL_MILLIS)
                // Наша ли ещё сессия: остановка или переподключение могли её сменить.
                if (state.withLock { session !== owner }) return@launch
                // Идёт свой замер (D-60, D-61) или он только что кончился: проба мерила бы его, а не сервер.
                if (NetworkCheck.probesQuiet()) {
                    core.log.info("adaptive_probe_skipped", "profile" to Safe(profileId.value), "reason" to Safe("measurement"))
                    continue
                }
                // Сети нет (D-113): проба мерила бы её отсутствие, а не сервер. Туннель держим, сервер не трогаем;
                // сеть вернётся — колбэк сети запустит восстановление.
                val network = probeEpoch.begin(currentNetwork)
                if (network == null) {
                    core.log.info("adaptive_probe_skipped", "profile" to Safe(profileId.value), "reason" to Safe("network_down"))
                    continue
                }
                val regime = sessionRegime?.takeIf { it.handle == network.handle }?.assessment
                val started = Clock.MONOTONIC.nowMillis()
                val result = withContext(Dispatchers.IO) { engine.probeHealth(ir.dns, probeTimeout) }
                val elapsed = (Clock.MONOTONIC.nowMillis() - started).coerceAtLeast(1)
                val failed = result is Outcome.Failure
                if (state.withLock { session !== owner }) return@launch
                // Исход пробы сохраняется только в том поколении сети, где она началась.
                val networkStatus = probeEpoch.status(network, currentNetwork)
                if (networkStatus != NetworkProbeEpoch.Status.CURRENT) {
                    core.log.info(
                        "adaptive_probe_discarded", "profile" to Safe(profileId.value), "ok" to !failed,
                        "reason" to Safe(if (networkStatus == NetworkProbeEpoch.Status.NETWORK_DOWN) "network_down" else "network_changed"),
                    )
                    continue
                }
                // Замер начался, пока шла проба: её исход — не про сервер, в модель не идёт (T14).
                if (NetworkCheck.probesQuiet()) {
                    core.log.info("adaptive_probe_discarded", "profile" to Safe(profileId.value), "ok" to !failed, "elapsed_ms" to elapsed)
                    continue
                }
                if (observedNetwork != network) {
                    observedNetwork = network
                    lastFailure = null
                    ipv6Tries = if (checkIpv6) IPV6_TRIES else 0
                    TunnelState.ipv6(null)
                }
                val stalled = failed && result.errors.any { it.code == DiagCode.PAYLOAD_STALLED }
                if (regime !== applied) {
                    sup.changeContext(regime)
                    applied = regime
                }
                val decision = sup.onObservation(
                    StabilityObservation(success = !failed, rttMillis = elapsed, stalled = stalled, timestampMillis = core.clock.nowMillis()),
                    profile,
                    regime,
                )
                if (failed) {
                    val reason = result.errors.first()
                    lastFailure = reason
                    // Причина (D-22): «ни байта», «соединение есть, ответа нет» и отказ TLS — разные беды, по одному времени их не различить.
                    core.log.warning(
                        "adaptive_probe_failed",
                        *listOfNotNull(
                            "profile" to Safe(profileId.value),
                            "elapsed_ms" to elapsed,
                            "code" to Safe(reason.code.name),
                            "reason" to reason.message,
                            reason.causes.firstNotNullOfOrNull { it.error?.message }?.let { "error" to it },
                        ).toTypedArray(),
                    )
                }
                if (++samples % PERSIST_EVERY_SAMPLES == 0 || decision == SessionSupervisor.Decision.RECONNECT) {
                    withContext(NonCancellable) { core.persistStability() }
                }
                if (decision == SessionSupervisor.Decision.RECONNECT) {
                    currentCoroutineContext().ensureActive()
                    if (probeEpoch.status(network, currentNetwork) != NetworkProbeEpoch.Status.CURRENT) continue
                    core.log.warning("adaptive_reconnect", "profile" to Safe(profileId.value))
                    // Деградация подтверждена и скачком задержки, без проваленной пробы — общая причина.
                    val reason = lastFailure ?: Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "пробы через сервер раз за разом отвечают с перебоями")
                    onDegraded(core, profileId, reason, regime)
                    reconnect(this@DPpassVpnService)
                    return@launch
                }
                // Выпускает ли сервер IPv6 (D-66): после удачной пробы — сервер сейчас работает.
                // Итог «не понять» — ещё попытка в следующий раз; замер начался — тоже.
                if (!failed && ipv6Tries > 0) {
                    if (probeEpoch.status(network, currentNetwork) != NetworkProbeEpoch.Status.CURRENT) continue
                    val check = withContext(Dispatchers.IO) { engine.probeIpv6() }
                    if (state.withLock { session !== owner }) return@launch
                    if (NetworkCheck.probesQuiet() || probeEpoch.status(network, currentNetwork) != NetworkProbeEpoch.Status.CURRENT) continue
                    ipv6Tries = if (check.egress == Ipv6Egress.UNKNOWN) ipv6Tries - 1 else 0
                    core.log.info(
                        "ipv6_egress",
                        "profile" to Safe(profileId.value),
                        "result" to check.egress,
                        "outcomes" to Safe(check.outcomes.joinToString(",") { it.name }),
                        // Время каждой пробы: сервер отказывает по IPv6 сразу или ждёт своего срока.
                        "elapsed_ms" to Safe(check.results.joinToString(",") { it.elapsedMillis.toString() }),
                    )
                    if (check.egress != Ipv6Egress.UNKNOWN || ipv6Tries == 0) TunnelState.ipv6(Ipv6Note(profileId, check.egress, core.clock.nowMillis()))
                }
            }
        }
    }

    /**
     * Сбой сервера сессии (D-58): спросить о замене выбранного, заменить его
     * с согласием заранее или просто переподключиться по плану.
     */
    private fun onDegraded(core: DPpassCore, profileId: ProfileId, reason: Diagnostic, regime: NetworkAssessment?) {
        val prefs = AppPrefs(this)
        // Автопереключение выключено — сервер сессии закреплён, и замена только вопросом (D-113, D-58).
        val chosen = pinTarget(core) ?: prefs.selectedServer
        when (val d = core.degraded(profileId, reason, chosen, prefs.autoSwitch, synchronized(declined) { declined.toSet() }, regime)) {
            is Degradation.Reconnect -> Unit
            is Degradation.Ask -> {
                val shown = ServerSwitch.ask(this, d)
                core.log.info("server_switch_offered", "from" to Safe(d.from.id.value), "to" to Safe(d.to.id.value), "notification" to shown)
            }
            is Degradation.Switch -> {
                prefs.selectedServer = d.to.id
                val shown = ServerSwitch.switched(this, d)
                core.log.info("server_switched", "from" to Safe(d.from.id.value), "to" to Safe(d.to.id.value), "by" to Safe("auto"), "notification" to shown)
            }
        }
    }

    /**
     * Раздача (D-51): раз в [SHARE_POLL_MILLIS] — какие интерфейсы раздачи
     * есть сейчас. Набор изменился (точку доступа или модем включили,
     * выключили, сменился адрес) — переподключение через [ACTION_RECONNECT]:
     * конфигурация ядра во время работы не меняется, новые входы — только
     * новым запуском.
     */
    private fun startShareWatch(core: DPpassCore, current: List<ShareSpec.Endpoint>) {
        shareWatch?.cancel()
        shareWatch = scope.launch {
            var previous: List<ShareSpec.Endpoint>? = null
            while (isActive) {
                delay(SHARE_POLL_MILLIS)
                // Наша ли ещё сессия: остановка или переподключение могли её сменить.
                if (state.withLock { session } == null) return@launch
                val wanted = TetherInterfaces.find(this@DPpassVpnService)
                if (TetherInterfaces.shouldReconnect(current, wanted, previous)) {
                    core.log.info("share_interfaces_changed", "was" to current.size, "now" to wanted.size)
                    reconnect(this@DPpassVpnService)
                    return@launch
                }
                previous = wanted
            }
        }
    }

    /**
     * Адреса раздачи для подключения (D-51): новый интерфейс — только виденный
     * двумя снимками подряд, как в опросе ([TetherInterfaces.confirmed]).
     * Пауза — только если раздавать есть на что.
     */
    private suspend fun tetherForConnect(): List<ShareSpec.Endpoint> {
        val first = TetherInterfaces.find(this)
        if (first.isEmpty()) {
            // Раздача включена, а интерфейсов нет: что видно — в журнал, без адресов (D-57).
            DeviceLog.log.info("share_no_tether", "seen" to Safe(TetherInterfaces.snapshot(this)))
            return first
        }
        delay(SHARE_CONFIRM_MILLIS)
        return TetherInterfaces.confirmed(first, TetherInterfaces.find(this))
    }

    /**
     * Сеть под туннелем (D-40): её тип и тарификацию видят система и
     * приложения, её смена — повод проверить новую сеть (D-67). Через
     * устройство раздачи (D-55) — его сеть [fixed]: туннель идёт по ней,
     * какая бы ни была сеть по умолчанию.
     *
     * Слушаются все сети без VPN, а не «сеть по умолчанию»: её колбэк на
     * телефоне о переходе Wi-Fi ↔ мобильная не сообщал (18.10.2026). При
     * каждом событии нынешняя сеть выбирается заново ([NetworkCheck.underlying]),
     * и только её смена что-то меняет.
     */
    private fun watchNetwork(fixed: Network? = null, strategySession: Boolean = false) {
        if (fixed != null) {
            // Через устройство раздачи режим оператора ни при чём (D-64): проверка после смены не нужна.
            changeCheck?.cancel()
            changeCheck = null
            setUnderlyingNetworks(arrayOf(fixed))
            DeviceLog.log.info("underlying_network", "state" to Safe("relay"))
            return
        }
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        // Смена сети (D-67): смены — на всё время сервиса, первая сеть — сеть подключения, не смена.
        val watch = changes ?: NetworkChangeChecks(Clock.MONOTONIC).also { changes = it }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            // Колбэки — по одному, в потоке системы: [current] трогает только он.
            private var current: Long? = null
            private var registered = false

            private fun update() {
                val u = NetworkCheck.underlying(this@DPpassVpnService)
                val handle = u.network?.networkHandle
                if (registered && handle == current) return
                val networkChanged = registered && handle != current
                val wasLost = registered && current == null
                registered = true
                // A strategy learned on LTE must not silently be reused on
                // another carrier/Wi-Fi or after a network outage. Keep the
                // explicit selections, but clear ephemeral per-host evidence.
                if (networkChanged) {
                    sessionRegime = null
                    probeEpoch.changed()
                    session?.let { AppGraph.core(this@DPpassVpnService).serviceProbeController.networkChanged(it) }
                    TunnelState.ipv6(null)
                    ServerAutoModel.resetTransient()
                }
                if (networkChanged && strategySession) {
                    // Atomically clear transient evidence and set the active
                    // network head, even for MOBILE->MOBILE. Keep the active
                    // target selection and all learned weights.
                    val networkClass = when (u.type) {
                        NetworkType.MOBILE -> "MOBILE"
                        NetworkType.WIFI -> "WIFI"
                        else -> "OTHER"
                    }
                    val updated = runCatching {
                        JniXrayRuntime.configureZapret2NeuralNetwork(networkClass)
                    }.getOrNull()
                    if (updated == null || updated is XrayResult.Failed) {
                        DeviceLog.log.warning(
                            "zapret2_neural_context_failed",
                            "reason" to Safe("network_change"),
                        )
                    } else {
                        DeviceLog.log.info("zapret2_adaptive_reset", "reason" to Safe("network_change"))
                    }
                }
                val from = underlyingType
                current = handle
                underlyingType = u.type
                setUnderlyingNetworks(u.network?.let { arrayOf(it) })
                DeviceLog.log.info("underlying_network", "state" to Safe(if (handle == null) "lost" else "available"), "type" to u.type)
                if (handle != null && watch.onNetwork(handle)) onNetworkChanged(watch, handle, from, u.type)
                // Сеть вернулась после пропажи (D-113): сервер не менялся, соединение — восстановить.
                if (handle != null && wasLost) onNetworkRestored()
            }

            override fun onAvailable(network: Network) = update()

            override fun onLost(network: Network) = update()

            // Система проверила сеть или сменила свою по умолчанию — без новых onAvailable/onLost.
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = update()
        }
        try {
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
        } catch (e: RuntimeException) {
            // Слишком много колбэков у процесса или нет разрешения — туннель работает и без этого.
            DeviceLog.log.diagnostic(Diagnostic.fromThrowable(DiagCode.INTERNAL_ERROR, "сеть под туннелем не отслеживается", e))
        }
    }

    /** Есть ли сеть под туннелем (D-113); через устройство раздачи (D-55) путь свой — считаем, что есть. */
    private fun networkUp(): Boolean = viaRelay || NetworkCheck.underlying(this).network != null

    /**
     * Сервер, который сессия обязана держать (D-113): автопереключение выключено —
     * выбранный пользователем, а в режиме «Автоматически» — тот, к которому
     * подключились. null — переключение разрешено (тумблер включён) или держать
     * пока нечего. Выбор, которого нет в конфигурации (подписка обновилась),
     * не действует — как на экране серверов.
     */
    private fun pinTarget(core: DPpassCore): ProfileId? {
        val prefs = AppPrefs(this)
        if (prefs.autoSwitch) return null
        // Explicit opt-in server-auto MLP means no silent reuse of the last
        // connected server as a hard pin during subsequent starts.
        if (prefs.selectedServer == null &&
            Zapret2NeuralModel.isInstalled(this, Zapret2NeuralModel.Kind.SERVER)
        ) {
            return null
        }
        val present = core.activation.state.activeConfig?.profiles?.map { it.id }.orEmpty()
        return prefs.selectedServer?.takeIf { it in present } ?: pinned?.takeIf { it in present }
    }

    private fun cancelRecovery() {
        recovery?.cancel()
        recovery = null
    }

    /** Сеть вернулась (D-113): подождать, пока она устоится, и переподключиться к тому же серверу. */
    private fun onNetworkRestored() {
        val core = AppGraph.core(this)
        core.log.info("network_restored")
        startRecovery(core, null)
    }

    /**
     * Восстановление соединения (D-113): ждёт сеть, переподключает — к тому же
     * серверу при выключенном автопереключении, с растущей паузой
     * ([Recovery]). Сервер молча не меняется; не вышло за [Recovery.NOTIFY_AFTER]
     * попыток при живой сети — уведомление с причиной и предложением сменить
     * сервер, решение за пользователем. VPN не отключается: TUN остаётся (D-111).
     * Пока сеть пропала, попытки не делаются и отказов в журнал здоровья не пишут.
     */
    private fun startRecovery(core: DPpassCore, first: Diagnostic?) {
        if (recovery?.isActive == true) return
        recovery = scope.launch {
            var failure = first
            var failedAttempts = 0
            // Сеть вернулась при поднятом туннеле — переподключаемся сразу; после отказа — по паузе.
            var settle = first == null
            var waiting = false
            while (isActive) {
                if (!networkUp()) {
                    if (!waiting) core.log.info("recovery_waiting_network")
                    waiting = true
                    delay(Recovery.NETWORK_POLL_MILLIS)
                    continue
                }
                waiting = false
                delay(if (settle) Recovery.SETTLE_MILLIS else Recovery.delayMillis(failedAttempts))
                settle = false
                // Сеть успела пропасть за паузу — снова ждать её, а не пробовать вхолостую.
                if (!networkUp()) continue
                if (comparisonOwner != null) return@launch
                val backend = AppPrefs(this@DPpassVpnService).zapret2Backend
                if (backend.rooted) return@launch
                core.log.info("recovery_attempt", "n" to failedAttempts + 1)
                restarts.incrementAndGet()
                restart(backend)
                while (isActive && TunnelState.status.value is TunnelStatus.Connecting) delay(Recovery.STATUS_POLL_MILLIS)
                val status = TunnelState.status.value
                val outcome = Recovery.afterAttempt(
                    connected = status is TunnelStatus.Connected,
                    blockedFailure = status is TunnelStatus.Failed && status.trafficBlocked,
                    networkUp = networkUp(),
                )
                when (outcome) {
                    Recovery.AttemptResult.RESTORED -> {
                        core.log.info("recovery_done", "attempts" to failedAttempts + 1)
                        ServerSwitch.clear(this@DPpassVpnService)
                        return@launch
                    }
                    // Успех ядра при уже пропавшей сети ещё не означает восстановление (D-113).
                    Recovery.AttemptResult.WAIT_FOR_NETWORK -> continue
                    // Остановлено или сервис ушёл (нет TUN) — восстанавливать нечего.
                    Recovery.AttemptResult.STOP -> return@launch
                    Recovery.AttemptResult.RETRY -> {
                        failure = (status as TunnelStatus.Failed).reason
                        // Потеря сети во время обработки отказа — не ошибка сервера.
                        if (!networkUp()) continue
                        failedAttempts++
                        if (failedAttempts == Recovery.NOTIFY_AFTER) offerChange(core, failure)
                    }
                }
            }
        }
    }

    /**
     * Соединиться не удаётся, а сеть есть (D-113): сообщить причину. Автопереключение
     * выключено — сервер не меняется, предлагается замена с кнопками «Перейти» и
     * «Остаться»; замены нет или о ней уже ответили «Остаться» — просто сообщение.
     */
    private fun offerChange(core: DPpassCore, reason: Diagnostic) {
        val ir = core.activation.state.activeConfig
        val from = pinTarget(core)?.let { id -> ir?.profiles?.firstOrNull { it.id == id } }
        val to = from?.let { core.alternativeTo(it.id, sessionRegime?.assessment) }
        val shown = if (from != null && to != null && from.id !in synchronized(declined) { declined.toSet() }) {
            ServerSwitch.ask(this, Degradation.Ask(from, to, reason), unreachable = true)
        } else {
            ServerSwitch.unreachable(this, from, reason)
        }
        core.log.info("server_unreachable_notified", "profile" to Safe(from?.id?.value ?: "-"), "offer" to (to != null), "notification" to shown)
    }

    /**
     * Сеть под туннелем сменилась (D-67). Режим сессии — заново: у новой сети
     * он неизвестен, пока её не проверили. Через паузу ([NetworkChangeChecks])
     * — проверка новой сети, той же, что по кнопке (D-60), и режим ещё раз:
     * под белым списком новой сети опыт сессии — его. Пропуск проверки — с
     * причиной в журнале: выключено, сеть уже другая, предел за час.
     */
    private fun onNetworkChanged(changes: NetworkChangeChecks, network: Long, from: NetworkType, to: NetworkType) {
        if (comparisonOwner != null) return // The comparison invalidates its captured physical network itself.
        val core = AppGraph.core(this)
        core.log.info("network_changed", "from" to from, "to" to to)
        val backend = AppPrefs(this).zapret2Backend
        if (backend == Zapret2Backend.VPN_SERVICE &&
            from != NetworkType.NONE && to != NetworkType.NONE &&
            (from == NetworkType.MOBILE) != (to == NetworkType.MOBILE)
        ) {
            // Recompile the local DNS address-family policy for the new network.
            reconnect(this)
            return
        }
        retakeRegime(core, "network_changed")
        changeCheck?.cancel()
        changeCheck = scope.launch {
            while (true) {
                // null — сеть уже другая: её проверит своя смена.
                val wait = changes.waitMillis(network) ?: return@launch
                if (wait == 0L) break
                delay(wait)
            }
            if (!AppPrefs(this@DPpassVpnService).checkOnNetworkChange) {
                core.log.info("network_check_skipped", "reason" to Safe("disabled"))
                return@launch
            }
            // Проверка по кнопке только что потратила бюджет (D-14): подождать, а не идти с пропусками.
            delay(NetworkCheck.readyInMillis())
            val skipped = when {
                changes.waitMillis(network) == null -> "network_gone"
                !changes.tryStart(network) -> "limit"
                else -> null
            }
            if (skipped != null) {
                core.log.info("network_check_skipped", "reason" to Safe(skipped))
                return@launch
            }
            if (NetworkCheck.run(this@DPpassVpnService, core.log, NetworkCheck.Trigger.NETWORK_CHANGE) == null) {
                // Идёт проверка по кнопке — её итог и будет итогом новой сети.
                while (NetworkCheck.busy()) delay(BUSY_POLL_MILLIS)
            }
            retakeRegime(core, "network_checked")
        }
    }

    /** Режим сессии — по памяти режима для нынешней сети (D-64, D-67): белый список или неизвестен. */
    private fun retakeRegime(core: DPpassCore, reason: String) {
        val handle = NetworkCheck.underlying(this).network?.networkHandle
        val regime = NetworkCheck.regimeForNetwork(handle)
        sessionRegime = SessionNetworkRegime(handle, regime)
        core.log.info("network_regime_retaken", "reason" to Safe(reason), "class" to (regime?.restriction ?: RestrictionClass.UNKNOWN))
    }

    private fun unwatchNetwork() {
        val callback = networkCallback ?: return
        networkCallback = null
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
        } catch (e: RuntimeException) {
            // Уже снят.
        }
    }

    /** Отказ запуска: причина — в журнал и на экран, сервис уходит. */
    private fun fail(reason: Diagnostic) {
        AppGraph.core(this).log.diagnostic(reason)
        val blocked = tunnel.present
        TunnelState.set(TunnelStatus.Failed(reason, trafficBlocked = blocked))
        announce()
        if (blocked) startInForeground(TunnelState.status.value) else stopSelf()
    }

    /** Новое состояние подключения — и в уведомление: его видно и без экрана. */
    private fun progress(status: TunnelStatus) {
        TunnelState.set(status)
        announce()
        startInForeground(status)
    }

    /**
     * Only a successful atomic write may clear native "dirty". New traffic
     * can train concurrently with disk I/O; the native acknowledgement
     * compares the exact snapshot and preserves newer learning if it differs.
     */
    private fun persistStrategyLearning() {
        val kind = Zapret2NeuralModel.Kind.STRATEGY
        val current = Zapret2NeuralModel.readVerified(this, kind) ?: return
        val snapshot = runCatching { JniXrayRuntime.snapshotZapret2NeuralModel() }
            .getOrElse {
                DeviceLog.log.warning(
                    "zapret2_neural_persist_failed",
                    "reason" to Safe("native_snapshot_failed"),
                )
                return
            }
        if (snapshot == null) {
            // No qualifying >=12-KiB per-flow outcome may mean zero updates.
            // Log durable counters to make the absence of training visible.
            runCatching {
                val model = org.json.JSONObject(current.decodeToString())
                DeviceLog.log.info(
                    "zapret2_neural_progress",
                    "observations" to model.optInt("observations", 0),
                    "sparse" to (model.optJSONObject("sparse")?.length() ?: 0),
                    "updated" to false,
                )
            }
            return
        }
        if (!Zapret2NeuralModel.storeLearnedSnapshot(this, kind, snapshot, current)) {
            DeviceLog.log.warning(
                "zapret2_neural_persist_failed",
                "reason" to Safe("stale_or_disk_write_failed"),
            )
            return
        }
        val ack = runCatching { JniXrayRuntime.acknowledgeZapret2NeuralModel(snapshot) }.getOrNull()
        if (ack == null || ack is XrayResult.Failed) {
            // A newer native update may have happened since the snapshot.
            // It remains dirty for retry at the next window/shutdown.
            DeviceLog.log.info("zapret2_neural_newer_update_pending")
        }
        runCatching {
            val model = org.json.JSONObject(snapshot.decodeToString())
            DeviceLog.log.info(
                "zapret2_neural_saved",
                "observations" to model.optInt("observations", 0),
                "sparse" to (model.optJSONObject("sparse")?.length() ?: 0),
                "bytes" to snapshot.size,
            )
        }
    }

    private fun stopObservers() {
        supervisor?.cancel()
        supervisor = null
        shareWatch?.cancel()
        shareWatch = null
        ticker?.cancel()
        ticker = null
        // Capture both local backends even on a switch before the first window.
        val path = localPathState
        localPathState = null
        if (path != null) {
            val sample = localPathSample(path.session)
            if (sample != null) {
                logLocalPath(
                    "local_path_final", path.backend, path.baseline, sample,
                    Clock.MONOTONIC.nowMillis() - path.startedMillis,
                )
            } else {
                DeviceLog.log.warning("local_path_final_unavailable", "backend" to Safe(path.backend))
            }
        }
        // Save before Xray stops, including fast reconnects under 30 seconds.
        if (zapret2FinalState != null) runCatching { persistStrategyLearning() }
        // A reconnect may happen before the first 30-second transfer window.
        // Emit the whole-session snapshot while the old engine is still alive,
        // and at most once even when shutdown invokes stopObservers twice.
        val final = zapret2FinalState
        zapret2FinalState = null
        if (final != null) {
            runCatching {
                val current = final.session.stats()
                val probes = AppGraph.graph(this).engine.desyncCounters()
                val summary = final.counters.finish(
                    current.uplinkBytes, current.downlinkBytes,
                    probes?.applied ?: 0L, probes?.skipped ?: 0L,
                )
                if (summary != null) {
                    AppGraph.core(this).log.info(
                        "zapret2_transfer_final",
                        "duration_ms" to (Clock.MONOTONIC.nowMillis() - final.startedMillis).coerceAtLeast(0L),
                        "up_bytes" to summary.upBytes,
                        "down_bytes" to summary.downBytes,
                        "applied_delta" to summary.appliedDelta,
                        "skipped_delta" to summary.skippedDelta,
                        "applied_total" to summary.appliedTotal,
                        "skipped_total" to summary.skippedTotal,
                    )
                }
                val finalStages = AppGraph.graph(this).engine.zapret2Stages()
                if (final.initialStages != null && finalStages != null) {
                    logZapret2Stages("zapret2_stage_final", finalStages.delta(final.initialStages))
                }
            }.onFailure {
                DeviceLog.log.warning(
                    "zapret2_transfer_final_unavailable",
                    "reason" to Safe(it.javaClass.simpleName),
                )
            }
        }
        unwatchNetwork()
        TunnelState.share(emptyList())
    }

    private fun personalFailureStatus(reason: Diagnostic, stopFailed: Boolean = false): TunnelStatus.Failed {
        val owned = session
        val cleanup = personalCleanupState(
            engineRetained = owned != null && owned.state() != EngineState.STOPPED,
            restartRequired = tunnel.closeUncertain || (owned as? PersonalVpnCleanupEvidence)?.requiresProcessRestart == true,
            stopFailed = stopFailed,
        )
        val detail = when (cleanup) {
            PersonalCleanup.NONE -> reason
            PersonalCleanup.RETRY -> Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.personal_vpn_client_cleanup_failed))
            PersonalCleanup.RESTART_REQUIRED -> Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.personal_vpn_client_restart_required))
        }
        return TunnelStatus.Failed(
            detail,
            trafficBlocked = tunnel.present && !tunnel.closeUncertain && !personalRevoked,
            personalCleanup = cleanup,
        )
    }

    private suspend fun shutdownPersonalConfirmed(): Boolean = try {
        shutdown()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        DeviceLog.log.warning("personal_vpn_cleanup_exception", "reason" to Safe(e.javaClass.simpleName))
        false
    }

    private fun reportPersonalCleanupFailure() {
        val before = TunnelState.snapshot()
        if (before.status != TunnelStatus.Stopping) return
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.personal_vpn_client_cleanup_failed))
        val failed = personalFailureStatus(reason, stopFailed = true)
        if (!TunnelState.setIfCurrent(before, failed)) return
        AppGraph.core(this).log.diagnostic(failed.reason)
        announce()
        startInForeground(failed)
    }

    private fun xrayFailureStatus(owned: EngineSession?): TunnelStatus.Failed {
        val restart = owned == null || (owned as? PersonalVpnCleanupEvidence)?.requiresProcessRestart == true
        val message = if (restart) R.string.xray_cleanup_restart else R.string.xray_cleanup_retry
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(message))
        // Сохранённый fd сам по себе не подтверждает блокировку трафика.
        return TunnelStatus.Failed(reason, xrayCleanupPending = true)
    }

    private fun reportShutdownFailure() {
        if (!ordinaryXray) return reportRootCleanupFailure()
        val failure = xrayFailureStatus(session)
        DeviceLog.log.diagnostic(failure.reason)
        progress(failure)
    }

    private fun reportRootCleanupFailure() {
        val reason = Diagnostic.error(
            DiagCode.BACKEND_NOT_AVAILABLE,
            "Не удалось завершить очистку ROOT; повторите остановку",
        )
        AppGraph.core(this).log.diagnostic(reason)
        // Keep the existing foreground service and its ROOT owner available
        // for a retry via the power button, quick settings or notification.
        progress(TunnelStatus.Failed(reason, trafficBlocked = tunnel.present, rootCleanupPending = true))
    }

    /**
     * Ядро — потом TUN; повторный вызов ничего не делает. Прежнее подключение
     * отменяется и дожидается: его проба здоровья — блокирующий вызов ядра
     * (до срока пробы), и запущенный им сеанс останавливается, только когда
     * она вернётся. Вызывается под [lifecycle].
     */
    private suspend fun shutdown(keepTunnel: Boolean = false, retryAbandonedRoot: Boolean = true): Boolean {
        val pendingRootWatch = rootWatch
        pendingRootWatch?.cancel()
        rootWatch = null
        val hadStrategySession = zapret2FinalState != null
        stopObservers()
        // D-199. После отмены Start может ещё передать сессию. Ждём вне
        // замка состояния, затем останавливаем именно переданного владельца.
        val personal = PersonalVpnAndroidService.enabled(this)
        val stopped = withContext(NonCancellable) {
            val pending = state.withLock {
                sessionRegime = null
                connecting.also { it?.cancel() }
            }
            pending?.join()
            state.withLock {
                if (connecting === pending) connecting = null
                val owned = session
                if (owned != null) {
                    if (!personal) AppGraph.core(this@DPpassVpnService).serviceProbeController.unbind(owned)
                    if (stopConfirmed(owned)) session = null
                }
                session == null
            }
        }
        if (!stopped) return false
        if (ordinaryXray && AppGraph.graph(this).engine.ordinaryCleanupPending()) return false
        // A successful ROOT start could have installed its observer just
        // before cancellation. Join both early and late observers before
        // touching the daemon or starting another session.
        pendingRootWatch?.join()
        rootWatch?.cancelAndJoin()
        rootWatch = null
        // У root нет Xray EngineSession, но есть собственный процесс и NFQUEUE.
        val root = rootRuntime
        val rootCleanup = when {
            root != null -> root.stopForCleanup()
            retryAbandonedRoot -> processRootRuntimeCoordinator.retryAbandonedCleanup()
            else -> Result.success(Unit)
        }
        val rootCleaned = rootCleanup.onFailure { error ->
            DeviceLog.log.diagnostic(
                Diagnostic.fromThrowable(
                    DiagCode.BACKEND_NOT_AVAILABLE, "не удалось снять правила Zapret2 при остановке", error,
                ),
            )
        }.isSuccess
        // Keep ownership after failure so a subsequent stop/onDestroy can retry.
        if (rootCleaned) rootRuntime = null
        // NonCancellable acceptance мог зарегистрировать наблюдателей после первой отмены.
        val lateStrategySession = zapret2FinalState != null
        stopObservers()
        // The first flush precedes EngineSession.stop(). Closing active flows
        // may produce additional observations; the Go model outlives Xray Stop.
        // Persist again before a reconnect can reload the disk snapshot.
        if (hadStrategySession || lateStrategySession) {
            withContext(NonCancellable + Dispatchers.IO) {
                runCatching { persistStrategyLearning() }.onFailure {
                    DeviceLog.log.warning(
                        "zapret2_neural_persist_failed",
                        "reason" to Safe("post_stop_flush_failed"),
                    )
                }
            }
        }
        // establish мог завершиться после отмены: fd уже принадлежит владельцу.
        // Явная остановка закрывает его после завершения подключения; restart сохраняет блокировку.
        if (!keepTunnel) {
            if (PersonalVpnAndroidService.enabled(this)) {
                if (!tunnel.closeConfirmed()) return false
            } else {
                tunnel.close()
            }
        }
        // Опыт адаптивной модели — на диск, чтобы пережил остановку (D-44); счёт трафика — тоже (D-92).
        withContext(NonCancellable) {
            val core = AppGraph.graph(this@DPpassVpnService).core
            core.persistStability()
            core.usage.flush().diagnostics.forEach(core.log::diagnostic)
            core.analyzer.flush().diagnostics.forEach(core.log::diagnostic)
        }
        ordinaryXray = false
        return rootCleaned
    }

    override fun onRevoke() {
        if (PersonalVpnAndroidService.enabled(this)) {
            personalRevoked = true
            personalStopping = true
            personalClientTickets.clear()
            TunnelState.set(TunnelStatus.Stopping)
        }
        if (packageName == "com.dpsmpx.dppass.v2fly") {
            scope.launch {
                ticker?.cancelAndJoin()
                ticker = null
                candidateLifecycle.withLock {
                    if (stopCandidate(candidateOwner)) {
                        TunnelState.set(TunnelStatus.Idle)
                        announce()
                        stopSelf()
                    } else {
                        candidateFailure("V2Fly: очистка после отзыва VPN не подтверждена")
                    }
                }
            }
            return
        }
        // Пользователь отозвал разрешение или включил другой VPN.
        DeviceLog.log.info("service_revoked")
        scope.launch {
            lifecycle.withLock {
                val personal = PersonalVpnAndroidService.enabled(this@DPpassVpnService)
                val cleaned = if (personal) shutdownPersonalConfirmed() else shutdown()
                if (cleaned) {
                    TunnelState.set(TunnelStatus.Idle)
                    announce()
                    stopSelf()
                } else {
                    if (personal) {
                        reportPersonalCleanupFailure()
                    } else {
                        reportShutdownFailure()
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        personalStopping = true
        if (!recoveryPermit) {
            scope.cancel()
            super.onDestroy()
            return
        }
        if (packageName == "com.dpsmpx.dppass.v2fly") {
            scope.cancel()
            AppGraph.scope.launch {
                try {
                    candidateLifecycle.withLock {
                        val owner = candidateOwner
                        if (owner != null && processCandidateOwner === owner) {
                            if (stopCandidate(owner)) {
                                TunnelState.set(TunnelStatus.Idle)
                                announce()
                            } else {
                                TunnelState.set(
                                    TunnelStatus.Failed(
                                        Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "V2Fly: повторите остановку"),
                                        trafficBlocked = true,
                                    ),
                                )
                            }
                        }
                    }
                } finally {
                    AppGraph.storageRecovery.releaseTunnel()
                }
            }
            super.onDestroy()
            return
        }
        val personal = PersonalVpnAndroidService.enabled(this)
        if (personal || ordinaryXray) {
            // До первого асинхронного вызова закрепляем повторную остановку
            // за старым сервисом. Новый сервис не может забрать его TUN.
            val slot = if (personal) personalCleanup else xrayCleanup
            val previous = TunnelState.snapshot()
            var expected = previous
            if (previous.status.busy) {
                TunnelState.replaceIfCurrent(previous, TunnelStatus.Stopping)?.let {
                    expected = it
                    announce()
                }
            }
            var cleanupFailed = false
            val pending = slot.install(
                cleanup = { lifecycle.withLock { shutdown(retryAbandonedRoot = false) } },
                release = {
                    if (personal) AppGraph.storageRecovery.releasePersonalVpnClient() else AppGraph.storageRecovery.releaseTunnel()
                },
                finished = { cleaned ->
                    val prior = previous.status as? TunnelStatus.Failed
                    val next = when {
                        !cleaned && !personal -> xrayFailureStatus(session)
                        !cleaned -> {
                            val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, getString(R.string.personal_vpn_client_cleanup_failed))
                            personalFailureStatus(reason, stopFailed = true)
                        }
                        cleanupFailed || prior?.xrayCleanupPending == true ||
                            (prior != null && prior.personalCleanup != PersonalCleanup.NONE) -> TunnelStatus.Idle
                        else -> prior?.copy(trafficBlocked = false) ?: TunnelStatus.Idle
                    }
                    TunnelState.replaceIfCurrent(expected, next)?.let {
                        expected = it
                        announce()
                    }
                    cleanupFailed = !cleaned
                },
            )
            if (!personal) {
                ServerSwitch.clear(this)
                DeviceLog.onWorkFinished(this, "service_stop")
            }
            scope.cancel()
            AppGraph.scope.launch { slot.retry(pending) }
            super.onDestroy()
            return
        }
        // Сервис уходит: уборка — в области процесса, она переживёт этот объект.
        val snapshot = TunnelState.snapshot()
        AppGraph.scope.launch {
            try {
                val (cleaned, ownedRoot) = lifecycle.withLock {
                    val hadRoot = rootRuntime != null
                    try {
                        shutdown(retryAbandonedRoot = false) to hadRoot
                    } finally {
                        // The coordinator retains only the application-context
                        // adapter, not this destroyed service. A later service
                        // can retry the abandoned owner's cleanup.
                        rootRuntime?.abandon()
                    }
                }
                val reason = Diagnostic.error(
                    DiagCode.BACKEND_NOT_AVAILABLE,
                    "Не удалось завершить очистку ROOT; повторите остановку",
                )
                if (!cleaned) DeviceLog.log.diagnostic(reason)
                val next = statusAfterServiceDestruction(snapshot.status, cleaned, ownedRoot, reason)
                // Never publish a destroyed instance's result over a newer status,
                // including an equal-valued state published by another instance.
                if (TunnelState.setIfCurrent(snapshot, next)) announce()
            } finally {
                AppGraph.storageRecovery.releaseTunnel()
            }
        }
        // Без туннеля вопрос о сбое сервера (D-58) ни к чему.
        ServerSwitch.clear(this)
        // Do not announce Idle before asynchronous cleanup has completed.
        announce()
        // Сервис остановлен — отмечаем в журнале; экспорт только по кнопке (D-47).
        DeviceLog.onWorkFinished(this, "service_stop")
        scope.cancel()
        super.onDestroy()
    }

    /** Плитка быстрых настроек показывает состояние, только пока её слушают: попросить обновиться. */
    private fun announce() {
        try {
            TileService.requestListeningState(this, ComponentName(this, DPpassTileService::class.java))
        } catch (e: RuntimeException) {
            // Плитки нет в шторке — некому показывать.
        }
    }

    /**
     * Уведомление foreground-сервиса. Ложь — система не дала стать
     * foreground (Android 12+ из фона); тогда сервис уходит с причиной.
     */
    private fun startInForeground(status: TunnelStatus, traffic: Traffic? = null): Boolean {
        val n = notification(status, traffic)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, n)
            }
        } catch (e: IllegalStateException) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && e is ForegroundServiceStartNotAllowedException) {
                DeviceLog.log.diagnostic(Diagnostic.fromThrowable(DiagCode.TUN_ESTABLISH_FAILED, "система не разрешила сервису туннеля работать из фона", e))
                if (!PersonalVpnAndroidService.enabled(this) || !TunnelState.status.value.busy) {
                    TunnelState.set(TunnelStatus.Failed(Diagnostic.error(DiagCode.TUN_ESTABLISH_FAILED, "система не разрешила запуск туннеля из фона")))
                }
                stopSelf()
                return false
            }
            throw e
        }
        return true
    }

    private fun notification(status: TunnelStatus, traffic: Traffic?): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW))
        val units = resources.getStringArray(R.array.units_bytes).toList()
        val locale = resources.configuration.locales[0]
        val text = when (status) {
            is TunnelStatus.Connected -> if (traffic != null && (traffic.downPerSec > 0 || traffic.upPerSec > 0)) {
                getString(
                    R.string.notification_connected_traffic,
                    status.profileName,
                    Formats.speed(traffic.downPerSec, units, locale, getString(R.string.per_second)),
                    Formats.speed(traffic.upPerSec, units, locale, getString(R.string.per_second)),
                )
            } else {
                getString(R.string.notification_connected, status.profileName)
            }
            is TunnelStatus.Failed -> when (status.personalCleanup) {
                PersonalCleanup.RETRY -> getString(R.string.personal_vpn_client_cleanup_failed)
                PersonalCleanup.RESTART_REQUIRED -> getString(R.string.personal_vpn_client_restart_required)
                PersonalCleanup.NONE -> getString(if (status.trafficBlocked) R.string.vpn_blocked_note else R.string.status_failed)
            }
            TunnelStatus.Stopping -> getString(R.string.status_stopping)
            is TunnelStatus.Connecting -> status.profileName?.let { getString(R.string.notification_checking, it) }
                ?: getString(R.string.notification_connecting)
            else -> getString(R.string.notification_connecting)
        }
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, DPpassVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // На заблокированном экране — только «DPpass подключён», без имени сервера (T9):
        // имя часто называет страну и поставщика.
        val public = Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(
                getString(
                    when {
                        status is TunnelStatus.Connected -> R.string.notification_public_connected
                        status is TunnelStatus.Failed && status.personalCleanup != PersonalCleanup.NONE -> R.string.personal_vpn_client_cleanup_pending
                        status is TunnelStatus.Failed && status.trafficBlocked -> R.string.status_blocked
                        status is TunnelStatus.Failed -> R.string.status_failed
                        status == TunnelStatus.Stopping -> R.string.status_stopping
                        else -> R.string.notification_connecting
                    },
                ),
            )
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .build()
        val b = Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(if (status is TunnelStatus.Connected) R.string.notification_title_connected else R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentIntent(open)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
        if (status !is TunnelStatus.Failed || status.personalCleanup != PersonalCleanup.RESTART_REQUIRED) {
            val label = if (status is TunnelStatus.Failed && status.personalCleanup == PersonalCleanup.RETRY) {
                R.string.personal_vpn_client_retry_stop
            } else {
                R.string.action_disconnect
            }
            b.addAction(Notification.Action.Builder(Icon.createWithResource(this, R.drawable.ic_power), getString(label), stop).build())
        }
        // Без VPN (D-95): куда направить приложения — адрес и порт, без логина и пароля.
        TunnelState.localProxy.value?.takeIf { status is TunnelStatus.Connected }?.let { b.setSubText(getString(R.string.local_proxy_connected, it.port)) }
        if (status is TunnelStatus.Connected) {
            // Время с подключения считает сама шторка — без обновлений уведомления.
            b.setWhen(status.sinceMillis).setShowWhen(true).setUsesChronometer(true)
        } else {
            b.setShowWhen(false)
        }
        return b.build()
    }

    companion object {
        private val candidateLifecycle = Mutex()

        @Volatile private var processCandidateOwner: V2FlyTunOwner? = null
        private val personalCleanup = PersonalVpnClientCleanupSlot()
        private val xrayCleanup = PersonalVpnClientCleanupSlot()
        private val personalClientTickets = PersonalVpnClientStartTickets(Clock.MONOTONIC::nowMillis)
        private const val ACTION_PERSONAL_CLIENT = "com.dpsmpx.dppass.action.PERSONAL_CLIENT"
        private const val EXTRA_PERSONAL_CLIENT = "personal_client_ticket"
        private const val ACTION_START = "com.dpsmpx.dppass.action.START"
        const val ACTION_STOP: String = "com.dpsmpx.dppass.action.STOP"
        const val ACTION_RECONNECT: String = "com.dpsmpx.dppass.action.RECONNECT"
        const val ACTION_SWITCH: String = "com.dpsmpx.dppass.action.SWITCH_SERVER"
        const val ACTION_KEEP: String = "com.dpsmpx.dppass.action.KEEP_SERVER"
        private const val EXTRA_PROFILE = "profile"
        private const val EXTRA_BY_USER = "by_user"
        private const val EXTRA_SUBSCRIPTION_REVISION = "subscription_revision"
        private const val EXTRA_SUBSCRIPTION_TICKET = "subscription_ticket"
        private val subscriptionReconnectTickets = SubscriptionReconnectTickets<ConfigIr>()
        private const val EXTRA_ROOT_BACKEND = "root_backend"
        private const val ACTION_COMPARISON_START = "com.dpsmpx.dppass.action.COMPARISON_START"
        private const val EXTRA_COMPARISON_OWNER = "comparison_owner"
        private const val EXTRA_COMPARISON_BACKEND = "comparison_backend"
        private const val CHANNEL = "tunnel"
        private const val NOTIFICATION_ID = 1
        private const val PROBE_MARGIN_MILLIS = 2_000L

        /** Наблюдатель сессии (D-44): период пробы здоровья и как часто сохранять модель. */
        private const val SUPERVISION_INTERVAL_MILLIS = 15_000L
        private const val PERSIST_EVERY_SAMPLES = 8

        /** Опрос анализатора для журнала уникальных (D-106): раз в 10 тиков, то есть в 10 с. */
        private const val ANALYZER_EVERY_TICKS = 10L

        /** Проверка новой сети (D-67) ждёт проверку по кнопке, начатую раньше: как часто смотреть, кончилась ли. */
        private const val BUSY_POLL_MILLIS = 1_000L

        /** Проб IPv6 за сессию (D-66), если итог «не понять»: потом строка «проверить не удалось». */
        private const val IPV6_TRIES = 3

        /** Раздача (D-51): как часто проверять интерфейсы раздачи (docs/PERFORMANCE_BUDGET.md). */
        private const val SHARE_POLL_MILLIS = 5_000L

        /** Между двумя снимками интерфейсов раздачи при подключении (D-51): короче опроса — подключение не ждёт 5 с. */
        private const val SHARE_CONFIRM_MILLIS = 1_500L

        internal fun startPersonalClient(context: Context, expected: PersonalVpnClientStartTickets.Confirmation): Boolean {
            if (!PersonalVpnAndroidService.enabled(context) || personalCleanup.pending() != null || AppGraph.storageRecovery.blocked() ||
                VpnService.prepare(context) != null
            ) {
                return false
            }
            val ticket = personalClientTickets.issue(expected, TunnelState.snapshot()) ?: return false
            return try {
                context.startForegroundService(
                    Intent(context, DPpassVpnService::class.java)
                        .setAction(ACTION_PERSONAL_CLIENT).putExtra(EXTRA_PERSONAL_CLIENT, ticket),
                )
                true
            } catch (_: Exception) {
                personalClientTickets.discard(ticket)
                false
            }
        }

        fun start(context: Context, rootBackend: Zapret2Backend? = null) {
            if (AppGraph.storageRecovery.blocked()) return
            context.startForegroundService(
                Intent(context, DPpassVpnService::class.java)
                    .setAction(ACTION_START).putExtra(EXTRA_ROOT_BACKEND, rootBackend?.wire),
            )
        }

        fun stop(context: Context) {
            val slot = if (PersonalVpnAndroidService.enabled(context)) personalCleanup else xrayCleanup
            val pending = slot.pending()
            if (pending != null) {
                AppGraph.scope.launch { slot.retry(pending) }
                return
            }
            context.startService(Intent(context, DPpassVpnService::class.java).setAction(ACTION_STOP))
        }

        internal fun startComparison(context: Context, owner: String, backend: Zapret2Backend) {
            check(!AppGraph.storageRecovery.blocked())
            context.startForegroundService(
                Intent(context, DPpassVpnService::class.java).setAction(ACTION_COMPARISON_START)
                    .putExtra(EXTRA_COMPARISON_OWNER, owner).putExtra(EXTRA_COMPARISON_BACKEND, backend.wire)
                    .putExtra(EXTRA_ROOT_BACKEND, backend.wire.takeIf { backend.rooted }),
            )
        }

        internal fun stopComparison(context: Context, owner: String) {
            context.startService(Intent(context, DPpassVpnService::class.java).setAction(ACTION_STOP).putExtra(EXTRA_COMPARISON_OWNER, owner))
        }

        /** [byUser] — выбор пользователя (сервер, «Автоматически»): закрепление сервера (D-113) сбрасывается. */
        fun reconnect(context: Context, byUser: Boolean = false, rootBackend: Zapret2Backend? = null) {
            if (AppGraph.storageRecovery.blocked()) return
            context.startForegroundService(
                Intent(context, DPpassVpnService::class.java)
                    .setAction(ACTION_RECONNECT).putExtra(EXTRA_BY_USER, byUser).putExtra(EXTRA_ROOT_BACKEND, rootBackend?.wire),
            )
        }

        internal fun reconnectAfterSubscriptionUpdate(context: Context, revision: Long, config: ConfigIr) {
            if (AppGraph.storageRecovery.blocked()) return
            val nonce = subscriptionReconnectTickets.issue(revision, config)
            try {
                context.startService(
                    Intent(context, DPpassVpnService::class.java)
                        .setAction(ACTION_RECONNECT).putExtra(EXTRA_SUBSCRIPTION_REVISION, revision)
                        .putExtra(EXTRA_SUBSCRIPTION_TICKET, nonce),
                )
            } catch (e: Exception) {
                subscriptionReconnectTickets.discard(nonce)
                throw e
            }
        }

        /** Ответ «Перейти» (D-58): [to] становится выбранным сервером. */
        fun switchIntent(context: Context, to: ProfileId): Intent =
            Intent(context, DPpassVpnService::class.java).setAction(ACTION_SWITCH).putExtra(EXTRA_PROFILE, to.value)

        /** Ответ «Остаться» (D-58) о сервере [from]. */
        fun keepIntent(context: Context, from: ProfileId): Intent =
            Intent(context, DPpassVpnService::class.java).setAction(ACTION_KEEP).putExtra(EXTRA_PROFILE, from.value)
    }
}
