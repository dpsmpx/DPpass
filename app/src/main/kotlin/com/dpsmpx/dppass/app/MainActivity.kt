package com.dpsmpx.dppass.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.ui.ConnectScreen
import com.dpsmpx.dppass.app.ui.Host
import com.dpsmpx.dppass.app.ui.ImportFlow
import com.dpsmpx.dppass.app.ui.MainThread
import com.dpsmpx.dppass.app.ui.QrCamera
import com.dpsmpx.dppass.app.ui.QrCameraScreen
import com.dpsmpx.dppass.app.ui.Screen
import com.dpsmpx.dppass.app.ui.ServersScreen
import com.dpsmpx.dppass.app.ui.SettingsScreen
import com.dpsmpx.dppass.app.ui.StorageLost
import com.dpsmpx.dppass.app.ui.SubscriptionsScreen
import com.dpsmpx.dppass.app.ui.Ui
import com.dpsmpx.dppass.app.ui.Zapret2AutoTestScreen
import com.dpsmpx.dppass.connection.LocalProxyOffer
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.AndroidWorkerPackage
import com.dpsmpx.dppass.engine.v2fly.ComparisonEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.io.InputStream

/**
 * Интерфейс DPpass (D-34): одна `Activity`, четыре вкладки — «Подключение»,
 * «Серверы», «Подписки», «Настройки» — и вложенные экраны поверх них
 * (приложения, журнал, «О программе»). Граф зависимостей собирается в фоне
 * (перенос геоданных, загрузка ядра); до этого экраны пустые, но живые.
 *
 * Перерисовывается только видимый экран; скрытый — при показе.
 * Текст из «Поделиться» (D-42) распознаётся и показывается сводкой — без
 * нажатия пользователя ничего не применяется (T13).
 *
 * Экраны показывают конфигурацию и её серверы — снимки экрана запрещены
 * (`FLAG_SECURE`, docs/SECURITY_MODEL.md, T9).
 */
class MainActivity : Activity(), Host {
    override val activity: Activity get() = this
    override val scope: CoroutineScope = CoroutineScope(SupervisorJob() + MainThread)
    override val prefs: AppPrefs by lazy { AppPrefs(this) }
    internal val updates by lazy { AppUpdates(this) }

    @Volatile
    override var graph: AppGraph.Graph? = null
        private set

    private lateinit var tabs: List<Screen>
    private val stack = ArrayList<Screen>()
    private lateinit var content: FrameLayout
    private lateinit var overlay: FrameLayout
    private lateinit var nav: LinearLayout
    private var tab = Host.TAB_CONNECT
    private var askedNotifications = false
    private var pendingVpnReconnect = false
    private var pendingCandidate: String? = null
    private var engineDialog: AlertDialog? = null
    private var pendingPersonalClient: PersonalVpnClientStartTickets.Confirmation? = null
    private var pendingPersonalClientCancelled = false
    private var pendingImport: String? = null

    /** Документ экспорта до выбора файла (D-11): только в памяти, после записи — забыт. */
    private val pendingExport = PendingDocumentExport()
    private val portableArchive by lazy { PortableArchiveFlow(this) }

    override fun portableSubscriptions() = portableArchive.menu()
    private var pendingDptsImport: DptsWorkspace.ImportRequest<Zapret2AutoTestScreen>? = null
    private var backCallback: OnBackInvokedCallback? = null
    private var firstFrameObserver: StartupFrameObserver? = null
    private var recoveryDialog: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        val activityStarted = Clock.MONOTONIC.nowMillis()
        val frameStarted = SystemClock.elapsedRealtime()
        val firstActivity = StartupFrameObserver.claimFirstActivity()
        super.onCreate(savedInstanceState)
        updates.restore(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        tabs = listOf(ConnectScreen(this), ServersScreen(this), SubscriptionsScreen(this), SettingsScreen(this))
        content = FrameLayout(this)
        tabs.forEach { content.addView(it.view, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT)) }
        overlay = FrameLayout(this).apply { visibility = View.GONE }
        nav = navigation()
        val main = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(content, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(nav, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }
        val root = FrameLayout(this).apply {
            setBackgroundColor(getColor(R.color.bg))
            addView(main, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
            addView(this@MainActivity.overlay, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        }
        edgeToEdge(root)
        firstFrameObserver = StartupFrameObserver.attach(window, frameStarted, firstActivity)
        setContentView(root)
        DeviceLog.log.info("activity_create")
        showTab(requestedTab(intent) ?: prefs.tab.coerceIn(0, tabs.lastIndex))
        StartupPerformance.record(StartupPerformance.Phase.ACTIVITY_SHELL, activityStarted)
        updates.check(manual = false)
        scope.launch { AppGraph.storageRecovery.state.collect(::showStorageRecovery) }
        if (AppGraph.storageRecovery.blocked()) return
        pendingImport = sharedText(intent)
        sharedImage(intent)?.let(::readQr)
        scope.launch {
            val (g, restored) = withContext(Dispatchers.IO) {
                val graphStarted = Clock.MONOTONIC.nowMillis()
                val g = AppGraph.graph(this@MainActivity)
                StartupPerformance.record(StartupPerformance.Phase.ACTIVITY_GRAPH_WAIT, graphStarted)
                val restoreRequested = g.core.activation.state.activeConfig == null
                val restoreStarted = Clock.MONOTONIC.nowMillis()
                val restored = if (restoreRequested) g.core.restoreAwaitingActivation() else emptyList()
                StartupPerformance.record(
                    StartupPerformance.Phase.ACTIVITY_RESTORE, restoreStarted,
                    restored = restoreRequested,
                )
                g to restored
            }
            val renderStarted = Clock.MONOTONIC.nowMillis()
            graph = g
            changed()
            StartupPerformance.record(StartupPerformance.Phase.ACTIVITY_GRAPH_RENDER, renderStarted)
            // Сохранённое не прочитать — ключ утрачен (D-19): сказать сразу и с выходом, а не пустым экраном.
            StorageLost.find(restored)?.let { problem(getString(R.string.storage_lost_title), it) }
            pendingImport?.let {
                pendingImport = null
                if (!AppGraph.storageRecovery.blocked()) importText(it)
            }
        }
        scope.launch { TunnelState.status.collect { changed() } }
        scope.launch { TunnelState.localAuto.collect { changed() } }
        // Итог пробы IPv6 (D-66) приходит позже подключения — «Почему этот сервер» его покажет.
        scope.launch { TunnelState.ipv6.collect { changed() } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (AppGraph.storageRecovery.blocked()) return
        requestedTab(intent)?.let(::showTab)
        sharedText(intent)?.let(::deliver)
        sharedImage(intent)?.let(::readQr)
    }

    /** Вкладка из уведомления (D-76); чужое или неверное число — как без него. */
    private fun requestedTab(intent: Intent?): Int? = intent?.getIntExtra(Host.EXTRA_TAB, -1)?.takeIf { it in tabs.indices }

    /** Граф ещё собирается — текст подождёт его (onCreate разберёт [pendingImport]). */
    private fun deliver(text: String) {
        if (graph != null) importText(text) else pendingImport = text
    }

    /** Текст из «Поделиться» (D-42); не больше документа DPpass. */
    private fun sharedText(intent: Intent?): String? {
        if (intent?.action != Intent.ACTION_SEND || intent.type != "text/plain") return null
        return intent.getStringExtra(Intent.EXTRA_TEXT)?.takeIf { it.isNotBlank() && it.length <= ImportFlow.MAX_FILE_BYTES }
    }

    /** Картинка из «Поделиться» (D-65): QR на ней распознаётся, как выбранный файл. */
    private fun sharedImage(intent: Intent?): Uri? {
        if (intent?.action != Intent.ACTION_SEND || intent.type?.startsWith("image/") != true) return null
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION") // типизированный вариант — только с API 33
            intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
        }
    }

    /**
     * Android 15+ рисует приложение под системными панелями всегда; с API 30
     * так и здесь — отступы по вставкам окна (и клавиатуры). На API 26–29 окно
     * само оставляет место под панели.
     */
    private fun edgeToEdge(root: View) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            // На Android 15+ при targetSdk 35+ так всегда, и вызов устарел; на 11–14 он ещё нужен.
            @Suppress("DEPRECATION")
            window.setDecorFitsSystemWindows(false)
        }
        root.setOnApplyWindowInsetsListener { _, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            val ime = insets.getInsets(WindowInsets.Type.ime())
            content.setPadding(bars.left, bars.top, bars.right, 0)
            nav.setPadding(bars.left, 0, bars.right, bars.bottom)
            overlay.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
            WindowInsets.CONSUMED
        }
    }

    private fun navigation(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        setBackgroundColor(getColor(R.color.surface))
        elevation = Ui.dpF(context, 2f)
        val items = listOf(
            R.string.tab_connect to R.drawable.ic_power,
            R.string.tab_servers to R.drawable.ic_servers,
            R.string.tab_subscriptions to R.drawable.ic_subscriptions,
            R.string.tab_settings to R.drawable.ic_settings,
        )
        items.forEachIndexed { i, (label, icon) ->
            val item = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                minimumHeight = Ui.dp(context, 64)
                setPadding(0, Ui.dp(context, 8), 0, Ui.dp(context, 8))
                setBackgroundResource(R.drawable.bg_row)
                isClickable = true
                isFocusable = true
                contentDescription = getString(label)
                setOnClickListener { showTab(i) }
                val pill = FrameLayout(context).apply {
                    setBackgroundResource(R.drawable.bg_pill)
                    addView(
                        ImageView(context).apply {
                            setImageResource(icon)
                            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                        },
                        FrameLayout.LayoutParams(Ui.dp(context, 24), Ui.dp(context, 24), Gravity.CENTER),
                    )
                }
                addView(pill, LinearLayout.LayoutParams(Ui.dp(context, 56), Ui.dp(context, 32)))
                addView(
                    Ui.text(context, R.style.Text_DPpass_Caption, getString(label)).apply {
                        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                        maxLines = 1
                    },
                    LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                        topMargin = Ui.dp(context, 4)
                    },
                )
            }
            addView(item, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        }
    }

    override fun showTab(tab: Int) {
        while (stack.isNotEmpty()) pop()
        val previous = this.tab
        this.tab = tab
        prefs.tab = tab
        tabs.forEachIndexed { i, s ->
            val on = i == tab
            if (on && s.view.visibility != View.VISIBLE) {
                s.view.alpha = 0f
                s.view.visibility = View.VISIBLE
                s.view.animate().alpha(1f).setDuration(TRANSITION_MILLIS).start()
            } else if (!on) {
                s.view.visibility = View.GONE
            }
        }
        if (previous != tab) tabs[previous].onHidden()
        for (i in 0 until nav.childCount) {
            val item = nav.getChildAt(i) as LinearLayout
            val on = i == tab
            item.isSelected = on
            val pill = item.getChildAt(0) as FrameLayout
            pill.backgroundTintList = ColorStateList.valueOf(getColor(if (on) R.color.primary_container else android.R.color.transparent))
            (pill.getChildAt(0) as ImageView).imageTintList =
                ColorStateList.valueOf(getColor(if (on) R.color.on_primary_container else R.color.text_secondary))
            (item.getChildAt(1) as TextView).setTextColor(getColor(if (on) R.color.text else R.color.text_secondary))
            // Линия под подписью выбранной (WCAG 1.4.11): плашка значка к панели — 1,2:1.
            item.foreground = if (on) getDrawable(R.drawable.fg_tab_selected) else null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) item.stateDescription = if (on) getString(R.string.a11y_selected) else null
        }
        val visible = tabs[tab]
        visible.render(TunnelState.status.value)
        visible.onShown()
    }

    override fun push(screen: Screen) {
        (stack.lastOrNull() ?: tabs[tab]).onHidden()
        stack += screen
        overlay.removeAllViews()
        overlay.addView(screen.view, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
        overlay.visibility = View.VISIBLE
        screen.view.translationX = Ui.dpF(this, 24f)
        screen.view.alpha = 0f
        screen.view.animate().translationX(0f).alpha(1f).setDuration(TRANSITION_MILLIS).start()
        screen.render(TunnelState.status.value)
        screen.onShown()
        updateBack()
    }

    override fun pop() {
        val top = stack.removeLastOrNull() ?: return
        top.onHidden()
        overlay.removeAllViews()
        val next = stack.lastOrNull()
        if (next != null) {
            overlay.addView(next.view, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
            next.render(TunnelState.status.value)
            next.onShown()
        } else {
            overlay.visibility = View.GONE
            tabs[tab].render(TunnelState.status.value)
            tabs[tab].onShown()
        }
        updateBack()
    }

    /** «Назад» закрывает вложенный экран; на вкладке — системное поведение (выход). */
    private fun updateBack() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val dispatcher = onBackInvokedDispatcher
        if (stack.isNotEmpty() && backCallback == null) {
            val cb = OnBackInvokedCallback { pop() }
            dispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, cb)
            backCallback = cb
        } else if (stack.isEmpty()) {
            backCallback?.let(dispatcher::unregisterOnBackInvokedCallback)
            backCallback = null
        }
    }

    // До Android 13 «Назад» (кнопка и жест) приходит только сюда; с API 33 — OnBackInvokedCallback
    // (updateBack, enableOnBackInvokedCallback в манифесте). OnBackPressedDispatcher — только в AndroidX (D-34).
    @SuppressLint("GestureBackNavigation")
    @Deprecated("До Android 13 «Назад» приходит сюда; с API 33 — OnBackInvokedCallback (updateBack)")
    override fun onBackPressed() {
        if (stack.isNotEmpty()) {
            pop()
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    override fun changed() {
        val status = TunnelState.status.value
        (stack.lastOrNull() ?: tabs[tab]).render(status)
        // Подписки или их сроки могли измениться — напоминание (D-76) пересчитывается, если так.
        graph?.let { ExpiryAlarms.syncIfChanged(this, it.core) }
    }

    override fun toast(text: CharSequence) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }

    override fun problem(title: CharSequence, reason: Diagnostic) {
        // Причина целиком, с текстом ядра: на устройстве её больше негде увидеть (D-22).
        val dialog = AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(reason.renderWithCauses().joinToString("\n"))
            .setPositiveButton(android.R.string.ok, null)
        // Ключ данных утрачен (D-19): выход — сброс хранилища, только по нажатию и с подтверждением.
        if (StorageLost.isLost(reason)) dialog.setNeutralButton(R.string.storage_reset) { _, _ -> confirmStorageReset() }
        // VPN недоступен — занят другим приложением или согласия нет (D-95): предложить без VPN.
        if (LocalProxyOffer.applies(reason, graph?.core?.localProxy?.enabled() == true)) {
            dialog.setNeutralButton(R.string.local_proxy_offer) { _, _ -> connectWithoutVpn() }
        }
        Ui.secure(dialog.show())
    }

    /** «Подключиться без VPN» (D-95): включить режим — это и есть согласие — и подключиться. */
    override fun connectWithoutVpn() {
        val core = graph?.core ?: return
        scope.launch {
            when (val r = withContext(Dispatchers.IO) { core.localProxy.setEnabled(true) }) {
                is Outcome.Failure -> problem(getString(R.string.local_proxy_not_saved), r.errors.first())
                is Outcome.Success -> {
                    r.diagnostics.forEach(core.log::diagnostic)
                    core.log.info("local_proxy_switched", "enabled" to true, "from" to Safe("offer"))
                    toast(getString(R.string.local_proxy_offer_done, r.value.port))
                    DPpassVpnService.start(this@MainActivity)
                    changed()
                }
            }
        }
    }

    /**
     * Сброс хранилища (D-19, `DPpassCore.resetStorage`): всё сохранённое
     * откладывается как есть, ничего не удаляется, ключ создаётся заново.
     * Туннель — остановить: его конфигурация из прежнего состояния.
     */
    private fun confirmStorageReset() {
        Ui.secure(
            AlertDialog.Builder(this)
                .setTitle(R.string.storage_reset_title)
                .setMessage(R.string.storage_reset_text)
                .setPositiveButton(R.string.storage_reset_confirm) { _, _ ->
                    val g = graph ?: return@setPositiveButton
                    if (!AppGraph.storageRecovery.begin(TunnelState.status.value)) {
                        toast(getString(R.string.storage_reset_stop_first))
                        return@setPositiveButton
                    }
                    // Process scope: rotation or Activity destruction cannot cancel the archive.
                    AppGraph.scope.launch(Dispatchers.IO) {
                        val result = try {
                            g.storageReset.reset()
                        } catch (e: Exception) {
                            Outcome.failure(
                                Diagnostic.fromThrowable(
                                    DiagCode.STORAGE_WRITE_FAILED,
                                    "сброс хранилища прерван", e,
                                ),
                            )
                        }
                        AppGraph.storageRecovery.complete(result)
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
        )
    }

    private fun showStorageRecovery(state: StorageRecoveryGate.State) {
        recoveryDialog?.dismiss()
        recoveryDialog = null
        if (state == StorageRecoveryGate.State.Open || isFinishing || isDestroyed) return
        val builder = AlertDialog.Builder(this).setCancelable(false)
        when (state) {
            StorageRecoveryGate.State.Open -> return
            StorageRecoveryGate.State.Resetting -> builder.setTitle(R.string.storage_reset_title)
                .setMessage(R.string.storage_reset_running)
            is StorageRecoveryGate.State.Finished -> {
                val message = when (val result = state.result) {
                    is Outcome.Success -> getString(R.string.storage_reset_done)
                    is Outcome.Failure -> getString(R.string.storage_reset_failed) + "\n" + result.errors.first().render()
                }
                builder.setTitle(R.string.storage_reset_title)
                    .setMessage(message + "\n\n" + getString(R.string.storage_reset_restart))
                    .setPositiveButton(R.string.storage_reset_exit) { _, _ ->
                        // Explicit exit after the storage operation completed; no active tunnel owner.
                        finishAndRemoveTask()
                        android.os.Process.killProcess(android.os.Process.myPid())
                    }
            }
        }
        recoveryDialog = builder.show().also(Ui::secure)
    }

    internal fun connectPersonalClient(expected: PersonalVpnClientStartTickets.Request) {
        if (!PersonalVpnAndroidService.enabled(this) || AppGraph.storageRecovery.blocked() ||
            TunnelState.status.value != TunnelStatus.Idle || pendingPersonalClient != null
        ) {
            return
        }
        val confirmed = PersonalVpnClientStartTickets.Confirmation(
            expected, TunnelState.snapshot(), Clock.MONOTONIC.nowMillis(),
        )
        if (!confirmed.current(TunnelState.snapshot(), Clock.MONOTONIC.nowMillis())) return
        askNotifications()
        val consent = VpnService.prepare(this)
        if (consent == null) {
            if (!DPpassVpnService.startPersonalClient(this, confirmed)) toast(getString(R.string.personal_vpn_client_start_failed))
        } else {
            pendingPersonalClientCancelled = false
            pendingPersonalClient = confirmed
            try {
                @Suppress("DEPRECATION")
                startActivityForResult(consent, ActivityRequest.PERSONAL_CLIENT.code)
            } catch (_: Exception) {
                pendingPersonalClient = null
                toast(getString(R.string.personal_vpn_client_start_failed))
            }
        }
    }

    private fun chooseCandidate() {
        if (pendingCandidate != null || engineDialog != null) return
        val before = TunnelState.snapshot()
        val config = graph?.core?.activation?.state?.activeConfig
        val profile = prefs.selectedServer
        if (config == null || profile == null || config.profiles.none { it.id == profile }) {
            toast(getString(R.string.comparison_select_server))
            return
        }
        fun choose(engine: ComparisonEngine) {
            if (before != TunnelState.snapshot() || profile != prefs.selectedServer || config !== graph?.core?.activation?.state?.activeConfig) {
                toast(getString(R.string.v2fly_start_changed))
                return
            }
            connectCandidate(engine)
        }
        engineDialog = Ui.secure(
            AlertDialog.Builder(this)
                .setTitle(R.string.comparison_engine_title)
                .setMessage(R.string.comparison_engine_note)
                .setPositiveButton(ComparisonEngine.V2FLY.label) { _, _ -> choose(ComparisonEngine.V2FLY) }
                .setNegativeButton(ComparisonEngine.XRAY.label) { _, _ -> choose(ComparisonEngine.XRAY) }
                .setNeutralButton(android.R.string.cancel, null)
                .setOnDismissListener { engineDialog = null }
                .show(),
        ).also {
            // The negative button starts Xray and needs the same protection as the positive button.
            it.getButton(AlertDialog.BUTTON_NEGATIVE)?.filterTouchesWhenObscured = true
        }
    }

    private fun connectCandidate(engine: ComparisonEngine) {
        val nonce = DPpassVpnService.prepareCandidate(this, engine)
        if (nonce == null) {
            toast(getString(R.string.v2fly_start_changed))
            return
        }
        try {
            val consent = VpnService.prepare(this)
            if (consent == null) {
                if (!DPpassVpnService.dispatchCandidate(this, nonce)) toast(getString(R.string.v2fly_start_changed))
                return
            }
            pendingCandidate = nonce
            @Suppress("DEPRECATION")
            startActivityForResult(consent, ActivityRequest.CANDIDATE.code)
        } catch (_: RuntimeException) {
            pendingCandidate = null
            DPpassVpnService.discardCandidate(nonce)
            toast(getString(R.string.v2fly_start_changed))
        }
    }

    override fun connect() {
        if (AppGraph.storageRecovery.blocked()) return
        askNotifications()
        if (packageName == AndroidWorkerPackage.V2FLY.packageId) return chooseCandidate()
        val backend = prefs.zapret2Backend
        // ROOT-исполнители запускаются без разрешения на Android TUN.
        if (backend.rooted) {
            DPpassVpnService.start(this, rootBackend = backend)
            return
        }
        // Без VPN (D-95): локальный прокси — согласие на VPN не нужно.
        if (backend == Zapret2Backend.OFF && graph?.core?.localProxy?.enabled() == true) {
            DPpassVpnService.start(this)
            return
        }
        val consent = VpnService.prepare(this)
        if (consent != null) {
            @Suppress("DEPRECATION") // Activity Result API есть только в AndroidX, а его нет (D-34)
            startActivityForResult(consent, ActivityRequest.VPN.code)
        } else {
            DPpassVpnService.start(this)
        }
    }

    override fun disconnect() {
        engineDialog?.dismiss()
        // Keep the dialog slot until its result arrives; otherwise an old
        // result with the same request code could approve a new confirmation.
        if (pendingPersonalClient != null) pendingPersonalClientCancelled = true
        DPpassVpnService.stop(this)
    }

    override fun reconnectIfBusy(rootBackend: Zapret2Backend?) {
        if (!TunnelState.status.value.busy) return
        val backend = prefs.zapret2Backend
        if (!RootDpiPreflight.matchesStartRequest(backend, rootBackend?.wire)) return
        val needsVpnConsent = backend.vpn || (backend == Zapret2Backend.OFF && graph?.core?.localProxy?.enabled() != true)
        if (needsVpnConsent) {
            val consent = VpnService.prepare(this)
            if (consent != null) {
                pendingVpnReconnect = true
                @Suppress("DEPRECATION")
                startActivityForResult(consent, ActivityRequest.VPN.code)
                return
            }
        }
        DPpassVpnService.reconnect(this, byUser = true, rootBackend = rootBackend)
        toast(getString(R.string.reconnecting))
    }

    override fun importText(text: String) = ImportFlow.handle(this, text)

    override fun pickFile() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
            .putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/plain", "application/json", "application/octet-stream"))
        try {
            @Suppress("DEPRECATION") // Activity Result API есть только в AndroidX, а его нет (D-34)
            startActivityForResult(intent, ActivityRequest.FILE.code)
        } catch (e: android.content.ActivityNotFoundException) {
            toast(getString(R.string.no_system_screen))
        }
    }

    override fun pickDptsFile() = pickDptsDocument(DptsWorkspace.Document.SCRIPT)

    override fun pickDptsArchive() = pickDptsDocument(DptsWorkspace.Document.ARCHIVE)

    private fun dptsImportError(document: DptsWorkspace.Document?): Int = when (document) {
        DptsWorkspace.Document.ARCHIVE -> R.string.dpts_archive_import_failed
        else -> R.string.dpts_file_failed
    }

    private fun pickDptsDocument(document: DptsWorkspace.Document) {
        if (AppGraph.storageRecovery.blocked()) return
        val error = dptsImportError(document)
        if (pendingDptsImport != null) return toast(getString(error))
        val editor = stack.lastOrNull() as? Zapret2AutoTestScreen
            ?: return toast(getString(error))
        val snapshot = editor.importSnapshot() ?: return
        pendingDptsImport = DptsWorkspace.ImportRequest(editor, snapshot, document)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, ActivityRequest.DPTS_FILE.code)
        } catch (_: android.content.ActivityNotFoundException) {
            pendingDptsImport = null
            toast(getString(R.string.no_system_screen))
        } catch (_: SecurityException) {
            pendingDptsImport = null
            toast(getString(error))
        }
    }

    private fun readDptsFile(uri: Uri) {
        val request = pendingDptsImport
            ?: return toast(getString(R.string.dpts_file_failed))
        when (request.document) {
            DptsWorkspace.Document.SCRIPT -> readDptsDocument(uri, request, DptsWorkspace::read) {
                request.owner.offerImportedScript(it)
            }
            DptsWorkspace.Document.ARCHIVE -> readDptsDocument(
                uri, request, DptsArchiveDocument::read, request.owner::offerImportedArchive,
            )
        }
    }

    private fun <T : Any> readDptsDocument(
        uri: Uri,
        request: DptsWorkspace.ImportRequest<Zapret2AutoTestScreen>,
        read: (InputStream) -> T?,
        present: (T) -> Unit,
    ) {
        val error = dptsImportError(request.document)
        val editor = stack.lastOrNull() as? Zapret2AutoTestScreen
        if (!request.matches(editor, editor?.importSnapshot())) {
            pendingDptsImport = null
            return toast(getString(error))
        }
        scope.launch {
            try {
                val document = withContext(Dispatchers.IO) {
                    try {
                        contentResolver.openInputStream(uri)?.use(read)
                    } catch (_: IOException) {
                        null
                    } catch (_: SecurityException) {
                        null
                    }
                }
                if (pendingDptsImport !== request || AppGraph.storageRecovery.blocked()) return@launch
                val current = stack.lastOrNull() as? Zapret2AutoTestScreen
                if (document == null || !request.matches(current, current?.importSnapshot())) {
                    toast(getString(error))
                } else {
                    present(document)
                }
            } finally {
                if (pendingDptsImport === request) pendingDptsImport = null
            }
        }
    }

    override fun pickQrImage() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("image/*")
        try {
            @Suppress("DEPRECATION") // Activity Result API есть только в AndroidX, а его нет (D-34)
            startActivityForResult(intent, ActivityRequest.QR.code)
        } catch (e: android.content.ActivityNotFoundException) {
            toast(getString(R.string.no_system_screen))
        }
    }

    /** QR камерой (D-71): камеры нет — сказать; разрешения нет — спросить, ответ — в [onRequestPermissionsResult]. */
    override fun scanQr() {
        val choice = QrCamera.choose(this) ?: return toast(getString(R.string.qr_camera_none))
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            push(QrCameraScreen(this, choice))
        } else {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), ActivityRequest.CAMERA.code)
        }
    }

    override fun saveDocument(name: String, text: String) {
        if (!pendingExport.offer(text)) {
            toast(getString(R.string.export_busy))
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(
                when {
                    name.endsWith(".txt") -> "text/plain"
                    name.endsWith(".csv") -> "text/csv"
                    else -> "application/json"
                },
            )
            .putExtra(Intent.EXTRA_TITLE, name)
        try {
            @Suppress("DEPRECATION") // Activity Result API есть только в AndroidX, а его нет (D-34)
            startActivityForResult(intent, ActivityRequest.EXPORT.code)
        } catch (e: android.content.ActivityNotFoundException) {
            pendingExport.clear()
            toast(getString(R.string.no_system_screen))
        } catch (e: SecurityException) {
            pendingExport.clear()
            toast(getString(R.string.export_failed))
        }
    }

    /** Запись экспорта в выбранный файл — в фоне; документ после неё забыт. */
    private fun writeExport(uri: Uri) {
        val text = pendingExport.take() ?: return toast(getString(R.string.export_failed))
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openOutputStream(uri, "wt")?.use { it.write(text.toByteArray(Charsets.UTF_8)) } != null
                } catch (e: IOException) {
                    false
                } catch (e: SecurityException) {
                    false
                }
            }
            toast(getString(if (ok) R.string.export_done else R.string.export_failed))
        }
    }

    /** QR с картинки (D-65): чтение и распознавание — в фоне; текст — тем же путём, что буфер обмена. */
    private fun readQr(uri: Uri) {
        scope.launch {
            when (val r = withContext(Dispatchers.IO) { QrPicture.read(contentResolver, uri) }) {
                is Outcome.Success -> deliver(r.value)
                is Outcome.Failure -> problem(getString(R.string.import_qr_failed), r.errors.first())
            }
        }
    }

    /** Файл импорта — в фоне, не больше [ImportFlow.MAX_FILE_BYTES]: дальше разбор всё равно откажет. */
    private fun readFile(uri: Uri) {
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openInputStream(uri)?.use { it.readUtf8Document(ImportFlow.MAX_FILE_BYTES) }
                } catch (e: IOException) {
                    null
                } catch (e: SecurityException) {
                    null
                }
            }
            if (AppGraph.storageRecovery.blocked()) return@launch
            if (text == null) toast(getString(R.string.import_file_failed)) else deliver(text)
        }
    }

    /** Android 13+: без разрешения не видно ни уведомления туннеля, ни напоминаний (D-76); туннель работает и без него. */
    override fun askNotifications() {
        if (askedNotifications || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        askedNotifications = true
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), ActivityRequest.NOTIFICATIONS.code)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == ActivityRequest.NOTIFICATIONS.code && grantResults.firstOrNull() == PackageManager.PERMISSION_DENIED) {
            toast(getString(R.string.notification_permission_note))
        }
        if (requestCode == ActivityRequest.CAMERA.code) {
            // Отказ — подсказка: QR с картинки работает без разрешений (D-65, D-71).
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) scanQr() else toast(getString(R.string.qr_camera_denied))
        }
    }

    @Deprecated("Activity Result API есть только в AndroidX, а его нет (D-34)")
    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == ActivityRequest.CANDIDATE.code) {
            val nonce = pendingCandidate ?: return
            pendingCandidate = null
            if (resultCode != RESULT_OK) {
                DPpassVpnService.discardCandidate(nonce)
                vpnConsentRefused()
            } else if (!DPpassVpnService.dispatchCandidate(this, nonce)) {
                toast(getString(R.string.v2fly_start_changed))
            }
            return
        }
        if (requestCode == ActivityRequest.PERSONAL_CLIENT.code) {
            val expected = pendingPersonalClient
            val cancelled = pendingPersonalClientCancelled
            pendingPersonalClient = null
            pendingPersonalClientCancelled = false
            if (cancelled) return
            if (resultCode == RESULT_OK && expected != null) {
                if (!DPpassVpnService.startPersonalClient(this, expected)) toast(getString(R.string.personal_vpn_client_start_failed))
            } else if (expected != null) {
                vpnConsentRefused()
            }
            return
        }
        if (requestCode == ActivityRequest.ARCHIVE_IMPORT.code || requestCode == ActivityRequest.ARCHIVE_EXPORT.code) {
            portableArchive.result(requestCode, resultCode == RESULT_OK, data?.data)
            return
        }
        if (AppGraph.storageRecovery.blocked()) {
            if (requestCode == ActivityRequest.EXPORT.code) pendingExport.clear()
            if (requestCode == ActivityRequest.DPTS_FILE.code) pendingDptsImport = null
            return
        }
        when {
            requestCode == ActivityRequest.VPN.code && resultCode == RESULT_OK -> {
                val reconnect = pendingVpnReconnect
                pendingVpnReconnect = false
                if (reconnect) {
                    DPpassVpnService.reconnect(this, byUser = true)
                } else if (packageName != AndroidWorkerPackage.V2FLY.packageId) {
                    DPpassVpnService.start(this)
                }
            }
            requestCode == ActivityRequest.VPN.code -> {
                pendingVpnReconnect = false
                vpnConsentRefused()
            }
            requestCode == ActivityRequest.FILE.code && resultCode == RESULT_OK ->
                data?.data?.let(::readFile) ?: toast(getString(R.string.import_file_failed))
            requestCode == ActivityRequest.DPTS_FILE.code -> {
                val uri = data?.data
                if (resultCode == RESULT_OK && uri != null) {
                    readDptsFile(uri)
                } else {
                    val error = dptsImportError(pendingDptsImport?.document)
                    pendingDptsImport = null
                    if (resultCode == RESULT_OK) toast(getString(error))
                }
            }
            requestCode == ActivityRequest.QR.code && resultCode == RESULT_OK -> data?.data?.let(::readQr)
            requestCode == ActivityRequest.EXPORT.code -> {
                val uri = data?.data
                if (resultCode == RESULT_OK && uri != null) {
                    writeExport(uri)
                } else {
                    pendingExport.clear()
                    if (resultCode == RESULT_OK) toast(getString(R.string.export_failed))
                }
            }
        }
    }

    /**
     * Согласия на VPN нет: пользователь отказал, или Android закрыл запрос
     * сам, ничего не показав, — так он делает, когда «Постоянный VPN»
     * включён у другого приложения (в том числе у сборки DPpass с другим
     * пакетом, D-49). Туннель не поднимается — с причиной, а не молча (D-22).
     */
    private fun vpnConsentRefused() {
        val reason = Diagnostic.error(
            DiagCode.TUN_ESTABLISH_FAILED,
            "Android не дал согласия на VPN. Если «Постоянный VPN» включён у другого приложения, " +
                "Android закрывает запрос сам: выключите его в настройках Android → Сеть → VPN.",
        )
        DeviceLog.log.diagnostic(reason)
        problem(getString(R.string.status_failed), reason)
    }

    override fun onResume() {
        super.onResume()
        (stack.lastOrNull() ?: tabs[tab]).onShown()
        changed()
        updates.resume()
    }

    override fun onPause() {
        updates.pause()
        (stack.lastOrNull() ?: tabs[tab]).onHidden()
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        updates.save(outState)
    }

    override fun onStop() {
        firstFrameObserver?.close()
        firstFrameObserver = null
        super.onStop()
        // Интерфейс ушёл с экрана — отмечаем в журнале; наружу ничего не копируется (D-47).
        // Поворот экрана — не уход.
        if (!isChangingConfigurations) DeviceLog.onWorkFinished(this, "activity_stop")
    }

    override fun onDestroy() {
        engineDialog?.dismiss()
        pendingCandidate?.let { DPpassVpnService.discardCandidate(it) }
        pendingCandidate = null
        pendingPersonalClient = null
        firstFrameObserver?.close()
        firstFrameObserver = null
        recoveryDialog?.dismiss()
        recoveryDialog = null
        pendingExport.clear()
        pendingDptsImport = null
        portableArchive.close()
        scope.cancel()
        super.onDestroy()
    }

    private companion object {
        const val TRANSITION_MILLIS = 180L
    }
}
