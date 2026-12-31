package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.ServerlessSettings
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AppPolicy
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.SiteListKind
import com.dpsmpx.dppass.routing.SplitSites
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «Почему этот маршрут» (D-09): сайт, адрес или ссылка и, по желанию,
 * приложение → куда пойдёт соединение по активной конфигурации и по
 * какому правилу. Решает ядро на своих геоданных (D-27), как в туннеле.
 */
class RouteCheckScreen(host: Host) : SubScreen(host, R.string.route_title) {
    private val input = Ui.field(context, R.string.route_hint, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI).apply {
        imeOptions = EditorInfo.IME_ACTION_DONE
        setOnEditorActionListener { _, action, _ ->
            if (action == EditorInfo.IME_ACTION_DONE) runCheck()
            action == EditorInfo.IME_ACTION_DONE
        }
    }
    private var app: AppEntry? = null
    private val appRow = Ui.ListRow(context, R.drawable.ic_apps, context.getString(R.string.route_app))
        .trailing(Ui.icon(context, R.drawable.ic_chevron, R.color.text_secondary))
        .onClick { pickApp() }
    private val checkButton = Ui.button(context, R.string.route_check, Ui.Style.PRIMARY, R.drawable.ic_search)
    private val verdictTitle = Ui.text(context, R.style.Text_DPpass_Title)
    private val verdictText = Ui.text(context, R.style.Text_DPpass_Secondary).apply { setTextIsSelectable(true) }
    private val verdict = Ui.card(context).apply {
        addView(verdictTitle)
        addView(verdictText)
        visibility = View.GONE
    }
    private var job: Job? = null

    override fun content(): View = Ui.column(context, 12).apply {
        addView(
            Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.route_intro)).apply {
                setPadding(Ui.dp(context, 4), 0, Ui.dp(context, 4), 0)
            },
        )
        addView(input, Ui.matchWidth())
        addView(Ui.listCard(context).apply { addView(appRow, Ui.matchWidth()) }, Ui.matchWidth())
        addView(checkButton.apply { setOnClickListener { runCheck() } }, Ui.matchWidth())
        addView(verdict, Ui.matchWidth())
        addView(
            Ui.text(context, R.style.Text_DPpass_Caption, context.getString(R.string.route_note)).apply {
                setPadding(Ui.dp(context, 4), 0, Ui.dp(context, 4), 0)
            },
        )
    }

    override fun render(status: TunnelStatus) {
        appRow.subtitle(app?.label ?: context.getString(R.string.route_app_any))
    }

    override fun onShown() = render(TunnelState.status.value)

    override fun onHidden() {
        job?.cancel()
        job = null
        checkButton.isEnabled = true
    }

    private fun pickApp() {
        host.scope.launch {
            val apps = withContext(Dispatchers.IO) { launcherApps(context) }
            val labels = listOf(context.getString(R.string.route_app_any)) + apps.map { it.label }
            Ui.secure(
                AlertDialog.Builder(context)
                    .setTitle(R.string.route_app)
                    .setItems(labels.toTypedArray()) { _, which ->
                        app = apps.getOrNull(which - 1)
                        render(TunnelState.status.value)
                    }
                    .create(),
            ).show()
        }
    }

    private fun runCheck() {
        val core = host.graph?.core ?: return
        if (job?.isActive == true) return
        val query = RouteExplain.query(input.text.toString(), app?.packageName)
        if (query == null) {
            host.toast(context.getString(R.string.route_bad_input))
            return
        }
        val sites = host.prefs.splitSites()
        val serverless = host.prefs.serverless
        val policy = core.activation.state.activeConfig?.routing
        if (policy == null) {
            // Без сервера (D-73): серверов нет, но туннель поднимается — объяснить его.
            if (core.serverlessReady(sites, serverless, relaySelected = host.prefs.selectedRelay != null)) {
                checkServerless(query, sites, serverless)
            } else {
                host.toast(context.getString(R.string.route_no_config))
            }
            return
        }
        RouteExplain.localBypass(query, policy)?.let {
            showAnswer(it)
            return
        }
        checkButton.isEnabled = false
        job = host.scope.launch {
            try {
                if (adultRuleHandled(core, query, policy.apps)) return@launch
                // Список «Напрямую с разбиением» (D-72) сильнее документа — его ядро проверяет первым.
                when (val s = withContext(Dispatchers.IO) { core.matchesSplitSites(query, sites) }) {
                    is Outcome.Failure -> {
                        host.problem(context.getString(R.string.route_failed), s.errors.first())
                        return@launch
                    }
                    is Outcome.Success -> if (s.value) {
                        showAnswer(RouteAnswer(RouteVerdict.DIRECT, RouteWhy.SplitSites))
                        return@launch
                    }
                }
                // Первое обращение к geosite/geoip читает файл набора — не на главном потоке.
                when (val r = withContext(Dispatchers.IO) { core.explain(query) }) {
                    null -> host.toast(context.getString(R.string.route_no_config))
                    is Outcome.Success -> showAnswer(RouteExplain.answer(r.value, query, policy, core.providerPolicyInEffect()?.subscription?.displayName))
                    is Outcome.Failure -> host.problem(context.getString(R.string.route_failed), r.errors.first())
                }
            } finally {
                checkButton.isEnabled = true
                job = null
            }
        }
    }

    /** Та же проверка geosite, что для списка разбиения, до проверки остальных правил. */
    private suspend fun adultRuleHandled(core: DPpassCore, query: RouteQuery, apps: AppPolicy): Boolean {
        if (!host.prefs.blockAdult || query.domain == null) return false
        val sites = SplitSites(geoSites = listOf(RouteEvaluator.SITE_ADULT))
        when (val match = withContext(Dispatchers.IO) { core.matchesSplitSites(query, sites, apps) }) {
            is Outcome.Failure -> host.problem(context.getString(R.string.route_failed), match.errors.first())
            is Outcome.Success -> {
                if (!match.value) return false
                showAnswer(RouteAnswer(RouteVerdict.BLOCKED, RouteWhy.Adult))
            }
        }
        return true
    }

    /** Без сервера (D-73): список — по геоданным ядра (D-27), остальное — по выбору «Остальные сайты». */
    private fun checkServerless(query: RouteQuery, sites: SplitSites, settings: ServerlessSettings) {
        val core = host.graph?.core ?: return
        val policy = core.serverlessConfig(settings).routing
        checkButton.isEnabled = false
        job = host.scope.launch {
            try {
                if (adultRuleHandled(core, query, policy.apps)) return@launch
                when (val s = withContext(Dispatchers.IO) { core.matchesSplitSites(query, sites, policy.apps) }) {
                    is Outcome.Failure -> host.problem(context.getString(R.string.route_failed), s.errors.first())
                    is Outcome.Success -> showAnswer(RouteExplain.serverless(query, policy, s.value, settings.rest == ServerlessSettings.Rest.SPLIT))
                }
            } finally {
                checkButton.isEnabled = true
                job = null
            }
        }
    }

    private fun showAnswer(a: RouteAnswer) {
        val (title, color) = when (a.verdict) {
            RouteVerdict.TUNNEL -> R.string.route_tunnel to R.color.primary
            RouteVerdict.DIRECT -> R.string.route_direct to R.color.text
            RouteVerdict.BLOCKED -> R.string.route_blocked to R.color.error
        }
        verdictTitle.setText(title)
        verdictTitle.setTextColor(context.getColor(color))
        verdictText.text = when (val w = a.why) {
            RouteWhy.Adult -> context.getString(R.string.route_why_adult)
            RouteWhy.Ads -> context.getString(R.string.route_why_ads)
            RouteWhy.RuSites -> context.getString(R.string.route_why_ru_sites)
            RouteWhy.RuIp -> context.getString(R.string.route_why_ru_ip)
            RouteWhy.AutoDomestic -> context.getString(R.string.route_why_auto)
            RouteWhy.AppOutside -> context.getString(R.string.route_why_app)
            RouteWhy.LocalNetwork -> context.getString(R.string.route_why_lan)
            RouteWhy.SplitSites -> context.getString(R.string.route_why_split_sites)
            RouteWhy.ServerlessDirect -> context.getString(R.string.route_why_serverless_direct)
            RouteWhy.ServerlessSplit -> context.getString(R.string.route_why_serverless_split)
            is RouteWhy.OwnList -> context.getString(
                when (w.kind) {
                    SiteListKind.DIRECT -> R.string.route_why_own_direct
                    SiteListKind.PROXY -> R.string.route_why_own_proxy
                    SiteListKind.BLOCK -> R.string.route_why_own_block
                },
            )
            is RouteWhy.ProviderList -> context.getString(ProviderListsScreen.why(w.kind))
            RouteWhy.Default -> context.getString(R.string.route_why_default)
            is RouteWhy.DocumentRule -> context.getString(R.string.route_why_rule, w.id)
            is RouteWhy.ProviderRule -> context.getString(R.string.route_why_provider_rule, w.id, w.subscription)
        }
        verdict.visibility = View.VISIBLE
    }
}
