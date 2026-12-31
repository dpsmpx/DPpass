package com.dpsmpx.dppass.app.ui

import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.NetworkCheck
import com.dpsmpx.dppass.app.PlanSnapshot
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.ConnectionPlan
import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.RelayDevice
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * «Почему этот сервер» (D-15): последнее подключение — попытки по порядку
 * с причинами и исходами, исключённые с причинами; ниже — план следующего
 * подключения с теми же правилами. Причины — тексты планировщика как есть.
 */
class PlanScreen(host: Host) : SubScreen(host, R.string.plan_title) {
    private val last = Ui.column(context, 8)
    private val ipv6 = Ui.column(context, 8)
    private val next = Ui.column(context, 8)
    private var job: Job? = null

    override fun content(): View = Ui.column(context, 12).apply {
        addView(caption(R.string.plan_intro))
        addView(last, Ui.matchWidth())
        addView(ipv6, Ui.matchWidth())
        addView(Ui.section(context, context.getString(R.string.plan_next)))
        addView(next, Ui.matchWidth())
        addView(caption(R.string.plan_next_note))
    }

    override fun render(status: TunnelStatus) {
        val core = host.graph?.core ?: return
        showLastPlan(core, TunnelState.plan.value)
        showIpv6(status)
        if (job?.isActive == true) return
        // Выбрано устройство раздачи (D-55): план — из одного кандидата, его и показывать.
        host.prefs.selectedRelay?.let { id ->
            next.removeAllViews()
            next.addView(note(context.getString(R.string.plan_next_relay, core.relays.find(id)?.name ?: id)))
            return
        }
        // План читает журнал здоровья и задержки — не на главном потоке.
        // Режим сети (D-64) — тот же, что возьмёт подключение: белый список по свежей проверке.
        job = host.scope.launch {
            val (regime, plan) = withContext(Dispatchers.IO) {
                val r = NetworkCheck.regime(context)
                r to core.plan(null, host.prefs.selectedServer, r)
            }
            showNextPlan(core, plan, regime != null)
            job = null
        }
    }

    override fun onShown() = render(TunnelState.status.value)

    override fun onHidden() {
        job?.cancel()
        job = null
    }

    private fun showLastPlan(core: DPpassCore, snapshot: PlanSnapshot?) {
        last.removeAllViews()
        if (snapshot == null) {
            last.addView(Ui.section(context, context.getString(R.string.plan_last)))
            last.addView(note(context.getString(R.string.plan_last_none)))
            return
        }
        last.addView(Ui.section(context, context.getString(R.string.plan_last_at, dateTime(snapshot.atMillis))))
        val name = names(core)
        last.addView(attemptsCard(PlanView.attempts(snapshot, name)), Ui.matchWidth())
        exclusionsCard(PlanView.excluded(snapshot.excluded, name))?.let { last.addView(it, Ui.matchWidth()) }
    }

    /**
     * Выпускает ли сервер сессии IPv6 (D-66) — строкой под последним
     * подключением, пока сессия та же. Маршрут и DNS от неё не меняются.
     */
    private fun showIpv6(status: TunnelStatus) {
        // Не «note»: так называется функция карточки ниже.
        val result = TunnelState.ipv6.value?.takeIf { status is TunnelStatus.Connected && it.profileId == status.profileId }
        ipv6.removeAllViews()
        if (result == null) return
        val name = (status as TunnelStatus.Connected).profileName
        val text = when (result.egress) {
            Ipv6Egress.FORWARDED -> R.string.plan_ipv6_forwarded
            Ipv6Egress.NOT_FORWARDED -> R.string.plan_ipv6_not_forwarded
            Ipv6Egress.UNKNOWN -> R.string.plan_ipv6_unknown
        }
        ipv6.addView(note(context.getString(text, name, dateTime(result.atMillis))))
    }

    private fun showNextPlan(core: DPpassCore, plan: ConnectionPlan?, underAllowlist: Boolean) {
        next.removeAllViews()
        if (underAllowlist) {
            val minutes = ((NetworkCheck.regimeAgeMillis() ?: 0) / 60_000).toInt()
            next.addView(note(context.resources.getQuantityString(R.plurals.plan_regime_allowlist, minutes, minutes)))
        }
        if (plan == null) {
            next.addView(note(context.getString(R.string.plan_next_none)))
            return
        }
        val name = names(core)
        if (plan.attempts.isEmpty()) {
            next.addView(note(plan.verdictMessage ?: context.getString(R.string.plan_next_empty)))
        } else {
            next.addView(attemptsCard(PlanView.preview(plan, name)), Ui.matchWidth())
        }
        exclusionsCard(PlanView.excluded(plan.excluded, name))?.let { next.addView(it, Ui.matchWidth()) }
    }

    private fun attemptsCard(rows: List<PlanRow>): View = Ui.listCard(context).apply {
        rows.forEachIndexed { i, r ->
            if (i > 0) addView(Ui.divider(context))
            val (icon, result) = when (val x = r.result) {
                PlanResult.Connected -> R.drawable.ic_check to context.getString(R.string.plan_connected)
                is PlanResult.Failed ->
                    R.drawable.ic_block to context.getString(R.string.error_with_reason, context.getString(Ui.kind(x.reason.kind)), x.reason.message)
                PlanResult.Planned -> R.drawable.ic_servers to null
            }
            // Код из журнала: в журнале у сервера код, а не имя (19.10.2026 автор не нашёл сервер из журнала).
            val lines = listOfNotNull(
                result,
                r.reasons.joinToString(ServerList.SEPARATOR).ifEmpty { null },
                context.getString(R.string.plan_journal_id, r.profileId.value),
            )
            val row = Ui.ListRow(context, icon, context.getString(R.string.plan_attempt, i + 1, r.name)).subtitle(lines.joinToString("\n"))
            row.subtitle.setTextIsSelectable(true)
            addView(row, Ui.matchWidth())
        }
    }

    private fun exclusionsCard(rows: List<PlanExclusion>): View? {
        if (rows.isEmpty()) return null
        return Ui.column(context, 8).apply {
            addView(
                Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.plan_excluded)).apply {
                    setPadding(Ui.dp(context, 4), 0, Ui.dp(context, 4), 0)
                },
            )
            addView(
                Ui.listCard(context).apply {
                    rows.forEachIndexed { i, r ->
                        if (i > 0) addView(Ui.divider(context))
                        addView(Ui.ListRow(context, R.drawable.ic_block, r.name).subtitle(r.reason), Ui.matchWidth())
                    }
                },
                Ui.matchWidth(),
            )
        }
    }

    /** Имя сервера: из активной конфигурации или доверенного устройства (D-55), иначе — id. */
    private fun names(core: DPpassCore): (ProfileId) -> String {
        val profiles = core.activation.state.activeConfig?.profiles.orEmpty().associate { it.id to it.name }
        return { id ->
            profiles[id]?.let(Avatar::stripFlag)
                ?: id.value.takeIf { it.startsWith(RelayDevice.PROFILE_PREFIX) }?.let { core.relays.find(it.removePrefix(RelayDevice.PROFILE_PREFIX))?.name }
                ?: id.value
        }
    }

    private fun caption(text: Int): View = Ui.text(context, R.style.Text_DPpass_Caption, context.getString(text)).apply {
        setPadding(Ui.dp(context, 4), 0, Ui.dp(context, 4), 0)
    }

    private fun note(text: CharSequence): View = Ui.card(context).apply { addView(Ui.text(context, R.style.Text_DPpass_Secondary, text)) }
}
