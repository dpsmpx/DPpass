package com.dpsmpx.dppass.app.ui

import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.ActivationRecord
import com.dpsmpx.dppass.connection.ActivationStatus
import com.dpsmpx.dppass.connection.ActivationStep
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Outcome

/**
 * «История активаций» (D-07): каждая попытка применить конфигурацию —
 * версия, время, источник, сумма, исход и шаг, на котором отказала.
 * Хранится до 32 записей.
 */
class ActivationHistoryScreen(host: Host) : SubScreen(host, R.string.history_title) {
    private val list = Ui.column(context, 8)

    override fun content(): View = Ui.column(context, 12).apply {
        addView(
            Ui.text(context, R.style.Text_DPpass_Caption, context.getString(R.string.history_intro)).apply {
                setPadding(Ui.dp(context, 4), 0, Ui.dp(context, 4), 0)
            },
        )
        addView(list, Ui.matchWidth())
    }

    override fun render(status: TunnelStatus) {
        val core = host.graph?.core ?: return
        val rows = ActivationHistory.rows(core.activation.state.history)
        list.removeAllViews()
        if (rows.isEmpty()) {
            list.addView(
                Ui.card(context).apply { addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.history_empty))) },
                Ui.matchWidth(),
            )
            return
        }
        val subs = (core.subscriptions.state() as? Outcome.Success)?.value
        list.addView(
            Ui.listCard(context).apply {
                rows.forEachIndexed { i, r ->
                    if (i > 0) addView(Ui.divider(context))
                    addView(historyRow(r) { id -> subs?.find(id)?.displayName ?: id.value }, Ui.matchWidth())
                }
            },
            Ui.matchWidth(),
        )
    }

    override fun onShown() = render(TunnelState.status.value)

    private fun historyRow(r: ActivationRecord, subscription: (SubscriptionId) -> String): View {
        val (icon, label) = when (r.status) {
            ActivationStatus.ACTIVE -> R.drawable.ic_check to R.string.history_active
            ActivationStatus.SUPERSEDED -> R.drawable.ic_clock to R.string.history_superseded
            ActivationStatus.REJECTED -> R.drawable.ic_block to R.string.history_rejected
            ActivationStatus.ROLLED_BACK -> R.drawable.ic_refresh to R.string.history_rolled_back
        }
        val source = when (val s = ActivationHistory.source(r.source)) {
            HistorySource.Own -> context.getString(R.string.source_own)
            is HistorySource.Subscription -> context.getString(R.string.source_subscription, subscription(s.id))
            is HistorySource.Rollback -> context.getString(R.string.history_rollback_from, s.fromRevision?.toString() ?: "?")
            is HistorySource.Other -> s.raw
        }
        val lines = mutableListOf(
            listOf(dateTime(r.timestampMillis), source).joinToString(ServerList.SEPARATOR),
            context.getString(R.string.history_checksum, ActivationHistory.shortChecksum(r.sourceChecksum)),
        )
        r.failedStep?.let { lines += context.getString(R.string.history_failed_step, context.getString(step(it))) }
        r.failure?.let { lines += it }
        val heading = context.getString(R.string.history_revision, r.revision, context.getString(label))
        return Ui.ListRow(context, icon, heading).subtitle(lines.joinToString("\n")).apply {
            subtitle.setTextIsSelectable(true)
            if (r.status == ActivationStatus.REJECTED) title.setTextColor(context.getColor(R.color.error))
        }
    }

    private fun step(s: ActivationStep): Int = when (s) {
        ActivationStep.VALIDATION -> R.string.step_validation
        ActivationStep.CAPABILITY -> R.string.step_capability
        ActivationStep.COMPILE -> R.string.step_compile
        ActivationStep.BACKEND_VALIDATION -> R.string.step_backend_validation
        ActivationStep.HEALTH_CHECK -> R.string.step_health_check
        ActivationStep.COMMIT -> R.string.step_commit
    }
}
