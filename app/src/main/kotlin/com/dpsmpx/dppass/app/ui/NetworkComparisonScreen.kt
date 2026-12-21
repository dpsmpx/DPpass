package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.view.View
import android.widget.FrameLayout
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.NetworkComparison
import com.dpsmpx.dppass.app.RootDpiExecutor
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.engine.ServerlessPlan
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

internal class NetworkComparisonScreen(host: Host) : SubScreen(host, R.string.network_comparison_title) {
    private var job: Job? = null
    private val output = Ui.text(context, R.style.Text_DPpass_Body).apply { setTextIsSelectable(true) }
    private val player = FrameLayout(context).apply { visibility = View.GONE }
    private val start = Ui.button(context, R.string.network_comparison_run, Ui.Style.PRIMARY, R.drawable.ic_speed)
    private val cancel = Ui.button(context, R.string.dpts_stop_script, Ui.Style.OUTLINE).apply { isEnabled = false }
    private val copy = Ui.button(context, R.string.network_comparison_copy, Ui.Style.OUTLINE).apply { isEnabled = false }
    private var report: String? = null

    override fun content(): View = Ui.column(context, 12).apply {
        addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(R.string.network_comparison_note)))
        addView(start.apply { setOnClickListener { confirm() } }, Ui.matchWidth())
        addView(cancel.apply { setOnClickListener { job?.cancel() } }, Ui.matchWidth())
        addView(copy.apply { setOnClickListener { copyReport() } }, Ui.matchWidth())
        addView(player, Ui.matchWidth())
        addView(output, Ui.matchWidth())
    }

    override fun render(status: TunnelStatus) {
        start.isEnabled = status == TunnelStatus.Idle && job?.isActive != true && !NetworkComparison.running
        cancel.isEnabled = job?.isActive == true
    }

    override fun onHidden() { job?.cancel() }

    private fun confirm() {
        if (TunnelState.status.value != TunnelStatus.Idle || NetworkComparison.running) return
        val dialog = AlertDialog.Builder(context)
            .setTitle(R.string.network_comparison_title)
            .setMessage(R.string.network_comparison_consent)
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton(R.string.network_comparison_without_root) { _, _ -> run(false) }
        if (RootDpiExecutor.SOCKET_AUTO.unavailable(context) == null) {
            dialog.setPositiveButton(R.string.network_comparison_with_root) { _, _ -> run(true) }
        }
        dialog.show()
    }

    private fun run(includeRoot: Boolean) {
        if (TunnelState.status.value != TunnelStatus.Idle || NetworkComparison.running) return
        report = null
        copy.isEnabled = false
        start.isEnabled = false
        cancel.isEnabled = true
        output.keepScreenOn = true
        val core = host.graph?.core
        val active = core?.activation?.state
        val subscription = ConfigSource.of(active?.active?.source) is ConfigSource.FromSubscription &&
            active?.activeConfig?.profiles.orEmpty().any { it.id != ServerlessPlan.PROFILE_ID } && core?.localProxy?.enabled() != true
        job = host.scope.launch {
            try {
                val result = NetworkComparison.run(context, includeRoot, subscription, progress = { mode ->
                    output.text = context.getString(R.string.network_comparison_progress, mode.name)
                }) { ComparisonPlayback.measure(player) }
                report = result.text(host.graph?.appVersion.orEmpty())
                output.text = report
                copy.isEnabled = true
                copyReport()
            } catch (_: IllegalStateException) {
                output.setText(R.string.dpts_diagnostic_failed)
            } finally {
                output.keepScreenOn = false
                if (report == null && !currentCoroutineContext().isActive) {
                    output.setText(R.string.zapret2_autotest_cancelled)
                }
                job = null
                render(TunnelState.status.value)
            }
        }
    }

    private fun copyReport() {
        val text = report ?: return
        val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
        if (runCatching { clipboard.setPrimaryClip(ClipData.newPlainText(context.getString(R.string.network_comparison_title), text)) }.isSuccess) {
            host.toast(context.getString(R.string.dpts_copied))
        }
    }
}
