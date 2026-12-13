package com.dpsmpx.dppass.app.ui

import android.view.View
import android.widget.ProgressBar
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DeviceSelfTest
import com.dpsmpx.dppass.app.DeviceSelfTest.Phase
import com.dpsmpx.dppass.app.DptsDiagnosticJob
import com.dpsmpx.dppass.app.TunnelStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

internal class DeviceSelfTestScreen(host: Host) : SubScreen(host, R.string.self_test_title) {
    private val message = Ui.text(context, R.style.Text_DPpass_Secondary).apply {
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    }
    private val bar = ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal).apply { max = 8 }
    private val output = Ui.text(context, R.style.Text_DPpass_Secondary).apply { setTextIsSelectable(true) }
    private val copy = Ui.button(context, R.string.self_test_copy, Ui.Style.TONAL)
    private val retry = Ui.button(context, R.string.self_test_retry, Ui.Style.PRIMARY)
    private val stop = Ui.button(context, android.R.string.cancel, Ui.Style.OUTLINE)
    private var first = true
    private var visible = false
    private val task = DptsDiagnosticJob(host.scope, failed = { message.setText(R.string.self_test_error) }) { refresh() }

    override fun content(): View = Ui.column(context, 12).apply {
        addView(message, Ui.matchWidth())
        addView(bar, Ui.matchWidth())
        addView(stop, Ui.matchWidth())
        addView(copy, Ui.matchWidth())
        addView(retry, Ui.matchWidth())
        addView(output, Ui.matchWidth())
        stop.setOnClickListener { stopChecks() }
        retry.setOnClickListener { runChecks() }
        copy.setOnClickListener { copyResult() }
    }

    override fun render(status: TunnelStatus) = refresh()

    override fun onShown() {
        visible = true
        if (first) {
            first = false
            runChecks()
        }
    }

    override fun onHidden() {
        visible = false
        stopChecks()
    }

    private fun stopChecks() {
        if (!task.cancellable) return
        message.setText(R.string.self_test_cancelled)
        task.cancel()
    }

    private fun refresh() {
        bar.keepScreenOn = task.cancellable
        bar.visibility = if (task.cancellable) View.VISIBLE else View.GONE
        stop.visibility = bar.visibility
        retry.visibility = if (task.busy) View.GONE else View.VISIBLE
        copy.visibility = if (output.text.isEmpty()) View.GONE else View.VISIBLE
    }

    private fun runChecks() {
        val graph = host.graph ?: return
        task.start {
            output.text = null
            bar.progress = 0
            message.setText(R.string.self_test_package)
            val report = DeviceSelfTest.run(context.applicationContext, graph) { phase, index ->
                withContext(Dispatchers.Main.immediate) {
                    bar.progress = phase.ordinal + (index - 1).coerceAtLeast(0)
                    message.text = when (phase) {
                        Phase.PACKAGE -> context.getString(R.string.self_test_package)
                        Phase.ENGINE -> context.getString(R.string.self_test_engine)
                        Phase.IMPORT -> context.getString(R.string.self_test_import)
                        Phase.ARCHIVE -> context.getString(R.string.self_test_archive)
                        Phase.NETWORK -> context.getString(R.string.self_test_network, index.coerceAtLeast(1))
                    }
                }
            }
            ensureActive()
            if (visible) {
                bar.progress = bar.max
                output.text = report
                copyResult()
            }
        }
    }

    private fun copyResult() {
        val copied = Ui.copy(context, context.getString(R.string.self_test_title), output.text.toString(), sensitive = true)
        message.setText(if (copied) R.string.self_test_copied else R.string.self_test_manual)
    }
}
