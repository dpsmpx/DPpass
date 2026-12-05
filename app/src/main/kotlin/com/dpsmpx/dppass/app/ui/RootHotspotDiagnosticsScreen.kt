package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.pm.PackageManager
import android.os.Build
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DptsDiagnosticJob
import com.dpsmpx.dppass.app.RootHotspotDiagnosticReport
import com.dpsmpx.dppass.app.RootHotspotDiagnosticSlot
import com.dpsmpx.dppass.app.RootHotspotReadiness
import com.dpsmpx.dppass.app.RootHotspotRootAccess
import com.dpsmpx.dppass.app.RootHotspotWifiReadiness
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** D-120: отдельная диагностика прозрачной раздачи, без запуска AP,
 * восстановления владения, изменения маршрутов или допуска клиентов. */
internal class RootHotspotDiagnosticsScreen(host: Host) : SubScreen(host, R.string.root_share_title) {
    private val permissions = Ui.button(context, R.string.root_share_permissions, Ui.Style.OUTLINE)
    private val run = Ui.button(context, R.string.root_share_check, Ui.Style.PRIMARY)
    private val cancel = Ui.button(context, android.R.string.cancel, Ui.Style.OUTLINE)
    private val copyReport = Ui.button(context, R.string.root_share_copy_report, Ui.Style.OUTLINE)
    private val saveReport = Ui.button(context, R.string.root_share_save_report, Ui.Style.OUTLINE)
    private val result = Ui.text(context, R.style.Text_DPpass_Body).apply { setTextIsSelectable(true) }
    private var visible = false
    private var exported: RootHotspotDiagnosticReport? = null
    private var started: TunnelState.StatusSnapshot? = null
    private val job = DptsDiagnosticJob(host.scope, failed = {
        exported = null
        if (visible) result.setText(R.string.root_share_check_failed)
    }) {
        if (visible) refreshSurvey()
    }

    override fun content(): View = Ui.column(context, 12).apply {
        addView(Ui.card(context).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(R.string.root_share_activation_blocked)))
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.root_share_scope)))
        }, Ui.matchWidth())
        addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.root_share_check_note)), Ui.matchWidth())
        addView(permissions.apply { setOnClickListener { requestWifiPermissions() } }, Ui.matchWidth())
        addView(run.apply { setOnClickListener { confirmSurvey() } }, Ui.matchWidth())
        addView(cancel.apply { setOnClickListener { cancelSurvey() } }, Ui.matchWidth())
        addView(result, Ui.matchWidth())
        addView(copyReport.apply {
            setOnClickListener {
                val report = currentSurvey() ?: return@setOnClickListener
                if (Ui.copy(context, context.getString(R.string.root_share_title), report, sensitive = true)) {
                    host.toast(context.getString(R.string.share_copied))
                }
            }
        }, Ui.matchWidth())
        addView(saveReport.apply {
            setOnClickListener {
                val report = currentSurvey() ?: return@setOnClickListener
                host.saveDocument("DPpass-root-hotspot-readiness.txt", report)
            }
        }, Ui.matchWidth())
        addView(Ui.text(context, R.style.Text_DPpass_Caption, context.getString(R.string.root_share_historical)), Ui.matchWidth())
    }

    override fun onShown() {
        visible = true
        refreshSurvey()
    }

    override fun onHidden() {
        visible = false
        exported = null
        started = null
        result.text = ""
        job.cancel()
    }

    override fun render(status: TunnelStatus) {
        if (!visible) return
        val before = started
        if (job.cancellable && before != null && TunnelState.snapshot() != before) {
            result.setText(R.string.root_share_changed)
            job.cancel()
        }
        refreshSurvey()
    }

    private fun currentSurvey(): String? =
        if (visible && !job.busy) exported?.forSnapshot(TunnelState.snapshot()) else null

    private fun refreshSurvey() {
        if (exported?.forSnapshot(TunnelState.snapshot()) == null && exported != null) {
            exported = null
            result.setText(R.string.root_share_changed)
        }
        val idle = TunnelState.status.value == TunnelStatus.Idle
        if (!job.busy) started = null
        permissions.isEnabled = idle && !job.busy
        run.isEnabled = idle && !job.busy
        cancel.isEnabled = job.cancellable
        val ready = currentSurvey() != null
        copyReport.isEnabled = ready
        saveReport.isEnabled = ready
    }

    private fun requestWifiPermissions() {
        if (!visible || job.busy || TunnelState.status.value != TunnelStatus.Idle) return
        exported = null
        result.text = ""
        refreshSurvey()
        val required = RootHotspotWifiReadiness.requiredPermissions(Build.VERSION.SDK_INT).toTypedArray()
        if (required.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }) {
            host.toast(context.getString(R.string.root_share_permissions_ready))
        } else {
            host.activity.requestPermissions(required, 120)
        }
    }

    private fun confirmSurvey() {
        if (!visible || job.busy || TunnelState.status.value != TunnelStatus.Idle) return
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.root_share_title)
                .setMessage(R.string.root_share_check_note)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ -> startSurvey() }
                .show(),
        )
    }

    private fun cancelSurvey() {
        if (!job.cancellable) return
        exported = null
        result.setText(R.string.root_share_cancelled)
        job.cancel()
    }

    private fun startSurvey() {
        val before = TunnelState.snapshot()
        if (!visible || job.busy || before.status != TunnelStatus.Idle) return
        exported = null
        started = before
        result.setText(R.string.root_share_check_running)
        val app = context.applicationContext
        job.start survey@{
            val observation = withContext(Dispatchers.IO) {
                RootHotspotDiagnosticSlot.process.runIfFree {
                    if (TunnelState.snapshot() != before) {
                        null
                    } else {
                        RootHotspotWifiReadiness.inspect(app) to RootHotspotReadiness(RootHotspotRootAccess()).inspect()
                    }
                }
            }
            ensureActive()
            if (!visible || TunnelState.snapshot() != before) {
                if (visible) result.setText(R.string.root_share_changed)
                return@survey
            }
            if (observation == null) {
                result.setText(R.string.root_share_previous_running)
                return@survey
            }
            val (wifi, root) = observation
            val report = formatSurvey(wifi, root)
            exported = RootHotspotDiagnosticReport(before, report)
            result.text = report
        }
    }

    private fun formatSurvey(wifi: RootHotspotWifiReadiness.Report, root: RootHotspotReadiness.Report): String = buildString {
        appendLine(context.getString(R.string.root_share_title))
        appendLine(context.getString(R.string.root_share_sdk, Build.VERSION.SDK_INT))
        fun line(id: Int, ok: Boolean) {
            append(context.getString(id))
            append(": ")
            appendLine(context.getString(if (ok) R.string.root_share_check_ok else R.string.root_share_check_unconfirmed))
        }
        for ((check, label) in listOf(
            RootHotspotWifiReadiness.Check.WIFI_HARDWARE to R.string.root_share_wifi_hardware,
            RootHotspotWifiReadiness.Check.WIFI_SERVICE to R.string.root_share_wifi_service,
            RootHotspotWifiReadiness.Check.WIFI_PERMISSION to R.string.root_share_permissions_check,
        )) {
            line(label, check !in wifi.failed)
        }
        if (Build.VERSION.SDK_INT < 33) {
            line(R.string.root_share_location_check, RootHotspotWifiReadiness.Check.LOCATION_ENABLED !in wifi.failed)
        }
        line(R.string.root_share_root_check, RootHotspotReadiness.Check.ROOT_BASELINE in root.passed)
        append(context.getString(R.string.root_share_claim_check))
        append(": ")
        appendLine(context.getString(when (root.claim) {
            RootHotspotReadiness.ClaimStatus.ABSENT -> R.string.root_share_claim_absent
            RootHotspotReadiness.ClaimStatus.PRESENT -> R.string.root_share_claim_present
            RootHotspotReadiness.ClaimStatus.UNKNOWN -> R.string.root_share_check_unconfirmed
        }))
        line(R.string.root_share_tether_check, RootHotspotReadiness.Check.TETHER_IDLE in root.passed)
        line(R.string.root_share_inventory_check, RootHotspotReadiness.Check.INVENTORY in root.passed)
        appendLine(context.getString(R.string.root_share_activation_blocked))
        append(context.getString(R.string.root_share_historical))
    }
}
