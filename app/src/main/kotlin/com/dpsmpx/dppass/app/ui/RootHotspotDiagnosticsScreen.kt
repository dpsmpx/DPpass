package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.pm.PackageManager
import android.os.Build
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DptsDiagnosticJob
import com.dpsmpx.dppass.app.RootHotspotAdmission
import com.dpsmpx.dppass.app.RootHotspotDiagnosticReport
import com.dpsmpx.dppass.app.RootHotspotDiagnosticSlot
import com.dpsmpx.dppass.app.RootHotspotLifecycle
import com.dpsmpx.dppass.app.RootHotspotOffloadEvidence
import com.dpsmpx.dppass.app.RootHotspotProcessHost
import com.dpsmpx.dppass.app.RootHotspotReadiness
import com.dpsmpx.dppass.app.RootHotspotRootAccess
import com.dpsmpx.dppass.app.RootHotspotServiceOwner
import com.dpsmpx.dppass.app.RootHotspotSurvey
import com.dpsmpx.dppass.app.RootHotspotUplinkReadiness
import com.dpsmpx.dppass.app.RootHotspotWifiReadiness
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.app.hotspotStopTarget
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** D-120: отдельная диагностика прозрачной раздачи, без запуска AP,
 * восстановления владения, изменения маршрутов или допуска клиентов. */
internal class RootHotspotDiagnosticsScreen(host: Host) : SubScreen(host, R.string.root_share_title) {
    private val permissions = Ui.button(context, R.string.root_share_permissions, Ui.Style.OUTLINE)
    private val run = Ui.button(context, R.string.root_share_check, Ui.Style.OUTLINE)
    private val runWithoutRoot = Ui.button(context, R.string.root_share_check_without_root, Ui.Style.PRIMARY)
    private val cancel = Ui.button(context, android.R.string.cancel, Ui.Style.OUTLINE)
    private val copyReport = Ui.button(context, R.string.root_share_copy_report, Ui.Style.OUTLINE)
    private val saveReport = Ui.button(context, R.string.root_share_save_report, Ui.Style.OUTLINE)
    private val result = Ui.text(context, R.style.Text_DPpass_Body).apply { setTextIsSelectable(true) }
    private val ownerStatus = Ui.text(context, R.style.Text_DPpass_Body)
    private val stopOwner = Ui.button(context, R.string.root_share_stop_owner, Ui.Style.OUTLINE)
    private var ownerWatch: Job? = null
    private var stopRequested: RootHotspotLifecycle.Request? = null
    private var startedEpoch: Long? = null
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
        addView(
            Ui.card(context).apply {
                addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(R.string.root_share_activation_blocked)))
                addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.root_share_scope)))
            },
            Ui.matchWidth(),
        )
        addView(ownerStatus, Ui.matchWidth())
        addView(stopOwner.apply { setOnClickListener { confirmOwnerStop() } }, Ui.matchWidth())
        addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.root_share_check_note)), Ui.matchWidth())
        addView(permissions.apply { setOnClickListener { requestWifiPermissions() } }, Ui.matchWidth())
        addView(runWithoutRoot.apply { setOnClickListener { startSurvey(RootHotspotSurvey.Mode.WITHOUT_ROOT) } }, Ui.matchWidth())
        addView(run.apply { setOnClickListener { confirmSurvey() } }, Ui.matchWidth())
        addView(cancel.apply { setOnClickListener { cancelSurvey() } }, Ui.matchWidth())
        addView(result, Ui.matchWidth())
        addView(
            copyReport.apply {
                setOnClickListener {
                    val report = currentSurvey() ?: return@setOnClickListener
                    if (Ui.copy(context, context.getString(R.string.root_share_title), report, sensitive = true)) {
                        host.toast(context.getString(R.string.share_copied))
                    }
                }
            },
            Ui.matchWidth(),
        )
        addView(
            saveReport.apply {
                setOnClickListener {
                    val report = currentSurvey() ?: return@setOnClickListener
                    host.saveDocument("DPpass-root-hotspot-readiness.txt", report)
                }
            },
            Ui.matchWidth(),
        )
        addView(Ui.text(context, R.style.Text_DPpass_Caption, context.getString(R.string.root_share_historical)), Ui.matchWidth())
    }

    override fun onShown() {
        visible = true
        ownerWatch?.cancel()
        ownerWatch = host.scope.launch {
            RootHotspotProcessHost.status.collect { render(TunnelState.status.value) }
        }
        refreshSurvey()
    }

    override fun onHidden() {
        visible = false
        ownerWatch?.cancel()
        ownerWatch = null
        stopRequested = null
        startedEpoch = null
        exported = null
        started = null
        result.text = ""
        job.cancel()
    }

    override fun render(status: TunnelStatus) {
        if (!visible) return
        val before = started
        if (job.cancellable && before != null && (TunnelState.snapshot() != before || RootHotspotProcessHost.idleEpoch() != startedEpoch)) {
            result.setText(R.string.root_share_changed)
            job.cancel()
        }
        refreshSurvey()
    }

    private fun currentSurvey(): String? =
        if (visible && !job.busy) exported?.forSnapshot(TunnelState.snapshot(), RootHotspotProcessHost.idleEpoch()) else null

    private fun refreshSurvey() {
        if (exported?.forSnapshot(TunnelState.snapshot(), RootHotspotProcessHost.idleEpoch()) == null && exported != null) {
            exported = null
            result.setText(R.string.root_share_changed)
        }
        val owner = RootHotspotProcessHost.snapshot()
        val target = hotspotStopTarget(owner)
        // The worker publishes transitions; retain a local stop request while
        // the same generation is starting/ready and clear it on completion.
        if (stopRequested != null && (
                owner.request != stopRequested ||
                    owner.state == RootHotspotServiceOwner.State.CLEANUP_PENDING
                )
        ) {
            stopRequested = null
        }
        val label = when (owner.state) {
            RootHotspotServiceOwner.State.IDLE -> R.string.root_share_owner_idle
            RootHotspotServiceOwner.State.STARTING -> R.string.root_share_owner_starting
            RootHotspotServiceOwner.State.READY -> R.string.root_share_owner_ready
            RootHotspotServiceOwner.State.STOPPING -> R.string.root_share_owner_stopping
            RootHotspotServiceOwner.State.CLEANUP_PENDING -> R.string.root_share_owner_cleanup
        }
        ownerStatus.text = buildString {
            append(context.getString(label))
            owner.request?.let {
                append("\n")
                append(context.getString(if (it.mode == RootHotspotAdmission.Mode.VPN) R.string.root_share_mode_vpn else R.string.root_share_mode_local))
            }
        }
        stopOwner.setText(
            if (owner.state == RootHotspotServiceOwner.State.CLEANUP_PENDING) R.string.root_share_retry_cleanup else R.string.root_share_stop_owner,
        )
        stopOwner.isEnabled = target != null && stopRequested == null && !job.busy
        val idle = TunnelState.status.value == TunnelStatus.Idle && RootHotspotProcessHost.idleEpoch() != null
        if (!job.busy) {
            started = null
            startedEpoch = null
        }
        permissions.isEnabled = idle && !job.busy
        run.isEnabled = idle && !job.busy
        runWithoutRoot.isEnabled = idle && !job.busy
        cancel.isEnabled = job.cancellable
        val ready = currentSurvey() != null
        copyReport.isEnabled = ready
        saveReport.isEnabled = ready
    }

    private fun confirmOwnerStop() {
        val target = hotspotStopTarget(RootHotspotProcessHost.snapshot()) ?: return
        if (!visible || job.busy || stopRequested != null) return
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.root_share_title)
                .setMessage(R.string.root_share_stop_confirm)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (visible && !job.busy && hotspotStopTarget(RootHotspotProcessHost.snapshot()) == target) {
                        stopRequested = target
                        if (!RootHotspotProcessHost.coordinator.stop(target)) {
                            stopRequested = null
                            host.toast(context.getString(R.string.root_share_stop_refused))
                        }
                        refreshSurvey()
                    }
                }.show(),
        )
    }

    private fun requestWifiPermissions() {
        if (!visible || job.busy || (TunnelState.status.value != TunnelStatus.Idle || RootHotspotProcessHost.idleEpoch() == null)) return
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
        if (!visible || job.busy || (TunnelState.status.value != TunnelStatus.Idle || RootHotspotProcessHost.idleEpoch() == null)) return
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.root_share_title)
                .setMessage(R.string.root_share_check_note)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ -> startSurvey(RootHotspotSurvey.Mode.WITH_ROOT) }
                .show(),
        )
    }

    private fun cancelSurvey() {
        if (!job.cancellable) return
        exported = null
        result.setText(R.string.root_share_cancelled)
        job.cancel()
    }

    private fun startSurvey(mode: RootHotspotSurvey.Mode) {
        val before = TunnelState.snapshot()
        val epoch = RootHotspotProcessHost.idleEpoch() ?: return
        if (!visible || job.busy || before.status != TunnelStatus.Idle) return
        exported = null
        started = before
        startedEpoch = epoch
        result.setText(R.string.root_share_check_running)
        val app = context.applicationContext
        job.start survey@{
            val observation = withContext(Dispatchers.IO) {
                RootHotspotDiagnosticSlot.process.runIfFree {
                    if ((TunnelState.snapshot() != before || RootHotspotProcessHost.idleEpoch() != epoch)) {
                        null
                    } else {
                        RootHotspotSurvey.inspect(
                            mode, { RootHotspotWifiReadiness.inspect(app) },
                            { RootHotspotReadiness(RootHotspotRootAccess()).inspect() },
                            { RootHotspotUplinkReadiness.inspect(app) },
                        )
                    }
                }
            }
            ensureActive()
            if (!visible || (TunnelState.snapshot() != before || RootHotspotProcessHost.idleEpoch() != epoch)) {
                if (visible) result.setText(R.string.root_share_changed)
                return@survey
            }
            if (observation == null) {
                result.setText(R.string.root_share_previous_running)
                return@survey
            }
            val report = formatSurvey(observation)
            exported = RootHotspotDiagnosticReport(before, report, epoch)
            result.text = report
        }
    }

    private fun formatSurvey(survey: RootHotspotSurvey.Report): String = buildString {
        val wifi = survey.wifi
        val root = survey.root
        val uplink = survey.uplink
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
        if (root == null) {
            appendLine(context.getString(R.string.root_share_root_not_checked))
        } else {
            line(R.string.root_share_root_check, RootHotspotReadiness.Check.ROOT_BASELINE in root.passed)
            append(context.getString(R.string.root_share_claim_check))
            append(": ")
            appendLine(
                context.getString(
                    when (root.claim) {
                        RootHotspotReadiness.ClaimStatus.ABSENT -> R.string.root_share_claim_absent
                        RootHotspotReadiness.ClaimStatus.PRESENT -> R.string.root_share_claim_present
                        RootHotspotReadiness.ClaimStatus.UNKNOWN -> R.string.root_share_check_unconfirmed
                    },
                ),
            )
            line(R.string.root_share_tether_check, RootHotspotReadiness.Check.TETHER_IDLE in root.passed)
            appendLine(
                context.getString(
                    R.string.root_share_activity,
                    context.getString(
                        when (root.activity) {
                            RootHotspotReadiness.TetherActivity.IDLE -> R.string.root_share_activity_idle
                            RootHotspotReadiness.TetherActivity.LOCAL_ONLY -> R.string.root_share_activity_local
                            RootHotspotReadiness.TetherActivity.TETHERED -> R.string.root_share_activity_tethered
                            RootHotspotReadiness.TetherActivity.OTHER -> R.string.root_share_activity_other
                            RootHotspotReadiness.TetherActivity.UNKNOWN -> R.string.root_share_check_unconfirmed
                        },
                    ),
                ),
            )
            appendLine(
                context.getString(
                    R.string.root_share_hw_offload,
                    context.getString(
                        when (root.hardware) {
                            RootHotspotOffloadEvidence.Hardware.DISABLED -> R.string.root_share_offload_disabled
                            RootHotspotOffloadEvidence.Hardware.STOPPED -> R.string.root_share_offload_stopped
                            RootHotspotOffloadEvidence.Hardware.STARTED -> R.string.root_share_offload_enabled
                            RootHotspotOffloadEvidence.Hardware.UNKNOWN -> R.string.root_share_check_unconfirmed
                        },
                    ),
                ),
            )
            appendLine(
                context.getString(
                    R.string.root_share_bpf_offload,
                    context.getString(
                        when (root.bpf) {
                            RootHotspotOffloadEvidence.Bpf.DISABLED -> R.string.root_share_offload_disabled
                            RootHotspotOffloadEvidence.Bpf.ENABLED -> R.string.root_share_offload_enabled
                            RootHotspotOffloadEvidence.Bpf.UNKNOWN -> R.string.root_share_check_unconfirmed
                        },
                    ),
                ),
            )
            line(R.string.root_share_offload_check, RootHotspotReadiness.Check.OFFLOAD_DISABLED in root.passed)
            line(R.string.root_share_inventory_check, RootHotspotReadiness.Check.INVENTORY in root.passed)
        }
        appendLine(
            context.getString(
                R.string.root_share_uplink,
                context.getString(
                    when (uplink.kind) {
                        RootHotspotUplinkReadiness.Kind.NONE -> R.string.root_share_uplink_none
                        RootHotspotUplinkReadiness.Kind.WIFI -> R.string.root_share_uplink_wifi
                        RootHotspotUplinkReadiness.Kind.MOBILE -> R.string.root_share_uplink_mobile
                        RootHotspotUplinkReadiness.Kind.ETHERNET -> R.string.root_share_uplink_ethernet
                        RootHotspotUplinkReadiness.Kind.OTHER -> R.string.root_share_uplink_other
                        RootHotspotUplinkReadiness.Kind.VPN -> R.string.root_share_uplink_vpn
                        RootHotspotUplinkReadiness.Kind.UNKNOWN -> R.string.root_share_check_unconfirmed
                    },
                ),
            ),
        )
        for ((id, observed) in listOf(
            R.string.root_share_uplink_internet to uplink.internet,
            R.string.root_share_uplink_validated to uplink.validated,
            R.string.root_share_uplink_ipv4 to uplink.ipv4Default,
            R.string.root_share_uplink_ipv6 to uplink.ipv6Default,
            R.string.root_share_uplink_dns to uplink.dnsConfigured,
        )) {
            append(context.getString(id))
            append(": ")
            appendLine(
                context.getString(
                    when (observed) {
                        true -> R.string.root_share_check_ok
                        false -> R.string.root_share_uplink_not_observed
                        null -> R.string.root_share_check_unconfirmed
                    },
                ),
            )
        }
        appendLine(context.getString(R.string.root_share_uplink_note))
        appendLine(context.getString(R.string.root_share_findings))
        survey.findings.forEach { finding ->
            append("- ")
            appendLine(
                context.getString(
                    when (finding) {
                        RootHotspotSurvey.Finding.WIFI_PREREQUISITES -> R.string.root_share_finding_wifi
                        RootHotspotSurvey.Finding.ROOT_NOT_CHECKED -> R.string.root_share_root_not_checked
                        RootHotspotSurvey.Finding.ROOT_BASELINE_UNCONFIRMED -> R.string.root_share_finding_root
                        RootHotspotSurvey.Finding.CLAIM_NOT_ABSENT -> R.string.root_share_finding_claim
                        RootHotspotSurvey.Finding.TETHER_NOT_IDLE -> R.string.root_share_finding_tether
                        RootHotspotSurvey.Finding.INVENTORY_UNCONFIRMED -> R.string.root_share_finding_inventory
                        RootHotspotSurvey.Finding.OFFLOAD_NOT_DISABLED -> R.string.root_share_finding_offload
                        RootHotspotSurvey.Finding.PHYSICAL_UPLINK_UNCONFIRMED -> R.string.root_share_finding_uplink
                        RootHotspotSurvey.Finding.INTERNET_UNCONFIRMED -> R.string.root_share_finding_internet
                        RootHotspotSurvey.Finding.VALIDATION_UNCONFIRMED -> R.string.root_share_finding_validated
                        RootHotspotSurvey.Finding.IPV4_ROUTE_UNCONFIRMED -> R.string.root_share_finding_ipv4
                        RootHotspotSurvey.Finding.DNS_UNCONFIRMED -> R.string.root_share_finding_dns
                        RootHotspotSurvey.Finding.OWNER_AND_TRAFFIC_PROOF_REQUIRED -> R.string.root_share_finding_proof
                    },
                ),
            )
        }
        root?.neighborCounts?.let { counts ->
            appendLine(context.getString(R.string.root_share_neighbors, counts.entries, counts.reachable))
        } ?: appendLine(context.getString(R.string.root_share_neighbors_unknown))
        root?.neighborV6Counts?.let { counts ->
            appendLine(context.getString(R.string.root_share_neighbors_v6, counts.entries, counts.reachable))
        } ?: appendLine(context.getString(R.string.root_share_neighbors_v6_unknown))
        if (root?.neighborCounts != null || root?.neighborV6Counts != null) {
            appendLine(context.getString(R.string.root_share_neighbors_note))
        }
        appendLine(context.getString(R.string.root_share_clients_unknown))
        appendLine(context.getString(R.string.root_share_activation_blocked))
        append(context.getString(R.string.root_share_historical))
    }
}
