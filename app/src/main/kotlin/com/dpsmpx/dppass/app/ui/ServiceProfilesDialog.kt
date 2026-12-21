package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.text.InputFilter
import android.text.InputType
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ScrollView
import android.widget.Spinner
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.connection.ServiceAutomaticState
import com.dpsmpx.dppass.connection.ServiceFirewallBinding
import com.dpsmpx.dppass.connection.ServiceFirewallStatus
import com.dpsmpx.dppass.connection.ServiceProbeBatch
import com.dpsmpx.dppass.connection.ServiceProbeBatchStatus
import com.dpsmpx.dppass.connection.ServiceProbeChoice
import com.dpsmpx.dppass.connection.ServiceProbeRequestResult
import com.dpsmpx.dppass.connection.ServiceProbeRequestStatus
import com.dpsmpx.dppass.connection.ServiceProfileEditor
import com.dpsmpx.dppass.connection.ServiceProfileState
import com.dpsmpx.dppass.connection.ServiceRouteApplyStatus
import com.dpsmpx.dppass.connection.ServiceRouteChoice
import com.dpsmpx.dppass.connection.ServiceSelectorText
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceStrategy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/** Saved intent and explicit live apply. Never starts or reconnects the tunnel. */
class ServiceProfilesDialog(private val host: Host) {
    private val context get() = host.activity
    private fun label(id: Int) = context.getString(id)

    fun show() {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val (state, session, automatic) = withContext(Dispatchers.IO) {
                Triple(
                    core.serviceProfiles.state(),
                    core.serviceFirewall.current()?.let { it to it.status().valueOrNull() },
                    core.serviceProbeController.automaticState(),
                )
            }
            when (state) {
                is Outcome.Failure -> host.problem(label(R.string.service_title), state.errors.first())
                is Outcome.Success -> menu(ServiceProfileEditor(core.serviceProfiles), state.value, session, automatic)
            }
        }
    }

    private fun save(action: () -> Outcome<ServiceProfileState>) {
        host.scope.launch {
            val result = withContext(Dispatchers.IO) {
                action().also { host.graph?.core?.serviceProbeController?.reconcileRoutes() }
            }
            if (result is Outcome.Failure) host.problem(label(R.string.settings_not_applied), result.errors.first())
            show()
        }
    }

    private fun firewallStatus(state: ServiceProfileState, live: ServiceFirewallStatus?): String {
        val current = live ?: return label(if (state.firewallEnabled) R.string.service_firewall_wait else R.string.service_firewall_inactive)
        val applied = current.acknowledged ?: return label(if (state.firewallEnabled) R.string.service_firewall_wait else R.string.service_firewall_inactive)
        val area = label(if (applied.scope == ServiceFirewallScope.TUN_IP) R.string.service_firewall_tun else R.string.service_firewall_local)
        val summary = context.getString(R.string.service_firewall_live, area, applied.ruleCount, current.appliedSavedRevision ?: -1L)
        val synchronized = current.synchronizedWithSaved && current.savedRevision == state.revision
        return summary + "\n" + label(if (synchronized) R.string.service_firewall_synced else R.string.service_firewall_pending)
    }

    private fun applyFirewall(state: ServiceProfileState, binding: ServiceFirewallBinding) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val result = withContext(Dispatchers.IO) { core.serviceFirewall.applyCurrent(state.revision, binding) }
            if (result is Outcome.Failure) host.problem(label(R.string.settings_not_applied), result.errors.first())
            show()
        }
    }

    private fun chooseProbe(state: ServiceProfileState, compare: Boolean = false) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val choices = withContext(Dispatchers.IO) { core.serviceProbeController.choices(state.revision) }
            if (choices.isEmpty()) {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_probe_title)
                        .setMessage(R.string.service_probe_unavailable).setPositiveButton(android.R.string.ok) { _, _ -> show() },
                )
                return@launch
            }
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_probe_title)
                    .setItems(choices.map { "${it.groupName} · ${it.host}" }.toTypedArray()) { _, i ->
                        val choice = choices[i]
                        if (compare) {
                            showComparison(choice)
                            return@setItems
                        }
                        chooseCandidate(choice)
                    }.setNegativeButton(android.R.string.cancel, null),
            )
        }
    }

    private fun chooseCandidate(choice: ServiceProbeChoice) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val (options, names, batch) = withContext(Dispatchers.IO) {
                Triple(
                    listOf(choice) + core.serviceProbeController.alternatives(choice),
                    core.activation.state.activeConfig?.profiles.orEmpty().associate { it.id to it.name },
                    core.serviceProbeController.prepareBatch(choice),
                )
            }
            fun review(selected: ServiceProbeChoice) {
                val name = names[selected.candidate] ?: selected.candidate.value
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_probe_title)
                        .setMessage(context.getString(R.string.service_probe_confirm_candidate, selected.host, name))
                        .setPositiveButton(android.R.string.ok) { _, _ -> runProbe(selected) }
                        .setNegativeButton(android.R.string.cancel, null),
                )
            }
            val labels = options.mapIndexed { i, option ->
                (names[option.candidate] ?: option.candidate.value) + if (i == 0) label(R.string.service_compare_current) else ""
            } + if (batch != null) listOf(label(R.string.service_batch_title)) else emptyList()
            if (labels.size == 1) {
                review(choice)
            } else {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_probe_candidate)
                        .setItems(labels.toTypedArray()) { _, i ->
                            if (i < options.size) {
                                review(options[i])
                            } else if (batch != null) {
                                reviewBatch(batch, names)
                            }
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
        }
    }

    private fun reviewBatch(batch: ServiceProbeBatch, names: Map<ProfileId, String>) {
        val listed = batch.candidates.joinToString("\n") { "• " + (names[it] ?: it.value) }
        val message = context.getString(
            R.string.service_batch_confirm, batch.host, batch.maxStreamBytes / 1024,
            batch.maxIoMillis / 1000,
        ) + "\n\n" + listed
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_batch_title).setMessage(message)
                .setPositiveButton(android.R.string.ok) { _, _ -> runBatch(batch, names) }
                .setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun runBatch(batch: ServiceProbeBatch, names: Map<ProfileId, String>) {
        val core = host.graph?.core ?: return
        val stop = AtomicBoolean(false)
        val total = batch.candidates.size
        val progress = dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_batch_title)
                .setMessage(context.getString(R.string.service_batch_progress, 0, total))
                .setCancelable(false).setNegativeButton(R.string.service_batch_stop, null),
        )
        progress.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener {
            stop.set(true)
            progress.getButton(AlertDialog.BUTTON_NEGATIVE).isEnabled = false
            progress.setMessage(label(R.string.service_batch_stopping))
        }
        host.scope.launch {
            var completed = 0
            val result = try {
                withContext(Dispatchers.IO) {
                    core.serviceProbeController.runBatch(batch, stop::get) { row ->
                        withContext(MainThread) {
                            completed++
                            if (!stop.get()) {
                                progress.setMessage(
                                    context.getString(R.string.service_batch_progress, completed, total) +
                                        "\n" + (names[row.candidate] ?: row.candidate.value) + ": " + probeMessage(row.result),
                                )
                            }
                        }
                    }
                }
            } finally {
                progress.dismiss()
            }
            val status = when (result.status) {
                ServiceProbeBatchStatus.COMPLETED -> label(R.string.service_batch_complete)
                ServiceProbeBatchStatus.CANCELLED -> label(R.string.service_batch_cancelled)
                ServiceProbeBatchStatus.STALE -> label(R.string.service_probe_stale)
                ServiceProbeBatchStatus.BUSY -> label(R.string.service_probe_busy)
            }
            val rows = result.rows.map { (names[it.candidate] ?: it.candidate.value) + ": " + probeMessage(it.result) }
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_batch_title)
                    .setMessage((listOf(status) + rows).joinToString("\n\n"))
                    .setPositiveButton(android.R.string.ok) { _, _ -> show() },
            )
        }
    }

    private fun showComparison(choice: ServiceProbeChoice) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val (comparison, names, route) = withContext(Dispatchers.IO) {
                Triple(
                    core.serviceProbeController.compare(choice),
                    core.activation.state.activeConfig?.profiles.orEmpty().associate { it.id to it.name },
                    core.serviceProbeController.prepareRoute(choice),
                )
            }
            val rows = comparison.candidates.map { row ->
                val name = names[row.profileId] ?: row.profileId.value
                context.getString(R.string.service_compare_row, name, row.samples, row.medianMillis, row.minMillis, row.maxMillis) +
                    if (row.incumbent) label(R.string.service_compare_current) else ""
            }
            val advice = comparison.suggested?.let {
                context.getString(R.string.service_compare_suggest, names[it] ?: it.value)
            } ?: label(R.string.service_compare_no_advice)
            val message = (
                listOf(choice.host, label(R.string.service_compare_note)) +
                    rows.ifEmpty { listOf(label(R.string.service_compare_empty)) } + advice
                ).joinToString("\n\n")
            val builder = AlertDialog.Builder(context).setTitle(R.string.service_compare_title).setMessage(message)
                .setPositiveButton(android.R.string.ok) { _, _ -> show() }
            if (route != null) {
                builder.setNeutralButton(R.string.service_route_apply) { _, _ ->
                    reviewRoute(route, names[route.candidate] ?: route.candidate.value)
                }
            }
            dialog(builder)
        }
    }

    private fun reviewRoute(route: ServiceRouteChoice, name: String) {
        val core = host.graph?.core ?: return
        val message = context.getString(R.string.service_route_confirm, route.host, name, (route.maxMillis + 999) / 1000)
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_route_apply).setMessage(message)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    host.scope.launch {
                        val result = withContext(Dispatchers.IO) { core.serviceProbeController.applyRoute(route) }
                        val status = when (result.status) {
                            ServiceRouteApplyStatus.APPLIED -> context.getString(R.string.service_route_applied, (result.ttlMillis + 999) / 1000)
                            ServiceRouteApplyStatus.STALE -> label(R.string.service_probe_stale)
                            ServiceRouteApplyStatus.BUSY -> label(R.string.service_probe_busy)
                            ServiceRouteApplyStatus.UNAVAILABLE -> label(R.string.service_route_unavailable)
                        }
                        dialog(
                            AlertDialog.Builder(context).setTitle(R.string.service_route_title).setMessage(status)
                                .setPositiveButton(android.R.string.ok) { _, _ -> show() },
                        )
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun showRoutes() {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val (routes, names) = withContext(Dispatchers.IO) {
                core.serviceProbeController.routeStatuses() to
                    core.activation.state.activeConfig?.profiles.orEmpty().associate { it.id to it.name }
            }
            val rows = routes.map {
                context.getString(
                    R.string.service_route_row, it.host, names[it.candidate] ?: it.candidate.value,
                    (it.remainingMillis + 999) / 1000,
                ) +
                    (if (it.automatic) " · " + label(R.string.service_auto_route) else "") +
                    (if (it.removalPending) " · " + label(R.string.service_route_pending) else "")
            }
            val builder = AlertDialog.Builder(context).setTitle(R.string.service_route_title)
                .setMessage(rows.ifEmpty { listOf(label(R.string.service_route_empty)) }.joinToString("\n\n"))
                .setPositiveButton(android.R.string.ok) { _, _ -> show() }
            if (routes.isNotEmpty()) {
                builder.setNeutralButton(R.string.service_route_clear) { _, _ ->
                    host.scope.launch {
                        val ok = withContext(Dispatchers.IO) { core.serviceProbeController.clearRoutes() }
                        if (!ok) {
                            dialog(
                                AlertDialog.Builder(context).setTitle(R.string.service_route_title)
                                    .setMessage(R.string.service_route_pending).setPositiveButton(android.R.string.ok) { _, _ -> show() },
                            )
                        } else {
                            dialog(
                                AlertDialog.Builder(context).setTitle(R.string.service_route_title)
                                    .setMessage(R.string.service_auto_cleared).setPositiveButton(android.R.string.ok) { _, _ -> show() },
                            )
                        }
                    }
                }
            }
            dialog(builder)
        }
    }

    private fun runProbe(choice: ServiceProbeChoice) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val result = withContext(Dispatchers.IO) { core.serviceProbeController.run(choice) }
            val message = probeMessage(result)
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_probe_title).setMessage(message)
                    .setPositiveButton(android.R.string.ok) { _, _ -> show() },
            )
        }
    }

    private fun probeMessage(result: ServiceProbeRequestResult): String = when (result.status) {
        ServiceProbeRequestStatus.RECORDED -> context.getString(R.string.service_probe_success, result.elapsedMillis ?: 0L, result.streamBytes ?: 0)
        ServiceProbeRequestStatus.LIMIT -> label(R.string.service_probe_limit)
        ServiceProbeRequestStatus.BUSY -> label(R.string.service_probe_busy)
        ServiceProbeRequestStatus.STALE -> label(R.string.service_probe_stale)
        ServiceProbeRequestStatus.UNAVAILABLE -> label(R.string.service_probe_unavailable)
        ServiceProbeRequestStatus.UNVERIFIED -> label(R.string.service_probe_unverified)
    }

    private fun menu(
        editor: ServiceProfileEditor, state: ServiceProfileState,
        session: Pair<ServiceFirewallBinding, ServiceFirewallStatus?>?, automatic: ServiceAutomaticState,
    ) {
        val live = session?.second
        val active = editor.active(state) ?: return
        val actions = mutableListOf<Pair<String, () -> Unit>>()
        actions += label(if (state.firewallEnabled) R.string.service_firewall_off else R.string.service_firewall_on) to {
            confirm(if (state.firewallEnabled) R.string.service_firewall_disable_note else R.string.service_firewall_enable_note) {
                save { editor.firewall(state, !state.firewallEnabled) }
            }
        }
        if (session != null && live?.acknowledged != null && (!live.synchronizedWithSaved || live.savedRevision != state.revision)) {
            actions += label(R.string.service_firewall_apply) to {
                confirm(R.string.service_firewall_apply_note) { applyFirewall(state, session.first) }
            }
        }
        actions += label(R.string.service_switch) to {
            val labels = state.profiles.map { "• " + it.name }.toTypedArray()
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_switch)
                    .setItems(labels) { _, i -> save { editor.select(state, state.profiles[i].id) } },
            )
        }
        if (state.profiles.size < com.dpsmpx.dppass.connection.ServiceProfileCodec.MAX_PROFILES) {
            actions += label(R.string.service_create) to {
                nameDialog(R.string.service_create, "") { name -> save { editor.create(state, name) } }
            }
            actions += label(R.string.service_create_inactive) to {
                confirm(R.string.service_prepare_note) {
                    nameDialog(R.string.service_create_inactive, "") { name -> save { editor.create(state, name, select = false) } }
                }
            }
            actions += label(R.string.service_duplicate) to {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_duplicate_source)
                        .setItems(state.profiles.map { it.name }.toTypedArray()) { _, i ->
                            val source = state.profiles[i]
                            confirm(R.string.service_duplicate_note) {
                                nameDialog(R.string.service_duplicate, "") { name -> save { editor.duplicate(state, source.id, name) } }
                            }
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
        }
        actions += label(R.string.service_rename) to { nameDialog(R.string.service_rename, active.name) { name -> save { editor.rename(state, name) } } }
        if (state.profiles.size > 1) {
            actions += label(R.string.service_remove) to {
                confirm(R.string.service_remove) { save { editor.remove(state) } }
            }
        }
        val inactive = state.profiles.filterNot { it.id == state.activeId }
        if (inactive.isNotEmpty()) {
            actions += label(R.string.service_edit_inactive) to {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_edit_inactive)
                        .setItems(inactive.map { it.name }.toTypedArray()) { _, i ->
                            editInactive(editor, state, inactive[i].id)
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
            actions += label(R.string.service_rename_inactive) to {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_rename_inactive)
                        .setItems(inactive.map { it.name }.toTypedArray()) { _, i ->
                            confirm(R.string.service_prepare_note) {
                                nameDialog(R.string.service_rename_inactive, inactive[i].name) { name ->
                                    save { editor.rename(state, inactive[i].id, name) }
                                }
                            }
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
            actions += label(R.string.service_remove_inactive) to {
                val labels = inactive.mapIndexed { i, p -> "${i + 1}. ${p.name}" }.toTypedArray()
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_remove_inactive)
                        .setItems(labels) { _, i ->
                            dialog(
                                AlertDialog.Builder(context)
                                    .setMessage(context.getString(R.string.service_remove_inactive_note, inactive[i].name))
                                    .setPositiveButton(android.R.string.ok) { _, _ -> save { editor.removeInactive(state, inactive[i].id) } }
                                    .setNegativeButton(android.R.string.cancel, null),
                            )
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
        }
        actions += label(R.string.service_observation_window) to {
            val minutes = listOf(1L, 60L, 1440L, 4320L, 10080L, 20160L, 43200L)
            val labels = minutes.map { context.getString(R.string.service_window_minutes, it) }.toTypedArray()
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_observation_window)
                    .setSingleChoiceItems(labels, minutes.indexOfFirst { it * 60_000L == active.observationWindowMillis }) { d, i ->
                        d.dismiss()
                        if (minutes[i] * 60_000L != active.observationWindowMillis) {
                            confirm(R.string.service_window_note) { save { editor.observationWindow(state, minutes[i] * 60_000L) } }
                        }
                    }.setNegativeButton(android.R.string.cancel, null),
            )
        }
        actions += label(if (state.learningEnabled) R.string.service_learning_off else R.string.service_learning_on) to {
            if (state.learningEnabled) {
                save { editor.learning(state, false) }
            } else {
                confirm(R.string.service_learning_note) { save { editor.learning(state, true) } }
            }
        }
        if (state.learningEnabled) {
            actions += label(if (state.alternativeProbesEnabled) R.string.service_alternative_off else R.string.service_alternative_on) to {
                if (state.alternativeProbesEnabled) {
                    save { editor.alternatives(state, false) }
                } else {
                    confirm(R.string.service_alternative_note) { save { editor.alternatives(state, true) } }
                }
            }
            if (state.alternativeProbesEnabled) {
                val status = when (automatic) {
                    ServiceAutomaticState.OFF -> R.string.service_auto_off
                    ServiceAutomaticState.PAUSED -> R.string.service_auto_paused
                    ServiceAutomaticState.WAITING_FOR_LOCAL_SESSION -> R.string.service_auto_waiting
                    ServiceAutomaticState.ENABLED -> R.string.service_auto_enabled
                }
                actions += label(status) to {
                    if (state.automaticAdaptationEnabled) {
                        save { editor.automatic(state, false) }
                    } else {
                        confirm(R.string.service_auto_consent) { save { editor.automatic(state, true) } }
                    }
                }
            }
            actions += label(R.string.service_review_title) to { learningReview(state) }
            actions += label(R.string.service_discovery_title) to { discovery(state) }
            actions += label(R.string.service_probe_title) to { chooseProbe(state) }
            actions += label(R.string.service_compare_title) to { chooseProbe(state, compare = true) }
        }
        actions += label(R.string.service_route_title) to { showRoutes() }
        actions += label(R.string.service_reset) to {
            confirm(R.string.service_reset) {
                host.scope.launch {
                    withContext(Dispatchers.IO) { host.graph?.core?.serviceProbeController?.clearObservations() }
                    show()
                }
            }
        }
        actions += label(R.string.service_preview_title) to {
            if (state.profiles.size == 1) {
                preview(editor, state, active.id, active.name)
            } else {
                val labels = state.profiles.map { p ->
                    p.name + if (p.id == state.activeId) " •" else ""
                } + label(R.string.service_preview_all)
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_preview_title)
                        .setItems(labels.toTypedArray()) { _, i ->
                            val p = state.profiles.getOrNull(i)
                            preview(editor, state, p?.id, p?.name ?: label(R.string.service_preview_all))
                        }.setNegativeButton(android.R.string.cancel, null),
                )
            }
        }
        actions += label(R.string.service_add_group) to { nameDialog(R.string.service_add_group, "") { name -> save { editor.addGroup(state, name) } } }
        if (editor.copyGroupSources(state).isNotEmpty()) {
            actions += label(R.string.service_copy_group) to { copyGroup(editor, state) }
        }
        if (active.groups.any { it.kind != ServiceKind.UNKNOWN && it.selectors.size > 1 }) {
            actions += label(R.string.service_split_group) to { splitGroup(editor, state) }
        }
        if (active.groups.any { editor.mergeTargets(state, it.id).isNotEmpty() }) {
            actions += label(R.string.service_merge_group) to { mergeGroups(editor, state) }
        }
        if (active.groups.any { g -> g.selectors.any { editor.moveTargets(state, g.id, setOf(it.id)).isNotEmpty() } }) {
            actions += label(R.string.service_move_rule) to { changeRule(editor, state, move = true) }
        }
        if (active.groups.any { it.kind != ServiceKind.UNKNOWN && it.selectors.isNotEmpty() }) {
            actions += label(R.string.service_remove_rule) to { changeRule(editor, state, move = false) }
        }
        if (active.groups.any { editor.individualRules(state, it.id).isNotEmpty() }) {
            actions += label(R.string.service_individual_strategy) to { individualStrategy(editor, state) }
        }
        active.groups.filter { it.kind != ServiceKind.UNKNOWN }.forEach { group ->
            val access = if (group.access == ServiceAccess.BLOCK) label(R.string.service_pending_block) else label(R.string.service_base)
            actions += ("• ${group.name} · ${group.priority} · $access") to { editGroup(editor, state, group) }
        }
        dialog(
            AlertDialog.Builder(context)
                .setTitle(label(R.string.service_title) + " · " + active.name)
                .setItems((listOf(firewallStatus(state, live) + "\n" + label(R.string.service_warning)) + actions.map { it.first }).toTypedArray()) { _, i ->
                    if (i == 0) show() else actions[i - 1].second()
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun discovery(state: ServiceProfileState) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val result = withContext(Dispatchers.IO) { core.serviceProfiles.discoveryReport(state.revision) }
            if (result is Outcome.Failure) { host.problem(label(R.string.service_discovery_title), result.errors.first()); return@launch }
            val report = result.valueOrNull() ?: return@launch
            fun toggle(on: Boolean) {
                host.scope.launch {
                    val ok = withContext(Dispatchers.IO) { core.serviceProfiles.setDiscovery(state.revision, on) }
                    if (ok) discovery(state) else show()
                }
            }
            if (!report.enabled) {
                confirm(R.string.service_discovery_consent) { toggle(true) }
                return@launch
            }
            val rows = report.candidates.map { "${it.kind}: ${it.value} · ${it.observations} · ${it.network} · ${it.executor}" }
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_discovery_title)
                    .setItems((listOf(label(R.string.service_discovery_stop)) + rows).toTypedArray()) { _, i ->
                        if (i == 0) {
                            toggle(false)
                        } else {
                            val item = report.candidates[i - 1]
                            dialog(
                                AlertDialog.Builder(context).setTitle(R.string.service_discovery_title)
                                    .setMessage(rows[i - 1] + "\n\n" + label(R.string.service_discovery_accept_note))
                                    .setPositiveButton(R.string.action_save) { _, _ ->
                                        nameDialog(R.string.service_add_group, "") { name ->
                                            save { core.serviceProfiles.acceptDiscovery(state.revision, item.id, name) }
                                        }
                                    }.setNeutralButton(R.string.service_review_dismiss) { _, _ ->
                                        host.scope.launch {
                                            withContext(Dispatchers.IO) { core.serviceProfiles.dismissDiscovery(state.revision, item.id) }
                                            discovery(state)
                                        }
                                    }.setNegativeButton(android.R.string.cancel, null),
                            )
                        }
                    }.setNegativeButton(android.R.string.cancel, null),
            )
        }
    }

    private fun learningReview(state: ServiceProfileState) {
        val core = host.graph?.core ?: return
        host.scope.launch {
            val result = withContext(Dispatchers.IO) { core.serviceProfiles.learningReport(state.revision) }
            if (result is Outcome.Failure) {
                host.problem(label(R.string.service_review_title), result.errors.first())
                return@launch
            }
            val reviews = result.valueOrNull()?.reviews.orEmpty()
            if (reviews.isEmpty()) {
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_review_title)
                        .setMessage(R.string.service_review_empty).setPositiveButton(android.R.string.ok, null),
                )
                return@launch
            }
            val rows = reviews.map { r ->
                val m = r.summary
                val latency = m.meanFirstByteMillis?.toLong()?.toString() ?: "—"
                context.getString(
                    R.string.service_review_row, r.groupName, m.key.network.toString(), m.key.executor.name,
                    m.observations, m.responseSamples, latency,
                ) + if (r.suggested) "\n" + label(R.string.service_review_suggest) else ""
            }
            dialog(
                AlertDialog.Builder(context).setTitle(R.string.service_review_title)
                    .setItems(rows.toTypedArray()) { _, i ->
                        val r = reviews[i]
                        if (!r.suggested) {
                            dialog(
                                AlertDialog.Builder(context).setTitle(R.string.service_review_title).setMessage(rows[i])
                                    .setPositiveButton(android.R.string.ok, null),
                            )
                        } else {
                            dialog(
                                AlertDialog.Builder(context).setTitle(R.string.service_review_title)
                                    .setMessage(rows[i] + "\n\n" + label(R.string.service_review_note))
                                    .setPositiveButton(R.string.service_review_accept) { _, _ ->
                                        save { core.serviceProfiles.acceptLearningReview(state.revision, r.summary.key) }
                                    }.setNeutralButton(R.string.service_review_dismiss) { _, _ ->
                                        host.scope.launch {
                                            withContext(Dispatchers.IO) { core.serviceProfiles.dismissLearningReview(state.revision, r.summary.key) }
                                            learningReview(state)
                                        }
                                    }.setNegativeButton(android.R.string.cancel, null),
                            )
                        }
                    }.setNegativeButton(android.R.string.cancel, null),
            )
        }
    }

    private fun preview(editor: ServiceProfileEditor, state: ServiceProfileState, profileId: String?, profileName: String) {
        val input = field(R.string.service_preview_input, "", 1024)
        val builder = AlertDialog.Builder(context).setTitle(R.string.service_preview_title)
            .setMessage(R.string.service_preview_note).setView(input)
            .setPositiveButton(android.R.string.ok, null).setNegativeButton(android.R.string.cancel, null)
        val d = dialog(builder)
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val text = input.text.toString()
            if (com.dpsmpx.dppass.connection.ServicePreviewQuery.parse(text) == null) {
                input.error = label(R.string.service_preview_input)
                return@setOnClickListener
            }
            d.dismiss()
            host.scope.launch {
                if (profileId == null) {
                    val results = withContext(Dispatchers.Default) { editor.previewAll(state, text) } ?: return@launch
                    val strategies = context.resources.getStringArray(R.array.service_strategies)
                    val report = results.joinToString("\n\n") { result ->
                        val decision = result.decision
                        val profile = state.profiles.first { it.id == decision.profileId }
                        val selected = result.groups.firstOrNull { it.id == decision.selectedGroup }?.name ?: "—"
                        val access = label(if (decision.access == ServiceAccess.BLOCK) R.string.service_pending_block else R.string.service_base)
                        val details = context.getString(
                            R.string.service_preview_result, result.revision, selected, strategies[decision.strategy.ordinal], decision.confidence.name,
                        )
                        "${profile.name}${if (profile.id == state.activeId) " •" else ""}\n$access\n$details"
                    }
                    dialog(
                        AlertDialog.Builder(context).setTitle(R.string.service_preview_all).setMessage(report)
                            .setPositiveButton(android.R.string.ok) { _, _ -> show() },
                    )
                    return@launch
                }
                val result = withContext(Dispatchers.Default) { editor.preview(state, profileId, text) } ?: return@launch
                val decision = result.decision
                val strategies = context.resources.getStringArray(R.array.service_strategies)
                val selected = result.groups.firstOrNull { it.id == decision.selectedGroup }?.name ?: "—"
                val reason = when (decision.reason) {
                    com.dpsmpx.dppass.routing.ServiceDecisionReason.EXPLICIT_BLOCK -> R.string.service_preview_block
                    com.dpsmpx.dppass.routing.ServiceDecisionReason.AMBIGUOUS -> R.string.service_preview_tie
                    com.dpsmpx.dppass.routing.ServiceDecisionReason.CLASSIFIED -> R.string.service_preview_classified
                    else -> R.string.service_preview_unknown
                }
                val report = buildString {
                    appendLine(profileName)
                    appendLine(
                        context.getString(
                            R.string.service_preview_result, result.revision, selected, strategies[decision.strategy.ordinal], decision.confidence.name,
                        ),
                    )
                    appendLine(label(reason))
                    for (g in result.groups) {
                        appendLine(
                            "\n${g.name} · ${g.priority} · ${strategies[g.strategy.ordinal]} · " +
                                label(if (g.access == ServiceAccess.BLOCK) R.string.service_pending_block else R.string.service_base),
                        )
                        appendLine(ServiceSelectorText.format(g.selectors))
                    }
                }
                dialog(
                    AlertDialog.Builder(context).setTitle(R.string.service_preview_title).setMessage(report)
                        .setPositiveButton(android.R.string.ok) { _, _ -> show() },
                )
            }
        }
    }

    private fun copyGroup(editor: ServiceProfileEditor, state: ServiceProfileState) {
        val sources = editor.copyGroupSources(state)
        if (sources.isEmpty()) return
        if (sources.size == 1) {
            copyGroup(editor, state, sources.single().id)
            return
        }
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_duplicate_source)
                .setItems(sources.map { it.name }.toTypedArray()) { _, i ->
                    copyGroup(editor, state, sources[i].id)
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun copyGroup(editor: ServiceProfileEditor, state: ServiceProfileState, sourceId: String) {
        val source = state.profiles.singleOrNull { it.id == sourceId } ?: return
        val groups = source.groups.filter { editor.copyGroupTargets(state, sourceId, it.id).isNotEmpty() }
        if (groups.isEmpty()) return
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_copy_group)
                .setItems(groups.map { it.name }.toTypedArray()) { _, index ->
                    val group = groups[index]
                    val targets = editor.copyGroupTargets(state, sourceId, group.id)
                    dialog(
                        AlertDialog.Builder(context).setTitle(R.string.service_copy_group_target)
                            .setItems(targets.map { it.name }.toTypedArray()) { _, target ->
                                nameDialog(R.string.service_copy_group, group.name) { name ->
                                    dialog(
                                        AlertDialog.Builder(context)
                                            .setMessage(context.getString(R.string.service_copy_group_note, targets[target].name))
                                            .setPositiveButton(android.R.string.ok) { _, _ ->
                                                save { editor.copyGroup(state, sourceId, group.id, targets[target].id, name) }
                                            }.setNegativeButton(android.R.string.cancel, null),
                                    )
                                }
                            }.setNegativeButton(android.R.string.cancel, null),
                    )
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun splitGroup(editor: ServiceProfileEditor, state: ServiceProfileState, profileId: String = state.activeId) {
        val groups = state.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { it.kind != ServiceKind.UNKNOWN && it.selectors.size > 1 }
        if (groups.isEmpty()) return
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_split_group)
                .setItems(groups.map { it.name }.toTypedArray()) { _, index ->
                    val group = groups[index]
                    dialog(
                        AlertDialog.Builder(context).setTitle(R.string.service_split_selector)
                            .setItems(group.selectors.map { ServiceSelectorText.format(listOf(it)) }.toTypedArray()) { _, rule ->
                                nameDialog(R.string.service_split_group, "") { name ->
                                    confirmProfileEdit(state, profileId, R.string.service_reorganize_note) {
                                        save { editor.splitGroup(state, profileId, group.id, setOf(group.selectors[rule].id), name) }
                                    }
                                }
                            }.setNegativeButton(android.R.string.cancel, null),
                    )
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun mergeGroups(editor: ServiceProfileEditor, state: ServiceProfileState, profileId: String = state.activeId) {
        val sources = state.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { editor.mergeTargets(state, profileId, it.id).isNotEmpty() }
        if (sources.isEmpty()) return
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_merge_group)
                .setItems(sources.map { it.name }.toTypedArray()) { _, index ->
                    val source = sources[index]
                    val targets = editor.mergeTargets(state, profileId, source.id)
                    dialog(
                        AlertDialog.Builder(context).setTitle(R.string.service_merge_target)
                            .setItems(targets.map { it.name }.toTypedArray()) { _, target ->
                                confirmProfileEdit(state, profileId, R.string.service_reorganize_note) {
                                    save { editor.mergeGroups(state, profileId, source.id, targets[target].id) }
                                }
                            }.setNegativeButton(android.R.string.cancel, null),
                    )
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun changeRule(editor: ServiceProfileEditor, state: ServiceProfileState, move: Boolean, profileId: String = state.activeId) {
        val title = if (move) R.string.service_move_rule else R.string.service_remove_rule
        val groups = state.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { g ->
            g.kind != ServiceKind.UNKNOWN && g.selectors.any { !move || editor.moveTargets(state, profileId, g.id, setOf(it.id)).isNotEmpty() }
        }
        if (groups.isEmpty()) return
        dialog(
            AlertDialog.Builder(context).setTitle(title)
                .setItems(groups.map { it.name }.toTypedArray()) { _, index ->
                    val source = groups[index]
                    val rules = source.selectors.filter { !move || editor.moveTargets(state, profileId, source.id, setOf(it.id)).isNotEmpty() }
                    dialog(
                        AlertDialog.Builder(context).setTitle(title)
                            .setItems(rules.map { ServiceSelectorText.format(listOf(it)) }.toTypedArray()) { _, rule ->
                                val id = rules[rule].id
                                if (!move) {
                                    confirmProfileEdit(state, profileId, R.string.service_remove_rule_note) {
                                        save { editor.removeSelector(state, profileId, source.id, id) }
                                    }
                                } else {
                                    val targets = editor.moveTargets(state, profileId, source.id, setOf(id))
                                    dialog(
                                        AlertDialog.Builder(context).setTitle(R.string.service_merge_target)
                                            .setItems(
                                                targets.map {
                                                    "${it.name} · ${it.priority} · ${context.resources.getStringArray(R.array.service_strategies)[it.strategy.ordinal]}"
                                                }.toTypedArray(),
                                            ) { _, target ->
                                                confirmProfileEdit(state, profileId, R.string.service_move_rule_note) {
                                                    save { editor.moveSelectors(state, profileId, source.id, targets[target].id, setOf(id)) }
                                                }
                                            }.setNegativeButton(android.R.string.cancel, null),
                                    )
                                }
                            }.setNegativeButton(android.R.string.cancel, null),
                    )
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun individualStrategy(editor: ServiceProfileEditor, state: ServiceProfileState, profileId: String = state.activeId) {
        val profile = state.profiles.singleOrNull { it.id == profileId } ?: return
        val groups = profile.groups.filter { editor.individualRules(state, profileId, it.id).isNotEmpty() }
        if (groups.isEmpty()) return
        dialog(
            AlertDialog.Builder(context).setTitle(R.string.service_individual_strategy)
                .setItems(groups.map { it.name }.toTypedArray()) { _, index ->
                    val group = groups[index]
                    val rules = editor.individualRules(state, profileId, group.id)
                    dialog(
                        AlertDialog.Builder(context).setTitle(R.string.service_individual_strategy)
                            .setItems(rules.map { ServiceSelectorText.format(listOf(it)) }.toTypedArray()) { _, rule ->
                                dialog(
                                    AlertDialog.Builder(context).setTitle(R.string.service_strategy)
                                        .setItems(context.resources.getStringArray(R.array.service_strategies)) { _, strategy ->
                                            nameDialog(R.string.service_individual_strategy, "") { name ->
                                                confirmProfileEdit(state, profileId, R.string.service_individual_note) {
                                                    save {
                                                        editor.individualStrategy(
                                                            state, profileId, group.id, rules[rule].id, name, ServiceStrategy.entries[strategy],
                                                        )
                                                    }
                                                }
                                            }
                                        }.setNegativeButton(android.R.string.cancel, null),
                                )
                            }.setNegativeButton(android.R.string.cancel, null),
                    )
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun confirmProfileEdit(state: ServiceProfileState, profileId: String, message: Int, action: () -> Unit) {
        confirm(message) {
            if (profileId == state.activeId) action() else confirm(R.string.service_prepare_note, action)
        }
    }

    private fun editInactive(editor: ServiceProfileEditor, state: ServiceProfileState, profileId: String) {
        val profile = state.profiles.singleOrNull { it.id == profileId && it.id != state.activeId } ?: return
        val groups = profile.groups.filter { it.kind != ServiceKind.UNKNOWN }
        val minutes = listOf(1L, 60L, 1440L, 4320L, 10080L, 20160L, 43200L)
        val operations = mutableListOf<Pair<String, () -> Unit>>()
        if (groups.any { it.selectors.size > 1 }) operations += label(R.string.service_split_group) to { splitGroup(editor, state, profileId) }
        if (groups.any { editor.mergeTargets(state, profileId, it.id).isNotEmpty() }) {
            operations += label(R.string.service_merge_group) to { mergeGroups(editor, state, profileId) }
        }
        if (groups.any { g -> g.selectors.any { editor.moveTargets(state, profileId, g.id, setOf(it.id)).isNotEmpty() } }) {
            operations += label(R.string.service_move_rule) to { changeRule(editor, state, move = true, profileId = profileId) }
        }
        if (groups.any { it.selectors.isNotEmpty() }) {
            operations += label(R.string.service_remove_rule) to { changeRule(editor, state, move = false, profileId = profileId) }
        }
        if (groups.any { editor.individualRules(state, profileId, it.id).isNotEmpty() }) {
            operations += label(R.string.service_individual_strategy) to { individualStrategy(editor, state, profileId) }
        }
        val actions = listOf(label(R.string.service_add_group), label(R.string.service_observation_window)) +
            operations.map { it.first } + groups.map { it.name }
        dialog(
            AlertDialog.Builder(context).setTitle(profile.name)
                .setItems(actions.toTypedArray()) { _, i ->
                    when (i) {
                        0 -> nameDialog(R.string.service_add_group, "") { name ->
                            confirm(R.string.service_prepare_note) { save { editor.addGroup(state, profileId, name) } }
                        }
                        1 -> dialog(
                            AlertDialog.Builder(context).setTitle(R.string.service_observation_window)
                                .setSingleChoiceItems(
                                    minutes.map { context.getString(R.string.service_window_minutes, it) }.toTypedArray(),
                                    minutes.indexOfFirst { it * 60_000L == profile.observationWindowMillis },
                                ) { d, index ->
                                    d.dismiss()
                                    if (minutes[index] * 60_000L != profile.observationWindowMillis) {
                                        confirm(R.string.service_prepare_note) {
                                            save { editor.observationWindow(state, profileId, minutes[index] * 60_000L) }
                                        }
                                    }
                                }.setNegativeButton(android.R.string.cancel, null),
                        )
                        else -> {
                            val index = i - 2
                            if (index < operations.size) {
                                operations[index].second()
                            } else {
                                editGroup(editor, state, groups[index - operations.size], profileId)
                            }
                        }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun editGroup(
        editor: ServiceProfileEditor, state: ServiceProfileState, group: ServiceGroup, profileId: String = state.activeId,
    ) {
        val name = field(R.string.service_name, group.name, 80)
        val priority = field(R.string.service_priority, group.priority.toString(), 3, InputType.TYPE_CLASS_NUMBER)
        val rules = field(
            R.string.service_rules, ServiceSelectorText.format(group.selectors), ServiceSelectorText.MAX_CHARS,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS,
        ).apply {
            isSingleLine = false
            minLines = 4
            maxLines = 8
        }
        val block = CheckBox(context).apply { text = label(R.string.service_pending_block); isChecked = group.access == ServiceAccess.BLOCK }
        val strategies = ServiceStrategy.entries
        val strategy = Spinner(context).apply {
            adapter = ArrayAdapter(context, android.R.layout.simple_spinner_dropdown_item, context.resources.getStringArray(R.array.service_strategies))
            setSelection(strategies.indexOf(group.strategy))
            contentDescription = label(R.string.service_strategy)
        }
        val body = Ui.column(context, 8).apply {
            val p = Ui.dp(context, 20)
            setPadding(p, p, p, p)
            addView(Ui.text(context, R.style.Text_DPpass_Caption, label(R.string.service_warning)))
            addView(name, Ui.matchWidth())
            addView(priority, Ui.matchWidth())
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, label(R.string.service_strategy)))
            addView(strategy, Ui.matchWidth())
            addView(block, Ui.matchWidth())
            addView(Ui.text(context, R.style.Text_DPpass_Caption, label(R.string.service_rules_note)))
            addView(rules, Ui.matchWidth())
        }
        val builder = AlertDialog.Builder(context).setTitle(group.name)
            .setView(ScrollView(context).apply { addView(body) })
            .setPositiveButton(R.string.action_save, null).setNegativeButton(android.R.string.cancel, null)
        if (group.kind == ServiceKind.CUSTOM) {
            builder.setNeutralButton(R.string.service_remove_group) { _, _ ->
                confirm(R.string.service_remove_group) {
                    if (profileId == state.activeId) {
                        save { editor.removeGroup(state, profileId, group.id) }
                    } else {
                        confirm(R.string.service_prepare_note) { save { editor.removeGroup(state, profileId, group.id) } }
                    }
                }
            }
        }
        val d = dialog(builder)
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val n = priority.text.toString().toIntOrNull()
            if (n == null || n !in 0..100) { priority.error = label(R.string.service_priority); return@setOnClickListener }
            val text = rules.text.toString()
            if (ServiceSelectorText.parse(text, group.selectors) == null) { rules.error = label(R.string.service_rules_note); return@setOnClickListener }
            val title = name.text.toString()
            val access = if (block.isChecked) ServiceAccess.BLOCK else ServiceAccess.KEEP_BASE_POLICY
            val selected = strategies[strategy.selectedItemPosition]
            d.dismiss()
            if (profileId == state.activeId) {
                save { editor.editGroup(state, profileId, group.id, title, access, selected, n, text) }
            } else {
                confirm(R.string.service_prepare_note) {
                    save { editor.editGroup(state, profileId, group.id, title, access, selected, n, text) }
                }
            }
        }
    }

    private fun field(hint: Int, value: String, limit: Int, type: Int = InputType.TYPE_CLASS_TEXT): EditText =
        Ui.field(context, hint, type).apply {
            filters = arrayOf(InputFilter.LengthFilter(limit))
            isSaveEnabled = false
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO
            setText(value)
        }

    private fun nameDialog(title: Int, initial: String, action: (String) -> Unit) {
        val field = field(R.string.service_name, initial, 80)
        dialog(
            AlertDialog.Builder(context).setTitle(title).setView(field)
                .setPositiveButton(R.string.action_save) { _, _ -> action(field.text.toString()) }
                .setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun confirm(message: Int, action: () -> Unit) {
        dialog(
            AlertDialog.Builder(context).setMessage(message).setPositiveButton(android.R.string.ok) { _, _ -> action() }
                .setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun dialog(builder: AlertDialog.Builder): AlertDialog = builder.show().also { Ui.secure(it) }
}
