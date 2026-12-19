package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.text.InputType
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.ObsoleteModelFiles
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.app.Zapret2NeuralModel
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime
import com.dpsmpx.dppass.engine.xray.XrayResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Диалоги локальных моделей и очистки на экране настроек. */
internal class ModelSettings(private val host: Host) {
    private val context get() = host.activity
    private var cleanupBusy = false

    private fun cleanupLines(items: List<ObsoleteModelFiles.Entry>): String =
        items.joinToString("\n") { item ->
            val reason = when (item.reason) {
                ObsoleteModelFiles.Reason.RETIRED_STRATEGY -> R.string.model_cleanup_old_strategy
                ObsoleteModelFiles.Reason.RETIRED_SERVER -> R.string.model_cleanup_old_server
                ObsoleteModelFiles.Reason.PENDING -> R.string.model_cleanup_pending
            }
            context.getString(R.string.model_cleanup_item, item.name, item.bytes, context.getString(reason))
        }

    fun previewObsoleteModels() {
        if (cleanupBusy) return
        cleanupBusy = true
        host.scope.launch {
            try {
                val entries = withContext(Dispatchers.IO) { Zapret2NeuralModel.previewObsolete(context.applicationContext) }
                if (entries == null || entries.isEmpty()) {
                    host.toast(context.getString(if (entries == null) R.string.model_cleanup_unavailable else R.string.model_cleanup_empty))
                    return@launch
                }
                val details = cleanupLines(entries) + "\n\n" +
                    context.getString(R.string.model_cleanup_total, entries.size, entries.sumOf { it.bytes }) +
                    "\n\n" + context.getString(R.string.model_cleanup_warning)
                Ui.secure(
                    AlertDialog.Builder(context)
                        .setTitle(R.string.model_cleanup_title).setMessage(details)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.model_cleanup_action) { _, _ -> cleanObsoleteModels(entries) }
                        .show(),
                )
            } finally {
                cleanupBusy = false
            }
        }
    }

    private fun cleanObsoleteModels(entries: List<ObsoleteModelFiles.Entry>) {
        if (cleanupBusy) return
        cleanupBusy = true
        host.scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    Zapret2NeuralModel.cleanObsolete(context.applicationContext, entries)
                }
                val message = if (result.changed) {
                    context.getString(R.string.model_cleanup_changed)
                } else {
                    buildString {
                        append(
                            context.getString(
                                R.string.model_cleanup_done, result.removed.size,
                                result.removed.sumOf { it.bytes }, result.failed.size,
                            ),
                        )
                        if (result.removed.isNotEmpty()) append("\n\n").append(cleanupLines(result.removed))
                        if (result.failed.isNotEmpty()) {
                            append("\n\n").append(context.getString(R.string.model_cleanup_failed_files))
                            append("\n").append(cleanupLines(result.failed))
                        }
                    }
                }
                Ui.secure(
                    AlertDialog.Builder(context).setTitle(R.string.model_cleanup_title)
                        .setMessage(message).setPositiveButton(android.R.string.ok, null).show(),
                )
                host.changed()
            } finally {
                cleanupBusy = false
            }
        }
    }

    private var strategyStatusBusy = false

    private fun modelStatusTitle(kind: Zapret2NeuralModel.Kind): Int = when (kind) {
        Zapret2NeuralModel.Kind.ROOT_SOCKET -> R.string.root_socket_status_title
        Zapret2NeuralModel.Kind.SERVER -> R.string.server_model_status_title
        else -> R.string.strategy_status_title
    }

    fun modelStatusRow(kind: Zapret2NeuralModel.Kind): View =
        Ui.ListRow(context, R.drawable.ic_speed, context.getString(modelStatusTitle(kind)))
            .subtitle(context.getString(R.string.strategy_status_summary))
            .trailing(Ui.icon(context, R.drawable.ic_chevron, R.color.text_secondary))
            .onClick { showStrategyStatus(kind) }

    private fun showStrategyStatus(kind: Zapret2NeuralModel.Kind) {
        if (strategyStatusBusy) return
        strategyStatusBusy = true
        host.scope.launch {
            try {
                val state = withContext(Dispatchers.IO) {
                    Zapret2NeuralModel.strategyStatus(context.applicationContext, kind)
                }
                val message = if (state == null) {
                    context.getString(R.string.model_not_generated)
                } else {
                    buildString {
                        append(
                            context.getString(
                                R.string.strategy_status_counts,
                                state.parameters, state.dense, state.bytes, state.observations,
                            ),
                        )
                        append("\n").append(context.getString(R.string.strategy_status_architecture, state.hidden, state.deep))
                        val networks = listOf(R.string.strategy_status_mobile, R.string.strategy_status_wifi, R.string.strategy_status_other)
                        val protocols = when (kind) {
                            Zapret2NeuralModel.Kind.SERVER -> listOf("TCP", "QUIC")
                            Zapret2NeuralModel.Kind.ROOT_SOCKET -> listOf("TLS", "HTTP", context.getString(R.string.root_socket_status_reserved))
                            else -> listOf("TLS", "HTTP", "QUIC")
                        }
                        for ((network, name) in networks.withIndex()) {
                            append("\n\n").append(context.getString(name))
                            for ((protocol, label) in protocols.withIndex()) {
                                val head = state.contexts[network * protocols.size + protocol]
                                append("\n").append(
                                    context.getString(
                                        R.string.strategy_status_head,
                                        label, head.observations, head.sparse, head.quota,
                                    ),
                                )
                            }
                            if (kind == Zapret2NeuralModel.Kind.STRATEGY) {
                                append("\n").append(context.getString(R.string.strategy_status_html, state.html[network]))
                            }
                        }
                        if (kind == Zapret2NeuralModel.Kind.ROOT_SOCKET) {
                            append("\n\n").append(context.getString(R.string.root_socket_status_note))
                        }
                        if (kind == Zapret2NeuralModel.Kind.SERVER) {
                            append("\n\n").append(context.getString(R.string.server_model_status_note))
                        }
                        append("\n\n").append(context.getString(R.string.strategy_status_note))
                    }
                }
                Ui.secure(
                    AlertDialog.Builder(context).setTitle(modelStatusTitle(kind))
                        .setMessage(message).setPositiveButton(android.R.string.ok, null).show(),
                )
            } finally { strategyStatusBusy = false }
        }
    }

    private fun modelTitle(kind: Zapret2NeuralModel.Kind): Int = when (kind) {
        Zapret2NeuralModel.Kind.ROOT_SOCKET -> R.string.model_root_socket_title
        Zapret2NeuralModel.Kind.SERVER -> R.string.model_server_title
        else -> R.string.model_strategy_title
    }

    fun modelRow(kind: Zapret2NeuralModel.Kind): View {
        val size = Zapret2NeuralModel.size(context, kind)
        val budget = Zapret2NeuralModel.parameters(context, kind)
        val title = modelTitle(kind)
        val subtitle = when {
            size == null -> context.getString(R.string.model_not_generated)
            budget != null -> context.getString(R.string.model_installed_parameters, budget, size)
            else -> context.getString(R.string.model_installed_size, size)
        }
        return Ui.ListRow(context, R.drawable.ic_speed, context.getString(title))
            .subtitle(subtitle)
            .trailing(Ui.icon(context, R.drawable.ic_chevron, R.color.text_secondary))
            .onClick { chooseModelSize(kind) }
    }

    private var modelEditBusy = false

    private fun chooseModelSize(kind: Zapret2NeuralModel.Kind) {
        if (modelEditBusy) return
        modelEditBusy = true
        host.scope.launch {
            val token = try {
                withContext(Dispatchers.IO) { Zapret2NeuralModel.editToken(context.applicationContext, kind) }
            } finally { modelEditBusy = false }
            if (token == null) {
                host.toast(context.getString(R.string.model_edit_unavailable))
                return@launch
            }
            showModelChoices(token)
        }
    }

    private fun showModelChoices(token: Zapret2NeuralModel.EditToken) {
        val kind = token.kind
        val sizes = Zapret2NeuralModel.SIZES
        var index = sizes.indexOf(token.hidden)
            .takeIf { it >= 0 } ?: sizes.indexOf(Zapret2NeuralModel.DEFAULT_HIDDEN)
        val names = (
            sizes.map { size ->
                context.getString(R.string.model_size_choice, size) +
                    if (size == Zapret2NeuralModel.DEFAULT_HIDDEN) {
                        context.getString(R.string.model_recommended)
                    } else {
                        ""
                    }
            } + context.getString(R.string.model_manual_parameters)
            ).toTypedArray()
        val dialog = AlertDialog.Builder(context)
            .setTitle(modelTitle(kind))
            .setSingleChoiceItems(names, index) { _, selected -> index = selected }
            .setPositiveButton(R.string.model_generate_action) { _, _ ->
                if (index == sizes.size) {
                    chooseParameterBudget(token)
                } else {
                    confirmModelGeneration(token, hidden = sizes[index])
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
        if (token.present) {
            dialog.setNeutralButton(R.string.model_remove_action) { _, _ ->
                Ui.secure(
                    AlertDialog.Builder(context).setTitle(modelTitle(kind))
                        .setMessage(R.string.model_delete_confirm)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.model_remove_action) { _, _ -> removeModel(token) }.show(),
                )
            }
        }
        Ui.secure(dialog.show())
    }

    private fun confirmModelGeneration(token: Zapret2NeuralModel.EditToken, hidden: Int? = null, parameters: Long? = null) {
        if (!token.present) {
            generateModel(token, hidden, parameters)
            return
        }
        Ui.secure(
            AlertDialog.Builder(context).setTitle(modelTitle(token.kind))
                .setMessage(R.string.model_replace_confirm)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.model_generate_action) { _, _ ->
                    generateModel(token, hidden, parameters)
                }.show(),
        )
    }

    private fun removeModel(token: Zapret2NeuralModel.EditToken) {
        if (modelEditBusy) return
        modelEditBusy = true
        host.scope.launch {
            try {
                val removed = withContext(Dispatchers.IO) {
                    Zapret2NeuralModel.deleteForEdit(context.applicationContext, token)
                }
                if (removed) {
                    val kind = token.kind
                    if (kind == Zapret2NeuralModel.Kind.STRATEGY &&
                        host.prefs.zapret2Backend == Zapret2Backend.VPN_SERVICE &&
                        TunnelState.status.value is TunnelStatus.Connected
                    ) {
                        runCatching { JniXrayRuntime.configureZapret2NeuralModel(ByteArray(0)) }
                    }
                    if (kind == Zapret2NeuralModel.Kind.SERVER) com.dpsmpx.dppass.app.ServerAutoModel.resetTransient()
                    host.toast(context.getString(R.string.model_removed))
                } else {
                    host.toast(context.getString(R.string.model_edit_unavailable))
                }
                host.changed()
            } finally { modelEditBusy = false }
        }
    }

    /** Explicit parameter count, not hidden neuron count. */
    private fun chooseParameterBudget(token: Zapret2NeuralModel.EditToken) {
        val kind = token.kind
        val input = Ui.field(context, R.string.model_parameters_hint, InputType.TYPE_CLASS_NUMBER)
        input.setText(token.parameters?.toString() ?: "100000")
        val dialog = AlertDialog.Builder(context)
            .setTitle(R.string.model_manual_parameters)
            .setMessage(R.string.model_sparse_explanation)
            .setView(input)
            .setPositiveButton(R.string.model_generate_action, null)
            .setNegativeButton(android.R.string.cancel, null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val value = input.text.toString().trim().toLongOrNull()
                if (value == null ||
                    value !in Zapret2NeuralModel.minParameters(kind)..Zapret2NeuralModel.MAX_PARAMETERS
                ) {
                    input.error = context.getString(
                        R.string.model_parameters_invalid,
                        Zapret2NeuralModel.minParameters(kind),
                        Zapret2NeuralModel.MAX_PARAMETERS,
                    )
                } else {
                    dialog.dismiss()
                    confirmModelGeneration(token, parameters = value)
                }
            }
        }
        dialog.show()
        Ui.secure(dialog)
    }

    private fun generateModel(
        token: Zapret2NeuralModel.EditToken,
        hidden: Int? = null,
        parameters: Long? = null,
    ) {
        if (modelEditBusy) return
        modelEditBusy = true
        host.scope.launch {
            try {
                val kind = token.kind
                val result = withContext(Dispatchers.Default) {
                    Zapret2NeuralModel.generateForEdit(context.applicationContext, token, hidden, parameters)
                }
                if (result.isSuccess) {
                    if (kind == Zapret2NeuralModel.Kind.SERVER) com.dpsmpx.dppass.app.ServerAutoModel.resetTransient()
                    if (kind == Zapret2NeuralModel.Kind.STRATEGY &&
                        host.prefs.zapret2Backend == Zapret2Backend.VPN_SERVICE &&
                        TunnelState.status.value is TunnelStatus.Connected
                    ) {
                        val status = runCatching {
                            JniXrayRuntime.configureZapret2NeuralModel(result.getOrThrow())
                        }.getOrNull()
                        host.toast(
                            context.getString(
                                if (status is XrayResult.Failed || status == null) {
                                    R.string.model_ready_reconnect
                                } else {
                                    R.string.model_created
                                },
                            ),
                        )
                    } else {
                        host.toast(context.getString(R.string.model_created))
                    }
                } else {
                    host.toast(context.getString(R.string.model_edit_unavailable))
                }
                host.changed()
            } finally { modelEditBusy = false }
        }
    }
}
