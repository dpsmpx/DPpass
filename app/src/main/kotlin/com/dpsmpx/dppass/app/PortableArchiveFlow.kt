package com.dpsmpx.dppass.app

import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.text.InputFilter
import android.text.InputType
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ScrollView
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.ui.Ui
import com.dpsmpx.dppass.connection.PortableContextPrior
import com.dpsmpx.dppass.connection.PortablePreferences
import com.dpsmpx.dppass.connection.PortableRegistrationMode
import com.dpsmpx.dppass.connection.PortableSubscriptionArchive
import com.dpsmpx.dppass.connection.PortableSubscriptionPreview
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Activity-owned one-shot SAF flow. Passwords and validated previews never
 * enter intents, saved state or preferences. Rotation discards pending
 * consent; once explicitly confirmed, the atomic import finishes even
 * when the Activity disappears.
 */
internal class PortableArchiveFlow(private val host: MainActivity) {
    private var busy = false
    private var pickingImport = false
    private var pendingExport: ByteArray? = null
    private var dialog: AlertDialog? = null
    private var closed = false

    fun menu() {
        if (closed || busy || host.graph == null || AppGraph.storageRecovery.blocked()) {
            host.toast(host.getString(R.string.portable_busy))
            return
        }
        val choices = arrayOf(host.getString(R.string.portable_export), host.getString(R.string.portable_import))
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_title).setItems(choices) { _, i ->
                if (i == 0) exportPassword() else pickImport()
            }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun show(builder: AlertDialog.Builder) {
        dialog?.dismiss()
        val next = builder.create()
        dialog = next
        next.show()
        Ui.secure(next)
    }

    private fun passwordField(hint: Int): EditText =
        Ui.field(host, hint, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            filters = arrayOf(InputFilter.LengthFilter(256))
            isSaveEnabled = false
            importantForAutofill = android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        }

    private fun password(field: EditText): CharArray =
        CharArray(field.text.length) { field.text[it] }

    private fun check(label: Int): CheckBox = CheckBox(host).apply {
        setText(label)
        isChecked = false
        isSaveEnabled = false
    }

    private data class ContextModel(
        val executor: PortableContextPrior.Executor,
        val kind: Zapret2NeuralModel.Kind,
        val exportLabel: Int,
        val importLabel: Int,
    )

    private val contextModels = listOf(
        ContextModel(
            PortableContextPrior.Executor.VPN, Zapret2NeuralModel.Kind.STRATEGY,
            R.string.portable_export_vpn_prior, R.string.portable_import_vpn_prior,
        ),
        ContextModel(
            PortableContextPrior.Executor.ROOT_SOCKET, Zapret2NeuralModel.Kind.ROOT_SOCKET,
            R.string.portable_export_root_prior, R.string.portable_import_root_prior,
        ),
    )

    private data class ModelAvailability(val server: Boolean, val contexts: Set<PortableContextPrior.Executor>)

    private fun exportPassword() {
        val graph = host.graph ?: return failure()
        if (closed || busy || AppGraph.storageRecovery.blocked()) return
        busy = true
        host.scope.launch {
            val available = try {
                withContext(Dispatchers.IO) {
                    val now = Clock.SYSTEM.nowMillis()
                    ModelAvailability(
                        Zapret2NeuralModel.portableServerPrior(host, now) != null,
                        contextModels.filter { Zapret2NeuralModel.portableContextPrior(host, it.kind, now) != null }
                            .map { it.executor }.toSet(),
                    )
                }
            } finally {
                busy = false
            }
            if (!closed && host.graph === graph && !AppGraph.storageRecovery.blocked()) exportPassword(available)
        }
    }

    private fun exportPassword(available: ModelAvailability) {
        val items = host.graph?.core?.subscriptions?.state()?.valueOrNull()?.items
        if (items.isNullOrEmpty()) {
            host.toast(host.getString(R.string.portable_select_at_least_one))
            return
        }
        val sources = items.mapIndexed { index, subscription ->
            subscription.id to check(R.string.portable_export_sources).apply {
                text = host.getString(R.string.portable_numbered_item, index + 1, subscription.name)
                isChecked = true
            }
        }.toMap()
        val snapshot = check(R.string.portable_export_snapshot).apply { isChecked = true }
        val profileState = host.graph?.core?.serviceProfiles?.state()?.valueOrNull()
        val serviceProfiles = profileState?.profiles.orEmpty().mapIndexed { index, profile ->
            profile.id to check(R.string.portable_export_service_profiles).apply {
                text = host.getString(R.string.portable_numbered_item, index + 1, profile.name)
                isChecked = false
            }
        }.toMap()
        val preferences = check(R.string.portable_export_preferences)
        val advisor = check(R.string.portable_export_advisor).apply {
            isEnabled = host.graph?.core?.portableAdvisorExportAvailable() == true
        }
        val serverPrior = check(R.string.portable_export_server_prior).apply { isEnabled = available.server }
        val contexts = contextModels.associateWith { model ->
            check(model.exportLabel).apply { isEnabled = model.executor in available.contexts }
        }
        val first = passwordField(R.string.portable_password)
        val second = passwordField(R.string.portable_repeat)
        val include = check(R.string.portable_include_id)
        val body = Ui.column(host, 8).apply {
            setPadding(Ui.dp(host, 24), Ui.dp(host, 8), Ui.dp(host, 24), 0)
            addView(Ui.text(host, R.style.Text_DPpass_Body, host.getString(R.string.portable_export_note)))
            addView(first)
            addView(second)
            addView(Ui.text(host, R.style.Text_DPpass_Secondary, host.getString(R.string.portable_export_sources)))
            sources.values.forEach { addView(it) }
            addView(include)
            addView(snapshot)
            addView(Ui.text(host, R.style.Text_DPpass_Secondary, host.getString(R.string.portable_export_service_profiles)))
            serviceProfiles.values.forEach { addView(it) }
            addView(preferences)
            addView(advisor)
            addView(serverPrior)
            contexts.forEach { (_, box) ->
                addView(box)
                if (!box.isEnabled) {
                    addView(
                        Ui.text(
                            host, R.style.Text_DPpass_Secondary,
                            host.getString(R.string.portable_context_prior_unavailable),
                        ),
                    )
                }
            }
            if (!serverPrior.isEnabled) {
                addView(
                    Ui.text(
                        host, R.style.Text_DPpass_Secondary,
                        host.getString(R.string.portable_server_prior_unavailable),
                    ),
                )
            }
            if (!advisor.isEnabled) {
                addView(
                    Ui.text(
                        host, R.style.Text_DPpass_Secondary,
                        host.getString(R.string.portable_advisor_unavailable),
                    ),
                )
            }
        }
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_export).setView(ScrollView(host).apply { addView(body) })
                .setPositiveButton(R.string.action_save) { _, _ ->
                    val p = password(first)
                    val repeat = password(second)
                    first.text.clear()
                    second.text.clear()
                    val matches = p.contentEquals(repeat) && p.size >= 12
                    repeat.fill('\u0000')
                    if (!matches) {
                        p.fill('\u0000')
                        host.toast(host.getString(R.string.portable_password_mismatch))
                    } else {
                        val ids = sources.filterValues { it.isChecked }.keys.toSet()
                        if (ids.isEmpty()) {
                            p.fill('\u0000')
                            host.toast(host.getString(R.string.portable_select_at_least_one))
                        } else {
                            val profileIds = serviceProfiles.filterValues { it.isChecked }.keys.toSet()
                            createExport(
                                p, include.isChecked, ids, snapshot.isChecked, profileIds,
                                profileState?.revision?.takeIf { profileIds.isNotEmpty() },
                                host.prefs.portablePreferences().takeIf { preferences.isChecked }, advisor.isChecked, serverPrior.isChecked,
                                contexts.filterValues { it.isChecked }.keys.map { it.executor }.toSet(),
                            )
                        }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
        dialog?.setOnDismissListener { first.text.clear(); second.text.clear() }
    }

    private fun createExport(
        password: CharArray, include: Boolean, ids: Set<SubscriptionId>, snapshot: Boolean,
        serviceProfileIds: Set<String>, serviceProfileRevision: Long?,
        preferences: PortablePreferences?, advisor: Boolean, includeServerPrior: Boolean,
        includeContexts: Set<PortableContextPrior.Executor>,
    ) {
        val graph = host.graph
        if (graph == null || busy || closed || AppGraph.storageRecovery.blocked()) {
            password.fill('\u0000')
            return
        }
        busy = true
        val selected = host.prefs.selectedServer
        host.scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val now = Clock.SYSTEM.nowMillis()
                    val prior = if (includeServerPrior) {
                        Zapret2NeuralModel.portableServerPrior(host, now)
                            ?: return@withContext Outcome.failure(
                                com.dpsmpx.dppass.diagnostics.DiagCode.STORAGE_WRITE_FAILED,
                                "server prior unavailable",
                            )
                    } else {
                        null
                    }
                    val contextPriors = mutableMapOf<PortableContextPrior.Executor, com.dpsmpx.dppass.core.JsonObject>()
                    for (model in contextModels.filter { it.executor in includeContexts }) {
                        val contextPrior = Zapret2NeuralModel.portableContextPrior(host, model.kind, now)
                            ?: return@withContext Outcome.failure(
                                com.dpsmpx.dppass.diagnostics.DiagCode.STORAGE_WRITE_FAILED,
                                "context prior unavailable",
                            )
                        contextPriors[model.executor] = contextPrior
                    }
                    graph.core.subscriptions.exportPortable(
                        password, include, selected, ids, snapshot,
                        serviceProfileIds.isNotEmpty(), preferences, advisor,
                        serviceProfileIds.takeIf { it.isNotEmpty() }, serviceProfileRevision, prior, contextPriors,
                    )
                }
                if (closed || AppGraph.storageRecovery.blocked() || host.graph !== graph) return@launch
                when (result) {
                    is Outcome.Failure -> {
                        if (includeContexts.isNotEmpty()) {
                            host.toast(host.getString(R.string.portable_context_prior_export_failed))
                        } else if (includeServerPrior) {
                            host.toast(host.getString(R.string.portable_server_prior_export_failed))
                        } else if (advisor && !graph.core.portableAdvisorExportAvailable()) {
                            host.toast(host.getString(R.string.portable_advisor_unavailable))
                        } else {
                            failure()
                        }
                    }
                    is Outcome.Success -> {
                        pendingExport = result.value
                        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
                            .addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("application/octet-stream")
                            .putExtra(Intent.EXTRA_TITLE, "dppass-subscriptions.dppsub")
                        if (!launchPicker(intent, ActivityRequest.ARCHIVE_EXPORT.code)) clearExport()
                    }
                }
            } finally {
                password.fill('\u0000')
                if (pendingExport == null) busy = false
            }
        }
    }

    private fun launchPicker(intent: Intent, request: Int): Boolean = try {
        @Suppress("DEPRECATION")
        host.startActivityForResult(intent, request)
        true
    } catch (_: Exception) {
        failure()
        false
    }

    private fun pickImport() {
        if (busy || closed || AppGraph.storageRecovery.blocked()) return
        busy = true
        pickingImport = true
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
        if (!launchPicker(intent, ActivityRequest.ARCHIVE_IMPORT.code)) {
            pickingImport = false
            busy = false
        }
    }

    fun result(request: Int, ok: Boolean, uri: Uri?) {
        if (request == ActivityRequest.ARCHIVE_EXPORT.code) {
            val bytes = pendingExport
            pendingExport = null
            if (!ok || uri == null || bytes == null || closed || AppGraph.storageRecovery.blocked()) {
                bytes?.fill(0)
                busy = false
                return
            }
            host.scope.launch {
                try {
                    val written = withContext(Dispatchers.IO) {
                        PortableArchiveDocument.writeVerified(
                            bytes,
                            { host.contentResolver.openOutputStream(uri, "wt") },
                            { host.contentResolver.openInputStream(uri) },
                        )
                    }
                    if (!closed) {
                        val message = when (written) {
                            PortableArchiveDocument.WriteResult.VERIFIED -> R.string.portable_export_verified
                            PortableArchiveDocument.WriteResult.WRITE_UNCONFIRMED -> R.string.export_failed
                            PortableArchiveDocument.WriteResult.READBACK_UNCONFIRMED -> R.string.portable_export_unconfirmed
                        }
                        host.toast(host.getString(message))
                    }
                } finally {
                    bytes.fill(0)
                    busy = false
                }
            }
        } else if (request == ActivityRequest.ARCHIVE_IMPORT.code) {
            val expected = pickingImport
            pickingImport = false
            if (!expected || !ok || uri == null || closed || AppGraph.storageRecovery.blocked()) {
                busy = false
                return
            }
            host.scope.launch {
                val bytes = withContext(Dispatchers.IO) {
                    runCatching { host.contentResolver.openInputStream(uri)?.use { PortableArchiveDocument.read(it) } }.getOrNull()
                }
                busy = false
                if (closed || AppGraph.storageRecovery.blocked()) {
                    bytes?.fill(0)
                } else if (bytes == null) {
                    failure()
                } else {
                    importPassword(bytes)
                }
            }
        }
    }

    private fun importPassword(bytes: ByteArray) {
        val field = passwordField(R.string.portable_password)
        var submitted = false
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import).setView(field)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    submitted = true
                    val p = password(field)
                    field.text.clear()
                    inspect(bytes, p)
                }.setNegativeButton(android.R.string.cancel, null),
        )
        dialog?.setOnDismissListener {
            field.text.clear()
            if (!submitted) bytes.fill(0)
        }
    }

    private fun inspect(bytes: ByteArray, password: CharArray) {
        if (busy || closed || AppGraph.storageRecovery.blocked()) {
            bytes.fill(0)
            password.fill('\u0000')
            return
        }
        busy = true
        host.scope.launch {
            try {
                val result = withContext(Dispatchers.IO) { PortableSubscriptionArchive.inspect(bytes, password) }
                if (closed || AppGraph.storageRecovery.blocked()) return@launch
                when (result) {
                    is Outcome.Success -> chooseImport(result.value)
                    is Outcome.Failure -> failure()
                }
            } finally {
                bytes.fill(0)
                password.fill('\u0000')
                busy = false
            }
        }
    }

    /** Independent transactions: importing profiles never writes the subscription book. */
    private fun chooseImport(preview: PortableSubscriptionPreview) {
        if (preview.serviceProfileCount == 0 && preview.preferences == null && preview.advisorTrainedMillis == null &&
            preview.serverPriorTrainedMillis == null && preview.contextPriorExecutors.isEmpty()
        ) {
            preview(preview)
            return
        }
        val choices = mutableListOf(R.string.portable_import_subscriptions)
        if (preview.serviceProfileCount > 0) choices += R.string.portable_import_service_profiles
        if (preview.preferences != null) choices += R.string.portable_import_preferences
        if (preview.advisorTrainedMillis != null) choices += R.string.portable_import_advisor
        if (preview.serverPriorTrainedMillis != null) choices += R.string.portable_import_server_prior
        choices += contextModels.filter { it.executor in preview.contextPriorExecutors }.map { it.importLabel }
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import_kind)
                .setItems(choices.map { host.getString(it) }.toTypedArray()) { _, i ->
                    when (choices[i]) {
                        R.string.portable_import_subscriptions -> preview(preview)
                        R.string.portable_import_service_profiles -> previewServiceProfiles(preview)
                        R.string.portable_import_preferences -> previewPreferences(preview)
                        R.string.portable_import_advisor -> previewAdvisor(preview)
                        R.string.portable_import_server_prior -> previewServerPrior(preview)
                        else -> contextModels.firstOrNull { it.importLabel == choices[i] }?.let { previewContextPrior(preview, it) }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun previewContextPrior(preview: PortableSubscriptionPreview, model: ContextModel) {
        val graph = host.graph ?: return failure()
        if (closed || busy || AppGraph.storageRecovery.blocked()) return
        busy = true
        host.scope.launch {
            val counts = try {
                withContext(Dispatchers.IO) {
                    preview.contextPriorHeadCount(model.executor) to
                        preview.contextPriorFreshHeadCount(model.executor, Clock.SYSTEM.nowMillis())
                }
            } finally {
                busy = false
            }
            if (closed || host.graph !== graph || AppGraph.storageRecovery.blocked()) return@launch
            if (counts.second == 0) {
                host.toast(host.getString(R.string.portable_advisor_stale))
                return@launch
            }
            show(
                AlertDialog.Builder(host).setTitle(model.importLabel)
                    .setMessage(host.getString(R.string.portable_context_prior_review, counts.second, counts.first))
                    .setPositiveButton(android.R.string.ok) { _, _ ->
                        if (closed || busy || host.graph !== graph ||
                            !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)
                        ) {
                            host.toast(host.getString(R.string.portable_busy))
                        } else {
                            busy = true
                            host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                                try {
                                    val ok = withContext(NonCancellable + Dispatchers.IO) {
                                        try {
                                            Zapret2NeuralModel.installPortableContextPrior(host, model.kind, preview, Clock.SYSTEM.nowMillis())
                                        } finally {
                                            AppGraph.storageRecovery.releaseArchiveImport()
                                        }
                                    }
                                    if (!closed) {
                                        host.toast(
                                            host.getString(
                                                if (ok) {
                                                    R.string.portable_context_prior_done
                                                } else {
                                                    R.string.portable_context_prior_failed
                                                },
                                            ),
                                        )
                                        host.changed()
                                    }
                                } finally {
                                    busy = false
                                }
                            }
                        }
                    }.setNegativeButton(android.R.string.cancel, null),
            )
        }
    }

    private fun previewServerPrior(preview: PortableSubscriptionPreview) {
        val graph = host.graph ?: return failure()
        val trained = preview.serverPriorTrainedMillis ?: return failure()
        if (!preview.serverPriorIsFresh(Clock.SYSTEM.nowMillis())) {
            host.toast(host.getString(R.string.portable_advisor_stale))
            return
        }
        val date = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(trained))
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import_server_prior)
                .setMessage(host.getString(R.string.portable_server_prior_review, date))
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (closed || busy || host.graph !== graph ||
                        !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)
                    ) {
                        host.toast(host.getString(R.string.portable_busy))
                    } else {
                        busy = true
                        host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                            try {
                                val ok = withContext(NonCancellable + Dispatchers.IO) {
                                    try {
                                        Zapret2NeuralModel.installPortableServerPrior(host, preview, Clock.SYSTEM.nowMillis())
                                    } finally {
                                        AppGraph.storageRecovery.releaseArchiveImport()
                                    }
                                }
                                if (!closed) {
                                    host.toast(
                                        host.getString(
                                            if (ok) {
                                                R.string.portable_server_prior_done
                                            } else {
                                                R.string.portable_server_prior_failed
                                            },
                                        ),
                                    )
                                    host.changed()
                                }
                            } finally {
                                busy = false
                            }
                        }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun previewAdvisor(preview: PortableSubscriptionPreview) {
        val graph = host.graph ?: return failure()
        val trained = preview.advisorTrainedMillis ?: return failure()
        if (!graph.core.portableAdvisorIsFresh(preview)) {
            host.toast(host.getString(R.string.portable_advisor_stale))
            return
        }
        val date = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(trained))
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import_advisor)
                .setMessage(host.getString(R.string.portable_advisor_review, date))
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (closed || busy || host.graph !== graph ||
                        !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)
                    ) {
                        host.toast(host.getString(R.string.portable_busy))
                    } else {
                        busy = true
                        host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                            try {
                                val result = withContext(NonCancellable + Dispatchers.IO) {
                                    try {
                                        graph.core.importPortableAdvisor(preview)
                                    } finally {
                                        AppGraph.storageRecovery.releaseArchiveImport()
                                    }
                                }
                                if (!closed) {
                                    host.toast(
                                        host.getString(
                                            if (result.isSuccess) {
                                                R.string.portable_advisor_done
                                            } else {
                                                R.string.portable_advisor_failed
                                            },
                                        ),
                                    )
                                    host.changed()
                                }
                            } finally {
                                busy = false
                            }
                        }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun previewPreferences(preview: PortableSubscriptionPreview) {
        val imported = preview.preferences ?: return failure()
        val current = host.prefs.portablePreferences()
        fun flag(value: Boolean) = host.getString(if (value) R.string.portable_flag_on else R.string.portable_flag_off)
        val message = host.getString(
            R.string.portable_preferences_review,
            flag(current.checkOnNetworkChange), flag(imported.checkOnNetworkChange),
            flag(current.splitClientHello), flag(imported.splitClientHello),
            flag(current.desyncExperiment), flag(imported.desyncExperiment),
        )
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import_preferences).setMessage(message)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (closed || busy || !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)) {
                        host.toast(host.getString(R.string.portable_busy))
                    } else {
                        busy = true
                        host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                            try {
                                val ok = withContext(NonCancellable + Dispatchers.IO) {
                                    try {
                                        host.prefs.applyPortablePreferences(current, imported)
                                    } finally {
                                        AppGraph.storageRecovery.releaseArchiveImport()
                                    }
                                }
                                if (!closed) {
                                    host.toast(host.getString(if (ok) R.string.portable_preferences_done else R.string.portable_preferences_failed))
                                    host.changed()
                                }
                            } finally {
                                busy = false
                            }
                        }
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun previewServiceProfiles(preview: PortableSubscriptionPreview) {
        val graph = host.graph ?: return failure()
        val current = graph.core.serviceProfiles.state().valueOrNull() ?: return failure()
        val conflicts = preview.conflictingServiceProfileIds(current)
        val copyConflicts = check(R.string.portable_copy_profile_conflicts)
        val profiles = preview.serviceProfileChoices.mapIndexed { index, choice ->
            choice.id to check(R.string.portable_import_service_profiles).apply {
                text = if (choice.id in conflicts) {
                    host.getString(R.string.portable_numbered_conflict, index + 1, choice.displayName, host.getString(R.string.portable_profile_conflict))
                } else {
                    host.getString(R.string.portable_numbered_item, index + 1, choice.displayName)
                }
            }
        }.toMap()
        copyConflicts.isEnabled = conflicts.isNotEmpty()
        val body = Ui.column(host, 8).apply {
            setPadding(Ui.dp(host, 24), Ui.dp(host, 8), Ui.dp(host, 24), 0)
            addView(Ui.text(host, R.style.Text_DPpass_Body, host.getString(R.string.portable_service_profiles_note)))
            profiles.values.forEach { addView(it) }
            if (conflicts.isNotEmpty()) addView(copyConflicts)
        }
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_import_service_profiles)
                .setView(ScrollView(host).apply { addView(body) })
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    val ids = profiles.filterValues { it.isChecked }.keys.toSet()
                    if (ids.isEmpty()) {
                        host.toast(host.getString(R.string.portable_select_profile))
                    } else {
                        commitServiceProfiles(preview, current.revision, ids, copyConflicts.isChecked)
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun commitServiceProfiles(
        preview: PortableSubscriptionPreview, revision: Long, ids: Set<String>, copyConflicts: Boolean,
    ) {
        val graph = host.graph ?: return failure()
        if (closed || busy || !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)) {
            host.toast(host.getString(R.string.portable_busy))
            return
        }
        busy = true
        host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                val result = withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        graph.core.serviceProfiles.importPortableProfiles(revision, preview, ids, copyConflicts)
                    } finally {
                        AppGraph.storageRecovery.releaseArchiveImport()
                    }
                }
                if (!closed) {
                    host.toast(
                        host.getString(
                            if (result.isSuccess) {
                                R.string.portable_service_profiles_done
                            } else {
                                R.string.portable_service_profiles_failed
                            },
                        ),
                    )
                    host.changed()
                }
            } finally {
                busy = false
            }
        }
    }

    private fun preview(preview: PortableSubscriptionPreview) {
        val sources = preview.sourceChoices.associate { choice ->
            choice.subscriptionId to check(R.string.portable_select_sources).apply {
                text = host.getString(R.string.portable_numbered_item, choice.position, choice.displayName)
                isChecked = true
            }
        }
        val registrations = preview.registrationChoices.associate { choice ->
            choice.subscriptionId to check(R.string.portable_restore_id).apply {
                text = host.getString(R.string.portable_numbered_item, choice.position, choice.displayName)
            }
        }
        val full = check(R.string.portable_restore_config).apply { isEnabled = preview.acceptedProfileCount > 0 }
        val owner = preview.sourceChoices.firstOrNull { it.ownsAcceptedConfig }?.subscriptionId
        for ((id, source) in sources) {
            source.setOnCheckedChangeListener { _, selected ->
                registrations[id]?.apply {
                    isEnabled = selected
                    if (!selected) isChecked = false
                }
                if (id == owner) {
                    full.isEnabled = selected
                    if (!selected) full.isChecked = false
                }
            }
        }
        val body = Ui.column(host, 8).apply {
            setPadding(Ui.dp(host, 24), Ui.dp(host, 8), Ui.dp(host, 24), 0)
            addView(
                Ui.text(
                    host, R.style.Text_DPpass_Body,
                    host.getString(R.string.portable_preview, preview.subscriptionCount, preview.registrationCount, preview.acceptedProfileCount),
                ),
            )
            addView(Ui.text(host, R.style.Text_DPpass_Secondary, host.getString(R.string.portable_import_note)))
            addView(Ui.text(host, R.style.Text_DPpass_Secondary, host.getString(R.string.portable_select_sources)))
            sources.values.forEach { addView(it) }
            if (registrations.isNotEmpty()) {
                addView(Ui.text(host, R.style.Text_DPpass_Secondary, host.getString(R.string.portable_restore_id)))
                registrations.values.forEach { addView(it) }
            }
            addView(full)
        }
        val scroll = ScrollView(host).apply { addView(body) }
        show(
            AlertDialog.Builder(host).setTitle(R.string.portable_confirm).setView(scroll)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    val selected = preview.selectSources(sources.filterValues { it.isChecked }.keys.toSet()).valueOrNull()
                    if (selected == null) {
                        host.toast(host.getString(R.string.portable_select_at_least_one))
                    } else {
                        commit(selected, registrations.filterValues { it.isChecked }.keys.toSet(), full.isChecked)
                    }
                }.setNegativeButton(android.R.string.cancel, null),
        )
    }

    private fun commit(preview: PortableSubscriptionPreview, registrationIds: Set<SubscriptionId>, full: Boolean) {
        val graph = host.graph ?: return failure()
        if (closed || busy || !AppGraph.storageRecovery.acquireArchiveImport(TunnelState.status.value)) {
            host.toast(host.getString(R.string.portable_busy))
            return
        }
        busy = true
        val mode = if (registrationIds.isNotEmpty()) PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS else PortableRegistrationMode.NEW_REGISTRATION
        host.scope.launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                val summary = withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        if (full) {
                            graph.core.subscriptions.restorePortableWithConfig(preview, mode, registrationIds).valueOrNull()?.let {
                                host.prefs.selectedServer = it.selectedProfile
                                host.getString(R.string.portable_full_done, it.subscriptions, it.profiles)
                            }
                        } else {
                            graph.core.subscriptions.mergePortableSources(preview, mode, registrationIds).valueOrNull()?.let {
                                host.getString(R.string.portable_merge_done, it.added, it.skippedExisting)
                            }
                        }
                    } finally {
                        AppGraph.storageRecovery.releaseArchiveImport()
                    }
                }
                if (!closed) {
                    if (summary == null) failure() else host.toast(summary)
                    host.changed()
                }
            } finally {
                busy = false
            }
        }
    }

    private fun clearExport() {
        pendingExport?.fill(0)
        pendingExport = null
        busy = false
    }

    private fun failure() = host.toast(host.getString(R.string.portable_failed))

    fun close() {
        closed = true
        dialog?.dismiss()
        dialog = null
        pickingImport = false
        clearExport()
    }
}
