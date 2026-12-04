package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.view.View
import android.widget.LinearLayout
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppGraph
import com.dpsmpx.dppass.app.DptsMediaField
import com.dpsmpx.dppass.app.DptsMediaFieldStore
import com.dpsmpx.dppass.app.TunnelStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

internal class DptsMediaFieldScreen(host: Host) : SubScreen(host, R.string.dpts_field_title) {
    private val store = DptsMediaFieldStore(File(context.noBackupFilesDir, "dpts-media-field.json"))
    private val body = Ui.column(context, 12)
    private var draft: DptsMediaField.Draft? = null
    private var busy = false
    private var mode = DptsMediaField.Mode.DIRECT

    override fun content(): View = body
    override fun render(status: TunnelStatus) = Unit
    override fun onShown() = load()

    private fun load() {
        if (busy) return
        busy = true
        if (draft == null) draw()
        host.scope.launch {
            try {
                draft = withContext(Dispatchers.IO) {
                    if (AppGraph.storageRecovery.blocked()) null else store.read()
                }
            } finally {
                busy = false
                draw()
            }
        }
    }

    private fun available(expected: DptsMediaField.Draft): Boolean =
        !busy && draft == expected && view.isShown && !AppGraph.storageRecovery.blocked()

    private fun editable(expected: DptsMediaField.Draft): Boolean = available(expected) && !expected.legacy

    private fun save(expected: DptsMediaField.Draft, next: DptsMediaField.Draft, reset: Boolean = false) {
        if (!(if (reset) available(expected) else editable(expected)) || expected == next) return
        busy = true
        host.scope.launch {
            try {
                val saved = withContext(Dispatchers.IO) {
                    !AppGraph.storageRecovery.blocked() && store.save(expected, next)
                }
                if (saved) {
                    draft = next
                    if (next.runs.none { it.mode == mode }) mode = DptsMediaField.Mode.DIRECT
                } else {
                    if (view.isShown) host.toast(context.getString(R.string.dpts_field_save_failed))
                    draft = withContext(Dispatchers.IO) { store.read() }
                }
            } finally {
                busy = false
                draw()
            }
        }
    }

    private fun draw() {
        body.removeAllViews()
        val current = draft
        if (current == null) {
            val label = if (busy) R.string.dpts_field_loading else R.string.dpts_field_unavailable
            body.addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(label)))
            if (!busy) {
                body.addView(
                    Ui.button(context, R.string.dpts_field_retry, Ui.Style.OUTLINE).apply {
                        setOnClickListener { load() }
                    },
                )
            }
            return
        }

        val note = if (current.legacy) R.string.dpts_field_legacy_note else R.string.dpts_field_note
        body.addView(Ui.text(context, R.style.Text_DPpass_Caption, context.getString(note)))
        body.addView(
            Ui.button(context, R.string.dpts_field_export, Ui.Style.TONAL).apply {
                setOnClickListener {
                    if (available(current)) host.saveDocument("DPpass-media-field.json", DptsMediaField.encode(current))
                }
            },
            Ui.matchWidth(),
        )
        body.addView(Ui.section(context, context.getString(R.string.dpts_field_context)))
        body.addView(contextCard(current), Ui.matchWidth())
        val modes = current.runs.map { it.mode }
        if (mode !in modes) mode = DptsMediaField.Mode.DIRECT
        body.addView(
            choiceRow(R.string.dpts_field_mode, mode, modes, current, allowLegacy = true) {
                mode = it
                draw()
            },
            Ui.matchWidth(),
        )
        val run = current.runs.first { it.mode == mode }
        body.addView(
            Ui.text(
                context, R.style.Text_DPpass_Caption,
                context.getString(R.string.dpts_field_recorded, run.observations.size, DptsMediaField.Check.entries.size),
            ),
        )
        body.addView(checks(current, run), Ui.matchWidth())
        body.addView(
            Ui.button(context, R.string.dpts_field_reset, Ui.Style.OUTLINE).apply {
                isEnabled = current != DptsMediaField.Draft()
                setOnClickListener { confirmReset(current) }
            },
            Ui.matchWidth(),
        )
    }

    private fun contextCard(current: DptsMediaField.Draft): LinearLayout = Ui.listCard(context).apply {
        val fields = current.context
        addView(
            choiceRow(R.string.dpts_field_network, fields.network, DptsMediaField.Network.entries, current) {
                save(current, current.changeContext(fields.copy(network = it)))
            },
            Ui.matchWidth(),
        )
        addView(Ui.divider(context, 16))
        addView(
            choiceRow(R.string.dpts_field_dns, fields.privateDns, DptsMediaField.PrivateDns.entries, current) {
                save(current, current.changeContext(fields.copy(privateDns = it)))
            },
            Ui.matchWidth(),
        )
        addView(Ui.divider(context, 16))
        addView(
            choiceRow(R.string.dpts_field_stable, fields.stability, DptsMediaField.Stability.entries, current) {
                save(current, current.changeContext(fields.copy(stability = it)))
            },
            Ui.matchWidth(),
        )
        addView(Ui.divider(context, 16))
        val quicLabel = if (current.legacy) R.string.dpts_field_quic else R.string.dpts_field_vpn_quic
        addView(
            choiceRow(quicLabel, fields.quicToTcp, DptsMediaField.QuicToTcp.entries, current) {
                save(current, current.changeContext(fields.copy(quicToTcp = it)))
            },
            Ui.matchWidth(),
        )
    }

    private fun checks(current: DptsMediaField.Draft, run: DptsMediaField.Run): LinearLayout = Ui.listCard(context).apply {
        DptsMediaField.Check.entries.forEachIndexed { index, check ->
            if (index != 0) addView(Ui.divider(context, 16))
            addView(
                choiceRow(check.label, run[check], DptsMediaField.Status.entries, current) { status ->
                    val next = current.record(run.mode, check, status)
                    if (next == null) {
                        host.toast(context.getString(R.string.dpts_field_requires_start))
                    } else {
                        save(current, next)
                    }
                },
                Ui.matchWidth(),
            )
        }
    }

    private fun <T : DptsMediaField.Choice> choiceRow(
        title: Int, selected: T, options: List<T>, current: DptsMediaField.Draft,
        allowLegacy: Boolean = false, onSelect: (T) -> Unit,
    ): Ui.ListRow = Ui.ListRow(context, null, context.getString(title))
        .subtitle(context.getString(selected.label))
        .trailing(Ui.icon(context, R.drawable.ic_chevron, R.color.text_secondary))
        .onClick {
            if (!(if (allowLegacy) available(current) else editable(current))) return@onClick
            Ui.secure(
                AlertDialog.Builder(context)
                    .setTitle(title)
                    .setSingleChoiceItems(options.map { context.getString(it.label) }.toTypedArray(), options.indexOf(selected)) { dialog, index ->
                        dialog.dismiss()
                        if (if (allowLegacy) available(current) else editable(current)) onSelect(options[index])
                    }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show(),
            )
        }

    private fun confirmReset(current: DptsMediaField.Draft) {
        if (!available(current)) return
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.dpts_field_reset)
                .setMessage(R.string.dpts_field_reset_note)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.dpts_field_reset) { _, _ -> save(current, DptsMediaField.Draft(), reset = true) }
                .show(),
        )
    }
}
