package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.Context
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppGraph
import com.dpsmpx.dppass.app.DptsArchiveDocument
import com.dpsmpx.dppass.app.DptsDiagnosticJob
import com.dpsmpx.dppass.app.DptsMatrixComparison
import com.dpsmpx.dppass.app.DptsReportArchive
import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Один архив на экран. Задачи завершаются вместе с областью корутин хозяина. */
internal class DptsArchiveDialogs(
    private val host: Host,
    private val context: Context,
    private val diagnostic: DptsDiagnosticJob,
    private val visible: () -> Boolean,
    private val dateTime: (Long) -> String,
    private val copyReport: (String, String) -> Boolean,
    private val shareText: (String) -> Unit,
) {
    private val archive by lazy { DptsReportArchive(File(context.noBackupFilesDir, "dpts-reports-v1")) }
    private var archiveBusy = false

    fun saveArchiveReport(report: String, csv: String?, time: Long = Clock.SYSTEM.nowMillis()) {
        if (archiveBusy || diagnostic.busy || AppGraph.storageRecovery.blocked()) return
        archiveBusy = true
        host.scope.launch {
            try {
                val saved = withContext(Dispatchers.IO) { archive.save(report, csv, time) }
                host.toast(context.getString(if (saved) R.string.dpts_archive_saved else R.string.dpts_archive_failed))
            } finally { archiveBusy = false }
        }
    }

    fun openArchive() {
        if (archiveBusy || diagnostic.busy) return
        archiveBusy = true
        host.scope.launch {
            try {
                val inventory = withContext(Dispatchers.IO) { archive.inventory() }
                if (inventory == null || inventory.occupied == 0) {
                    host.toast(context.getString(if (inventory == null) R.string.dpts_archive_unavailable else R.string.dpts_archive_empty))
                    return@launch
                }
                val records = inventory.records
                val damaged = inventory.damaged
                val date = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
                val labels = records.map { record ->
                    date.format(Date(record.time)) + " · " + record.report.lineSequence().firstOrNull().orEmpty().take(100) +
                        (if (record.csv != null) " · CSV" else "")
                } + damaged.map { entry ->
                    context.getString(R.string.dpts_archive_damaged_entry, entry.id, entry.bytes)
                }
                val title = context.getString(
                    R.string.dpts_archive_inventory, inventory.occupied,
                    DptsReportArchive.MAX_RECORDS, inventory.blocked,
                )
                val dialog = AlertDialog.Builder(context).setTitle(title)
                    .setNegativeButton(android.R.string.cancel, null)
                if (records.isNotEmpty()) {
                    dialog.setNeutralButton(R.string.dpts_archive_export_all) { _, _ ->
                        confirmArchiveExport(inventory)
                    }
                }
                if (labels.isEmpty()) {
                    dialog.setMessage(R.string.dpts_archive_blocked_only)
                } else {
                    dialog.setItems(labels.toTypedArray()) { _, index ->
                        if (!diagnostic.busy) {
                            if (index < records.size) {
                                showArchivedReport(records[index], records)
                            } else {
                                confirmDamagedReport(damaged[index - records.size])
                            }
                        }
                    }
                }
                Ui.secure(dialog.show())
            } finally { archiveBusy = false }
        }
    }

    private fun confirmArchiveExport(inventory: DptsReportArchive.Inventory) {
        if (archiveBusy || diagnostic.busy || inventory.records.isEmpty()) return
        AlertDialog.Builder(context).setTitle(R.string.dpts_archive_export_all)
            .setMessage(
                context.getString(
                    R.string.dpts_archive_export_confirm,
                    inventory.records.size, inventory.damaged.size, inventory.blocked,
                ),
            )
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.dpts_archive_export_all) { _, _ ->
                if (!archiveBusy && !diagnostic.busy) {
                    archiveBusy = true
                    host.scope.launch {
                        try {
                            val bundle = withContext(Dispatchers.IO) { archive.exportSnapshot(inventory) }
                            if (bundle == null || diagnostic.busy) {
                                host.toast(context.getString(R.string.dpts_archive_export_changed))
                            } else {
                                host.saveDocument("DPpass-DPTS-archive.txt", bundle)
                            }
                        } finally { archiveBusy = false }
                    }
                }
            }.show()
    }

    private fun confirmDamagedReport(entry: DptsReportArchive.Damaged) {
        if (archiveBusy || diagnostic.busy) return
        AlertDialog.Builder(context).setTitle(R.string.dpts_archive_delete)
            .setMessage(context.getString(R.string.dpts_archive_damaged_confirm, entry.id, entry.bytes))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.dpts_archive_delete) { _, _ ->
                if (!archiveBusy && !diagnostic.busy) {
                    archiveBusy = true
                    host.scope.launch {
                        try {
                            val removed = withContext(Dispatchers.IO) { archive.deleteDamaged(entry) }
                            host.toast(context.getString(if (removed) R.string.dpts_archive_deleted else R.string.dpts_archive_unavailable))
                        } finally { archiveBusy = false }
                    }
                }
            }.show()
    }

    internal fun offerImportedArchive(snapshot: DptsArchiveDocument.Snapshot) {
        if (archiveBusy || diagnostic.busy || !visible() || AppGraph.storageRecovery.blocked()) return
        val labels = snapshot.records.map { record ->
            archiveRecordLabel(record) + (if (record.csv != null) " · CSV" else "")
        }
        val dialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(context.getString(R.string.dpts_archive_import_inventory, snapshot.records.size, snapshot.damaged + snapshot.blocked))
                .setItems(labels.toTypedArray(), null)
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
        )
        dialog.listView.setOnItemClickListener { _, _, index, _ ->
            showArchivedReport(snapshot.records[index], snapshot.records, imported = true)
        }
    }

    private fun archiveRecordLabel(record: DptsReportArchive.Record): String =
        dateTime(record.time) + " · " + record.id.take(8)

    private fun showArchiveText(title: Int, text: String) {
        Ui.secure(
            AlertDialog.Builder(context).setTitle(title)
                .setMessage(text).setPositiveButton(android.R.string.ok, null).show(),
        )
    }

    private fun showArchivedReport(
        record: DptsReportArchive.Record, records: List<DptsReportArchive.Record>, imported: Boolean = false,
    ) {
        if (archiveBusy || diagnostic.busy || !visible() || AppGraph.storageRecovery.blocked()) return
        val actions = mutableListOf<Pair<Int, () -> Unit>>(
            R.string.dpts_archive_view to { showArchiveText(R.string.dpts_archive_view, record.report) },
            R.string.dpts_archive_copy to {
                host.toast(
                    context.getString(
                        if (copyReport("DPpass archived DPTS", record.report)) {
                            R.string.dpts_archive_copied
                        } else {
                            R.string.zapret2_autotest_copy_failed
                        },
                    ),
                )
            },
            R.string.dpts_export_report to { host.saveDocument("DPpass-DPTS-${record.id}.txt", record.report) },
            R.string.dpts_share_report to { shareText(record.report) },
        )
        record.csv?.let { csv ->
            actions += R.string.dpts_archive_view_csv to { showArchiveText(R.string.dpts_archive_view_csv, csv) }
            actions += R.string.dpts_export_csv to { host.saveDocument("DPpass-DPTS-${record.id}.csv", csv) }
            if (DptsMatrixComparison.hasHeader(csv)) {
                val candidates = records.filter { it.id != record.id && DptsMatrixComparison.hasHeader(it.csv) }
                if (candidates.isNotEmpty()) {
                    actions += R.string.dpts_compare_title to { chooseMatrixRepeat(csv, candidates) }
                }
            }
        }
        if (imported) {
            actions += R.string.dpts_archive_save_copy to { saveArchiveReport(record.report, record.csv, record.time) }
        } else {
            actions += R.string.dpts_archive_delete to { confirmArchiveDelete(record) }
        }
        val title = if (imported) R.string.dpts_archive_import_record else R.string.dpts_archive_title
        Ui.secure(
            AlertDialog.Builder(context).setTitle(title)
                .setItems(actions.map { context.getString(it.first) }.toTypedArray()) { _, index ->
                    if (!archiveBusy && !diagnostic.busy && visible() && !AppGraph.storageRecovery.blocked()) {
                        actions[index].second()
                    }
                }.setNegativeButton(android.R.string.cancel, null).show(),
        )
    }

    private fun chooseMatrixRepeat(reference: String, candidates: List<DptsReportArchive.Record>) {
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.dpts_compare_choose_repeat)
                .setItems(candidates.map(::archiveRecordLabel).toTypedArray()) { _, index ->
                    if (!archiveBusy && !diagnostic.busy && visible() && !AppGraph.storageRecovery.blocked()) {
                        compareMatrices(reference, requireNotNull(candidates[index].csv))
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show(),
        )
    }

    private fun compareMatrices(reference: String, repeat: String) {
        archiveBusy = true
        host.scope.launch {
            try {
                val review = withContext(Dispatchers.Default) { DptsMatrixComparison.review(reference, repeat) }
                if (!diagnostic.busy && visible() && !AppGraph.storageRecovery.blocked()) {
                    DptsMatrixComparisonDialog.show(context, review) { text ->
                        if (!diagnostic.busy && visible() && !AppGraph.storageRecovery.blocked()) {
                            host.saveDocument("DPpass-DPTS-comparison.txt", text)
                        }
                    }
                }
            } finally { archiveBusy = false }
        }
    }

    private fun confirmArchiveDelete(record: DptsReportArchive.Record) {
        AlertDialog.Builder(context).setTitle(R.string.dpts_archive_delete)
            .setMessage(R.string.dpts_archive_delete_confirm)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.dpts_archive_delete) { _, _ ->
                if (!archiveBusy && !diagnostic.busy && !AppGraph.storageRecovery.blocked()) {
                    archiveBusy = true
                    host.scope.launch {
                        try {
                            val removed = withContext(Dispatchers.IO) { archive.delete(record) }
                            host.toast(context.getString(if (removed) R.string.dpts_archive_deleted else R.string.dpts_archive_unavailable))
                        } finally { archiveBusy = false }
                    }
                }
            }.show()
    }
}
