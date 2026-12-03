package com.dpsmpx.dppass.app.paths

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.view.WindowManager
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DptsArchiveDocument
import com.dpsmpx.dppass.app.DptsMatrixFixture
import com.dpsmpx.dppass.app.DptsReportArchive
import com.dpsmpx.dppass.app.ui.Host
import com.dpsmpx.dppass.app.ui.Zapret2AutoTestScreen
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class DptsArchivePathTest {
    @Test
    fun opensAndComparesPortableArchiveAndSavesOnlyTheSelectedCopy() {
        Act().use { act ->
            val activity = act.launch()
            val host = activity as Host
            val screen = act.d.main { Zapret2AutoTestScreen(host).also(host::push) }
            val draft = act.d.main { screen.importSnapshot() }
            val archive = DptsReportArchive(File(activity.noBackupFilesDir, "dpts-reports-v1"))
            val localCsv = DptsMatrixFixture.csv(true, true).replace(",WIFI,", ",MOBILE,")
            assertTrue(archive.save("Existing local report", localCsv, 2))
            val original = requireNotNull(archive.list()).single()
            val selected = original.copy(time = 3, report = "Portable snapshot", csv = DptsMatrixFixture.csv(true, false))
            val other = selected.copy(
                id = "00000000-0000-4000-8000-000000000001", report = "Other report", csv = DptsMatrixFixture.csv(false, true),
            )
            val snapshot = DptsArchiveDocument.Snapshot(listOf(selected, other), damaged = 1, blocked = 1)
            val file = File(activity.cacheDir, "portable-archive.txt")
            file.writeText(DptsArchiveDocument.encode(snapshot))

            act.tap(activity, activity.getString(R.string.dpts_file_actions))
            select(act, latest(act), activity.getString(R.string.dpts_archive_open_file))
            act.d.main {
                val picker = requireNotNull(shadowOf(activity).nextStartedActivityForResult)
                assertEquals(Intent.ACTION_OPEN_DOCUMENT, picker.intent.action)
                shadowOf(activity).receiveResult(picker.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(file)))
            }
            act.waitFor(activity, activity.getString(R.string.dpts_archive_import_inventory, 2, 2))
            val inventory = latest(act)
            assertTrue(act.d.main { requireNotNull(inventory.window).attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0 })
            assertEquals(listOf(original), archive.list())

            select(act, inventory, selected.id.take(8))
            act.waitFor(activity, activity.getString(R.string.dpts_archive_import_record))
            val detail = latest(act)
            assertFalse(act.d.main { labels(detail).contains(activity.getString(R.string.dpts_archive_delete)) })
            select(act, detail, activity.getString(R.string.dpts_archive_view))
            act.waitFor(activity, selected.report)
            act.tap(activity, activity.getString(android.R.string.ok))
            select(act, inventory, selected.id.take(8))
            select(act, latest(act), activity.getString(R.string.dpts_archive_view_csv))
            act.waitFor(activity, selected.csv.orEmpty().trimEnd())
            act.tap(activity, activity.getString(android.R.string.ok))
            assertEquals(listOf(original), archive.list())

            select(act, inventory, selected.id.take(8))
            select(act, latest(act), activity.getString(R.string.dpts_compare_title))
            act.waitFor(activity, activity.getString(R.string.dpts_compare_choose_repeat))
            select(act, latest(act), other.id.take(8))
            val delta = activity.getString(R.string.dpts_compare_delta, -1, -1, -1, -1)
            act.waitFor(activity, delta)
            assertFalse(act.shows(activity, "abcdef12"))
            assertFalse(act.shows(activity, "www.youtube.com"))
            act.tap(activity, activity.getString(R.string.dpts_compare_export))
            val comparison = File(activity.cacheDir, "comparison.txt")
            act.d.main {
                val picker = requireNotNull(shadowOf(activity).nextStartedActivityForResult)
                assertEquals(Intent.ACTION_CREATE_DOCUMENT, picker.intent.action)
                shadowOf(activity).receiveResult(picker.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(comparison)))
            }
            act.d.waitUntil("comparison exported") { comparison.exists() && delta in comparison.readText() }
            assertEquals(listOf(original), archive.list())

            select(act, inventory, selected.id.take(8))
            select(act, latest(act), activity.getString(R.string.dpts_archive_save_copy))
            act.d.waitUntil("copy saved") { archive.list()?.size == 2 }
            val records = requireNotNull(archive.list())
            assertEquals(original, records.last())
            assertNotEquals(selected.id, records.first().id)
            assertEquals(selected.copy(id = records.first().id), records.first())
            assertEquals(draft, act.d.main { screen.importSnapshot() })

            act.d.main { inventory.dismiss() }
            act.tap(activity, activity.getString(R.string.dpts_file_actions))
            select(act, latest(act), activity.getString(R.string.dpts_archive_title))
            act.waitFor(activity, activity.getString(R.string.dpts_archive_inventory, 2, DptsReportArchive.MAX_RECORDS, 0))
            select(act, latest(act), selected.report)
            select(act, latest(act), activity.getString(R.string.dpts_compare_title))
            select(act, latest(act), original.id.take(8))
            act.waitFor(activity, activity.getString(R.string.dpts_compare_context))
            assertFalse(act.shows(activity, activity.getString(R.string.dpts_compare_delta, 0, 0, 0, 0)))
            assertEquals(records, archive.list())
        }
    }

    private fun latest(act: Act): AlertDialog = act.d.main { ShadowDialog.getLatestDialog() as AlertDialog }

    private fun labels(dialog: AlertDialog): List<String> =
        List(dialog.listView.adapter.count) { dialog.listView.adapter.getItem(it).toString() }

    private fun select(act: Act, dialog: AlertDialog, label: String) {
        act.d.main {
            val index = labels(dialog).indexOfFirst { label in it }
            check(index >= 0) { "Missing $label in ${labels(dialog)}" }
            val list = dialog.listView
            val row = list.adapter.getView(index, null, list)
            assertTrue(list.performItemClick(row, index, list.adapter.getItemId(index)))
        }
        act.d.idle()
    }
}
