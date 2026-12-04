package com.dpsmpx.dppass.app.paths

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.widget.Button
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DptsMediaField
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class DptsMediaFieldPathTest {
    @Test
    fun recordsReopensExportsAndResetsFieldJournal() = Act().use { act ->
        val activity = act.launch()
        fun label(id: Int) = activity.getString(id)
        fun recorded(count: Int) = activity.getString(R.string.dpts_field_recorded, count, 9)

        act.tap(activity, label(R.string.tab_settings))
        act.tap(activity, label(R.string.dpts_field_title))
        act.waitFor(activity, recorded(0))
        choose(act, activity, R.string.dpts_field_network, R.string.dpts_field_mobile)
        act.waitFor(activity, label(R.string.dpts_field_mobile))

        choose(act, activity, R.string.dpts_field_mode, R.string.dpts_field_root_auto)
        choose(act, activity, R.string.dpts_field_video_30s, R.string.dpts_field_pass)
        assertEquals(label(R.string.dpts_field_requires_start), act.toast())
        choose(act, activity, R.string.dpts_field_video_start, R.string.dpts_field_pass)
        act.waitFor(activity, recorded(1))
        choose(act, activity, R.string.dpts_field_video_30s, R.string.dpts_field_pass)
        act.waitFor(activity, recorded(2))
        choose(act, activity, R.string.dpts_field_mode, R.string.dpts_field_direct)
        choose(act, activity, R.string.dpts_field_google_page, R.string.dpts_field_fail)
        act.waitFor(activity, recorded(1))

        act.tap(activity, label(R.string.action_back))
        act.tap(activity, label(R.string.dpts_field_title))
        act.waitFor(activity, recorded(1))
        choose(act, activity, R.string.dpts_field_mode, R.string.dpts_field_root_auto)
        act.waitFor(activity, recorded(2))
        act.tap(activity, label(R.string.dpts_field_reset))
        act.tap(activity, label(android.R.string.cancel))
        act.waitFor(activity, recorded(2))

        act.tap(activity, label(R.string.dpts_field_export))
        val exported = File(activity.cacheDir, "media-field.json")
        act.d.main {
            val picker = requireNotNull(shadowOf(activity).nextStartedActivityForResult)
            assertEquals(Intent.ACTION_CREATE_DOCUMENT, picker.intent.action)
            assertEquals("application/json", picker.intent.type)
            shadowOf(activity).receiveResult(picker.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(exported)))
        }
        act.d.waitUntil("journal exported") { exported.isFile && DptsMediaField.decode(exported.readText()) != null }
        val journal = requireNotNull(DptsMediaField.decode(exported.readText()))
        assertEquals(DptsMediaField.Network.MOBILE, journal.context.network)
        assertEquals(
            listOf(DptsMediaField.Mode.ROOT_AUTO, DptsMediaField.Mode.DIRECT, DptsMediaField.Mode.VPN_AUTO, DptsMediaField.Mode.SUBSCRIPTION),
            journal.runs.map { it.mode },
        )
        assertEquals(DptsMediaField.Status.PASS, journal.runs[0][DptsMediaField.Check.VIDEO_30S])
        assertEquals(DptsMediaField.Status.FAIL, journal.runs[1][DptsMediaField.Check.GOOGLE_PAGE])
        assertEquals(TunnelStatus.Idle, TunnelState.status.value)

        act.tap(activity, label(R.string.dpts_field_reset))
        act.waitFor(activity, label(R.string.dpts_field_reset_note))
        act.tap(activity, label(R.string.dpts_field_reset), Button::class.java)
        act.waitFor(activity, recorded(0))
        assertEquals(journal, DptsMediaField.decode(exported.readText()))
    }

    private fun choose(act: Act, activity: Activity, row: Int, option: Int) {
        act.tap(activity, activity.getString(row))
        act.d.main {
            val dialog = ShadowDialog.getLatestDialog() as AlertDialog
            val list = dialog.listView
            val adapter = list.adapter
            val label = activity.getString(option)
            val index = (0 until adapter.count).first { adapter.getItem(it).toString() == label }
            assertTrue(list.performItemClick(adapter.getView(index, null, list), index, adapter.getItemId(index)))
        }
        act.d.idle()
    }
}
