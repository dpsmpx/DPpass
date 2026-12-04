package com.dpsmpx.dppass.app.paths

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.LocalAutoExecutor
import com.dpsmpx.dppass.app.LocalAutoSnapshot
import com.dpsmpx.dppass.app.RootSocketObservationCounts
import com.dpsmpx.dppass.app.RootSocketObservationKey
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.app.ui.Host
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.engine.xray.DptsScript
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class DptsLocalAutoPathTest {
    @Test
    fun showsRunningExecutorAndExportsOnlyItsObservations() = Act().use { act ->
        val activity = act.launch()
        fun label(resource: Int) = activity.getString(resource)

        act.tap(activity, label(R.string.path_local_auto))
        val vpn = TunnelStatus.Connected(ServerlessPlan.PROFILE_ID, "VpnService", 1L, localBackend = LocalAutoExecutor.VPN.backend)
        val evidence = LocalAutoSnapshot.empty(LocalAutoExecutor.VPN, 1L).let {
            it.copy(rows = it.rows.map { row -> if (row.method == "split-1") row.copy(delivered = 2L) else row })
        }
        try {
            act.d.main {
                TunnelState.set(vpn)
                TunnelState.publishLocalAuto(vpn, evidence)
            }
            val vpnRow = activity.getString(R.string.local_auto_observation_row, "TLS", "split-1", 2L, 0L)
            act.waitFor(activity, vpnRow)
            act.tap(activity, label(R.string.zapret2_autotest_title))
            val script = "dpts 1\nhost example.com\nlearn off\nsuite ${DptsScript.LOCAL_AUTO_STATUS}"
            act.type(activity, label(R.string.dpts_script_hint), script)
            act.tap(activity, label(R.string.dpts_run_script))
            val reportTitle = label(R.string.local_auto_report_title)
            fun reportWith(row: String): String? = act.texts(activity).firstOrNull { it.startsWith(reportTitle) && row in it }
            act.d.waitUntil("VpnService DPTS report") { reportWith(vpnRow) != null }

            val root = TunnelStatus.Connected(ProfileId("root-socket-auto-test"), "ROOT", 2L, localBackend = LocalAutoExecutor.ROOT_SOCKET.backend)
            val rootEvidence = LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, 1L).withRootObservations(
                mapOf(RootSocketObservationKey(4, "HTTP", "pass") to RootSocketObservationCounts(firstReplyTimeouts = 1)),
            )
            act.d.main {
                (activity as Host).prefs.zapret2Backend = LocalAutoExecutor.ROOT_SOCKET.backend
                TunnelState.set(root)
                TunnelState.publishLocalAuto(vpn, evidence)
                TunnelState.publishLocalAuto(root, rootEvidence)
            }
            act.tap(activity, label(R.string.dpts_run_script))
            val rootRow = activity.getString(R.string.local_auto_observation_row, "HTTP", "pass", 0L, 1L)
            act.d.waitUntil("ROOT Socket DPTS report") { reportWith(rootRow) != null }
            assertFalse(vpnRow in checkNotNull(reportWith(rootRow)))
            act.tap(activity, label(R.string.dpts_file_actions))
            selectExport(act, activity)
            val file = File(activity.cacheDir, "local-auto.csv")
            act.d.main {
                val shadow = shadowOf(activity)
                val picker = requireNotNull(shadow.nextStartedActivityForResult)
                assertEquals(Intent.ACTION_CREATE_DOCUMENT, picker.intent.action)
                shadow.receiveResult(picker.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(file)))
            }
            act.d.waitUntil("AUTO CSV exported") { file.isFile && file.length() > 0L }
            val csv = file.readText()
            assertTrue("dpts_auto1,root-socket-auto-test,HTTP,pass,observed,0,1,false" in csv)
            assertFalse("split-1" in csv)
        } finally {
            act.d.main { TunnelState.set(TunnelStatus.Idle) }
        }
    }

    private fun selectExport(act: Act, activity: Activity) {
        val label = activity.getString(R.string.dpts_export_csv)
        act.d.main {
            val dialog = ShadowDialog.getLatestDialog() as AlertDialog
            val list = dialog.listView
            val position = (0 until list.adapter.count).first { list.adapter.getItem(it).toString() == label }
            list.performItemClick(list.adapter.getView(position, null, list), position, list.adapter.getItemId(position))
        }
    }
}
