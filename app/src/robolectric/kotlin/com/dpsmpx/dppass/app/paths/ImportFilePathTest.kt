package com.dpsmpx.dppass.app.paths

import android.app.Activity
import android.content.Intent
import android.net.Uri
import com.dpsmpx.dppass.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class ImportFilePathTest {
    @Test
    fun malformedFileIsRejectedAndValidFileStillOffersConfirmation() {
        Act().use { act ->
            val activity = act.launch()
            val file = File(activity.cacheDir, "servers.txt")
            val summary = activity.resources.getQuantityString(R.plurals.import_links_summary, 1, 1, 1)
            act.tap(activity, activity.getString(R.string.tab_subscriptions))

            file.writeBytes(LINK.encodeToByteArray() + 0xc3.toByte())
            openFile(act, activity, file)
            val error = activity.getString(R.string.import_file_failed)
            act.d.waitUntil("file read error") { act.toast() == error }
            assertFalse(act.shows(activity, summary))

            file.writeText("\uFEFF$LINK")
            openFile(act, activity, file)
            act.waitFor(activity, summary)
            assertNull(act.graph(activity).core.activation.state.activeConfig)
        }
    }

    private fun openFile(act: Act, activity: Activity, file: File) {
        act.tap(activity, activity.getString(R.string.add_title))
        act.tap(activity, activity.getString(R.string.import_file))
        act.d.main {
            val shadow = shadowOf(activity)
            val picker = requireNotNull(shadow.nextStartedActivityForResult)
            assertEquals(Intent.ACTION_OPEN_DOCUMENT, picker.intent.action)
            shadow.receiveResult(picker.intent, Activity.RESULT_OK, Intent().setData(Uri.fromFile(file)))
        }
    }

    private companion object {
        const val LINK = "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#Alpha"
    }
}
