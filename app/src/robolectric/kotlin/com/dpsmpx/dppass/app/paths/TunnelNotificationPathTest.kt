package com.dpsmpx.dppass.app.paths

import android.app.Notification
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.PersonalCleanup
import com.dpsmpx.dppass.app.Traffic
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.app.tunnelNotification
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class TunnelNotificationPathTest {
    @Test
    fun lockScreenHidesTheProfileAndStopMatchesCleanupState() {
        val app = RuntimeEnvironment.getApplication()
        val active = TunnelStatus.Connected(ProfileId("test"), "private-profile", 123L)
        val idle = app.tunnelNotification(active, Traffic.ZERO)
        val busy = app.tunnelNotification(active, Traffic(42L, 500L, 42L, 500L))
        fun Notification.text() = extras.getCharSequence(Notification.EXTRA_TEXT).toString()
        assertTrue(idle.text() != busy.text())
        for (n in listOf(idle, busy)) {
            assertEquals(Notification.VISIBILITY_PRIVATE, n.visibility)
            assertTrue(n.text().contains(active.profileName))
            assertEquals(app.getString(R.string.notification_public_connected), n.publicVersion.text())
            assertEquals(app.getString(R.string.action_disconnect), n.actions.single().title.toString())
        }
        val error = Diagnostic.error(DiagCode.TUN_ESTABLISH_FAILED, "test")
        val failed = TunnelStatus.Failed(error, personalCleanup = PersonalCleanup.RETRY)
        val retry = app.tunnelNotification(failed, null)
        assertEquals(app.getString(R.string.personal_vpn_client_retry_stop), retry.actions.single().title.toString())
        val restart = app.tunnelNotification(failed.copy(personalCleanup = PersonalCleanup.RESTART_REQUIRED), null)
        assertTrue(restart.actions.isNullOrEmpty())
    }
}
