package com.dpsmpx.dppass.app.paths

import android.system.ErrnoException
import android.system.OsConstants
import com.dpsmpx.dppass.app.DiagnosticHttp
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.net.ConnectException
import kotlin.test.assertEquals

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class DiagnosticSocketPathTest {
    @Test
    fun socketFailuresRetainOnlyAndroidErrorCategory() {
        for ((errno, expected) in listOf(
            OsConstants.ECONNREFUSED to "refused",
            OsConstants.ECONNRESET to "reset",
            OsConstants.ENETUNREACH to "network_unreachable",
            OsConstants.EHOSTUNREACH to "host_unreachable",
            OsConstants.ETIMEDOUT to "timeout",
            OsConstants.EACCES to "denied",
            OsConstants.EPERM to "denied",
        )) {
            val failure = ConnectException("private.example.org")
            failure.initCause(ErrnoException("private", errno))
            assertEquals(expected, DiagnosticHttp.ioReason(failure))
        }
    }
}
