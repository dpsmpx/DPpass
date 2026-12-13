package com.dpsmpx.dppass.app

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceSelfTestTest {
    @Test fun syntheticInputsWorkWithoutUserData() = runBlocking {
        assertTrue(DeviceSelfTest.routing())
        assertNotNull(DeviceSelfTest.compiledProbe())
        assertTrue(DeviceSelfTest.wireGuard())
        assertTrue(DeviceSelfTest.archive())
    }

    @Test fun neverCopyExceptionsOrProfileNames() = runBlocking {
        val secret = "profile-with-token"
        assertEquals("connecting", DeviceSelfTest.state(TunnelStatus.Connecting(secret)))
        val row = DeviceSelfTest.checkRow("local") { error(secret) }
        assertEquals(NetworkComparison.Result.FAIL, row.result)
        assertFalse(row.toString().contains(secret))
        assertEquals(NetworkComparison.Result.FAIL, DeviceSelfTest.checkRow("jni") { throw UnsatisfiedLinkError(secret) }.result)
        assertEquals(NetworkComparison.Result.PASS, DeviceSelfTest.checkRow("next") { true }.result)
    }

    @Test fun cancellationAndFailureAlwaysReleaseNetworkSlot() = runBlocking {
        assertFailsWith<CancellationException> {
            NetworkCheck.selfTest {
                assertNull(NetworkCheck.selfTest { true })
                DeviceSelfTest.checkRow("cancel") { throw CancellationException() }
            }
        }
        assertFailsWith<IllegalStateException> { NetworkCheck.selfTest { error("failure") } }
        assertEquals(true, NetworkCheck.selfTest { true })
    }
}
