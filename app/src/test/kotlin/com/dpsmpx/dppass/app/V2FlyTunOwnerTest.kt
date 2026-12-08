package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.tunnel.TunnelHandle
import com.dpsmpx.dppass.tunnel.TunnelSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class V2FlyTunOwnerTest {
    @Test
    fun retriesNativeStopBeforeClosingExactTun() {
        val events = mutableListOf<String>()
        var canStop = false
        val owner = V2FlyTunOwner(
            { events += "stop"; canStop },
            { verified -> events += "release"; verified },
        )
        owner.attach(handle { events += "close" })
        assertFalse(owner.stop())
        assertTrue(owner.present)
        assertEquals(listOf("stop"), events)
        canStop = true
        assertTrue(owner.stop())
        assertFalse(owner.present)
        assertTrue(owner.stop())
        assertEquals(listOf("stop", "stop", "close", "release"), events)
    }

    @Test
    fun closeFailureDoesNotReleaseAndDoesNotStopEngineTwice() {
        val events = mutableListOf<String>()
        var fail = true
        val owner = V2FlyTunOwner({ events += "stop"; true }, { events += "release"; it })
        owner.attach(
            handle {
                events += "close"
                if (fail) error("synthetic close failure")
            },
        )
        assertFailsWith<IllegalStateException> { owner.stop() }
        assertTrue(owner.present)
        fail = false
        assertTrue(owner.stop())
        assertEquals(listOf("stop", "close", "close", "release"), events)
    }

    private fun handle(close: () -> Unit): TunnelHandle = object : TunnelHandle {
        override val fd: Int = 42
        override val spec: TunnelSpec get() = error("not used")
        override fun protect(socketFd: Int): Boolean = false
        override fun close() = close.invoke()
    }
}
