package com.dpsmpx.dppass.tunnel

import com.dpsmpx.dppass.config.ConfigLoader
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TunnelOwnerTest {
    @Test
    fun reconnectRetainsOldTunnelUntilReplacementAndStopClosesOnlyOnce() {
        val ir = ConfigLoader().load(File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-multi.json").readText()).valueOrNull()!!.ir
        val spec = TunnelSpecBuilder.build(ir, "com.dpsmpx.dppass", PlatformTraits(true)).valueOrNull()!!
        var open = 0
        fun establish(): TunnelHandle {
            open++
            return object : TunnelHandle {
                override val fd = open
                override val spec = spec
                override fun protect(socketFd: Int) = true
                override fun close() { open-- }
            }
        }
        val owner = TunnelOwner()
        val first = establish()
        owner.replace(first)
        assertTrue(owner.present)
        assertEquals(1, open, "отказ до нового establish не закрывает старый fd")
        val replacement = establish()
        assertEquals(2, open, "новый fd уже открыт до закрытия старого")
        owner.replace(replacement)
        assertEquals(1, open)
        owner.replace(replacement)
        assertEquals(1, open, "повторная передача владения не закрывает текущий fd")
        owner.close()
        owner.close()
        assertEquals(0, open)
    }

    @Test
    fun confirmedCloseReleasesExactlyOnce() {
        val owner = TunnelOwner()
        val ir = ConfigLoader().load(File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-multi.json").readText()).valueOrNull()!!.ir
        val tunnelSpec = TunnelSpecBuilder.build(ir, "com.dpsmpx.dppass", PlatformTraits(true)).valueOrNull()!!
        var closes = 0
        owner.replace(object : TunnelHandle {
            override val fd = 42
            override val spec = tunnelSpec
            override fun protect(socketFd: Int) = true
            override fun close() { closes++ }
        })
        assertTrue(owner.closeConfirmed())
        assertTrue(owner.closeConfirmed())
        assertFalse(owner.closeUncertain)
        assertFalse(owner.present)
        assertEquals(1, closes)
    }

    @Test
    fun ambiguousCloseRetainsOwnershipAndNeverRetriesFd() {
        val owner = TunnelOwner()
        val ir = ConfigLoader().load(File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-multi.json").readText()).valueOrNull()!!.ir
        val tunnelSpec = TunnelSpecBuilder.build(ir, "com.dpsmpx.dppass", PlatformTraits(true)).valueOrNull()!!
        var closes = 0
        val handle = object : TunnelHandle {
            override val fd = 42
            override val spec = tunnelSpec
            override fun protect(socketFd: Int) = true
            override fun close() {
                closes++
                error("uncertain close")
            }
        }
        owner.replace(handle)
        assertFalse(owner.closeConfirmed())
        assertFalse(owner.closeConfirmed())
        assertTrue(owner.closeUncertain)
        assertTrue(owner.present)
        assertFailsWith<IllegalStateException> { owner.replace(null) }
        assertEquals(1, closes)
    }
}
