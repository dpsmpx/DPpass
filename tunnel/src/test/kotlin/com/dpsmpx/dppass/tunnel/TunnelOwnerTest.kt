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

    @Test
    fun linkageErrorDuringCloseRetainsOwnerAndNeverRetries() {
        val owner = TunnelOwner()
        var closes = 0
        owner.replace(object : TunnelHandle {
            override val fd = 42
            override val spec: TunnelSpec get() = error("не используется")
            override fun protect(socketFd: Int) = true
            override fun close() {
                closes++
                throw UnsatisfiedLinkError("fixture")
            }
        })
        repeat(3) { assertFalse(owner.closeConfirmed()) }
        assertTrue(owner.present)
        assertTrue(owner.closeUncertain)
        assertFailsWith<IllegalStateException> { owner.replace(null) }
        assertEquals(1, closes)
    }

    @Test
    fun linkageErrorDuringReplacementPreservesNewHandleForCleanup() {
        val owner = TunnelOwner()
        val calls = mutableListOf<Int>()
        fun handle(number: Int, broken: Boolean) = object : TunnelHandle {
            override val fd = number
            override val spec: TunnelSpec get() = error("не используется")
            override fun protect(socketFd: Int) = true
            override fun close() {
                calls += fd
                if (broken) throw UnsatisfiedLinkError("fixture")
            }
        }
        owner.replace(handle(1, true))
        assertFalse(owner.replaceConfirmed(handle(2, false)))
        assertTrue(owner.closeUncertain)
        assertEquals(listOf(1), calls)
        repeat(3) { assertFalse(owner.closeConfirmed()) }
        assertEquals(listOf(1, 2), calls)
        assertTrue(owner.present)
    }

    @Test
    fun replacementAndFinalCloseRetireEachHandleOnce() {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/network/tun-close.tsv")
        for (row in cases.readLines().drop(1)) {
            val (scenario, oldClose, next, confirmed) = row.split('\t')
            val calls = mutableListOf<Int>()
            fun handle(number: Int, result: String) = object : TunnelHandle {
                override val fd = number
                override val spec: TunnelSpec get() = error("не используется")
                override fun protect(socketFd: Int) = true
                override fun close() {
                    calls.add(fd)
                    check(result == "ok")
                }
            }

            val owner = TunnelOwner()
            owner.replace(handle(1, oldClose))
            val replacement = if (next == "none") null else handle(2, next)
            if (oldClose == "fail") {
                assertFailsWith<IllegalStateException>(scenario) { owner.replace(replacement) }
                assertTrue(owner.closeUncertain, scenario)
                assertFailsWith<IllegalStateException>(scenario) { owner.replace(null) }
            } else {
                owner.replace(replacement)
            }
            assertEquals(listOf(1), calls, scenario)
            repeat(2) { assertEquals(confirmed.toBooleanStrict(), owner.closeConfirmed(), scenario) }
            assertEquals(if (replacement == null) listOf(1) else listOf(1, 2), calls, scenario)
            assertEquals(!confirmed.toBooleanStrict(), owner.closeUncertain, scenario)
            assertEquals(owner.closeUncertain, owner.present, scenario)
        }
    }
}
