package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.connection.PortablePreferences
import java.io.ByteArrayInputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.Channels
import java.nio.channels.ReadableByteChannel
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableArchiveFileTest {
    @Test
    fun portablePreferencesPersistWithoutReplacingOtherSettings() {
        val dir = Files.createTempDirectory("dppsub-prefs-test")
        try {
            val file = dir.resolve("prefs.properties").toFile()
            val prefs = DesktopPrefs(file)
            prefs.autoSwitch = true
            val before = prefs.portablePreferences()
            val next = PortablePreferences(false, true, true)
            assertTrue(prefs.applyPortablePreferences(before, next))
            assertEquals(next, DesktopPrefs(file).portablePreferences())
            assertTrue(DesktopPrefs(file).autoSwitch)
            assertFalse(prefs.applyPortablePreferences(before, before))
            val invalid = DesktopPrefs(dir.resolve("absent").resolve("prefs").toFile())
            val initial = invalid.portablePreferences()
            assertFalse(invalid.applyPortablePreferences(initial, next))
            assertEquals(initial, invalid.portablePreferences())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun exactReadRejectsShortLongAndNonProgressingChannels() {
        val bytes = byteArrayOf(1, 2, 3)
        fun read(size: Int) = Channels.newChannel(ByteArrayInputStream(bytes)).use {
            PortableArchiveFile.readExact(it, size)
        }
        assertContentEquals(bytes, read(3))
        assertNull(read(2))
        assertNull(read(4))
        val stalled = object : ReadableByteChannel {
            override fun isOpen(): Boolean = true
            override fun close() = Unit
            override fun read(dst: ByteBuffer): Int = 0
        }
        assertNull(PortableArchiveFile.readExact(stalled, 3))
    }

    @Test
    fun emptyArchiveAndSymbolicLinkAreNotAccepted() {
        val dir = Files.createTempDirectory("dppsub-file-test")
        try {
            val empty = Files.createFile(dir.resolve("empty.dppsub"))
            assertNull(PortableArchiveFile.read(empty))
            val original = dir.resolve("original.dppsub")
            val bytes = byteArrayOf(1, 2, 3)
            assertTrue(PortableArchiveFile.writeNew(original, bytes))
            val link = dir.resolve("link.dppsub")
            // Windows without symlink privileges may not support creating this fixture.
            val linked = runCatching { Files.createSymbolicLink(link, original) }.isSuccess
            if (linked) {
                assertNull(PortableArchiveFile.read(link))
                assertFalse(PortableArchiveFile.writeNew(link, byteArrayOf(99)))
                assertContentEquals(bytes, Files.readAllBytes(original))
                assertTrue(Files.isSymbolicLink(link))
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun readbackMatchesOnlyExactEncryptedBytes() {
        val bytes = ByteArray(20_001) { it.toByte() }
        fun matches(actual: ByteArray) = Channels.newChannel(ByteArrayInputStream(actual)).use {
            PortableArchiveFile.matches(it, bytes)
        }
        assertTrue(matches(bytes))
        assertFalse(matches(bytes.copyOf(bytes.size - 1)))
        assertFalse(matches(bytes + 1.toByte()))
        assertFalse(matches(bytes.copyOf().also { it[8192] = 9 }))
        val stalled = object : ReadableByteChannel {
            override fun isOpen(): Boolean = true
            override fun close() = Unit
            override fun read(dst: ByteBuffer): Int = 0
        }
        assertFalse(PortableArchiveFile.matches(stalled, bytes))
    }

    @Test
    fun verifiedExportPreservesExistingBackup() {
        val dir = Files.createTempDirectory("dppsub-export-test")
        try {
            val path = dir.resolve("backup.dppsub")
            val bytes = ByteArray(20_001) { it.toByte() }
            assertEquals(PortableArchiveFile.WriteResult.VERIFIED, PortableArchiveFile.writeVerified(path, bytes))
            assertEquals(PortableArchiveFile.WriteResult.WRITE_UNCONFIRMED, PortableArchiveFile.writeVerified(path, byteArrayOf(9)))
            assertEquals(
                PortableArchiveFile.WriteResult.WRITE_UNCONFIRMED,
                PortableArchiveFile.writeVerified(dir.resolve("empty"), byteArrayOf()),
            )
            assertContentEquals(bytes, Files.readAllBytes(path))
            Files.list(dir).use { assertEquals(1L, it.count()) }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun exclusiveFallbackNeverReplacesConcurrentName() {
        val dir = Files.createTempDirectory("dppsub-fallback-test")
        try {
            val bytes = ByteArray(20_001) { it.toByte() }
            val temporary = Files.write(dir.resolve("temporary"), bytes)
            for (error in listOf(UnsupportedOperationException(), IOException())) {
                val target = dir.resolve(error.javaClass.simpleName)
                assertEquals(
                    PortableArchiveFile.WriteResult.VERIFIED,
                    PortableArchiveFile.publishNew(temporary, target, bytes) { _, _ -> throw error },
                )
                assertEquals(
                    PortableArchiveFile.WriteResult.WRITE_UNCONFIRMED,
                    PortableArchiveFile.publishNew(temporary, target, byteArrayOf(9)) { _, _ -> throw error },
                )
                assertContentEquals(bytes, Files.readAllBytes(target))
            }
            val late = dir.resolve("late")
            val result = PortableArchiveFile.publishNew(temporary, late, bytes) { target, _ ->
                Files.write(target, byteArrayOf(4))
                throw IOException("link unavailable")
            }
            assertEquals(PortableArchiveFile.WriteResult.WRITE_UNCONFIRMED, result)
            assertContentEquals(byteArrayOf(4), Files.readAllBytes(late))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun concurrentExportsHaveExactlyOneWinner() {
        val dir = Files.createTempDirectory("dppsub-concurrent-test")
        val pool = Executors.newFixedThreadPool(8)
        try {
            repeat(8) { round ->
                val target = dir.resolve("backup-$round")
                val ready = CountDownLatch(8)
                val start = CountDownLatch(1)
                val futures = (1..8).map { value ->
                    pool.submit<Pair<Int, PortableArchiveFile.WriteResult>> {
                        ready.countDown()
                        check(start.await(10, TimeUnit.SECONDS))
                        value to PortableArchiveFile.writeVerified(target, ByteArray(20_001) { value.toByte() })
                    }
                }
                assertTrue(ready.await(10, TimeUnit.SECONDS))
                start.countDown()
                val results = futures.map { it.get(30, TimeUnit.SECONDS) }
                val winner = results.single { it.second == PortableArchiveFile.WriteResult.VERIFIED }.first
                assertEquals(7, results.count { it.second == PortableArchiveFile.WriteResult.WRITE_UNCONFIRMED })
                assertContentEquals(ByteArray(20_001) { winner.toByte() }, Files.readAllBytes(target))
            }
            Files.list(dir).use { assertEquals(8L, it.count()) }
        } finally {
            pool.shutdownNow()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun boundedReadAndNoOverwrite() {
        val dir = Files.createTempDirectory("dppsub-test")
        try {
            val path = dir.resolve("backup.dppsub")
            val bytes = ByteArray(32) { it.toByte() }
            assertTrue(PortableArchiveFile.writeNew(path, bytes))
            assertFalse(PortableArchiveFile.writeNew(path, byteArrayOf(99)))
            assertContentEquals(bytes, PortableArchiveFile.read(path, 32))
            assertNull(PortableArchiveFile.read(path, 31))
            assertNull(PortableArchiveFile.read(dir))
            assertNull(PortableArchiveFile.read(dir.resolve("missing")))
            Files.list(dir).use { assertTrue(it.count() == 1L) }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
}
