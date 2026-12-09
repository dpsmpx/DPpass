package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.connection.PortablePreferences
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.nio.channels.Channels
import java.nio.channels.ReadableByteChannel
import java.nio.file.Files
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
