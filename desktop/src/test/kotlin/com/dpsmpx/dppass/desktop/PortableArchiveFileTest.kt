package com.dpsmpx.dppass.desktop

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableArchiveFileTest {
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
