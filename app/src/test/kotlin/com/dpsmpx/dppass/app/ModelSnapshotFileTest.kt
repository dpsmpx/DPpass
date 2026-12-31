package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ModelSnapshotFileTest {
    @Test
    fun writesAndReplacesWithoutLeavingTemporaryFiles() {
        val root = Files.createTempDirectory("model-snapshot-test").toFile()
        try {
            val dest = File(root, "models/strategy-v2.json")
            val first = "first snapshot".encodeToByteArray()
            val second = "second snapshot".encodeToByteArray()
            assertTrue(ModelSnapshotFile.replace(dest, first))
            assertContentEquals(first, dest.readBytes())
            assertTrue(ModelSnapshotFile.replace(dest, second))
            assertContentEquals(second, dest.readBytes())
            assertTrue(dest.parentFile!!.listFiles()!!.map { it.name } == listOf(dest.name))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun failedReplacementDoesNotDeleteExistingDataOrLeaveTemporaryFiles() {
        val root = Files.createTempDirectory("model-snapshot-failure").toFile()
        try {
            val dest = File(root, "occupied").apply { mkdir() }
            val existing = File(dest, "existing").apply { writeText("keep") }
            assertFalse(ModelSnapshotFile.replace(dest, byteArrayOf(1)))
            assertTrue(existing.readText() == "keep")
            assertTrue(root.listFiles()!!.map { it.name } == listOf(dest.name))
            val blocker = File(root, "blocker").apply { writeText("keep too") }
            assertFalse(ModelSnapshotFile.replace(File(blocker, "model.json"), byteArrayOf(2)))
            assertTrue(blocker.readText() == "keep too")
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun boundedReadRejectsMissingEmptyOversizedAndNonRegularFiles() {
        val root = Files.createTempDirectory("model-read-test").toFile()
        try {
            val file = File(root, "model.json")
            kotlin.test.assertNull(ModelSnapshotFile.readBounded(file, 16))
            kotlin.test.assertNull(ModelSnapshotFile.readBounded(root, 16))
            file.writeBytes(byteArrayOf())
            kotlin.test.assertNull(ModelSnapshotFile.readBounded(file, 16))
            val exact = ByteArray(16) { it.toByte() }
            file.writeBytes(exact)
            assertContentEquals(exact, ModelSnapshotFile.readBounded(file, 16))
            file.writeBytes(ByteArray(17))
            kotlin.test.assertNull(ModelSnapshotFile.readBounded(file, 16))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun staleSnapshotCannotOverwriteNewOrDeletedFile() {
        val root = Files.createTempDirectory("model-cas-test").toFile()
        try {
            val file = File(root, "model.json")
            val original = byteArrayOf(1, 2)
            val replacement = byteArrayOf(3, 4)
            val stale = byteArrayOf(5, 6)
            assertTrue(ModelSnapshotFile.replace(file, original))
            assertTrue(ModelSnapshotFile.replaceIfUnchanged(file, original, replacement, 16))
            assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, original, stale, 16))
            assertContentEquals(replacement, file.readBytes())
            assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, replacement, ByteArray(17), 16))
            assertContentEquals(replacement, file.readBytes())
            assertTrue(file.delete())
            assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, replacement, stale, 16))
            assertFalse(file.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    private fun withSnapshotDirectory(block: (File) -> Unit) {
        val root = Files.createTempDirectory("model-snapshot-integrity").toFile()
        try {
            block(root)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun boundedReadRejectsSymbolicLinkToValidModel() = withSnapshotDirectory { root ->
        val target = File(root, "target.json").apply { writeBytes(byteArrayOf(1, 2)) }
        val link = File(root, "model.json")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        assertNull(ModelSnapshotFile.readBounded(link, 16))
        assertContentEquals(byteArrayOf(1, 2), target.readBytes())
    }

    @Test
    fun compareAndReplaceRejectsSymbolicLinkEvenWithMatchingBytes() = withSnapshotDirectory { root ->
        val original = byteArrayOf(1, 2)
        val target = File(root, "target.json").apply { writeBytes(original) }
        val link = File(root, "model.json")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        assertFalse(ModelSnapshotFile.replaceIfUnchanged(link, original, byteArrayOf(3), 16))
        assertTrue(Files.isSymbolicLink(link.toPath()))
        assertContentEquals(original, target.readBytes())
    }

    @Test
    fun explicitReplacementDoesNotReplaceSymbolicLinkOrTarget() = withSnapshotDirectory { root ->
        val target = File(root, "target.json").apply { writeBytes(byteArrayOf(1)) }
        val link = File(root, "model.json")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        assertFalse(ModelSnapshotFile.replace(link, byteArrayOf(2)))
        assertTrue(Files.isSymbolicLink(link.toPath()))
        assertContentEquals(byteArrayOf(1), target.readBytes())
    }

    @Test
    fun danglingSymbolicLinkIsNotAnAbsentModel() = withSnapshotDirectory { root ->
        val target = File(root, "missing.json")
        val link = File(root, "model.json")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        assertNull(ModelSnapshotFile.readBounded(link, 16))
        assertFalse(ModelSnapshotFile.replace(link, byteArrayOf(1)))
        assertTrue(Files.isSymbolicLink(link.toPath()))
        assertFalse(target.exists())
    }

    @Test
    fun emptyWritePreservesExistingSnapshot() = withSnapshotDirectory { root ->
        val file = File(root, "model.json").apply { writeBytes(byteArrayOf(1)) }
        assertFalse(ModelSnapshotFile.replace(file, byteArrayOf()))
        assertContentEquals(byteArrayOf(1), file.readBytes())
    }

    @Test
    fun emptyExpectedSnapshotCannotAuthorizeReplacement() = withSnapshotDirectory { root ->
        val file = File(root, "model.json").apply { writeBytes(byteArrayOf()) }
        assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, byteArrayOf(), byteArrayOf(1), 16))
        assertEqualsZeroLength(file)
    }

    private fun assertEqualsZeroLength(file: File) {
        assertTrue(file.isFile)
        assertTrue(file.length() == 0L)
    }

    @Test
    fun oversizedExpectedSnapshotCannotAuthorizeReplacement() = withSnapshotDirectory { root ->
        val original = ByteArray(17) { 1 }
        val file = File(root, "model.json").apply { writeBytes(original) }
        assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, original, byteArrayOf(2), 16))
        assertContentEquals(original, file.readBytes())
    }

    @Test
    fun equalPrefixWithTrailingBytesCannotAuthorizeReplacement() = withSnapshotDirectory { root ->
        val original = byteArrayOf(1, 2, 3)
        val file = File(root, "model.json").apply { writeBytes(original) }
        assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, byteArrayOf(1, 2), byteArrayOf(4), 16))
        assertContentEquals(original, file.readBytes())
    }

    @Test
    fun differenceBeyondStreamingBufferCannotAuthorizeReplacement() = withSnapshotDirectory { root ->
        val original = ByteArray(16_385) { 1 }
        val file = File(root, "model.json").apply { writeBytes(original) }
        val stale = original.copyOf().also { it[16_384] = 2 }
        assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, stale, byteArrayOf(3), 16_385))
        assertContentEquals(original, file.readBytes())
    }

    @Test
    fun exactMultiBufferSnapshotCanBeReplacedAtLimit() = withSnapshotDirectory { root ->
        val original = ByteArray(16_385) { it.toByte() }
        val file = File(root, "model.json").apply { writeBytes(original) }
        val next = original.reversedArray()
        assertTrue(ModelSnapshotFile.replaceIfUnchanged(file, original, next, next.size))
        assertContentEquals(next, ModelSnapshotFile.readBounded(file, next.size))
        assertTrue(root.listFiles()!!.map { it.name } == listOf(file.name))
    }

    @Test
    fun equalCounterSnapshotsStillRequireExactBaseBytes() {
        val root = Files.createTempDirectory("model-equal-counters").toFile()
        try {
            val file = File(root, "model.json")
            val base = """{"observations":20,"weight":0}""".encodeToByteArray()
            val newer = """{"observations":20,"weight":1}""".encodeToByteArray()
            val stale = """{"observations":20,"weight":2}""".encodeToByteArray()
            assertTrue(ModelSnapshotFile.replace(file, base))
            assertTrue(ModelSnapshotFile.replaceIfUnchanged(file, base, newer, 128))
            assertFalse(ModelSnapshotFile.replaceIfUnchanged(file, base, stale, 128))
            assertContentEquals(newer, file.readBytes())
        } finally {
            root.deleteRecursively()
        }
    }
}
