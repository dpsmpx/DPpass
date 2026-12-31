package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** D-204. Сбой на последней записи не должен разнести состояние по разным архивам. */
class StorageResetSnapshotTest {
    private val records = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/reset-active-keys.txt")
        .readLines().associateWith { it.encodeToByteArray() }
    private val data = InMemoryBlobStore().apply {
        records.forEach { (key, bytes) -> check(write(key, bytes).isSuccess) }
    }
    private val envelope = byteArrayOf(7, 8, 9)
    private val keys = InMemoryBlobStore().apply { write(WrappedKeyProvider.KEY, envelope) }
    private val wrapper = object : KeyWrapper {
        override fun exists() = false
        override fun create() = fail("нельзя создавать новый ключ")
        override fun wrap(plain: ByteArray) = fail("нельзя оборачивать")
        override fun unwrap(sealed: ByteArray) = fail("нельзя разворачивать")
    }

    private fun reset(store: BlobStore = data): Outcome<String> =
        StorageReset(store, WrappedKeyProvider(keys, wrapper, store), ManualClock(42)).reset()

    private fun assertIntact(store: BlobStore, prefix: String = "") {
        for ((key, bytes) in records) assertContentEquals(bytes, store.read(prefix + key).valueOrNull(), key)
        assertContentEquals(envelope, keys.read(prefix + WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test
    fun diskFullDuringLastCopyKeepsEveryOriginalAcrossRestart() {
        val dir = Files.createTempDirectory("dppass-recovery").toFile()
        try {
            val files = FileBlobStore(dir)
            records.forEach { (key, bytes) -> assertTrue(files.write(key, bytes).isSuccess) }
            val full = object : BlobStore by files {
                override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                    if (key == "lost/42/subscriptions/state") Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "ENOSPC") else files.write(key, bytes)
            }
            assertEquals(DiagCode.STORAGE_WRITE_FAILED, reset(full).errors.single().code)
            val reopened = FileBlobStore(dir)
            assertIntact(reopened)
            assertEquals("lost/42-1", reset(reopened).valueOrNull())
            assertIntact(reopened, "lost/42-1/")
            assertFalse(StorageReset.hasData(reopened))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun interruptedDeletionAlreadyHasCompleteArchive() {
        val faulty = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> =
                if (key == "policy/current") Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test") else data.delete(key)
        }
        assertFalse(reset(faulty).isSuccess)
        assertNull(data.read("activation/state").valueOrNull())
        assertIntact(data, "lost/42/")
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test
    fun lateDamageToCopyOrEnvelopeBlocksAllDeletion() {
        for (damageEnvelope in listOf(false, true)) {
            val raw = object : BlobStore by data {
                override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                    if (key.endsWith("/subscriptions/state")) {
                        val prefix = key.substringBefore("/subscriptions/state")
                        if (damageEnvelope) {
                            keys.write("$prefix/dek.wrapped", byteArrayOf(0))
                        } else {
                            data.write("$prefix/activation/state", byteArrayOf(0))
                        }
                    }
                    return data.write(key, bytes)
                }
            }
            assertFalse(reset(raw).isSuccess)
            assertIntact(data)
        }
    }

    @Test
    fun changedInventoryBeforeCleanupKeepsAllOriginals() {
        val raw = object : BlobStore by data {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                if (key == "lost/42/subscriptions/state") data.write("new/state", byteArrayOf(11))
                return data.write(key, bytes)
            }
        }
        assertFalse(reset(raw).isSuccess)
        assertIntact(data)
        assertContentEquals(byteArrayOf(11), data.read("new/state").valueOrNull())
    }

    @Test
    fun changedSourceAfterFirstDeleteIsNotRemoved() {
        val raw = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> {
                if (key == "activation/state") data.write("policy/current", byteArrayOf(9))
                return data.delete(key)
            }
        }
        assertFalse(reset(raw).isSuccess)
        assertContentEquals(byteArrayOf(9), data.read("policy/current").valueOrNull())
        assertIntact(data, "lost/42/")
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test
    fun damagedEnvelopeDuringCleanupStopsFurtherDeletion() {
        val raw = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> {
                val result = data.delete(key)
                if (key == "activation/state") keys.write("lost/42/dek.wrapped", byteArrayOf(0))
                return result
            }
        }
        assertFalse(reset(raw).isSuccess)
        assertNull(data.read("activation/state").valueOrNull())
        assertContentEquals(records.getValue("policy/current"), data.read("policy/current").valueOrNull())
        assertContentEquals(records.getValue("subscriptions/state"), data.read("subscriptions/state").valueOrNull())
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test
    fun longestValidRecordCanBeArchivedWithoutRelaxingOrdinaryPaths() {
        val dir = Files.createTempDirectory("dppass-deep").toFile()
        try {
            val files = FileBlobStore(dir)
            val deep = "a/b/c/d/e/f/g/h"
            assertTrue(files.write(deep, byteArrayOf(42)).isSuccess)
            assertEquals("lost/42", reset(files).valueOrNull())
            val reopened = FileBlobStore(dir)
            assertEquals(listOf("lost/42/$deep"), reopened.keys("").valueOrNull())
            assertContentEquals(byteArrayOf(42), reopened.read("lost/42/$deep").valueOrNull())
            for (invalid in listOf("x/$deep", "lost/abc/$deep", "lost/42/x/$deep", "lost/42/../$deep")) {
                assertFalse(reopened.write(invalid, byteArrayOf(0)).isSuccess, invalid)
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
