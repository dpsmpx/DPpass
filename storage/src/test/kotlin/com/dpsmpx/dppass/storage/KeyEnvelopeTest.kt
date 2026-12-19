package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** D-211. Проверяем не только отказ, но и чтение исходных данных после перезапуска. */
class KeyEnvelopeTest {
    private val envelope = WrappedKeyProvider.KEY
    private val activation = "activation/state"
    private val subscriptions = "subscriptions/state"
    private val original = "first".encodeToByteArray()
    private val update = "second".encodeToByteArray()

    private open class Wrapper : KeyWrapper {
        var creates = 0

        override fun exists() = true
        override fun create() {
            creates++
        }

        override fun wrap(plain: ByteArray) = plain.copyOf()
        override fun unwrap(sealed: ByteArray) = sealed.copyOf()
    }

    private fun faults() = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/key-envelope.tsv")
        .readLines().drop(1).map { it.split('\t') }.also { assertEquals(4, it.size) }

    @Test
    fun cachedKeyCannotAuthorizeWritesOrDeletionAfterEnvelopeFault() {
        for ((fault, expected) in faults()) {
            val wrapper = Wrapper()
            val records = InMemoryBlobStore()
            val envelopes = InMemoryBlobStore()
            var broken = false
            val keys = object : BlobStore by envelopes {
                override fun read(key: String): Outcome<ByteArray?> =
                    if (broken && fault == "unreadable") Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else envelopes.read(key)
            }
            val data = object : BlobStore by records {
                override fun keys(prefix: String): Outcome<List<String>> =
                    if (broken && fault == "inventory-error") Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else records.keys(prefix)
            }
            fun open() = EncryptingBlobStore(data, WrappedKeyProvider(keys, wrapper, data))
            val encrypted = open()
            assertTrue(encrypted.write(activation, original).isSuccess)
            assertTrue(encrypted.write(subscriptions, original).isSuccess)
            val snapshot = records.rawSnapshot()
            val saved = assertNotNull(keys.read(envelope).valueOrNull())
            broken = true
            when (fault) {
                "missing", "inventory-error" -> envelopes.delete(envelope)
                "changed" -> envelopes.write(envelope, saved.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
                "unreadable" -> Unit
                else -> fail(fault)
            }
            val current = envelopes.read(envelope).valueOrNull()
            val code = DiagCode.valueOf(expected)
            assertEquals(code, encrypted.write(activation, update).errors.singleOrNull()?.code, fault)
            assertEquals(code, encrypted.delete(subscriptions).errors.singleOrNull()?.code, fault)
            assertEquals(code, encrypted.read(activation).errors.singleOrNull()?.code, fault)
            assertContentEquals(current, envelopes.read(envelope).valueOrNull(), fault)
            snapshot.forEach { (key, bytes) -> assertContentEquals(bytes, records.read(key).valueOrNull(), fault) }
            broken = false
            envelopes.write(envelope, saved)
            assertContentEquals(original, encrypted.read(activation).valueOrNull(), fault)
            assertTrue(encrypted.write(activation, update).isSuccess)
            assertContentEquals(original, open().read(subscriptions).valueOrNull(), fault)
            assertContentEquals(update, open().read(activation).valueOrNull(), fault)
            assertEquals(1, wrapper.creates)
        }
    }

    @Test
    fun deletionWithoutCachedKeyCannotBypassKeyLossOrInitializeEmptyStore() {
        val records = InMemoryBlobStore()
        val keys = InMemoryBlobStore()
        val wrapper = Wrapper()
        val store = EncryptingBlobStore(records, WrappedKeyProvider(keys, wrapper, records))
        assertTrue(store.delete(activation).isSuccess)
        assertEquals(0, wrapper.creates)
        records.write(activation, original)
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, store.delete(activation).errors.singleOrNull()?.code)
        assertContentEquals(original, records.read(activation).valueOrNull())
        assertNull(keys.read(envelope).valueOrNull())
    }

    @Test
    fun firstUseRejectsWrapperThatCannotRecoverGeneratedKey() {
        val records = InMemoryBlobStore()
        val keys = InMemoryBlobStore()
        lateinit var generated: ByteArray
        lateinit var recovered: ByteArray
        val wrapper = object : Wrapper() {
            override fun wrap(plain: ByteArray): ByteArray {
                generated = plain
                return super.wrap(plain)
            }

            override fun unwrap(sealed: ByteArray) = sealed.copyOf().also {
                it[0] = (it[0].toInt() xor 1).toByte()
                recovered = it
            }
        }
        val store = EncryptingBlobStore(records, WrappedKeyProvider(keys, wrapper, records))
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, store.write(activation, original).errors.singleOrNull()?.code)
        assertTrue(generated.all { it == 0.toByte() })
        assertTrue(recovered.all { it == 0.toByte() })
        assertTrue(keys.rawSnapshot().isEmpty())
        assertTrue(records.rawSnapshot().isEmpty())
    }

    @Test
    fun existingEnvelopeOrDataAppearingDuringCreationIsNotReplaced() {
        for (newEnvelope in listOf(false, true)) {
            val records = InMemoryBlobStore()
            val keys = InMemoryBlobStore()
            val wrapper = object : Wrapper() {
                override fun wrap(plain: ByteArray): ByteArray {
                    if (newEnvelope) keys.write(envelope, original) else records.write(activation, original)
                    return super.wrap(plain)
                }
            }
            val store = EncryptingBlobStore(records, WrappedKeyProvider(keys, wrapper, records))
            assertFalse(store.write(activation, update).isSuccess)
            assertContentEquals(if (newEnvelope) original else null, keys.read(envelope).valueOrNull())
            assertContentEquals(if (newEnvelope) null else original, records.read(activation).valueOrNull())
        }
    }

    @Test
    fun activeRecordAppearingDuringPlatformResetKeepsItsEnvelope() {
        val data = InMemoryBlobStore()
        val keys = InMemoryBlobStore()
        val wrapper = object : Wrapper() {
            override fun prepareAfterReset() {
                data.write(subscriptions, update)
            }
        }
        keys.write(envelope, original)
        data.write(activation, original)
        val reset = StorageReset(data, WrappedKeyProvider(keys, wrapper, data), ManualClock(42))
        assertEquals(DiagCode.STORAGE_WRITE_FAILED, reset.reset().errors.singleOrNull()?.code)
        assertContentEquals(original, keys.read(envelope).valueOrNull())
        assertContentEquals(original, keys.read("lost/42/$envelope").valueOrNull())
        assertContentEquals(original, data.read("lost/42/$activation").valueOrNull())
        assertContentEquals(update, data.read(subscriptions).valueOrNull())
    }

    @Test
    fun replacementDuringUnwrapRejectsColdWriteAndReleasesUnverifiedKey() {
        val records = InMemoryBlobStore()
        val keys = InMemoryBlobStore()
        val writer = EncryptingBlobStore(records, WrappedKeyProvider(keys, Wrapper(), records))
        assertTrue(writer.write(activation, original).isSuccess)
        val saved = assertNotNull(keys.read(envelope).valueOrNull())
        val raw = records.read(activation).valueOrNull()
        lateinit var candidate: ByteArray
        val wrapper = object : Wrapper() {
            var replace = true
            override fun unwrap(sealed: ByteArray): ByteArray {
                if (replace) keys.write(envelope, update)
                return super.unwrap(sealed).also { candidate = it }
            }
        }
        val reader = EncryptingBlobStore(records, WrappedKeyProvider(keys, wrapper, records))
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, reader.write(activation, update).errors.singleOrNull()?.code)
        assertTrue(candidate.all { it == 0.toByte() })
        assertContentEquals(raw, records.read(activation).valueOrNull())
        assertContentEquals(update, keys.read(envelope).valueOrNull())
        wrapper.replace = false
        keys.write(envelope, saved)
        assertContentEquals(original, reader.read(activation).valueOrNull())
    }

    @Test
    fun previousFileProviderCannotModifyFreshStoreAfterReset() {
        val dir = Files.createTempDirectory("dppass-reopen").toFile()
        try {
            fun data() = FileBlobStore(File(dir, "data"))
            fun provider() = WrappedKeyProvider(FileBlobStore(File(dir, "keys")), Wrapper(), data())
            fun open() = EncryptingBlobStore(data(), provider())
            val before = open()
            assertTrue(before.write(activation, original).isSuccess)
            val snapshot = data().read(activation).valueOrNull()
            val reset = StorageReset(data(), provider(), ManualClock(42), retireProvider = true)
            val prefix = assertNotNull(reset.reset().valueOrNull())
            assertFalse(before.write(activation, original).isSuccess)
            assertNull(data().read(activation).valueOrNull())
            assertTrue(open().write(activation, update).isSuccess)
            assertFalse(before.write(activation, original).isSuccess)
            assertFalse(before.delete(activation).isSuccess)
            assertContentEquals(update, open().read(activation).valueOrNull())
            assertContentEquals(snapshot, data().read("$prefix/$activation").valueOrNull())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun temporaryFailureOfInitialUnwrapDoesNotPublishKeyAndCanBeRetried() {
        val data = InMemoryBlobStore()
        val keys = InMemoryBlobStore()
        val wrapper = object : Wrapper() {
            var unavailable = true
            override fun unwrap(sealed: ByteArray): ByteArray {
                if (unavailable) throw IllegalStateException("test")
                return super.unwrap(sealed)
            }
        }
        val writer = EncryptingBlobStore(data, WrappedKeyProvider(keys, wrapper, data))
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, writer.write(activation, original).errors.singleOrNull()?.code)
        assertTrue(keys.rawSnapshot().isEmpty())
        assertTrue(data.rawSnapshot().isEmpty())
        wrapper.unavailable = false
        assertTrue(writer.write(activation, original).isSuccess)
        val reopened = EncryptingBlobStore(data, WrappedKeyProvider(keys, wrapper, data))
        assertContentEquals(original, reopened.read(activation).valueOrNull())
    }

    @Test
    fun simultaneousFirstUseOfSameFilesProducesOneReadableKey() {
        val dir = Files.createTempDirectory("dppass-first-use").toFile()
        val pool = Executors.newFixedThreadPool(2)
        val wrapping = CountDownLatch(1)
        val release = CountDownLatch(1)
        val secondStarted = CountDownLatch(1)
        val wrapper = object : Wrapper() {
            override fun wrap(plain: ByteArray): ByteArray {
                wrapping.countDown()
                check(release.await(10, TimeUnit.SECONDS))
                return super.wrap(plain)
            }
        }
        fun open(root: String): EncryptingBlobStore {
            val data = FileBlobStore(File(dir, "data"))
            return EncryptingBlobStore(data, WrappedKeyProvider(FileBlobStore(File(dir, root)), wrapper, data))
        }
        try {
            val a = open("keys")
            val b = open("./keys")
            val first = pool.submit<Outcome<Unit>> { a.write(activation, original) }
            assertTrue(wrapping.await(5, TimeUnit.SECONDS))
            val second = pool.submit<Outcome<Unit>> {
                secondStarted.countDown()
                b.write(subscriptions, update)
            }
            assertTrue(secondStarted.await(5, TimeUnit.SECONDS))
            release.countDown()
            assertTrue(first.get(5, TimeUnit.SECONDS).isSuccess)
            assertTrue(second.get(5, TimeUnit.SECONDS).isSuccess)
            val reopened = open("keys")
            assertContentEquals(original, reopened.read(activation).valueOrNull())
            assertContentEquals(update, reopened.read(subscriptions).valueOrNull())
            assertEquals(1, wrapper.creates)
        } finally {
            release.countDown()
            pool.shutdownNow()
            dir.deleteRecursively()
        }
    }
}
