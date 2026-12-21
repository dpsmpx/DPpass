package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StorageRecoveryTest {
    private val data = InMemoryBlobStore()
    private val keys = InMemoryBlobStore()
    private val envelope = byteArrayOf(1, 2, 3)
    private val clock = ManualClock(42)
    private val wrapper = object : KeyWrapper {
        override fun exists() = false
        override fun create() = error("reset must not create keys")
        override fun wrap(plain: ByteArray) = error("reset must not wrap")
        override fun unwrap(sealed: ByteArray) = error("reset must not unwrap")
    }

    private fun recovery(raw: BlobStore = data, keyStore: BlobStore = keys) =
        StorageReset(raw, WrappedKeyProvider(keyStore, wrapper, { StorageReset.hasData(raw) }), clock)

    private fun seed() {
        keys.write(WrappedKeyProvider.KEY, envelope)
        data.write("activation/state", byteArrayOf(5))
        data.write("subscriptions/state", byteArrayOf(6))
    }

    @Test fun repeatedTimestampNeverOverwritesOldArchives() {
        seed()
        assertEquals("lost/42", recovery().reset().valueOrNull())
        seed()
        data.write("activation/state", byteArrayOf(8))
        keys.write(WrappedKeyProvider.KEY, byteArrayOf(9))
        assertEquals("lost/42-1", recovery().reset().valueOrNull())
        assertContentEquals(byteArrayOf(5), data.read("lost/42/activation/state").valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(8), data.read("lost/42-1/activation/state").valueOrNull())
        assertContentEquals(byteArrayOf(9), keys.read("lost/42-1/dek.wrapped").valueOrNull())
    }

    @Test fun partialResetKeepsEnvelopeWithEachArchiveAndRetriesWithoutCollision() {
        seed()
        val faulty = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> =
                if (key == "subscriptions/state") {
                    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
                } else {
                    data.delete(key)
                }
        }
        assertFalse(recovery(faulty).reset().isSuccess)
        assertNull(data.read("activation/state").valueOrNull())
        assertContentEquals(byteArrayOf(6), data.read("subscriptions/state").valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertEquals("lost/42-1", recovery().reset().valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42-1/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(6), data.read("lost/42-1/subscriptions/state").valueOrNull())
        assertNull(keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test fun corruptedBackupNeverDeletesOriginal() {
        seed()
        val faulty = object : BlobStore by data {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                data.write(key, if (key.startsWith("lost/")) byteArrayOf(0) else bytes)
        }
        assertFalse(recovery(faulty).reset().isSuccess)
        assertContentEquals(byteArrayOf(5), data.read("activation/state").valueOrNull())
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test fun keyBackupFailureDoesNotMoveAnyData() {
        seed()
        val faulty = object : BlobStore by keys {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                if (key.startsWith("lost/")) {
                    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
                } else {
                    keys.write(key, bytes)
                }
        }
        assertFalse(recovery(keyStore = faulty).reset().isSuccess)
        assertContentEquals(byteArrayOf(5), data.read("activation/state").valueOrNull())
        assertContentEquals(byteArrayOf(6), data.read("subscriptions/state").valueOrNull())
        assertTrue(data.keys("lost/").valueOrNull()!!.isEmpty())
    }

    @Test fun keyOnlyArchiveReservesName() {
        seed()
        keys.write("lost/42/dek.wrapped", byteArrayOf(99))
        assertEquals("lost/42-1", recovery().reset().valueOrNull())
        assertContentEquals(byteArrayOf(99), keys.read("lost/42/dek.wrapped").valueOrNull())
    }

    @Test fun newlyAppearingRecordPreventsKeyRemoval() {
        seed()
        val faulty = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> {
                val result = data.delete(key)
                if (key == "subscriptions/state") data.write("new/state", byteArrayOf(7))
                return result
            }
        }
        assertFalse(recovery(faulty).reset().isSuccess)
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(byteArrayOf(7), data.read("new/state").valueOrNull())
    }

    @Test fun cachedKeyCannotBeChangedByCaller() {
        val usable = object : KeyWrapper {
            override fun exists() = true
            override fun create() = Unit
            override fun wrap(plain: ByteArray) = plain.copyOf()
            override fun unwrap(sealed: ByteArray) = sealed.copyOf()
        }
        val provider = WrappedKeyProvider(keys, usable, { StorageReset.hasData(data) })
        val returned = provider.key().valueOrNull()!!
        val original = returned.copyOf()
        returned.fill(0)
        assertContentEquals(original, provider.key().valueOrNull())
        val second = provider.key().valueOrNull()!!
        second.fill(1)
        assertContentEquals(original, provider.key().valueOrNull())
    }

    @Test fun resetWaitsForEncryptedWriteAndArchivesItWithItsEnvelope() {
        val usable = object : KeyWrapper {
            override fun exists() = true
            override fun create() = Unit
            override fun wrap(plain: ByteArray) = plain.copyOf()
            override fun unwrap(sealed: ByteArray) = sealed.copyOf()
        }
        val entered = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        val resetting = java.util.concurrent.CountDownLatch(1)
        val raw = object : BlobStore by data {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                if (key == "activation/state") {
                    entered.countDown()
                    check(release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                }
                return data.write(key, bytes)
            }
        }
        val provider = WrappedKeyProvider(keys, usable, { StorageReset.hasData(raw) })
        val encrypted = EncryptingBlobStore(raw, provider)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val write = pool.submit<Outcome<Unit>> { encrypted.write("activation/state", byteArrayOf(7)) }
            assertTrue(entered.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val reset = pool.submit<Outcome<String>> {
                resetting.countDown()
                StorageReset(raw, provider, clock).reset()
            }
            assertTrue(resetting.await(5, java.util.concurrent.TimeUnit.SECONDS))
            try {
                reset.get(200, java.util.concurrent.TimeUnit.MILLISECONDS)
                throw AssertionError("reset completed while encrypted write was blocked")
            } catch (_: java.util.concurrent.TimeoutException) {
                // The recovery must wait until the whole encrypted operation finishes.
            }
            release.countDown()
            assertTrue(write.get(5, java.util.concurrent.TimeUnit.SECONDS).isSuccess)
            assertEquals("lost/42", reset.get(5, java.util.concurrent.TimeUnit.SECONDS).valueOrNull())
            assertNull(data.read("activation/state").valueOrNull())
            val archived = data.read("lost/42/activation/state").valueOrNull()!!
            val oldKey = keys.read("lost/42/dek.wrapped").valueOrNull()!!
            val restored = InMemoryBlobStore().apply { write("activation/state", archived) }
            assertContentEquals(
                byteArrayOf(7),
                EncryptingBlobStore(
                    restored,
                    KeyProvider {
                        Outcome.Success(oldKey)
                    },
                ).read("activation/state").valueOrNull(),
            )
            assertTrue(encrypted.write("activation/new", byteArrayOf(8)).isSuccess)
            assertContentEquals(byteArrayOf(8), encrypted.read("activation/new").valueOrNull())
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test fun retiredProviderCannotResurrectArchivedState() {
        seed()
        val provider = WrappedKeyProvider(keys, wrapper, { StorageReset.hasData(data) })
        val encrypted = EncryptingBlobStore(data, provider)
        assertTrue(StorageReset(data, provider, clock, retireProvider = true).reset().isSuccess)
        assertFalse(provider.key().isSuccess)
        assertFalse(encrypted.read("activation/state").isSuccess)
        assertFalse(encrypted.write("activation/state", byteArrayOf(8)).isSuccess)
        assertFalse(encrypted.delete("lost/42/activation/state").isSuccess)
        assertFalse(encrypted.keys("").isSuccess)
        assertContentEquals(byteArrayOf(5), data.read("lost/42/activation/state").valueOrNull())
    }

    @Test fun partialRecoveryAlsoRetiresOldStore() {
        seed()
        val faulty = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> =
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
        }
        val provider = WrappedKeyProvider(keys, wrapper, { StorageReset.hasData(faulty) })
        val encrypted = EncryptingBlobStore(faulty, provider)
        assertFalse(StorageReset(faulty, provider, clock, retireProvider = true).reset().isSuccess)
        assertFalse(encrypted.write("activation/state", byteArrayOf(8)).isSuccess)
        assertContentEquals(byteArrayOf(5), data.read("activation/state").valueOrNull())
    }

    @Test fun wrapperRecoveryOccursOnlyAfterArchivedRecordsAndEnvelope() {
        seed()
        var prepared = 0
        val recoveryWrapper = object : KeyWrapper by wrapper {
            override fun prepareAfterReset() {
                assertFalse(StorageReset.hasData(data))
                assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
                assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
                prepared++
            }
        }
        val provider = WrappedKeyProvider(keys, recoveryWrapper, { StorageReset.hasData(data) })
        assertFalse(provider.key().isSuccess)
        assertEquals(0, prepared)
        assertTrue(StorageReset(data, provider, clock).reset().isSuccess)
        assertEquals(1, prepared)
        assertNull(keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test fun wrapperRecoveryFailureKeepsCurrentEnvelopeAndArchive() {
        seed()
        val faulty = object : KeyWrapper by wrapper {
            override fun prepareAfterReset() { error("temporary platform failure") }
        }
        val provider = WrappedKeyProvider(keys, faulty, { StorageReset.hasData(data) })
        val result = StorageReset(data, provider, clock, retireProvider = true).reset()
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, result.errors.single().code)
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(5), data.read("lost/42/activation/state").valueOrNull())
        assertFalse(provider.key().isSuccess)
    }

    @Test fun changedEnvelopeDuringPlatformPreparationIsNotRemoved() {
        seed()
        val replacement = byteArrayOf(9, 8, 7)
        val replacing = object : KeyWrapper by wrapper {
            override fun prepareAfterReset() {
                keys.write(WrappedKeyProvider.KEY, replacement)
            }
        }
        val provider = WrappedKeyProvider(keys, replacing, data)
        assertFalse(StorageReset(data, provider, clock).reset().isSuccess)
        assertContentEquals(replacement, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(5), data.read("lost/42/activation/state").valueOrNull())
    }

    @Test fun acknowledgedEnvelopeDeletionMustActuallyRemoveIt() {
        seed()
        val faulty = object : BlobStore by keys {
            override fun delete(key: String): Outcome<Unit> = Outcome.Success(Unit)
        }
        assertFalse(recovery(keyStore = faulty).reset().isSuccess)
        assertContentEquals(envelope, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(6), data.read("lost/42/subscriptions/state").valueOrNull())
    }

    @Test fun failedDeletionReadbackCannotReportSuccessfulReset() {
        seed()
        var deleted = false
        val faulty = object : BlobStore by keys {
            override fun delete(key: String): Outcome<Unit> {
                deleted = true
                return keys.delete(key)
            }

            override fun read(key: String): Outcome<ByteArray?> =
                if (deleted && key == WrappedKeyProvider.KEY) Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else keys.read(key)
        }
        val failure = recovery(keyStore = faulty).reset().errors.single()
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, failure.code)
        assertNull(keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(envelope, keys.read("lost/42/dek.wrapped").valueOrNull())
        assertContentEquals(byteArrayOf(5), data.read("lost/42/activation/state").valueOrNull())
    }

    @Test fun incompleteArchiveNeverInvokesPlatformRecovery() {
        seed()
        var invoked = false
        val observed = object : KeyWrapper by wrapper {
            override fun prepareAfterReset() { invoked = true }
        }
        val raw = object : BlobStore by data {
            override fun delete(key: String): Outcome<Unit> =
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
        }
        val provider = WrappedKeyProvider(keys, observed, { StorageReset.hasData(raw) })
        assertFalse(StorageReset(raw, provider, clock).reset().isSuccess)
        assertFalse(invoked)
    }

    @Test fun missingEnvelopeAndPermanentWrapperFailureIsExplicitKeyLoss() {
        val invalidated = object : KeyWrapper {
            override fun exists() = true
            override fun create() = Unit
            override fun wrap(plain: ByteArray): ByteArray = throw KeyWrapper.KeyLost("invalidated")
            override fun unwrap(sealed: ByteArray) = error("no envelope")
        }
        val provider = WrappedKeyProvider(keys, invalidated, { StorageReset.hasData(data) })
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, provider.key().errors.single().code)
        assertNull(keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }
}
