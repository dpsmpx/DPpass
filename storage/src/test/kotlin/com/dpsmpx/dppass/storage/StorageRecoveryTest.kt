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
                if (key == "subscriptions/state") Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
                else data.delete(key)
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
                if (key.startsWith("lost/")) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "injected")
                else keys.write(key, bytes)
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
}
