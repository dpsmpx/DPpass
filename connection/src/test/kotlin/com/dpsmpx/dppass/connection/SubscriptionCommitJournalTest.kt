package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SubscriptionCommitJournalTest {
    private val blobs = InMemoryBlobStore()
    private val old = byteArrayOf(1)
    private val book = byteArrayOf(2)
    private val next = byteArrayOf(3)
    private val newBook = byteArrayOf(4)

    private fun interrupt(previous: ByteArray? = old): ByteArray {
        if (previous != null) blobs.write(ActivationStore.KEY, previous)
        blobs.write(SubscriptionBook.KEY, book)
        assertTrue(SubscriptionCommitJournal(blobs).prepare(next, newBook).isSuccess)
        blobs.write(ActivationStore.KEY, next)
        return blobs.read(SubscriptionCommitJournal.KEY).valueOrNull()!!
    }

    @Test
    fun damagedUndoRecordCannotAuthorizeWrites() {
        val faulty = object : BlobStore by blobs {
            override fun write(key: String, bytes: ByteArray) = blobs.write(key, bytes.copyOf(5))
        }
        assertFalse(SubscriptionCommitJournal(faulty).prepare(next, newBook).isSuccess)
        assertNull(blobs.read(ActivationStore.KEY).valueOrNull())
        assertNull(blobs.read(SubscriptionBook.KEY).valueOrNull())
    }

    @Test
    fun unconfirmedRollbackKeepsUndoUntilRetry() {
        for (previous in listOf(old, null)) {
            val marker = interrupt(previous)
            val faulty = object : BlobStore by blobs {
                override fun write(key: String, bytes: ByteArray) = Outcome.Success(Unit)
                override fun delete(key: String) = if (key == ActivationStore.KEY) Outcome.Success(Unit) else blobs.delete(key)
            }
            assertFalse(SubscriptionCommitJournal(faulty).recover().isSuccess)
            assertContentEquals(marker, blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
            assertTrue(SubscriptionCommitJournal(blobs).recover().isSuccess)
            assertContentEquals(previous, blobs.read(ActivationStore.KEY).valueOrNull())
            assertNull(blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
            blobs.delete(ActivationStore.KEY)
        }
    }

    @Test
    fun unreadableBookAfterRollbackLeavesRecoverableMarker() {
        val marker = interrupt()
        var reads = 0
        val faulty = object : BlobStore by blobs {
            override fun read(key: String): Outcome<ByteArray?> =
                if (key == SubscriptionBook.KEY && ++reads == 2) {
                    Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
                } else {
                    blobs.read(key)
                }
        }
        assertFalse(SubscriptionCommitJournal(faulty).recover().isSuccess)
        assertContentEquals(marker, blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
        assertTrue(SubscriptionCommitJournal(blobs).recover().isSuccess)
        assertContentEquals(old, blobs.read(ActivationStore.KEY).valueOrNull())
        assertNull(blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun replacementJournalDoesNotAuthorizeRollbackOrCleanup() {
        interrupt()
        val replacement = byteArrayOf(9)
        val faulty = object : BlobStore by blobs {
            override fun read(key: String): Outcome<ByteArray?> {
                if (key == SubscriptionBook.KEY) blobs.write(SubscriptionCommitJournal.KEY, replacement)
                return blobs.read(key)
            }
        }
        assertFalse(SubscriptionCommitJournal(faulty).recover().isSuccess)
        assertContentEquals(next, blobs.read(ActivationStore.KEY).valueOrNull())
        assertContentEquals(replacement, blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun changedBookDuringRecoveryIsNotAcceptedOrOverwritten() {
        val marker = interrupt()
        val unknown = byteArrayOf(5)
        val faulty = object : BlobStore by blobs {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                blobs.write(SubscriptionBook.KEY, unknown)
                return blobs.write(key, bytes)
            }
        }
        assertFalse(SubscriptionCommitJournal(faulty).recover().isSuccess)
        assertContentEquals(marker, blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
        assertContentEquals(unknown, blobs.read(SubscriptionBook.KEY).valueOrNull())
        assertFalse(SubscriptionCommitJournal(blobs).recover().isSuccess)
    }
}
