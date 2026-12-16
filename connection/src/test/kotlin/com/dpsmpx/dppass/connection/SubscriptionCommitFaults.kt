package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore

/** D-212, D-213. Внедряем сбой после начального наполнения. */
internal class SubscriptionCommitFaults(val raw: InMemoryBlobStore = InMemoryBlobStore()) : BlobStore by raw {
    var fault = ""
    var policyWrites = 0
    var bookWrites = 0
    var bookWritten = false
    val replacement = "replacement".encodeToByteArray()

    override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
        if (key == PolicyStore.KEY) policyWrites++
        if (fault.isEmpty()) return raw.write(key, bytes)
        if (key == ActivationStore.KEY) {
            if (fault == "block_compensation" && bookWrites > 0) return failure()
            when (fault) {
                "drop_activation" -> return Outcome.Success(Unit)
                "fail_after_activation" -> {
                    fault = ""
                    raw.write(key, bytes)
                    return failure()
                }
                "replace_before_book" -> raw.write(SubscriptionCommitJournal.KEY, replacement)
            }
        }
        if (key == SubscriptionBook.KEY) {
            bookWrites++
            if (fault == "interrupt_book") throw AssertionError("прервано перед записью книги")
            if (fault == "blocked_rollback" || fault == "block_compensation") return failure()
            if (fault == "drop_book") return Outcome.Success(Unit)
            bookWritten = true
            if (fault == "replace_after_book") raw.write(SubscriptionCommitJournal.KEY, replacement)
            if (fault == "fail_after_book") {
                raw.write(key, bytes)
                return failure()
            }
        }
        return raw.write(key, bytes)
    }

    override fun read(key: String): Outcome<ByteArray?> =
        if ((fault == "policy_read" && key == PolicyStore.KEY) || (fault == "readback" && bookWritten && key == SubscriptionBook.KEY)) {
            Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
        } else {
            raw.read(key)
        }

    override fun delete(key: String): Outcome<Unit> = when {
        fault == "blocked_rollback" && key == ActivationStore.KEY -> failure()
        fault == "drop_cleanup" && key == SubscriptionCommitJournal.KEY -> Outcome.Success(Unit)
        else -> raw.delete(key)
    }

    private fun failure() = Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
}
