package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import java.util.Base64

/**
 * Журнал отката активации и книги подписок (D-205). Вызывается под замком
 * активации. Если хотя бы одна запись неизвестна, ничего не затираем.
 */
internal class SubscriptionCommitJournal(private val blobs: BlobStore) {
    private fun digest(bytes: ByteArray?): String = bytes?.let { Checksums.sha256(it) } ?: "-"
    private fun blocked(): Outcome.Failure = Outcome.failure(
        DiagCode.STORAGE_WRITE_FAILED, "незавершённая запись подписки; требуется восстановление хранилища",
    )

    fun requireClear(): Outcome<Unit> = when (val r = blobs.read(KEY)) {
        is Outcome.Failure -> r
        is Outcome.Success -> if (r.value == null) Outcome.Success(Unit) else blocked()
    }

    fun prepare(activation: ByteArray, book: ByteArray): Outcome<Unit> {
        val clear = requireClear()
        if (clear is Outcome.Failure) return clear
        val old = blobs.read(ActivationStore.KEY)
        if (old is Outcome.Failure) return old
        val oldBook = blobs.read(SubscriptionBook.KEY)
        if (oldBook is Outcome.Failure) return oldBook
        val previous = old.valueOrNull()
        val doc = Json.obj(
            "format" to Json.str("subscription-undo-v1"),
            "previous" to Json.str(previous?.let { Base64.getEncoder().encodeToString(it) } ?: "-"),
            "old_activation" to Json.str(digest(previous)),
            "new_activation" to Json.str(digest(activation)),
            "old_book" to Json.str(digest(oldBook.valueOrNull())),
            "new_book" to Json.str(digest(book)),
        )
        val bytes = Json.write(doc, pretty = false).encodeToByteArray()
        val written = blobs.write(KEY, bytes)
        if (written is Outcome.Failure) return written
        return verifyJournal(bytes)
    }

    private fun verifyJournal(expected: ByteArray): Outcome<Unit> = when (val actual = blobs.read(KEY)) {
        is Outcome.Failure -> actual
        is Outcome.Success -> if (expected.contentEquals(actual.value)) Outcome.Success(Unit) else blocked()
    }

    fun finish(): Outcome<Unit> = blobs.delete(KEY)

    fun recover(): Outcome<Unit> {
        val pending = blobs.read(KEY)
        if (pending is Outcome.Failure) return pending
        val bytes = pending.valueOrNull() ?: return Outcome.Success(Unit)
        val doc = try {
            Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
        } catch (_: Exception) { null } ?: return blocked()
        fun field(name: String): String? = (doc[name] as? JsonString)?.value
        if (field("format") != "subscription-undo-v1") return blocked()
        val encoded = field("previous") ?: return blocked()
        val previous = try {
            if (encoded == "-") null else Base64.getDecoder().decode(encoded)
        } catch (_: IllegalArgumentException) { return blocked() }
        val old = field("old_activation") ?: return blocked()
        val next = field("new_activation") ?: return blocked()
        val oldBook = field("old_book") ?: return blocked()
        val newBook = field("new_book") ?: return blocked()
        val hash = Regex("[0-9a-f]{64}")
        if (digest(previous) != old || !hash.matches(next) || !hash.matches(newBook) ||
            (oldBook != "-" && !hash.matches(oldBook))
        ) {
            return blocked()
        }
        val activation = blobs.read(ActivationStore.KEY)
        if (activation is Outcome.Failure) return activation
        val book = blobs.read(SubscriptionBook.KEY)
        if (book is Outcome.Failure) return book
        val a = digest(activation.valueOrNull())
        val b = digest(book.valueOrNull())
        val committed = a == next && b == newBook
        val undone = a == old && b == oldBook
        if (!committed && !undone) {
            if (a != next || b != oldBook) return blocked()
            // Пока читали пару, журнал мог измениться. Чужой журнал не даёт права на откат.
            verifyJournal(bytes).let { if (it is Outcome.Failure) return it }
            val restored = if (previous == null) {
                blobs.delete(ActivationStore.KEY)
            } else {
                blobs.write(ActivationStore.KEY, previous)
            }
            if (restored is Outcome.Failure) return restored
            // До удаления журнала подтверждаем и возврат активации, и неизменность книги.
            val reverted = blobs.read(ActivationStore.KEY)
            if (reverted is Outcome.Failure) return reverted
            if (!previous.contentEquals(reverted.valueOrNull())) return blocked()
            val unchanged = blobs.read(SubscriptionBook.KEY)
            if (unchanged is Outcome.Failure) return unchanged
            if (digest(unchanged.valueOrNull()) != oldBook) return blocked()
        }
        val verified = verifyJournal(bytes)
        if (verified is Outcome.Failure) return verified
        // Пара уже согласована. Отказ удаления блокирует новые записи до восстановления.
        val cleanup = finish()
        return if (cleanup is Outcome.Success) {
            cleanup
        } else {
            Outcome.Success(
                Unit,
                listOf(
                    com.dpsmpx.dppass.diagnostics.Diagnostic.warning(
                        DiagCode.STORAGE_WRITE_FAILED,
                        "записи согласованы, но журнал не удалён",
                    ).copy(causes = cleanup.diagnostics),
                ),
            )
        }
    }

    companion object {
        const val KEY = "activation/subscription-undo"
    }
}
