package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine
import com.dpsmpx.dppass.subscriptions.SubscriptionCodec
import com.dpsmpx.dppass.subscriptions.SubscriptionsState

/**
 * Хранение подписок одной записью `subscriptions/state` (D-36):
 * атомарно (от [BlobStore]), в зашифрованном хранилище на устройстве
 * (D-19). Не прочиталось — исходник уходит в карантин, а не затирается.
 */
class SubscriptionBook(private val blobs: BlobStore, private val quarantine: Quarantine) {
    fun load(): Outcome<SubscriptionsState> {
        // A cold reader must not cache either side of an interrupted commit.
        // Activation restore owns recovery; book readers never undo a live write.
        val ready = SubscriptionCommitJournal(blobs).requireClear()
        if (ready is Outcome.Failure) return ready
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(SubscriptionsState.EMPTY)
        }
        return when (val parsed = SubscriptionCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("subscriptions", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "подписки не прочитаны и не сохранены в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
                is Outcome.Success -> Outcome.Success(
                    SubscriptionsState.EMPTY,
                    listOf(
                        Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "подписки не прочитаны; исходник сохранён в карантин, начато с пустого")
                            .copy(causes = parsed.diagnostics),
                    ),
                )
            }
        }
    }

    /** Import never quarantines or overwrites an unreadable book. */
    internal fun loadForPortable(): Outcome<SubscriptionsState> {
        val clear = SubscriptionCommitJournal(blobs).requireClear()
        if (clear is Outcome.Failure) return clear
        val read = blobs.read(KEY)
        if (read is Outcome.Failure) return read
        val bytes = read.valueOrNull() ?: return Outcome.Success(SubscriptionsState.EMPTY)
        return try {
            SubscriptionCodec.read(bytes.decodeToString(throwOnInvalidSequence = true))
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "книга подписок не прошла проверку импорта")
        }
    }

    fun save(state: SubscriptionsState): Outcome<Unit> {
        val ready = SubscriptionCommitJournal(blobs).requireClear()
        if (ready is Outcome.Failure) return ready
        val bytes = encode(state)
        return try {
            saveVerified(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    /** D-213. При самостоятельной записи согласия проверяем саму книгу до обновления кеша. */
    private fun saveVerified(bytes: ByteArray): Outcome<Unit> {
        val written = blobs.write(KEY, bytes)
        val actual = blobs.read(KEY)
        if (actual is Outcome.Failure) return Outcome.Failure(written.diagnostics + actual.diagnostics)
        if (!bytes.contentEquals(actual.valueOrNull())) {
            return if (written is Outcome.Failure) written else Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "запись книги подписок не подтверждена")
        }
        if (written is Outcome.Success) return written
        val note = Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, "книга подписок подтверждена после сообщения об ошибке")
        return Outcome.Success(Unit, listOf(note.copy(causes = written.diagnostics)))
    }

    internal fun encode(state: SubscriptionsState): ByteArray = SubscriptionCodec.write(state).toByteArray(Charsets.UTF_8)

    internal fun saveRelated(bytes: ByteArray): Outcome<Unit> = blobs.write(KEY, bytes)

    companion object {
        const val KEY: String = "subscriptions/state"
    }
}
