package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.SubscriptionUndo.PairState
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.storage.BlobStore

/**
 * Журнал отката активации и книги подписок (D-205, D-212). Под замком
 * активации сверяем именно подготовленный журнал, включая путь без перезапуска.
 */
internal class SubscriptionCommitJournal(private val blobs: BlobStore) {
    private fun blocked(): Outcome.Failure = Outcome.failure(
        DiagCode.STORAGE_WRITE_FAILED, "незавершённая запись подписки; требуется восстановление хранилища",
    )

    fun requireClear(): Outcome<Unit> = when (val r = blobs.read(KEY)) {
        is Outcome.Failure -> r
        is Outcome.Success -> if (r.value == null) Outcome.Success(Unit) else blocked()
    }

    fun prepare(activation: ByteArray, book: ByteArray): Outcome<SubscriptionUndo> {
        val clear = requireClear()
        if (clear is Outcome.Failure) return clear
        val old = blobs.read(ActivationStore.KEY)
        if (old is Outcome.Failure) return old
        val oldBook = blobs.read(SubscriptionBook.KEY)
        if (oldBook is Outcome.Failure) return oldBook
        val undo = SubscriptionUndo.create(old.valueOrNull(), activation, oldBook.valueOrNull(), book)
        val written = blobs.write(KEY, undo.bytes)
        if (written is Outcome.Failure) return written
        return verifyJournal(undo).map { undo }
    }

    private fun verifyJournal(undo: SubscriptionUndo): Outcome<Unit> = when (val actual = blobs.read(KEY)) {
        is Outcome.Failure -> actual
        is Outcome.Success -> if (undo.bytes.contentEquals(actual.value)) Outcome.Success(Unit) else blocked()
    }

    /** Проверяем журнал последним, до любого следующего изменения. */
    private fun inspect(undo: SubscriptionUndo): Outcome<PairState> {
        val activation = blobs.read(ActivationStore.KEY)
        if (activation is Outcome.Failure) return activation
        val book = blobs.read(SubscriptionBook.KEY)
        if (book is Outcome.Failure) return book
        val pair = undo.classify(activation.valueOrNull(), book.valueOrNull())
        if (pair == PairState.UNKNOWN) return blocked()
        return verifyJournal(undo).map { pair }
    }

    fun commit(
        activation: ByteArray,
        book: ByteArray,
        writeBook: () -> Outcome<Unit>,
        strict: Boolean,
    ): Outcome<PairState> {
        val undo = when (val prepared = prepare(activation, book)) {
            is Outcome.Failure -> return prepared
            is Outcome.Success -> prepared.value
        }
        val written = blobs.write(ActivationStore.KEY, activation)
        val first = when (val verified = inspect(undo)) {
            is Outcome.Failure -> return Outcome.Failure(written.diagnostics + verified.diagnostics)
            is Outcome.Success -> verified.value
        }
        // Совпадающая книга уже подтверждает новую пару. Старую пару не трогаем.
        val attempted = written is Outcome.Success && first == PairState.ACTIVATION_ONLY
        val saved = if (attempted) {
            try {
                writeBook()
            } catch (_: Exception) {
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "книга подписок не сохранена")
            }
        } else {
            written
        }
        val pair = if (attempted) {
            when (val verified = inspect(undo)) {
                is Outcome.Failure -> return Outcome.Failure(saved.diagnostics + verified.diagnostics)
                is Outcome.Success -> verified.value
            }
        } else {
            first
        }
        val result = when (val resolved = reconcile(undo, pair, allowPartial = attempted && !strict)) {
            is Outcome.Failure -> return Outcome.Failure(saved.diagnostics + resolved.diagnostics)
            is Outcome.Success -> resolved
        }
        if (result.value == PairState.OLD) {
            val errors = if (saved is Outcome.Failure) saved else Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "обновление подписки не сохранилось")
            return Outcome.Failure(errors.diagnostics + result.diagnostics)
        }
        val notes = if (saved is Outcome.Failure) {
            val message = if (result.value == PairState.NEW) {
                "записи подтверждены после сообщения об ошибке"
            } else {
                "осталась прежняя книга подписок"
            }
            listOf(
                Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, message)
                    .copy(causes = saved.diagnostics),
            )
        } else {
            saved.diagnostics
        }
        return Outcome.Success(result.value, notes + result.diagnostics)
    }

    fun recover(): Outcome<Unit> {
        val pending = blobs.read(KEY)
        if (pending is Outcome.Failure) return pending
        val bytes = pending.valueOrNull() ?: return Outcome.Success(Unit)
        val undo = SubscriptionUndo.decode(bytes) ?: return blocked()
        return when (val pair = inspect(undo)) {
            is Outcome.Failure -> pair
            is Outcome.Success -> when (val result = reconcile(undo, pair.value, allowPartial = false)) {
                is Outcome.Failure -> result
                is Outcome.Success -> Outcome.Success(Unit, result.diagnostics)
            }
        }
    }

    private fun reconcile(undo: SubscriptionUndo, pair: PairState, allowPartial: Boolean): Outcome<PairState> {
        if (pair == PairState.UNKNOWN) return blocked()
        if (pair == PairState.ACTIVATION_ONLY) {
            val restored = if (undo.previous == null) {
                blobs.delete(ActivationStore.KEY)
            } else {
                blobs.write(ActivationStore.KEY, undo.previous)
            }
            val verified = inspect(undo)
            if (verified is Outcome.Failure) return Outcome.Failure(restored.diagnostics + verified.diagnostics)
            if (verified.valueOrNull() != PairState.OLD) {
                if (allowPartial && verified.valueOrNull() == PairState.ACTIVATION_ONLY) {
                    return Outcome.Success(
                        PairState.ACTIVATION_ONLY,
                        listOf(
                            Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, "сохранена только активация; откат требует восстановления")
                                .copy(causes = restored.diagnostics),
                        ),
                    )
                }
                return if (restored is Outcome.Failure) restored else blocked()
            }
        }
        val deleted = blobs.delete(KEY)
        val cleanup = if (deleted is Outcome.Failure) deleted else requireClear()
        val resolved = if (pair == PairState.NEW) pair else PairState.OLD
        return if (cleanup is Outcome.Success) {
            Outcome.Success(resolved)
        } else {
            Outcome.Success(
                resolved,
                listOf(
                    Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, "записи согласованы, но удаление журнала не подтверждено")
                        .copy(causes = cleanup.diagnostics),
                ),
            )
        }
    }

    companion object {
        const val KEY = "activation/subscription-undo"
    }
}
