package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.ActivationUndo.PairState
import com.dpsmpx.dppass.connection.ActivationUndo.Target
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.storage.BlobStore

/**
 * Журнал отката активации с подписками или политикой (D-212, D-214). Под замком
 * активации сверяем именно подготовленный журнал, включая путь без перезапуска.
 */
internal class ActivationCommitJournal(private val blobs: BlobStore) {
    private fun blocked(): Outcome.Failure = Outcome.failure(
        DiagCode.STORAGE_WRITE_FAILED, "незавершённая запись активации; требуется восстановление хранилища",
    )

    fun requireClear(): Outcome<Unit> = when (val r = blobs.read(KEY)) {
        is Outcome.Failure -> r
        is Outcome.Success -> if (r.value == null) Outcome.Success(Unit) else blocked()
    }

    fun prepare(activation: ByteArray, related: ByteArray, target: Target = Target.BOOK): Outcome<ActivationUndo> {
        val clear = requireClear()
        if (clear is Outcome.Failure) return clear
        val old = blobs.read(ActivationStore.KEY)
        if (old is Outcome.Failure) return old
        val oldRelated = blobs.read(target.key)
        if (oldRelated is Outcome.Failure) return oldRelated
        val undo = ActivationUndo.create(target, old.valueOrNull(), activation, oldRelated.valueOrNull(), related)
        val written = blobs.write(KEY, undo.bytes)
        if (written is Outcome.Failure) return written
        return verifyJournal(undo).map { undo }
    }

    private fun verifyJournal(undo: ActivationUndo): Outcome<Unit> = when (val actual = blobs.read(KEY)) {
        is Outcome.Failure -> actual
        is Outcome.Success -> if (undo.bytes.contentEquals(actual.value)) Outcome.Success(Unit) else blocked()
    }

    /** Проверяем журнал последним, до любого следующего изменения. */
    private fun inspect(undo: ActivationUndo): Outcome<PairState> {
        val activation = blobs.read(ActivationStore.KEY)
        if (activation is Outcome.Failure) return activation
        val related = blobs.read(undo.target.key)
        if (related is Outcome.Failure) return related
        val pair = undo.classify(activation.valueOrNull(), related.valueOrNull())
        if (pair == PairState.UNKNOWN) return blocked()
        return verifyJournal(undo).map { pair }
    }

    fun commit(
        activation: ByteArray,
        related: ByteArray,
        writeRelated: () -> Outcome<Unit>,
        strict: Boolean,
        target: Target,
    ): Outcome<PairState> {
        val undo = when (val prepared = prepare(activation, related, target)) {
            is Outcome.Failure -> return prepared
            is Outcome.Success -> prepared.value
        }
        val written = blobs.write(ActivationStore.KEY, activation)
        val first = when (val verified = inspect(undo)) {
            is Outcome.Failure -> return Outcome.Failure(written.diagnostics + verified.diagnostics)
            is Outcome.Success -> verified.value
        }
        // Совпадающая вторая запись уже подтверждает новую пару. Старую пару не трогаем.
        val attempted = written is Outcome.Success && first == PairState.ACTIVATION_ONLY
        val saved = if (attempted) {
            try {
                writeRelated()
            } catch (_: Exception) {
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "связанная запись не сохранена")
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
        val result = when (val resolved = reconcile(undo, pair, allowPartial = attempted && !strict && target == Target.BOOK)) {
            is Outcome.Failure -> return Outcome.Failure(saved.diagnostics + resolved.diagnostics)
            is Outcome.Success -> resolved
        }
        if (result.value == PairState.OLD) {
            val errors = if (saved is Outcome.Failure) saved else Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "совместная запись не подтверждена")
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
        val undo = ActivationUndo.decode(bytes) ?: return blocked()
        return when (val pair = inspect(undo)) {
            is Outcome.Failure -> pair
            is Outcome.Success -> when (val result = reconcile(undo, pair.value, allowPartial = false)) {
                is Outcome.Failure -> result
                is Outcome.Success -> Outcome.Success(Unit, result.diagnostics)
            }
        }
    }

    private fun reconcile(undo: ActivationUndo, pair: PairState, allowPartial: Boolean): Outcome<PairState> {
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
