package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine

/**
 * Хранение состояния активации одной записью (атомарность — от
 * [BlobStore]). Конфигурации внутри — документом DPpass с секретами:
 * на Android хранилище шифрованное (D-19).
 */
class ActivationStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    private val journal = ActivationCommitJournal(blobs)

    fun save(s: ActivationState): Outcome<Unit> {
        val ready = journal.requireClear()
        if (ready is Outcome.Failure) return ready
        val bytes = ActivationCodec.encode(s)
        return try {
            blobs.writeVerified(KEY, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    /** В журнал и в хранилище идут одни и те же байты, без повторного обхода конфигураций. */
    internal fun commitRelated(
        state: ActivationState,
        related: ByteArray,
        writeRelated: () -> Outcome<Unit>,
        target: ActivationUndo.Target,
        strict: Boolean,
    ): Outcome<ActivationUndo.PairState> = journal.commit(ActivationCodec.encode(state), related, writeRelated, strict, target)

    /** Read-only import admission: no quarantine, no implicit journal recovery. */
    internal fun loadForPortable(): Outcome<ActivationState> {
        val clear = journal.requireClear()
        if (clear is Outcome.Failure) return clear
        val bytes = blobs.read(KEY)
        if (bytes is Outcome.Failure) return bytes
        val raw = bytes.valueOrNull() ?: return Outcome.Success(ActivationState.EMPTY)
        return try {
            ActivationCodec.parse(raw)
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "состояние активации не прошло проверку импорта")
        }
    }

    fun load(): Outcome<ActivationState> {
        val recovered = journal.recover()
        if (recovered is Outcome.Failure) return recovered
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(ActivationState.EMPTY, recovered.diagnostics)
        }
        val parsed = ActivationCodec.parse(bytes)
        if (parsed is Outcome.Failure) {
            val reason = parsed.errors.first()
            // Начать с пустого можно, только когда исходник сохранён (D-06); не сохранился — читать нечего и писать нельзя.
            val kept = quarantine.keep("activation", bytes, reason)
            if (kept is Outcome.Failure) {
                return Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "состояние активации не прочитано и не сохранено в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
            }
            return Outcome.Success(
                ActivationState.EMPTY,
                recovered.diagnostics + listOf(
                    Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "состояние активации не прочитано; исходник сохранён в карантин, начато с пустого")
                        .copy(causes = parsed.diagnostics),
                ),
            )
        }
        return Outcome.Success(parsed.valueOrNull()!!, recovered.diagnostics + parsed.diagnostics)
    }

    companion object {
        const val KEY: String = "activation/state"

        fun checksumOf(ir: ConfigIr): String = Checksums.sha256(ConfigWriter.write(ir, ConfigWriter.Mode.FULL))
    }
}
