package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore

/** D-213, D-214, D-216. Одиночную запись проверяем чтением до обновления кеша. */
internal fun BlobStore.writeVerified(key: String, bytes: ByteArray): Outcome<Unit> {
    val written = write(key, bytes)
    val actual = read(key)
    if (actual is Outcome.Failure) return Outcome.Failure(written.diagnostics + actual.diagnostics)
    if (!bytes.contentEquals(actual.valueOrNull())) {
        return if (written is Outcome.Failure) written else Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "запись не подтверждена")
    }
    if (written is Outcome.Success) return written
    val note = Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, "запись подтверждена после сообщения об ошибке")
    return Outcome.Success(Unit, listOf(note.copy(causes = written.diagnostics)))
}
