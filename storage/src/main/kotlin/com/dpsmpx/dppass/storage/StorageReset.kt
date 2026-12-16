package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map

/** Восстановление хранилища, которое не читается; подключает оболочка (на Android — `AppGraph`). */
fun interface StorageRecovery {
    /** Отложить всё сохранённое и начать с чистого; результат — куда отложено. */
    fun reset(): Outcome<String>
}

/**
 * Сброс хранилища без потери (D-19, D-06): когда сохранённое не
 * прочитать — прежде всего при `STORAGE_DATA_KEY_LOST`, — всё сохранённое
 * переносится как есть в `lost/<время>/`, обёрнутый ключ — туда же в
 * своём хранилище. Следующий доступ создаёт новый ключ. Копии остаются
 * на случай, если ключ найдётся. Только по решению пользователя.
 *
 * D-204. До первого удаления сверяем все копии и конверт. Если
 * копирование прервано, исходники на месте. Если прервано удаление,
 * остаётся полный архив. Повторный сброс выбирает другое имя.
 */
class StorageReset(
    /** Записи как они лежат на диске — без шифрования поверх (под [EncryptingBlobStore]). */
    private val data: BlobStore,
    private val keys: WrappedKeyProvider,
    private val clock: Clock,
    /** На Android прежний граф закрывается даже при частичном сбросе. */
    private val retireProvider: Boolean = false,
) : StorageRecovery {
    override fun reset(): Outcome<String> = synchronized(keys.lock) {
        if (retireProvider) keys.retire() else keys.invalidateCachedKey()
        val inventory = when (val k = data.keys("")) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val archivedKeys = when (val k = keys.archiveKeys()) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val occupied = (inventory + archivedKeys).asSequence()
            .filter(::isArchived)
            .map { it.substringAfter('/').substringBefore('/') }.toSet()
        val timestamp = clock.nowMillis().coerceAtLeast(0).toString()
        val id = (0..1023).asSequence().map { if (it == 0) timestamp else "$timestamp-$it" }
            .firstOrNull { it !in occupied }
            ?: return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "не найдено свободное имя архива восстановления")
        val prefix = "$LOST/$id"
        val sealed = when (val backup = keys.backupForReset(prefix)) {
            is Outcome.Failure -> return backup
            is Outcome.Success -> backup.value
        }
        val active = inventory.filterNot(::isArchived)
        for (key in active) {
            val bytes = when (val r = data.read(key)) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value ?: return recoveryConflict()
            }
            stageCopy(data, "$prefix/$key", bytes).let { if (it is Outcome.Failure) return it }
        }
        verifySnapshot(active, prefix).let { if (it is Outcome.Failure) return it }
        keys.verifyEnvelope(prefix, sealed).let { if (it is Outcome.Failure) return it }
        for (key in active) {
            // Следующая запись могла измениться после общей сверки.
            keys.verifyEnvelope(prefix, sealed).let { if (it is Outcome.Failure) return it }
            verifyPair(key, prefix).let { if (it is Outcome.Failure) return it }
            data.delete(key).let { if (it is Outcome.Failure) return it }
        }
        val remaining = when (val k = data.keys("")) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        if (remaining.any { !isArchived(it) }) return recoveryConflict()
        return when (val r = keys.finishReset(prefix, sealed, data)) {
            is Outcome.Failure -> r
            is Outcome.Success -> Outcome.Success(prefix)
        }
    }

    /** До первого удаления сверяем все копии, включая изменения при записи последней. */
    private fun verifySnapshot(active: List<String>, prefix: String): Outcome<Unit> {
        val records = when (val inventory = data.keys("")) {
            is Outcome.Failure -> return inventory
            is Outcome.Success -> inventory.value
        }
        val expected = active.toSet()
        val copies = records.filter { it.startsWith("$prefix/") }.map { it.removePrefix("$prefix/") }
        if (records.filterNot(::isArchived).toSet() != expected || copies.toSet() != expected) return recoveryConflict()
        for (key in active) {
            verifyPair(key, prefix).let { if (it is Outcome.Failure) return it }
        }
        return Outcome.Success(Unit)
    }

    private fun verifyPair(key: String, prefix: String): Outcome<Unit> {
        val bytes = when (val source = data.read(key)) {
            is Outcome.Failure -> return source
            is Outcome.Success -> source.value ?: return recoveryConflict()
        }
        return verifyCopy(data, "$prefix/$key", bytes)
    }

    companion object {
        /** Куда откладывается сброшенное (вне чтения ядром). */
        const val LOST = "lost"

        internal fun isArchived(key: String): Boolean = key.startsWith("$LOST/")

        internal fun inspectData(data: BlobStore): Outcome<Boolean> =
            data.keys("").map { records -> records.any { !isArchived(it) } }

        /** Консервативная проверка для вызывающего, которому достаточно запрета на создание ключа. */
        fun hasData(data: BlobStore): Boolean = inspectData(data).valueOrNull() ?: true
    }
}

internal fun recoveryConflict(): Outcome.Failure =
    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "данные восстановления изменились, очистка остановлена")

/** Конверт сверяется сразу, ещё до копирования данных. */
internal fun copyForRecovery(store: BlobStore, target: String, bytes: ByteArray): Outcome<Unit> {
    stageCopy(store, target, bytes).let { if (it is Outcome.Failure) return it }
    return verifyCopy(store, target, bytes)
}

/** Не затираем архивные записи с другим содержимым. */
private fun stageCopy(store: BlobStore, target: String, bytes: ByteArray): Outcome<Unit> {
    val existing = when (val r = store.read(target)) {
        is Outcome.Failure -> return r
        is Outcome.Success -> r.value
    }
    if (existing == null) return store.write(target, bytes)
    return if (existing.contentEquals(bytes)) Outcome.Success(Unit) else recoveryConflict()
}

private fun verifyCopy(store: BlobStore, target: String, bytes: ByteArray): Outcome<Unit> = when (val r = store.read(target)) {
    is Outcome.Failure -> r
    is Outcome.Success -> if (r.value?.contentEquals(bytes) == true) Outcome.Success(Unit) else recoveryConflict()
}
