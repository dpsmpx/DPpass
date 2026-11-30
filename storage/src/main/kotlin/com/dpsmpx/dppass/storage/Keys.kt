package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.security.SecureRandom
import javax.crypto.AEADBadTagException

/**
 * Неизвлекаемый ключ-обёртка (на Android — ключ Keystore, `app/`).
 * Ключ данных хранилища хранится только обёрнутым им (D-19).
 *
 * Методы бросают исключения платформы — их переводит в [Outcome]
 * [WrappedKeyProvider]. Постоянный отказ (ключа больше нет, он
 * необратимо испорчен) обёртка сообщает [KeyLost]; всё прочее считается
 * временным: повторить позже.
 */
interface KeyWrapper {
    /** Есть ли ключ-обёртка. */
    fun exists(): Boolean

    /** Создать ключ-обёртку, если его нет. */
    fun create()

    fun wrap(plain: ByteArray): ByteArray

    fun unwrap(sealed: ByteArray): ByteArray

    /** Explicit recovery only, after all active encrypted records have been archived.
     * Implementations may replace a provably permanently invalid wrapper, never a usable one.
     * Missing wrappers can be created on the next ordinary access. */
    fun prepareAfterReset() = Unit

    /** Ключ-обёртка утрачен или обёрнутый ключ необратимо испорчен — само не пройдёт. */
    class KeyLost(message: String, cause: Throwable? = null) : Exception(message, cause)
}

/**
 * Ключ данных хранилища — конвертом (D-19): 32 случайных байта, на диске
 * только обёрнутые [KeyWrapper]. Ожидаемые отказы — значения (D-22):
 *
 *  * `STORAGE_DATA_KEY_UNAVAILABLE` — временный отказ (Keystore занят,
 *    ошибка ввода-вывода): ничего не записано и не запомнено, следующий
 *    вызов пробует снова;
 *  * `STORAGE_DATA_KEY_LOST` — обёрнутый ключ есть, а развернуть его
 *    нечем (ключ-обёртка утрачен) или он испорчен; или обёрнутого ключа
 *    нет, а записи есть. Новый ключ молча не создаётся: он сделал бы
 *    сохранённое нечитаемым без следа. Выход — [StorageReset] действием
 *    пользователя.
 *
 * Обёрнутый ключ пишется через [BlobStore] — на устройстве
 * [FileBlobStore]: временный файл, `fsync`, атомарная замена; обрыв
 * питания не оставит пустой ключ. Ключ, который не удалось сохранить,
 * не возвращается: зашифрованное им после перезапуска было бы не
 * прочитать.
 */
class WrappedKeyProvider(
    private val store: BlobStore,
    private val wrapper: KeyWrapper,
    /** Есть ли уже зашифрованные записи (тогда новый ключ создавать нельзя). */
    private val dataPresent: () -> Boolean,
    private val random: SecureRandom = SecureRandom(),
) : KeyProvider {
    // The same monitor covers encrypted operations and explicit recovery.
    private var cached: ByteArray? = null
    private var retired = false

    internal fun accessDenied(): Outcome.Failure? = synchronized(this) {
        if (retired) Outcome.failure(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, "хранилище закрыто до перезапуска процесса") else null
    }

    internal fun retire() = synchronized(this) {
        retired = true
        cached?.fill(0)
        cached = null
    }

    override fun key(): Outcome<ByteArray> = synchronized(this) {
        accessDenied()?.let { return it }
        cached?.let { return Outcome.Success(it.copyOf()) }
        when (val loaded = load()) {
            is Outcome.Failure -> loaded
            is Outcome.Success -> {
                cached = loaded.value.copyOf()
                loaded
            }
        }
    }

    /** Inventory includes earlier key-only archives from interrupted resets. */
    internal fun archiveKeys(): Outcome<List<String>> = store.keys("lost/")

    /** Copy the current envelope before moving any encrypted record. */
    internal fun backupForReset(prefix: String): Outcome<ByteArray?> = synchronized(this) {
        val sealed = when (val r = store.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        if (sealed != null) {
            copyForRecovery(store, "$prefix/$KEY", sealed).let { if (it is Outcome.Failure) return it }
        }
        Outcome.Success(sealed)
    }

    /** Forget the current key only if the saved envelope still matches it. */
    internal fun finishReset(prefix: String, expected: ByteArray?): Outcome<Unit> = synchronized(this) {
        val current = when (val r = store.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        if (expected == null) {
            if (current != null) return recoveryConflict()
        } else {
            if (current == null || !current.contentEquals(expected)) return recoveryConflict()
            val archived = when (val r = store.read("$prefix/$KEY")) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value
            }
            if (archived == null || !archived.contentEquals(expected)) return recoveryConflict()
        }
        // Verify archive and absence of active records before asking the platform to
        // recover its wrapper. Keep the original envelope if recovery itself fails.
        try {
            wrapper.prepareAfterReset()
        } catch (e: Exception) {
            return unavailable("ключ-обёртка не подготовлен после сброса", cause = e)
        }
        if (expected != null) {
            store.delete(KEY).let { if (it is Outcome.Failure) return it }
        }
        cached?.fill(0)
        cached = null
        Outcome.Success(Unit)
    }

    private fun load(): Outcome<ByteArray> {
        val sealed = when (val r = store.read(KEY)) {
            is Outcome.Failure -> return unavailable("обёрнутый ключ данных не прочитан", r.diagnostics)
            is Outcome.Success -> r.value
        }
        return if (sealed == null) create() else unwrap(sealed)
    }

    private fun unwrap(sealed: ByteArray): Outcome<ByteArray> {
        val dek = try {
            if (!wrapper.exists()) return lost("ключа-обёртки (Keystore) больше нет — обёрнутый им ключ данных не развернуть")
            wrapper.unwrap(sealed)
        } catch (e: KeyWrapper.KeyLost) {
            return lost("ключ данных не развернуть: ${e.message}", e)
        } catch (e: AEADBadTagException) {
            return lost("обёрнутый ключ данных испорчен или обёрнут другим ключом Keystore", e)
        } catch (e: Exception) {
            return unavailable("ключ данных сейчас не развернуть", cause = e)
        }
        return if (dek.size == KEY_BYTES) Outcome.Success(dek) else lost("развёрнутый ключ данных — ${dek.size} байт вместо $KEY_BYTES")
    }

    private fun create(): Outcome<ByteArray> {
        if (dataPresent()) {
            return lost("обёрнутого ключа данных нет, а зашифрованные записи есть — новый ключ сделал бы их нечитаемыми")
        }
        val dek = ByteArray(KEY_BYTES).also(random::nextBytes)
        val sealed = try {
            wrapper.create()
            wrapper.wrap(dek)
        } catch (e: KeyWrapper.KeyLost) {
            dek.fill(0)
            return lost("ключ данных не создан: ключ-обёртка утрачен", e)
        } catch (e: Exception) {
            dek.fill(0)
            return unavailable("ключ данных не создан", cause = e)
        }
        return when (val w = store.write(KEY, sealed)) {
            is Outcome.Failure -> {
                dek.fill(0)
                unavailable("новый ключ данных не сохранён — не используется", w.diagnostics)
            }
            is Outcome.Success -> Outcome.Success(dek)
        }
    }

    private fun unavailable(message: String, causes: List<Diagnostic> = emptyList(), cause: Throwable? = null): Outcome<ByteArray> {
        val d = cause?.let { Diagnostic.fromThrowable(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, message, it) }
            ?: Diagnostic.error(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, message)
        return Outcome.failure(d.copy(causes = d.causes + causes))
    }

    private fun lost(message: String, cause: Throwable? = null): Outcome<ByteArray> = Outcome.failure(
        cause?.let { Diagnostic.fromThrowable(DiagCode.STORAGE_DATA_KEY_LOST, message, it) }
            ?: Diagnostic.error(DiagCode.STORAGE_DATA_KEY_LOST, message),
    )

    companion object {
        /** Запись с обёрнутым ключом в своём [BlobStore]. */
        const val KEY = "dek.wrapped"
        private const val KEY_BYTES = 32
    }
}

/** Восстановление хранилища, которое не читается; подключает оболочка (на Android — `AppGraph`). */
fun interface StorageRecovery {
    /** Отложить всё сохранённое и начать с чистого; результат — куда отложено. */
    fun reset(): Outcome<String>
}

/**
 * Сброс хранилища без потери (D-19, D-06): когда сохранённое не
 * прочитать — прежде всего при `STORAGE_DATA_KEY_LOST`, — всё сохранённое
 * переносится как есть в `lost/<время>/`, обёрнутый ключ — туда же в
 * своём хранилище, и следующий доступ создаёт новый ключ. Ничего не
 * удаляется: исходники конфигураций и подписок — у пользователя, а
 * отложенное остаётся на случай, если ключ найдётся. Только действием
 * пользователя: молча хранилище не сбрасывается никогда.
 *
 * Сначала копируется конверт ключа, затем записи, только после проверки
 * остатка забывается действующий ключ. Прерванный сброс оставляет
 * частичный архив с копией конверта; новый сброс выбирает другое имя.
 */
class StorageReset(
    /** Записи как они лежат на диске — без шифрования поверх (под [EncryptingBlobStore]). */
    private val data: BlobStore,
    private val keys: WrappedKeyProvider,
    private val clock: Clock,
    /** Android retires the old graph even if recovery only partially succeeds. */
    private val retireProvider: Boolean = false,
) : StorageRecovery {
    override fun reset(): Outcome<String> = synchronized(keys) {
        if (retireProvider) keys.retire()
        val inventory = when (val k = data.keys("")) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val archivedKeys = when (val k = keys.archiveKeys()) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val occupied = (inventory + archivedKeys).asSequence()
            .filter { it.startsWith("$LOST/") }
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
        for (key in inventory.filter { !it.startsWith("$LOST/") }) {
            val bytes = when (val r = data.read(key)) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value ?: return recoveryConflict()
            }
            copyForRecovery(data, "$prefix/$key", bytes).let { if (it is Outcome.Failure) return it }
            // Verify source again before deleting; changed data remains in place.
            val current = when (val r = data.read(key)) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value
            }
            if (current == null || !current.contentEquals(bytes)) return recoveryConflict()
            data.delete(key).let { if (it is Outcome.Failure) return it }
        }
        val remaining = when (val k = data.keys("")) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        if (remaining.any { !it.startsWith("$LOST/") }) return recoveryConflict()
        return when (val r = keys.finishReset(prefix, sealed)) {
            is Outcome.Failure -> r
            is Outcome.Success -> Outcome.Success(prefix)
        }
    }

    companion object {
        /** Куда откладывается сброшенное (вне чтения ядром). */
        const val LOST = "lost"

        /** Есть ли в [data] записи, кроме отложенных; не прочитать — считать, что есть. */
        fun hasData(data: BlobStore): Boolean =
            data.keys("").valueOrNull()?.any { !it.startsWith("$LOST/") } ?: true
    }
}

private fun recoveryConflict(): Outcome.Failure =
    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "данные восстановления изменились; исходник не удалён")

/** Never replace a different archive entry; verify the copy before deletion. */
private fun copyForRecovery(store: BlobStore, target: String, bytes: ByteArray): Outcome<Unit> {
    val existing = when (val r = store.read(target)) {
        is Outcome.Failure -> return r
        is Outcome.Success -> r.value
    }
    if (existing != null) {
        if (!existing.contentEquals(bytes)) return recoveryConflict()
    } else {
        store.write(target, bytes).let { if (it is Outcome.Failure) return it }
    }
    return when (val r = store.read(target)) {
        is Outcome.Failure -> r
        is Outcome.Success -> if (r.value?.contentEquals(bytes) == true) Outcome.Success(Unit) else recoveryConflict()
    }
}
