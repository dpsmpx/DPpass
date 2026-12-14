package com.dpsmpx.dppass.storage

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
class WrappedKeyProvider private constructor(
    private val store: BlobStore,
    private val wrapper: KeyWrapper,
    private val random: SecureRandom,
    private val inventory: () -> Outcome<Boolean>,
) : KeyProvider {
    /** D-204. Сбой чтения каталога не доказывает потерю ключа. */
    constructor(store: BlobStore, wrapper: KeyWrapper, data: BlobStore, random: SecureRandom = SecureRandom()) :
        this(store, wrapper, random, { StorageReset.inspectData(data) })

    /** Для источников, у которых признак наличия данных известен без ошибок ввода-вывода. */
    constructor(store: BlobStore, wrapper: KeyWrapper, dataPresent: () -> Boolean, random: SecureRandom = SecureRandom()) :
        this(store, wrapper, random, { Outcome.Success(dataPresent()) })

    // Общий замок для шифрования и явного сброса.
    private var cached: ByteArray? = null
    private var retired = false

    internal fun accessDenied(): Outcome.Failure? = synchronized(this) {
        if (retired) Outcome.failure(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, "хранилище закрыто до перезапуска процесса") else null
    }

    internal fun retire() = synchronized(this) {
        retired = true
        invalidateCachedKey()
    }

    internal fun invalidateCachedKey() = synchronized(this) {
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

    /** Учитываем и незавершённые архивы, где есть только конверт. */
    internal fun archiveKeys(): Outcome<List<String>> = store.keys("lost/")

    /** Конверт сохраняем перед копированием записей. */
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

    /** Проверяется до первого удаления и повторно перед сменой ключа. */
    internal fun verifyEnvelope(prefix: String, expected: ByteArray?): Outcome<Unit> = synchronized(this) {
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
        Outcome.Success(Unit)
    }

    internal fun finishReset(prefix: String, expected: ByteArray?): Outcome<Unit> = synchronized(this) {
        verifyEnvelope(prefix, expected).let { if (it is Outcome.Failure) return it }
        // При сбое платформы сохраняем прежний конверт.
        try {
            wrapper.prepareAfterReset()
        } catch (e: Exception) {
            return unavailable("ключ-обёртка не подготовлен после сброса", cause = e)
        }
        // Platform preparation may take time. Do not remove a changed envelope.
        verifyEnvelope(prefix, expected).let { if (it is Outcome.Failure) return it }
        invalidateCachedKey()
        if (expected != null) {
            store.delete(KEY).let { if (it is Outcome.Failure) return it }
            when (val remaining = store.read(KEY)) {
                is Outcome.Failure -> return unavailable("удаление конверта не подтверждено", remaining.diagnostics)
                is Outcome.Success -> if (remaining.value != null) return recoveryConflict()
            }
        }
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
        if (dek.size == KEY_BYTES) return Outcome.Success(dek)
        dek.fill(0)
        return lost("развёрнутый ключ данных — ${dek.size} байт вместо $KEY_BYTES")
    }

    private fun create(): Outcome<ByteArray> {
        val present = when (val records = inventory()) {
            is Outcome.Failure -> return unavailable("не удалось проверить наличие зашифрованных записей", records.diagnostics)
            is Outcome.Success -> records.value
        }
        if (present) {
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
        val written = store.write(KEY, sealed)
        if (written is Outcome.Failure) {
            dek.fill(0)
            return unavailable("новый ключ данных не сохранён — не используется", written.diagnostics)
        }
        // An acknowledged write is not evidence that the exact envelope is readable.
        val persisted = store.read(KEY)
        if (persisted is Outcome.Failure) {
            dek.fill(0)
            return unavailable("сохранение нового конверта не подтверждено", persisted.diagnostics)
        }
        if (persisted.valueOrNull()?.contentEquals(sealed) != true) {
            dek.fill(0)
            return unavailable("сохранение нового конверта не подтверждено")
        }
        return Outcome.Success(dek)
    }

    private fun unavailable(message: String, causes: List<Diagnostic> = emptyList(), cause: Throwable? = null): Outcome.Failure {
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
