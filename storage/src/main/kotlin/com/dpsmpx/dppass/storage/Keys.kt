package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import java.security.MessageDigest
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

    // D-211. Создание ключа, зашифрованная операция и сброс не пересекаются.
    internal val lock: Any = (store as? FileBlobStore)?.envelopeLock ?: store

    private class Cached(val dek: ByteArray, val envelope: ByteArray)

    private var cached: Cached? = null
    private var retired = false

    internal fun accessDenied(): Outcome.Failure? = synchronized(lock) {
        if (retired) Outcome.failure(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, "хранилище закрыто до перезапуска процесса") else null
    }

    internal fun retire() = synchronized(lock) {
        retired = true
        invalidateCachedKey()
    }

    internal fun invalidateCachedKey() = synchronized(lock) {
        cached?.dek?.fill(0)
        cached?.envelope?.fill(0)
        cached = null
    }

    override fun key(): Outcome<ByteArray> = synchronized(lock) {
        resolve(createIfEmpty = true).map { checkNotNull(it).dek.copyOf() }
    }

    /** Удаление в пустом хранилище не создаёт конверт. */
    internal fun mayDelete(): Outcome<Boolean> = synchronized(lock) {
        resolve(createIfEmpty = false).map { it != null }
    }

    /** Учитываем и незавершённые архивы, где есть только конверт. */
    internal fun archiveKeys(): Outcome<List<String>> = store.keys("lost/")

    /** Конверт сохраняем перед копированием записей. */
    internal fun backupForReset(prefix: String): Outcome<ByteArray?> = synchronized(lock) {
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
    internal fun verifyEnvelope(prefix: String, expected: ByteArray?): Outcome<Unit> = synchronized(lock) {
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

    internal fun finishReset(prefix: String, expected: ByteArray?, data: BlobStore): Outcome<Unit> = synchronized(lock) {
        verifyEnvelope(prefix, expected).let { if (it is Outcome.Failure) return it }
        // При сбое платформы сохраняем прежний конверт.
        try {
            wrapper.prepareAfterReset()
        } catch (e: Exception) {
            return unavailable("ключ-обёртка не подготовлен после сброса", cause = e)
        }
        // За время обращения к платформе могли появиться новые записи.
        when (val records = StorageReset.inspectData(data)) {
            is Outcome.Failure -> return records
            is Outcome.Success -> if (records.value) return recoveryConflict()
        }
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

    /** Проверяем байты конверта при каждом доступе, не вызывая Keystore на горячем пути. */
    private fun resolve(createIfEmpty: Boolean): Outcome<Cached?> {
        accessDenied()?.let { return it }
        val sealed = when (val r = store.read(KEY)) {
            is Outcome.Failure -> return unavailable("обёрнутый ключ данных не прочитан", r.diagnostics)
            is Outcome.Success -> r.value
        }
        val known = cached
        if (sealed == null) {
            requireEmptyData()?.let { return it }
            if (known != null) return unavailable("конверт открытого хранилища исчез")
            if (!createIfEmpty) return Outcome.Success(null)
            return create().also { if (it is Outcome.Success) cached = it.value }
        }
        if (known != null) {
            if (!MessageDigest.isEqual(known.envelope, sealed)) return unavailable("конверт открытого хранилища изменился")
            return Outcome.Success(known)
        }
        val dek = when (val decoded = unwrap(sealed)) {
            is Outcome.Failure -> return decoded
            is Outcome.Success -> decoded.value
        }
        // Платформенный вызов мог завершиться уже после замены конверта.
        verifyStored(sealed)?.let {
            dek.fill(0)
            return it
        }
        val loaded = Cached(dek, sealed.copyOf())
        cached = loaded
        return Outcome.Success(loaded)
    }

    private fun verifyStored(expected: ByteArray): Outcome.Failure? {
        val persisted = when (val result = store.read(KEY)) {
            is Outcome.Failure -> return unavailable("конверт не удалось проверить", result.diagnostics)
            is Outcome.Success -> result.value
        }
        return if (persisted != null && MessageDigest.isEqual(expected, persisted)) null else unavailable("конверт не подтверждён")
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

    private fun requireEmptyData(): Outcome.Failure? = when (val records = inventory()) {
        is Outcome.Failure -> unavailable("не удалось проверить наличие зашифрованных записей", records.diagnostics)
        is Outcome.Success -> if (records.value) lost("обёрнутого ключа данных нет, а зашифрованные записи есть") else null
    }

    private fun create(): Outcome<Cached> {
        val dek = ByteArray(KEY_BYTES)
        try {
            val sealed = try {
                random.nextBytes(dek)
                wrapper.create()
                wrapper.wrap(dek)
            } catch (e: KeyWrapper.KeyLost) {
                return lost("ключ данных не создан: ключ-обёртка утрачен", e)
            } catch (e: Exception) {
                return unavailable("ключ данных не создан", cause = e)
            }
            // До первого сохранения проверяем, что при следующем запуске
            // обёртка сможет вернуть именно предложенный ей ключ.
            val recovered = try {
                if (!wrapper.exists()) return unavailable("ключ-обёртка не подтверждён")
                wrapper.unwrap(sealed)
            } catch (e: Exception) {
                return unavailable("новый конверт не прошёл проверку", cause = e)
            }
            try {
                if (!MessageDigest.isEqual(dek, recovered)) return unavailable("новый конверт вернул другой ключ")
            } finally {
                if (recovered !== sealed && recovered !== dek) recovered.fill(0)
            }
            when (val existing = store.read(KEY)) {
                is Outcome.Failure -> return unavailable("не удалось повторно проверить конверт", existing.diagnostics)
                is Outcome.Success -> if (existing.value != null) return unavailable("во время создания появился другой конверт")
            }
            requireEmptyData()?.let { return it }
            val written = store.write(KEY, sealed)
            if (written is Outcome.Failure) return unavailable("новый ключ данных не сохранён — не используется", written.diagnostics)
            verifyStored(sealed)?.let { return it }
            return Outcome.Success(Cached(dek.copyOf(), sealed.copyOf()))
        } finally {
            dek.fill(0)
        }
    }

    private fun unavailable(message: String, causes: List<Diagnostic> = emptyList(), cause: Throwable? = null): Outcome.Failure {
        val d = cause?.let { Diagnostic.fromThrowable(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, message, it) }
            ?: Diagnostic.error(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, message)
        return Outcome.failure(d.copy(causes = d.causes + causes))
    }

    private fun lost(message: String, cause: Throwable? = null): Outcome.Failure = Outcome.failure(
        cause?.let { Diagnostic.fromThrowable(DiagCode.STORAGE_DATA_KEY_LOST, message, it) }
            ?: Diagnostic.error(DiagCode.STORAGE_DATA_KEY_LOST, message),
    )

    companion object {
        /** Запись с обёрнутым ключом в своём [BlobStore]. */
        const val KEY = "dek.wrapped"
        private const val KEY_BYTES = 32
    }
}
