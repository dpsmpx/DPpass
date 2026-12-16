package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Хранилище байтов по ключу (D-19). Запись — атомарная: читатель видит
 * либо старое значение, либо новое целиком, но никогда не половину.
 * Ключ — `[a-z0-9._-]` сегменты через `/`.
 */
interface BlobStore {
    fun read(key: String): Outcome<ByteArray?>
    fun write(key: String, bytes: ByteArray): Outcome<Unit>
    fun delete(key: String): Outcome<Unit>
    fun keys(prefix: String): Outcome<List<String>>
}

object StorageKeys {
    private val KEY = Regex("""[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63}){0,7}""")

    // D-204. Префикс архива не занимает два из восьми сегментов исходной записи.
    private val ARCHIVE = Regex("""^lost/[0-9]{1,19}(?:-[1-9][0-9]{0,3})?/""")

    fun isValid(key: String): Boolean {
        if (".." in key) return false
        if (KEY.matches(key)) return true
        val prefix = ARCHIVE.find(key) ?: return false
        return KEY.matches(key.substring(prefix.value.length))
    }

    fun check(key: String): Diagnostic? =
        if (isValid(key)) null else Diagnostic.error(DiagCode.STORAGE_KEY_INVALID, "недопустимый ключ хранилища")
}

class InMemoryBlobStore : BlobStore {
    private val map = sortedMapOf<String, ByteArray>()

    @Synchronized
    override fun read(key: String): Outcome<ByteArray?> =
        StorageKeys.check(key)?.let { Outcome.failure(it) } ?: Outcome.Success(map[key]?.copyOf())

    @Synchronized
    override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        map[key] = bytes.copyOf()
        return Outcome.Success(Unit)
    }

    @Synchronized
    override fun delete(key: String): Outcome<Unit> {
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        map.remove(key)
        return Outcome.Success(Unit)
    }

    @Synchronized
    override fun keys(prefix: String): Outcome<List<String>> = Outcome.Success(map.keys.filter { it.startsWith(prefix) })

    /** Сырые байты — только для тестов (проверка, что на «диске» нет открытого текста). */
    @Synchronized
    fun rawSnapshot(): Map<String, ByteArray> = map.mapValues { it.value.copyOf() }
}

/**
 * Источник ключа шифрования. На Android — [WrappedKeyProvider] с ключом
 * Keystore (`app/`); в тестах — фиксированный ключ. Отказ — значение
 * (`STORAGE_DATA_KEY_UNAVAILABLE`, `STORAGE_DATA_KEY_LOST`), а не
 * исключение: ключ бывает временно недоступен (D-22).
 */
fun interface KeyProvider {
    /** 32 байта ключа AES-256. */
    fun key(): Outcome<ByteArray>
}

/**
 * Шифрование поверх любого [BlobStore]: AES-256-GCM, случайный nonce на
 * запись, ключ хранилища как дополнительные данные (запись нельзя
 * переложить под другой ключ). На диске не бывает открытых секретов
 * (D-19); подмена или порча записи — `STORAGE_CORRUPTED`, а не мусор в
 * IR. Отказ ключа — его собственный код от [KeyProvider]: ключ один на
 * всё хранилище, и его сбой — не порча одной записи.
 */
class EncryptingBlobStore(
    private val inner: BlobStore,
    private val keys: KeyProvider,
    private val random: SecureRandom = SecureRandom(),
) : BlobStore {
    private val wrapped = keys as? WrappedKeyProvider
    private val lock = wrapped?.lock ?: keys

    private fun denied(): Outcome.Failure? = wrapped?.accessDenied()

    // SecretKeySpec копирует вход. Только WrappedKeyProvider гарантирует
    // отдельную копию для каждого вызова, чужой буфер не очищаем.
    private fun cipherKey(dataKey: ByteArray): SecretKeySpec = try {
        SecretKeySpec(dataKey, "AES")
    } finally {
        if (wrapped != null) dataKey.fill(0)
    }

    override fun read(key: String): Outcome<ByteArray?> = synchronized(lock) {
        denied()?.let { return it }
        val raw = when (val r = inner.read(key)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(null)
        }
        if (raw.size < HEADER + NONCE + TAG_BYTES || raw[0] != VERSION) {
            return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "запись «$key» повреждена или не того формата")
        }
        val dataKey = when (val k = keys.key()) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, cipherKey(dataKey), GCMParameterSpec(TAG_BYTES * 8, raw, HEADER, NONCE))
            cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
            Outcome.Success(cipher.doFinal(raw, HEADER + NONCE, raw.size - HEADER - NONCE))
        } catch (e: AEADBadTagException) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "запись «$key» не прошла проверку целостности")
        } catch (e: java.security.GeneralSecurityException) {
            Outcome.failure(Diagnostic.fromThrowable(DiagCode.STORAGE_READ_FAILED, "не расшифрована запись «$key»", e))
        }
    }

    override fun write(key: String, bytes: ByteArray): Outcome<Unit> = synchronized(lock) {
        denied()?.let { return it }
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        val dataKey = when (val k = keys.key()) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val nonce = ByteArray(NONCE).also(random::nextBytes)
        val sealed = try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, cipherKey(dataKey), GCMParameterSpec(TAG_BYTES * 8, nonce))
            cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
            cipher.doFinal(bytes)
        } catch (e: java.security.GeneralSecurityException) {
            return Outcome.failure(Diagnostic.fromThrowable(DiagCode.STORAGE_WRITE_FAILED, "не зашифрована запись «$key»", e))
        }
        return inner.write(key, byteArrayOf(VERSION) + nonce + sealed)
    }

    override fun delete(key: String): Outcome<Unit> = synchronized(lock) {
        denied()?.let { return it }
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        when (val allowed = wrapped?.mayDelete()) {
            is Outcome.Failure -> return allowed
            is Outcome.Success -> if (!allowed.value) return Outcome.Success(Unit)
            null -> Unit
        }
        inner.delete(key)
    }

    override fun keys(prefix: String): Outcome<List<String>> = synchronized(lock) { denied() ?: inner.keys(prefix) }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val HEADER = 1
        const val NONCE = 12
        const val TAG_BYTES = 16
    }
}
