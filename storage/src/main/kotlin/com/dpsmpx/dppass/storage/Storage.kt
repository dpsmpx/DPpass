package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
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

    fun isValid(key: String): Boolean = KEY.matches(key) && ".." !in key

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
 * Файлы в каталоге. Атомарность: запись во временный файл, `fsync`,
 * переименование поверх (`ATOMIC_MOVE`). Обрыв посередине оставляет
 * прежний файл нетронутым.
 */
class FileBlobStore(private val root: File) : BlobStore {
    private val rootPath = root.toPath().toAbsolutePath().normalize()

    // Windows may refuse atomic replacement while another writer or reader
    // has the destination open. Coordinate independent instances in this
    // process without retaining unbounded per-path locks.
    private val rootLock = ROOT_LOCKS[(rootPath.hashCode() and Int.MAX_VALUE) % ROOT_LOCKS.size]

    private fun attributes(path: Path): BasicFileAttributes? = try {
        Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    } catch (_: NoSuchFileException) {
        null
    }

    private fun directory(path: Path, create: Boolean): Boolean {
        val existing = attributes(path)
        if (existing != null) {
            if (!existing.isDirectory) throw IOException("ожидался каталог хранилища")
            return true
        }
        if (!create) return false
        try {
            if (path == rootPath) Files.createDirectories(path) else Files.createDirectory(path)
        } catch (_: FileAlreadyExistsException) {
            // Another writer may have created the same directory.
        }
        if (attributes(path)?.isDirectory != true) throw IOException("каталог хранилища не создан")
        return true
    }

    private fun target(key: String, create: Boolean): Path? {
        if (!directory(rootPath, create)) return null
        var parent = rootPath
        val parts = key.split('/')
        for (part in parts.dropLast(1)) {
            parent = parent.resolve(part)
            if (!directory(parent, create)) return null
        }
        return parent.resolve(parts.last())
    }

    private fun regular(path: Path): Boolean {
        val existing = attributes(path) ?: return false
        if (!existing.isRegularFile) throw IOException("ожидался обычный файл хранилища")
        return true
    }

    private inline fun <T> guarded(code: DiagCode, message: String, block: () -> Outcome<T>): Outcome<T> =
        synchronized(rootLock) {
            try {
                block()
            } catch (e: IOException) {
                Outcome.failure(Diagnostic.fromThrowable(code, message, e))
            } catch (e: SecurityException) {
                Outcome.failure(Diagnostic.fromThrowable(code, message, e))
            } catch (e: UnsupportedOperationException) {
                Outcome.failure(Diagnostic.fromThrowable(code, message, e))
            }
        }

    override fun read(key: String): Outcome<ByteArray?> {
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        return guarded(DiagCode.STORAGE_READ_FAILED, "не прочитан ключ «$key»") {
            val path = target(key, false)
            Outcome.Success(
                if (path != null && regular(path)) {
                    Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readBytes() }
                } else {
                    null
                },
            )
        }
    }

    override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        return guarded(DiagCode.STORAGE_WRITE_FAILED, "не записан ключ «$key»") {
            val path = checkNotNull(target(key, true))
            regular(path) // Reject non-regular existing targets, including dangling links.
            val temporary = Files.createTempFile(path.parent, ".${path.fileName}.", ".tmp").toFile()
            try {
                temporary.outputStream().use { out ->
                    out.write(bytes)
                    out.fd.sync()
                }
                // Preserve the existing atomic-replacement contract.
                try {
                    Files.move(temporary.toPath(), path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                } catch (e: AtomicMoveNotSupportedException) {
                    return@guarded Outcome.failure(
                        Diagnostic.fromThrowable(
                            DiagCode.STORAGE_WRITE_FAILED,
                            "файловая система не умеет атомарную замену", e,
                        ),
                    )
                }
                Outcome.Success(Unit)
            } finally {
                temporary.delete()
            }
        }
    }

    override fun delete(key: String): Outcome<Unit> {
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        return guarded(DiagCode.STORAGE_WRITE_FAILED, "не удалён ключ «$key»") {
            val path = target(key, false)
            if (path != null && regular(path)) Files.deleteIfExists(path)
            Outcome.Success(Unit)
        }
    }

    override fun keys(prefix: String): Outcome<List<String>> =
        guarded(DiagCode.STORAGE_READ_FAILED, "не прочитан список ключей хранилища") {
            if (!directory(rootPath, false)) return@guarded Outcome.Success(emptyList())
            val out = mutableListOf<String>()
            fun visit(path: Path, relative: String, depth: Int) {
                if (depth > 8) throw IOException("слишком глубокий каталог хранилища")
                Files.newDirectoryStream(path).use { entries ->
                    for (entry in entries) {
                        val name = entry.fileName.toString()
                        // Temporary files are not committed blobs.
                        if (name.startsWith(".")) continue
                        val key = if (relative.isEmpty()) name else "$relative/$name"
                        val attr = attributes(entry) ?: throw IOException("запись исчезла при перечислении")
                        if (!StorageKeys.isValid(key)) throw IOException("недопустимое имя записи хранилища")
                        when {
                            attr.isDirectory -> visit(entry, key, depth + 1)
                            attr.isRegularFile -> if (key.startsWith(prefix)) out += key
                            else -> throw IOException("необычный файл в хранилище")
                        }
                    }
                }
            }
            try {
                visit(rootPath, "", 0)
            } catch (e: java.nio.file.DirectoryIteratorException) {
                throw e.cause ?: IOException("не прочитан каталог", e)
            }
            Outcome.Success(out.sorted())
        }

    private companion object {
        val ROOT_LOCKS = Array(64) { Any() }
    }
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
    private fun denied(): Outcome.Failure? = (keys as? WrappedKeyProvider)?.accessDenied()

    override fun read(key: String): Outcome<ByteArray?> = synchronized(keys) {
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
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(TAG_BYTES * 8, raw, HEADER, NONCE))
            cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
            Outcome.Success(cipher.doFinal(raw, HEADER + NONCE, raw.size - HEADER - NONCE))
        } catch (e: AEADBadTagException) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "запись «$key» не прошла проверку целостности")
        } catch (e: java.security.GeneralSecurityException) {
            Outcome.failure(Diagnostic.fromThrowable(DiagCode.STORAGE_READ_FAILED, "не расшифрована запись «$key»", e))
        }
    }

    override fun write(key: String, bytes: ByteArray): Outcome<Unit> = synchronized(keys) {
        denied()?.let { return it }
        StorageKeys.check(key)?.let { return Outcome.failure(it) }
        val dataKey = when (val k = keys.key()) {
            is Outcome.Failure -> return k
            is Outcome.Success -> k.value
        }
        val nonce = ByteArray(NONCE).also(random::nextBytes)
        val sealed = try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
            cipher.updateAAD(key.toByteArray(Charsets.UTF_8))
            cipher.doFinal(bytes)
        } catch (e: java.security.GeneralSecurityException) {
            return Outcome.failure(Diagnostic.fromThrowable(DiagCode.STORAGE_WRITE_FAILED, "не зашифрована запись «$key»", e))
        }
        return inner.write(key, byteArrayOf(VERSION) + nonce + sealed)
    }

    override fun delete(key: String): Outcome<Unit> = synchronized(keys) { denied() ?: inner.delete(key) }

    override fun keys(prefix: String): Outcome<List<String>> = synchronized(keys) { denied() ?: inner.keys(prefix) }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val HEADER = 1
        const val NONCE = 12
        const val TAG_BYTES = 16
    }
}

/**
 * Карантин: неподдержанный или повреждённый документ сохраняется как
 * есть, с причиной, и **не заменяется** конфигурацией по умолчанию
 * (D-06). Пользователь может забрать исходник и разобраться.
 */
class Quarantine(private val store: BlobStore, private val clock: Clock) {
    fun keep(kind: String, bytes: ByteArray, reason: Diagnostic): Outcome<String> {
        val key = "quarantine/$kind-${clock.nowMillis()}"
        return when (val w = store.write("$key.data", bytes)) {
            is Outcome.Failure -> w
            is Outcome.Success -> when (val r = store.write("$key.reason", reason.render().toByteArray(Charsets.UTF_8))) {
                is Outcome.Failure -> r
                is Outcome.Success -> Outcome.Success(key)
            }
        }
    }

    fun list(): Outcome<List<String>> = when (val k = store.keys("quarantine/")) {
        is Outcome.Failure -> k
        is Outcome.Success -> Outcome.Success(k.value.filter { it.endsWith(".data") }.map { it.removeSuffix(".data") })
    }
}
