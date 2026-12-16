package com.dpsmpx.dppass.storage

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
    private val slot = (rootPath.hashCode() and Int.MAX_VALUE) % ROOT_LOCKS.size
    private val rootLock = ROOT_LOCKS[slot]

    // D-211. Замок всей операции с конвертом берётся до файловых замков.
    // Два объекта для одного каталога не должны выпускать разные ключи.
    internal val envelopeLock = ENVELOPE_LOCKS[slot]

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

            // До каждого спуска StorageKeys проверяет весь путь, включая предел глубины.
            fun visit(path: Path, relative: String) {
                Files.newDirectoryStream(path).use { entries ->
                    for (entry in entries) {
                        val name = entry.fileName.toString()
                        // Temporary files are not committed blobs.
                        if (name.startsWith(".")) continue
                        val key = if (relative.isEmpty()) name else "$relative/$name"
                        val attr = attributes(entry) ?: throw IOException("запись исчезла при перечислении")
                        if (!StorageKeys.isValid(key)) throw IOException("недопустимое имя записи хранилища")
                        when {
                            attr.isDirectory -> visit(entry, key)
                            attr.isRegularFile -> if (key.startsWith(prefix)) out += key
                            else -> throw IOException("необычный файл в хранилище")
                        }
                    }
                }
            }
            try {
                visit(rootPath, "")
            } catch (e: java.nio.file.DirectoryIteratorException) {
                throw e.cause ?: IOException("не прочитан каталог", e)
            }
            Outcome.Success(out.sorted())
        }

    private companion object {
        val ROOT_LOCKS = Array(64) { Any() }
        val ENVELOPE_LOCKS = Array(ROOT_LOCKS.size) { Any() }
    }
}
