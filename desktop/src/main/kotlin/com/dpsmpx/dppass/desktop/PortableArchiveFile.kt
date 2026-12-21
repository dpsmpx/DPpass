package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.ReadableByteChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes

/** Only encrypted bytes touch the filesystem. Never replace an existing backup. */
internal object PortableArchiveFile {
    fun read(path: Path, limit: Int = PortableArchiveCipher.MAX_ARCHIVE_BYTES): ByteArray? {
        require(limit in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES)
        return try {
            val before = attributes(path)
            if (!before.isRegularFile || before.size() !in 1L..limit.toLong()) return null
            FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                if (channel.size() != before.size() || !sameSnapshot(before, attributes(path))) return null
                val bytes = readExact(channel, before.size().toInt()) ?: return null
                try {
                    if (channel.size() != before.size() || !sameSnapshot(before, attributes(path))) {
                        bytes.fill(0)
                        return null
                    }
                    bytes
                } catch (_: Exception) {
                    bytes.fill(0)
                    null
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun attributes(path: Path): BasicFileAttributes =
        Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)

    private fun sameSnapshot(before: BasicFileAttributes, after: BasicFileAttributes): Boolean =
        after.isRegularFile && before.size() == after.size() &&
            before.fileKey() == after.fileKey() && before.lastModifiedTime() == after.lastModifiedTime() &&
            before.creationTime() == after.creationTime()

    /** Exact-length read; a zero-progress channel or trailing byte is not a valid snapshot. */
    internal fun readExact(channel: ReadableByteChannel, expected: Int): ByteArray? {
        require(expected in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES)
        val bytes = ByteArray(expected)
        var complete = false
        try {
            val buffer = ByteBuffer.wrap(bytes)
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) <= 0) return null
            }
            if (channel.read(ByteBuffer.allocate(1)) != -1) return null
            complete = true
            return bytes
        } finally {
            if (!complete) bytes.fill(0)
        }
    }

    enum class WriteResult { VERIFIED, WRITE_UNCONFIRMED, READBACK_UNCONFIRMED }

    /** Compare an exact encrypted snapshot without allocating another full archive. */
    internal fun matches(channel: ReadableByteChannel, expected: ByteArray): Boolean {
        if (expected.size !in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES) return false
        val buffer = ByteBuffer.allocate(8192)
        try {
            var offset = 0
            while (offset < expected.size) {
                buffer.clear()
                buffer.limit(minOf(buffer.capacity(), expected.size - offset))
                val count = channel.read(buffer)
                if (count <= 0) return false
                for (i in 0 until count) {
                    if (buffer.get(i) != expected[offset + i]) return false
                }
                offset += count
            }
            return channel.read(ByteBuffer.allocate(1)) == -1
        } finally {
            buffer.array().fill(0)
        }
    }

    private fun matchesFile(path: Path, encrypted: ByteArray): Boolean = try {
        val before = attributes(path)
        if (!before.isRegularFile || before.size() != encrypted.size.toLong()) {
            false
        } else {
            FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                channel.size() == before.size() && sameSnapshot(before, attributes(path)) &&
                    matches(channel, encrypted) && channel.size() == before.size() &&
                    sameSnapshot(before, attributes(path))
            }
        }
    } catch (_: Exception) {
        false
    }

    fun writeNew(path: Path, encrypted: ByteArray): Boolean = writeVerified(path, encrypted) == WriteResult.VERIFIED

    private fun writeEncrypted(channel: FileChannel, encrypted: ByteArray): Boolean {
        val bytes = ByteBuffer.wrap(encrypted)
        while (bytes.hasRemaining()) {
            if (channel.write(bytes) <= 0) return false
        }
        channel.force(true)
        return true
    }

    /** Fallback for filesystems without links. Never truncate or delete the target. */
    private fun writeExclusive(target: Path, encrypted: ByteArray): WriteResult {
        try {
            FileChannel.open(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                if (!writeEncrypted(channel, encrypted)) return WriteResult.WRITE_UNCONFIRMED
            }
        } catch (_: Exception) {
            return WriteResult.WRITE_UNCONFIRMED
        }
        return if (matchesFile(target, encrypted)) WriteResult.VERIFIED else WriteResult.READBACK_UNCONFIRMED
    }

    /** Publish only after verifying the temporary snapshot. Link or CREATE_NEW refuses concurrent names. */
    internal fun publishNew(
        temporary: Path,
        target: Path,
        encrypted: ByteArray,
        createLink: (Path, Path) -> Unit = { link, existing -> Files.createLink(link, existing) },
    ): WriteResult {
        if (encrypted.size !in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES) return WriteResult.WRITE_UNCONFIRMED
        try {
            createLink(target, temporary)
        } catch (_: FileAlreadyExistsException) {
            return WriteResult.WRITE_UNCONFIRMED
        } catch (_: UnsupportedOperationException) {
            return writeExclusive(target, encrypted)
        } catch (_: IOException) {
            return writeExclusive(target, encrypted)
        }
        return if (matchesFile(target, encrypted)) WriteResult.VERIFIED else WriteResult.READBACK_UNCONFIRMED
    }

    fun writeVerified(path: Path, encrypted: ByteArray): WriteResult {
        if (encrypted.size !in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES) return WriteResult.WRITE_UNCONFIRMED
        val target = path.toAbsolutePath().normalize()
        val parent = target.parent ?: return WriteResult.WRITE_UNCONFIRMED
        var result = WriteResult.WRITE_UNCONFIRMED
        return try {
            val temporary = Files.createTempFile(parent, ".dppsub-", ".tmp")
            try {
                FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                    if (!writeEncrypted(channel, encrypted)) return WriteResult.WRITE_UNCONFIRMED
                }
                if (!matchesFile(temporary, encrypted)) return WriteResult.WRITE_UNCONFIRMED
                result = publishNew(temporary, target, encrypted)
                result
            } finally {
                Files.deleteIfExists(temporary)
            }
        } catch (_: Exception) {
            if (result == WriteResult.WRITE_UNCONFIRMED) result else WriteResult.READBACK_UNCONFIRMED
        }
    }
}
