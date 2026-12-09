package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.ReadableByteChannel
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

    fun writeNew(path: Path, encrypted: ByteArray): Boolean {
        if (encrypted.isEmpty() || encrypted.size > PortableArchiveCipher.MAX_ARCHIVE_BYTES) return false
        val target = path.toAbsolutePath().normalize()
        val parent = target.parent ?: return false
        return try {
            val temporary = Files.createTempFile(parent, ".dppsub-", ".tmp")
            try {
                FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                    val bytes = ByteBuffer.wrap(encrypted)
                    while (bytes.hasRemaining()) channel.write(bytes)
                    channel.force(true)
                }
                // No REPLACE_EXISTING or ATOMIC_MOVE (whose replacement
                // semantics are provider-specific). The temp is on the same
                // filesystem; existing paths, including symlinks, are refused.
                Files.move(temporary, target)
                true
            } finally {
                Files.deleteIfExists(temporary)
            }
        } catch (_: Exception) {
            false
        }
    }
}
