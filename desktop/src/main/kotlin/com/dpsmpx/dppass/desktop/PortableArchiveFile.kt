package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** Only encrypted bytes touch the filesystem. Never replace an existing backup. */
internal object PortableArchiveFile {
    fun read(path: Path, limit: Int = PortableArchiveCipher.MAX_ARCHIVE_BYTES): ByteArray? {
        require(limit in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES)
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return null
        return try {
            Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                val out = ByteArrayOutputStream(minOf(limit, 8192))
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer, 0, minOf(buffer.size, limit - out.size() + 1))
                    if (count < 0) break
                    if (count == 0 || count > limit - out.size()) return null
                    out.write(buffer, 0, count)
                }
                out.toByteArray().takeIf { it.isNotEmpty() }
            }
        } catch (_: Exception) {
            null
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
