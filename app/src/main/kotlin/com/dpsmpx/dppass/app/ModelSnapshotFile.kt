package com.dpsmpx.dppass.app

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.Channels
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardOpenOption

/** Same-directory replacement under the caller's storage lock.
 * Sync the new file before publishing its name. A failure must never
 * acknowledge an unwritten snapshot. Directory fsync is not provided here.
 */
internal object ModelSnapshotFile {
    /** Enforce the actual bytes-read bound, not only a pre-read file size. */
    fun readBounded(source: File, maxBytes: Int): ByteArray? {
        require(maxBytes in 1 until Int.MAX_VALUE)
        return try {
            val path = source.toPath()
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return null
            if (Files.size(path) !in 1L..maxBytes.toLong()) return null
            Files.newByteChannel(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                Channels.newInputStream(channel).readWithin(maxBytes)?.takeIf(ByteArray::isNotEmpty)
            }
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    /** Compare exact stored bytes while the caller holds the storage lock.
     * No cross-process locking is implied.
     */
    fun replaceIfUnchanged(dest: File, expected: ByteArray, raw: ByteArray, maxBytes: Int): Boolean {
        if (raw.isEmpty() || raw.size > maxBytes || expected.isEmpty() || expected.size > maxBytes) return false
        return matches(dest, expected) && replace(dest, raw)
    }

    /** Exact streaming comparison, with a fixed-size buffer and EOF check. */
    private fun matches(source: File, expected: ByteArray): Boolean {
        return try {
            val path = source.toPath()
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return false
            if (Files.size(path) != expected.size.toLong()) return false
            Files.newByteChannel(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val input = Channels.newInputStream(channel)
                val buffer = ByteArray(minOf(8192, expected.size))
                var offset = 0
                while (offset < expected.size) {
                    val count = input.read(buffer, 0, minOf(buffer.size, expected.size - offset))
                    if (count <= 0) return false
                    for (i in 0 until count) {
                        if (buffer[i] != expected[offset + i]) return false
                    }
                    offset += count
                }
                input.read() == -1
            }
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun replace(dest: File, raw: ByteArray): Boolean {
        if (raw.isEmpty()) return false
        val dir = dest.parentFile ?: return false
        var pending: File? = null
        return try {
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return false
            val path = dest.toPath()
            if (!Files.notExists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                return false
            }
            val temp = File.createTempFile(".model-", ".pending", dir)
            pending = temp
            FileOutputStream(temp).use { output ->
                output.write(raw)
                output.fd.sync()
            }
            // Same-filesystem rename; do not remove the old file first.
            // A successful rename alone is not proof of the persisted bytes.
            // Failed readback is not a rollback; do not acknowledge the update.
            temp.renameTo(dest) && matches(dest, raw)
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        } finally {
            // Cleanup failure cannot turn an unsuccessful write into success
            // or throw through the Boolean storage API.
            pending?.let { runCatching { it.delete() } }
        }
    }
}
