package com.dpsmpx.dppass.app

import java.io.File
import java.io.FileOutputStream
import java.io.IOException

/** Same-directory replacement under the caller's storage lock.
 * Sync the new file before publishing its name. A failure must never
 * acknowledge an unwritten snapshot. Directory fsync is not provided here.
 */
internal object ModelSnapshotFile {
    /** Enforce the actual bytes-read bound, not only a pre-read file size. */
    fun readBounded(source: File, maxBytes: Int): ByteArray? {
        require(maxBytes in 1 until Int.MAX_VALUE)
        return try {
            if (!source.isFile || source.length() !in 1L..maxBytes.toLong()) return null
            source.inputStream().use { it.readWithin(maxBytes)?.takeIf(ByteArray::isNotEmpty) }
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
        if (raw.isEmpty() || raw.size > maxBytes) return false
        val current = readBounded(dest, maxBytes) ?: return false
        return current.contentEquals(expected) && replace(dest, raw)
    }

    fun replace(dest: File, raw: ByteArray): Boolean {
        val dir = dest.parentFile ?: return false
        var pending: File? = null
        return try {
            if (!dir.isDirectory && !dir.mkdirs() && !dir.isDirectory) return false
            val temp = File.createTempFile(".model-", ".pending", dir)
            pending = temp
            FileOutputStream(temp).use { output ->
                output.write(raw)
                output.fd.sync()
            }
            // Same-filesystem rename; do not remove the old file first.
            temp.renameTo(dest)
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
