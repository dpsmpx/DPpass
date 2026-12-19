package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream

/** No provider length/extension is trusted; no plaintext is written to a file. */
internal object PortableArchiveDocument {
    enum class WriteResult { VERIFIED, WRITE_UNCONFIRMED, READBACK_UNCONFIRMED }

    /** Verify the exact encrypted bytes after closing the provider's write stream.
     * Failure never deletes or retries a provider-owned document. */
    fun writeVerified(
        encrypted: ByteArray,
        openOutput: () -> OutputStream?,
        openInput: () -> InputStream?,
    ): WriteResult {
        if (encrypted.size !in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES) return WriteResult.WRITE_UNCONFIRMED
        try {
            val output = openOutput() ?: return WriteResult.WRITE_UNCONFIRMED
            output.use { it.write(encrypted) }
        } catch (_: Exception) {
            return WriteResult.WRITE_UNCONFIRMED
        }
        return try {
            val input = openInput() ?: return WriteResult.READBACK_UNCONFIRMED
            if (input.use { matches(it, encrypted) }) WriteResult.VERIFIED else WriteResult.READBACK_UNCONFIRMED
        } catch (_: Exception) {
            WriteResult.READBACK_UNCONFIRMED
        }
    }

    private fun matches(input: InputStream, expected: ByteArray): Boolean {
        val buffer = ByteArray(8192)
        try {
            var offset = 0
            while (offset < expected.size) {
                val requested = minOf(buffer.size, expected.size - offset)
                val count = input.read(buffer, 0, requested)
                if (count < 0 || count > requested) return false
                if (count == 0) {
                    if (input.read() != (expected[offset].toInt() and 0xff)) return false
                    offset++
                } else {
                    for (i in 0 until count) {
                        if (buffer[i] != expected[offset + i]) return false
                    }
                    offset += count
                }
            }
            return input.read() == -1
        } finally {
            buffer.fill(0)
        }
    }

    fun read(input: InputStream, limit: Int = PortableArchiveCipher.MAX_ARCHIVE_BYTES): ByteArray? {
        require(limit in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES)
        val out = ByteArrayOutputStream(minOf(limit, 8192))
        val buffer = ByteArray(minOf(limit + 1, 8192))
        try {
            while (true) {
                val remaining = limit - out.size()
                val requested = minOf(buffer.size, remaining + 1)
                val n = input.read(buffer, 0, requested)
                if (n == -1) break
                if (n < -1 || n > requested || n > remaining) return null
                if (n == 0) {
                    val one = input.read()
                    if (one == -1) break
                    if (one !in 0..255 || remaining == 0) return null
                    out.write(one)
                } else {
                    out.write(buffer, 0, n)
                }
            }
            return out.toByteArray().takeIf { it.isNotEmpty() }
        } finally {
            buffer.fill(0)
        }
    }
}
