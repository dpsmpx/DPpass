package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.io.ByteArrayOutputStream
import java.io.InputStream

/** No provider length/extension is trusted; no plaintext is written to a file. */
internal object PortableArchiveDocument {
    fun read(input: InputStream, limit: Int = PortableArchiveCipher.MAX_ARCHIVE_BYTES): ByteArray? {
        require(limit in 1..PortableArchiveCipher.MAX_ARCHIVE_BYTES)
        val out = ByteArrayOutputStream(minOf(limit, 8192))
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size() + 1))
            if (n < 0) break
            if (n == 0) {
                val one = input.read()
                if (one < 0) break
                if (out.size() == limit) return null
                out.write(one)
            } else {
                if (n > limit - out.size()) return null
                out.write(buffer, 0, n)
            }
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }
}
