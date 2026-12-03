package com.dpsmpx.dppass.app

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.CharacterCodingException

/** Read through EOF, using at most one extra byte to detect an oversized document. */
internal fun InputStream.readWithin(maxBytes: Int): ByteArray? {
    require(maxBytes in 0 until Int.MAX_VALUE)
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(minOf(8192, maxBytes + 1))
    while (true) {
        val remaining = maxBytes - out.size()
        val count = read(buffer, 0, minOf(buffer.size, remaining + 1))
        if (count < 0) return out.toByteArray()
        if (count == 0 || count > remaining) return null
        out.write(buffer, 0, count)
    }
}

internal fun InputStream.readUtf8Document(maxBytes: Int): String? {
    val bytes = readWithin(maxBytes) ?: return null
    return try {
        bytes.decodeToString(throwOnInvalidSequence = true).removePrefix("\uFEFF")
    } catch (_: CharacterCodingException) {
        null
    }
}
