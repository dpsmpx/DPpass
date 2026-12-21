package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.connection.ImportClassifier
import java.nio.charset.CharacterCodingException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class ImportTextTest {
    @Test
    fun malformedBytesCannotChangeCredentials() {
        val body = "trojan://".encodeToByteArray() + byteArrayOf(0xc3.toByte(), 0x28) + "@example.test:443".encodeToByteArray()
        assertFailsWith<CharacterCodingException> { readImportText(body.inputStream()) }
    }

    @Test
    fun byteLimitIsEnforcedDuringRead() {
        val exact = "я".repeat(ImportClassifier.MAX_BYTES / 2)
        assertEquals(exact, readImportText(exact.byteInputStream()))
        val input = (exact + "ab").byteInputStream()
        assertNull(readImportText(input))
        assertEquals(1, input.available())
    }
}
