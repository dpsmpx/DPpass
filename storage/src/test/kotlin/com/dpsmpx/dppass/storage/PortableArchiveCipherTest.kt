package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

class PortableArchiveCipherTest {
    @Test
    fun roundTripAndTampering() {
        val password = "Длинный тестовый пароль 42".toCharArray()
        val plaintext = "synthetic subscription credential".toByteArray()
        try {
            val first = assertNotNull(PortableArchiveCipher.seal(plaintext, password).valueOrNull())
            val second = assertNotNull(PortableArchiveCipher.seal(plaintext, password).valueOrNull())
            assertFalse(first.contentEquals(second))
            assertFalse(first.toString(Charsets.ISO_8859_1).contains("synthetic subscription credential"))
            assertContentEquals(plaintext, PortableArchiveCipher.open(first, password).valueOrNull())
            assertIs<Outcome.Failure>(PortableArchiveCipher.open(first, "different password".toCharArray()))
            for (offset in listOf(0, 8, 24, 36, first.lastIndex)) {
                val changed = first.copyOf()
                changed[offset] = (changed[offset].toInt() xor 1).toByte()
                assertIs<Outcome.Failure>(PortableArchiveCipher.open(changed, password))
            }
            assertIs<Outcome.Failure>(PortableArchiveCipher.open(first.copyOf(first.size - 1), password))
            assertIs<Outcome.Failure>(PortableArchiveCipher.open(first + 1.toByte(), password))
            assertIs<Outcome.Failure>(PortableArchiveCipher.seal(byteArrayOf(), password))
            assertIs<Outcome.Failure>(PortableArchiveCipher.seal(plaintext, "short".toCharArray()))
        } finally {
            password.fill('\u0000')
            plaintext.fill(0)
        }
    }
}
