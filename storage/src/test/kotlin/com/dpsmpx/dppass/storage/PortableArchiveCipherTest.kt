package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.diagnostics.Outcome
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

class PortableArchiveCipherTest {
    /** Independently generated with Python hashlib.pbkdf2_hmac and AESGCM.
     * Fixed salt/nonce belong only to the fixture, never to export.
     */
    @Test
    fun independentUtf8PasswordVector() {
        val hex = "4450505355423031000102030405060708090a0b0c0d0e0f101112131415161718191a1b" +
            "590e946d021cb09139381b5f9b91d3db9a8e0301cea66ac68c3c0f9053fe2906b0750ae75d852078cafa2cd54311a6367032a5"
        val archive = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val password = "DPpass тестовый пароль 🔐".toCharArray()
        try {
            assertContentEquals(
                "synthetic archive: подписка".encodeToByteArray(),
                PortableArchiveCipher.open(archive, password).valueOrNull(),
            )
        } finally {
            password.fill('\u0000')
        }
    }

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
