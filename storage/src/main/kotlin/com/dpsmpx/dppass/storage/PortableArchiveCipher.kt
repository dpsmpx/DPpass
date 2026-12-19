package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.nio.CharBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Portable subscription archive envelope v1, independent of the installed
 * Keystore. Fixed authenticated header: ASCII DPPSUB01, 16-byte salt,
 * 12-byte nonce; AES-256-GCM ciphertext with 16-byte tag follows.
 * PBKDF2-HMAC-SHA256, 600,000 iterations, 256-bit output. No attacker-
 * controlled work factor, compression, external file paths or legacy mode.
 *
 * Caller owns input/output and password arrays and must clear them after
 * use. JCA and immutable JSON strings cannot promise complete memory erasure.
 * Never log a payload, password or exception from this boundary.
 */
object PortableArchiveCipher {
    private val MAGIC = "DPPSUB01".toByteArray(Charsets.US_ASCII)
    private const val SALT_BYTES = 16
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private const val HEADER_BYTES = 8 + SALT_BYTES + NONCE_BYTES
    private const val ITERATIONS = 600_000
    const val MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
    const val MAX_ARCHIVE_BYTES = MAX_PLAINTEXT_BYTES + HEADER_BYTES + TAG_BYTES

    fun seal(plaintext: ByteArray, password: CharArray): Outcome<ByteArray> {
        if (plaintext.size !in 1..MAX_PLAINTEXT_BYTES) return invalidSize()
        if (!validPassword(password)) return invalidPassword()
        return try {
            val random = SecureRandom()
            val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
            val nonce = ByteArray(NONCE_BYTES).also(random::nextBytes)
            val header = MAGIC + salt + nonce
            val key = derive(password, salt)
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
                cipher.updateAAD(header)
                Outcome.Success(header + cipher.doFinal(plaintext))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "не удалось зашифровать переносимый архив")
        }
    }

    fun open(archive: ByteArray, password: CharArray): Outcome<ByteArray> {
        if (archive.size !in (HEADER_BYTES + TAG_BYTES + 1)..MAX_ARCHIVE_BYTES) return invalidSize()
        if (!archive.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            return Outcome.failure(DiagCode.FORMAT_VERSION_UNSUPPORTED, "неизвестный формат переносимого архива")
        }
        if (!validPassword(password)) return invalidPassword()
        return try {
            val salt = archive.copyOfRange(MAGIC.size, MAGIC.size + SALT_BYTES)
            val nonce = archive.copyOfRange(MAGIC.size + SALT_BYTES, HEADER_BYTES)
            val key = derive(password, salt)
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
                cipher.updateAAD(archive, 0, HEADER_BYTES)
                // No plaintext is returned before authentication succeeds.
                Outcome.Success(cipher.doFinal(archive, HEADER_BYTES, archive.size - HEADER_BYTES))
            } finally {
                key.fill(0)
            }
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "неверный пароль или повреждённый архив")
        }
    }

    private fun validPassword(password: CharArray): Boolean =
        password.size in 12..256 && password.none { it == '\u0000' } &&
            Charsets.UTF_8.newEncoder().canEncode(CharBuffer.wrap(password))

    private fun derive(password: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password, salt, ITERATIONS, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun invalidSize(): Outcome.Failure =
        Outcome.failure(DiagCode.LIMIT_EXCEEDED, "недопустимый размер переносимого архива")

    private fun invalidPassword(): Outcome.Failure =
        Outcome.failure(DiagCode.STORAGE_CORRUPTED, "пароль архива: от 12 до 256 символов без NUL")
}
