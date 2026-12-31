package com.dpsmpx.dppass.diagnostics

import java.security.MessageDigest

/**
 * Секретное значение: UUID, пароль, закрытый ключ, адрес подписки.
 *
 * `toString()` никогда не показывает значение, поэтому секрет не утечёт
 * через журнал, сообщение исключения или `toString()` объемлющего
 * data-класса. Достать значение можно только явным [reveal] — его вызовы
 * разрешены в немногих файлах (`code.forbidden`, правило `secret-reveal`, `tools/dpverify.toml`):
 * компилятор под ядро, хранилище, разбор и запись конфигурации.
 */
class Secret(private val value: String) {
    fun reveal(): String = value

    /** Compare UTF-8 credentials without exposing their bytes to the caller. */
    fun matchesCredential(other: Secret): Boolean {
        val first = value.encodeToByteArray()
        val second = other.value.encodeToByteArray()
        return try {
            MessageDigest.isEqual(first, second)
        } finally {
            first.fill(0)
            second.fill(0)
        }
    }

    val isEmpty: Boolean get() = value.isEmpty()

    override fun toString(): String = REDACTED

    override fun equals(other: Any?): Boolean = other is Secret && other.value == value

    override fun hashCode(): Int = value.hashCode()

    companion object {
        const val REDACTED: String = "<redacted>"
    }
}
