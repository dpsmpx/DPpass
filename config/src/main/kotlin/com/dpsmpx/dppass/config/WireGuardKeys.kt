package com.dpsmpx.dppass.config

import java.util.Base64

object WireGuardKeys {
    /** Canonical base64, exactly 32 nonzero bytes; no secret in errors. */
    fun canonical(text: String): String? {
        val bytes = runCatching {
            when {
                text.matches(Regex("[0-9a-fA-F]{64}")) -> ByteArray(32) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
                text.matches(Regex("[A-Za-z0-9+/]{43}=?")) -> Base64.getDecoder().decode(text)
                text.matches(Regex("[A-Za-z0-9_-]{43}=?")) -> Base64.getUrlDecoder().decode(text)
                else -> return null
            }
        }.getOrNull() ?: return null
        return bytes.takeIf { it.size == 32 && it.any { b -> b != 0.toByte() } }?.let(Base64.getEncoder()::encodeToString)
    }
}
