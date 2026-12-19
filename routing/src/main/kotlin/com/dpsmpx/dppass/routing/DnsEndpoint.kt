package com.dpsmpx.dppass.routing

import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import java.net.URI
import java.net.URISyntaxException

/** D-207. Разбор без обращения к системному DNS. IPv6 без скобок всегда целиком адрес. */
object DnsEndpoint {
    fun parse(text: String, defaultPort: Int): Endpoint? {
        if (text.any { it.code !in 33..126 }) return null
        val separator = when {
            text.startsWith('[') -> {
                val end = text.indexOf(']')
                if (end < 0 || (end < text.lastIndex && text[end + 1] != ':')) return null
                if (end == text.lastIndex) -1 else end + 1
            }
            text.count { it == ':' } == 1 -> text.indexOf(':')
            else -> -1
        }
        val host = Host.parse(if (separator < 0) text else text.substring(0, separator)) ?: return null
        val port = if (separator < 0) {
            defaultPort
        } else {
            val digits = text.substring(separator + 1)
            if (digits.any { it !in '0'..'9' }) return null
            digits.toIntOrNull() ?: return null
        }
        if (port !in 1..65535) return null
        return Endpoint(host, port)
    }

    /** Путь и параметры DoH передаются без изменений. Ошибка URI может содержать сам URL. */
    fun validDoh(url: String): Boolean {
        if (url.length > 2048 || !url.startsWith("https://") || url.any { it.isWhitespace() }) return false
        val uri = try {
            URI(url)
        } catch (_: URISyntaxException) {
            return false
        }
        val authority = uri.rawAuthority ?: return false
        if (uri.rawUserInfo != null || uri.rawFragment != null) return false
        if (!authority.startsWith('[') && authority.count { it == ':' } > 1) return false
        return parse(authority, 443) != null
    }
}
