package com.dpsmpx.dppass.subscriptions

import java.net.URI
import java.net.URISyntaxException

/** Shared syntax policy for stored subscriptions and resolved HTTPS fetch targets. No DNS or I/O. */
object SubscriptionHttpsTarget {
    fun parse(raw: String): URI? {
        if (raw.isEmpty() || raw.any { it.isWhitespace() || it.isISOControl() }) return null
        val uri = try {
            URI(raw)
        } catch (_: URISyntaxException) {
            return null
        }
        if (!uri.scheme.equals("https", ignoreCase = true) || uri.host == null || uri.rawUserInfo != null || uri.rawFragment != null) return null
        if (uri.rawAuthority?.endsWith(':') != false || (uri.port != -1 && uri.port !in 1..65535)) return null
        return uri
    }
}
