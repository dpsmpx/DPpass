package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.NetworkComparison.Result
import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder

/** D-198. A Location header is untrusted. Only the decision code may enter the report. */
internal class DiagnosticRedirects(initial: URI) {
    private val hosts = when (initial.host) {
        "www.google.com" -> setOf("www.google.com", "google.com")
        "www.youtube.com" -> setOf("www.youtube.com", "m.youtube.com", "youtube.com")
        "i.ytimg.com" -> setOf("i.ytimg.com")
        else -> emptySet()
    }
    private val visited = mutableSetOf(initial)
    var current = initial
        private set
    val count get() = visited.size - 1

    /** Null means an accepted hop. The caller still checks the deadline and network. */
    fun follow(location: String?): String? {
        if (location.isNullOrBlank() || location.length > 4096) return "redirect_invalid"
        val target = try {
            val next = location.substringBefore('#')
            when {
                next.isEmpty() -> current
                next.startsWith('?') -> URI(current.toString().substringBefore('?') + next)
                else -> current.resolve(URI(next)).normalize()
            }
        } catch (_: URISyntaxException) {
            return "redirect_invalid"
        }
        if (!target.scheme.equals("https", true) || target.rawUserInfo != null ||
            target.port !in setOf(-1, 443) || target.host == null
        ) {
            return "redirect_unsafe"
        }
        val host = target.host.lowercase()
        if (target.rawAuthority.lowercase() !in setOf(host, "$host:443")) return "redirect_unsafe"
        if (host in setOf("consent.google.com", "consent.youtube.com")) return "redirect_consent"
        if (host == "accounts.google.com") return "redirect_login"
        if (host !in hosts) return "redirect_external"
        if (target.path.startsWith("/sorry/")) return "redirect_challenge"
        if (target in visited) return "redirect_loop"
        if (count >= 2) return "redirect_limit"
        visited += target
        current = target
        return null
    }
}

internal object DiagnosticHttp {
    private val anchor = Regex("""<a\b[^<>]{0,2048}?\shref\s*=\s*["']([^"'<>]{1,4096})["']""", RegexOption.IGNORE_CASE)
    private val direct = Regex("""https?://(?:www\.)?example\.com(?:[/?#][^\s\\]*)?""", RegexOption.IGNORE_CASE)

    private fun searchLink(link: String): Boolean {
        if (direct.matches(link)) return true
        val path = link.substringBefore('?')
        if (path != "/url" && path != "https://www.google.com/url") return false
        val params = link.substringAfter('?', "").replace("&amp;", "&").split('&')
        val links = params.filter { it.startsWith("q=") || it.startsWith("url=") }
        val encoded = links.singleOrNull()?.substringAfter('=') ?: return false
        return try {
            direct.matches(URLDecoder.decode(encoded, "UTF-8"))
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    fun evaluateHtml(kind: String, html: String): Pair<Result, String> {
        if ("/sorry/index" in html || "recaptcha" in html.lowercase()) return Result.INCONCLUSIVE to "challenge"
        if ("consent.google.com" in html || "consent.youtube.com" in html) return Result.INCONCLUSIVE to "consent"
        val verified = when (kind) {
            "SEARCH" -> anchor.findAll(html).any { searchLink(it.groupValues[1]) }
            "FEED" -> "ytInitialData" in html && ("richItemRenderer" in html || "videoRenderer" in html)
            "COMMENTS" -> "commentThreadRenderer" in html && ("commentRenderer" in html || "commentViewModel" in html)
            else -> false
        }
        return if (verified) Result.PASS to "content_verified" else Result.INCONCLUSIVE to "content_not_observed"
    }
}
