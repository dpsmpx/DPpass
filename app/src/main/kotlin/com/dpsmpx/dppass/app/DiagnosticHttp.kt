package com.dpsmpx.dppass.app

import android.system.ErrnoException
import android.system.OsConstants
import com.dpsmpx.dppass.app.NetworkComparison.Result
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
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

    /** D-200. Текст IOException может содержать адрес, путь и секреты. */
    fun ioReason(failure: IOException): String {
        var cause: Throwable? = failure
        var category = "io"
        repeat(6) {
            when (val error = cause) {
                null -> return category
                is ErrnoException -> return when (error.errno) {
                    OsConstants.ECONNREFUSED -> "refused"
                    OsConstants.ECONNRESET -> "reset"
                    OsConstants.ENETUNREACH -> "network_unreachable"
                    OsConstants.EHOSTUNREACH -> "host_unreachable"
                    OsConstants.EACCES, OsConstants.EPERM -> "denied"
                    OsConstants.ETIMEDOUT -> "timeout"
                    else -> category
                }
                is SocketTimeoutException -> return "timeout"
                is NoRouteToHostException -> category = "no_route"
                is ConnectException -> category = "connect_error"
                is SocketException -> if (category == "io") category = "socket_error"
            }
            cause = cause.cause
        }
        return category
    }

    private val video = Regex(
        """["](?:videoWithContextRenderer|compactVideoRenderer|videoRenderer)["]\s*:\s*\{[^{}]{0,256}["]videoId["]\s*:\s*["][A-Za-z0-9_-]{11}["]""",
    )
    private val lockup = Regex(
        """["]contentId["]\s*:\s*["][A-Za-z0-9_-]{11}["]\s*,\s*["]contentType["]\s*:\s*["]LOCKUP_CONTENT_TYPE_VIDEO["]""",
    )

    fun evaluateHtml(kind: String, html: String): Pair<Result, String> {
        if ("/sorry/index" in html || html.contains("recaptcha", ignoreCase = true)) return Result.INCONCLUSIVE to "challenge"
        if ("consent.google.com" in html || "consent.youtube.com" in html) return Result.INCONCLUSIVE to "consent"
        val initial = "ytInitialData" in html
        val verified = when (kind) {
            "SEARCH" -> anchor.findAll(html).any { searchLink(it.groupValues[1]) }
            "FEED" -> initial && (video.containsMatchIn(html) || lockup.containsMatchIn(html))
            "COMMENTS" -> "commentThreadRenderer" in html && ("commentRenderer" in html || "commentViewModel" in html)
            else -> false
        }
        if (verified) return Result.PASS to "content_verified"
        val reason = when {
            html.isBlank() -> "content_empty"
            kind == "SEARCH" && ("/httpservice/retry/enablejs" in html || html.contains("enable javascript", ignoreCase = true)) -> "javascript_required"
            kind == "SEARCH" && ("id=\"search\"" in html || "id=\"rso\"" in html) -> "search_link_missing"
            kind == "COMMENTS" && ("commentsEntryPointHeaderRenderer" in html || "comments-section" in html) -> "comments_entry_only"
            kind == "COMMENTS" && ("ytInitialPlayerResponse" in html || initial) -> "watch_page_only"
            kind == "FEED" && initial -> "feed_data_only"
            kind == "FEED" && ("<ytm-app" in html || "<ytd-app" in html) -> "feed_shell_only"
            else -> "content_not_observed"
        }
        return Result.INCONCLUSIVE to reason
    }
}
