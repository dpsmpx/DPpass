package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Загрузка подписки по HTTPS (D-36; работа 2 этапа 3, сделана раньше по
 * решению автора).
 *
 * - Только `https://`, системные CA (своих `TrustManager` нет, T5);
 *   переадресация — вручную и тоже только на `https://`, не больше
 *   [MAX_REDIRECTS] раз.
 * - Заголовки — ровно [SubscriptionRequest]: `User-Agent` DPpass и
 *   `x-hwid`, только если пользователь его включил (D-12, D-33).
 * - Тайм-аут и предел размера — [FetchPolicy]; предел действует во время
 *   чтения, а не после: огромный ответ не попадает в память.
 * - Ответ не 2xx — отказ с кодом HTTP; адреса в сообщении нет (в нём
 *   токен). Исключение — отказ по лимиту устройств (`x-hwid-*`): такой ответ
 *   отдаётся конвейеру, и тот называет его своим кодом (D-33).
 *
 * Блокирует поток: вызывать в фоне. Загрузка идёт из процесса
 * приложения, то есть мимо туннеля (собственный пакет в туннель не входит, D-17).
 */
class HttpsSubscriptionFetcher(
    private val clock: Clock,
    private val deadlineClock: Clock = Clock.MONOTONIC,
    private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection },
) : SubscriptionFetcher {
    override suspend fun fetch(request: SubscriptionRequest, policy: FetchPolicy): Outcome<FetchedPayload> {
        val job = currentCoroutineContext()
        job.ensureActive()
        val source = request.source as? SubscriptionSource.Url
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "у своих серверов адреса нет — загружать нечего")
        var url = target(source.url.reveal())
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "некорректный HTTPS-адрес подписки")
        val timeout = policy.timeoutMillis.coerceIn(1_000, 120_000).toInt()
        val initial = url
        val budget = Deadline(timeout.toLong(), job::ensureActive)
        try {
            repeat(MAX_REDIRECTS + 1) {
                val c = try {
                    budget.check()
                    open(url)
                } catch (e: IOException) {
                    return unreachable(e)
                }
                try {
                    budget.watch(c)
                    c.instanceFollowRedirects = false
                    c.useCaches = false
                    c.connectTimeout = timeout
                    c.readTimeout = timeout
                    c.requestMethod = "GET"
                    c.setRequestProperty("User-Agent", request.userAgent)
                    c.setRequestProperty("Accept", "*/*")
                    if (sameOrigin(initial, url)) {
                        request.deviceId?.let { c.setRequestProperty(SubscriptionRequest.DEVICE_ID_HEADER, it.reveal()) }
                    }
                    val code = c.responseCode
                    budget.check()
                    // HTTP field names are case-insensitive. Do not lose one
                    // occurrence when the server varies the spelling.
                    val fields = c.headerFields.orEmpty().entries
                        .filter { it.key != null }
                        .groupBy({ it.key.lowercase() }, { it.value })
                        .mapValues { (_, values) -> values.flatten() }
                    if (code in REDIRECT_CODES) {
                        val location = fields["location"]?.singleOrNull()
                            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "переадресация HTTP $code без однозначного адреса")
                        url = target(location, url)
                            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "переадресация HTTP $code на неверный HTTPS-адрес")
                        return@repeat
                    }
                    if (SubscriptionResponseControls.singletonFields.any { (fields[it]?.size ?: 0) > 1 }) {
                        return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "неоднозначные управляющие заголовки подписки")
                    }
                    val headers = fields.mapValues { (_, values) -> values.joinToString(", ") }
                    if (SubscriptionResponseControls.ambiguous(headers)) {
                        return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "неоднозначные управляющие заголовки подписки")
                    }
                    budget.check()
                    // A subscription is a full snapshot, never a byte-range or delta.
                    // Even a syntactically valid subset must not replace the active revision.
                    if (code in setOf(206, 226) || (code in 200..299 && "content-range" in headers)) {
                        return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "неполный ответ подписки HTTP $code")
                    }
                    val refusal = code in 400..599 &&
                        (
                            SubscriptionResponseControls.flag(headers["x-hwid-not-supported"]) == true ||
                                SubscriptionResponseControls.flag(headers["x-hwid-max-devices-reached"]) == true
                            )
                    if (code !in 200..299 && !refusal) {
                        return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "сервер подписки ответил HTTP $code")
                    }
                    // Content-Length is framing, not subscription metadata.
                    // A clean EOF alone does not prove that the declared snapshot arrived.
                    val length = if (code in 200..299 && "content-length" in fields) {
                        val declared = parseContentLength(fields.getValue("content-length"))
                        if (declared == null || "transfer-encoding" in fields) {
                            return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "неоднозначный размер ответа подписки")
                        }
                        if (declared > policy.maxBytes) {
                            return Outcome.failure(DiagCode.SUBSCRIPTION_TOO_LARGE, "ответ больше ${policy.maxBytes} байт")
                        }
                        declared
                    } else {
                        null
                    }
                    // У отказа с ошибочным кодом тела может не быть вовсе.
                    val stream: InputStream? = if (code in 200..299) c.inputStream else c.errorStream
                    val bytes = if (stream == null) {
                        ByteArray(0)
                    } else {
                        stream.use { readLimited(it, policy.maxBytes, budget::check) }
                            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_TOO_LARGE, "ответ больше ${policy.maxBytes} байт — чтение прервано")
                    }
                    if (length != null && bytes.size.toLong() != length) {
                        return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "размер тела подписки не совпадает с объявленным")
                    }
                    val fetchedAt = clock.nowMillis()
                    budget.check()
                    return Outcome.Success(FetchedPayload(bytes, headers, fetchedAt))
                } catch (e: IOException) {
                    return unreachable(e)
                } finally {
                    c.disconnect()
                }
            }
            return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "больше $MAX_REDIRECTS переадресаций")
        } finally { budget.close() }
    }

    /** Validate before opening a socket. URL alone accepts ambiguous syntax. */
    private fun target(raw: String, from: URL? = null): URL? {
        if (raw.isEmpty() || raw.any { it.isWhitespace() || it.isISOControl() }) return null
        return runCatching {
            val reference = URI(raw)
            if (reference.rawFragment != null || reference.rawUserInfo != null) return null
            if (reference.isAbsolute && reference.rawAuthority == null) return null
            if (raw.startsWith("//") && reference.rawAuthority == null) return null
            val url = when {
                from == null -> URL(raw)
                raw.startsWith('?') -> URL(from.toExternalForm().substringBefore('?') + raw)
                else -> URL(from, raw)
            }
            val uri = url.toURI()
            if (url.protocol != "https" || uri.host == null || uri.rawUserInfo != null || uri.rawFragment != null) return null
            if (uri.rawAuthority.endsWith(':') || (uri.port != -1 && uri.port !in 1..65535)) return null
            url
        }.getOrNull()
    }

    private fun parseContentLength(values: List<String>): Long? {
        val value = values.singleOrNull()?.trim(' ', '\t') ?: return null
        if (value.isEmpty() || value.any { it !in '0'..'9' }) return null
        return value.toLongOrNull()
    }

    private fun sameOrigin(first: URL, next: URL): Boolean =
        first.protocol.equals(next.protocol, ignoreCase = true) && first.host.equals(next.host, ignoreCase = true) &&
            (if (first.port < 0) first.defaultPort else first.port) == (if (next.port < 0) next.defaultPort else next.port)

    /** Один срок на заголовки, переадресации и тело; таймер закрывает зависший сокет. */
    private inner class Deadline(private val millis: Long, private val checkActive: () -> Unit) : AutoCloseable {
        private val start = deadlineClock.nowMillis()
        private val expired = AtomicBoolean()
        private val active = AtomicReference<HttpURLConnection?>()
        private val timer = deadlines.schedule({
            expired.set(true)
            active.get()?.disconnect()
        }, millis, TimeUnit.MILLISECONDS)

        fun watch(connection: HttpURLConnection) {
            active.set(connection)
            check()
        }

        fun check() {
            checkActive()
            if (expired.get() || deadlineClock.nowMillis() - start !in 0 until millis) {
                active.get()?.disconnect()
                throw SocketTimeoutException("истёк общий срок загрузки подписки")
            }
        }

        override fun close() { timer.cancel(false); active.set(null) }
    }

    private fun unreachable(e: IOException): Outcome.Failure =
        Outcome.failure(Diagnostic.fromThrowable(DiagCode.ENDPOINT_UNREACHABLE, "сервер подписки недоступен", e))

    companion object {
        const val MAX_REDIRECTS: Int = 3
        private val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)
        private val deadlines = ScheduledThreadPoolExecutor(1) { work -> Thread(work, "dppass-subscription-deadline").apply { isDaemon = true } }
            .apply { removeOnCancelPolicy = true }

        /** Не больше [max] байт; больше — null, и лишнее не читается дальше одного байта сверх предела. */
        fun readLimited(input: InputStream, max: Int, checkDeadline: () -> Unit = {}): ByteArray? {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                checkDeadline()
                val want = minOf(buf.size.toLong(), max.toLong() + 1 - total).toInt()
                if (want <= 0) return null
                val n = input.read(buf, 0, want)
                checkDeadline()
                if (n < 0) return out.toByteArray()
                if (n == 0) throw IOException("поток подписки не продвигается")
                total += n
                if (total > max) return null
                out.write(buf, 0, n)
            }
        }
    }
}
