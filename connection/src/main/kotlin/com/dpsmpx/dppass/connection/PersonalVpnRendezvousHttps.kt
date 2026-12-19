package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.subscriptions.HttpsSubscriptionFetcher
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/**
 * D-174: явно заданный HTTPS exchange endpoint, отдельный transport token.
 * Никаких redirects, URL credentials, cookies из ответа или своего TLS.
 * Вызывать вне UI; один запрос, без автоматического восстановления.
 */
class PersonalVpnRendezvousHttps internal constructor(
    private val endpoint: String,
    private val credential: Secret,
    private val clock: Clock = Clock.MONOTONIC,
    private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpsURLConnection },
) : PersonalVpnRendezvousExchange.Transport {
    override fun exchange(request: ByteArray): Outcome<ByteArray> {
        val url = endpointUrl(endpoint) ?: return refused()
        if (PersonalVpnRendezvous.requestedClient(request) == null) return refused()
        val response = rendezvousPost(
            url, credential, request, 30, PersonalVpnRendezvous.MAX_RESPONSE, false, clock, open,
        )
        return if (response.status == 200) Outcome.Success(response.body()) else refused()
    }

    companion object {
        const val MEDIA_TYPE = "application/octet-stream"

        /** Только явная настройка владельца; никаких встроенных брокеров. */
        fun create(endpoint: String, credential: Secret): Outcome<PersonalVpnRendezvousHttps> =
            if (endpointUrl(endpoint) == null || tokenDigest(credential) == null) {
                refused()
            } else {
                Outcome.Success(PersonalVpnRendezvousHttps(endpoint, credential))
            }

        private fun endpointUrl(text: String): URL? {
            if (text.length !in 1..2048) return null
            return try {
                val u = URI(text)
                if (u.scheme != "https" || u.host.isNullOrEmpty() || u.rawUserInfo != null ||
                    u.rawQuery != null || u.rawFragment != null || u.port !in -1..65535 || u.port == 0 ||
                    u.rawPath != "/v1/exchange"
                ) {
                    null
                } else {
                    u.toURL()
                }
            } catch (_: Exception) {
                null
            }
        }

        private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "HTTPS rendezvous не подтверждён")
    }
}

/** D-174: 256-bit capability in canonical base64url, no token in diagnostics. */
internal fun tokenDigest(secret: Secret): ByteArray? {
    val text = secret.reveal()
    if (text.length != 43 || !text.matches(Regex("[A-Za-z0-9_-]{43}"))) return null
    val raw = try { Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { return null }
    return try {
        if (raw.size != 32 || raw.all { it == 0.toByte() } ||
            Base64.getUrlEncoder().withoutPadding().encodeToString(raw) != text
        ) {
            null
        } else {
            MessageDigest.getInstance("SHA-256").digest(raw)
        }
    } finally { raw.fill(0) }
}

/**
 * D-174: локальная авторизация polling, не сетевой брокер.
 * Один явно зарегистрированный owner на экземпляр; его capability
 * отличается от client transport credential. Публичный ключ не даёт
 * права читать очередь. Брокер хранит digest, а не исходный token.
 */
class PersonalVpnRendezvousOwner private constructor(
    private val serverPublicKey: String,
    private val digest: ByteArray,
    private val mailbox: PersonalVpnRendezvousMailbox,
) {
    class AuthorizedDelivery internal constructor(
        internal val owner: PersonalVpnRendezvousOwner,
        internal val delivery: PersonalVpnRendezvousMailbox.Delivery,
    ) {
        fun wire(): ByteArray = delivery.wire.copyOf()
    }

    fun poll(credential: Secret): AuthorizedDelivery? {
        if (!authorized(credential)) return null
        return mailbox.next(serverPublicKey)?.let { AuthorizedDelivery(this, it) }
    }

    fun respond(credential: Secret, delivery: AuthorizedDelivery, response: ByteArray): Boolean =
        delivery.owner === this && authorized(credential) && mailbox.respond(delivery.delivery, response)

    private fun authorized(credential: Secret): Boolean =
        tokenDigest(credential)?.let { MessageDigest.isEqual(digest, it) } ?: false

    companion object {
        fun create(
            serverPublicKey: String,
            credential: Secret,
            mailbox: PersonalVpnRendezvousMailbox,
        ): Outcome<PersonalVpnRendezvousOwner> {
            val digest = tokenDigest(credential)
            if (WireGuardKeys.canonical(serverPublicKey) != serverPublicKey || digest == null) {
                return Outcome.failure(DiagCode.PAIRING_REFUSED, "владелец rendezvous не подтверждён")
            }
            return Outcome.Success(PersonalVpnRendezvousOwner(serverPublicKey, digest, mailbox))
        }
    }
}

/**
 * D-175: вход обмена для одной явно разрешённой пары. HTTP-оболочка
 * передаёт credential из заголовка; ключи из wire — только область
 * допуска, не доказательство личности. Серверный answer повторно
 * проверяет MAC и живой реестр. Не открывает listener.
 */
class PersonalVpnRendezvousAdmission private constructor(
    private val serverPublicKey: String,
    private val clientPublicKey: String,
    private val digest: ByteArray,
) {
    fun exchange(
        credential: Secret,
        request: ByteArray,
        answer: (ByteArray) -> Outcome<ByteArray>,
    ): Outcome<ByteArray> {
        val presented = tokenDigest(credential) ?: return refused()
        if (!MessageDigest.isEqual(digest, presented) || request.size != PersonalVpnRendezvous.REQUEST_BYTES) return refused()
        val snapshot = request.copyOf()
        if (PersonalVpnRendezvous.requestedClient(snapshot) != clientPublicKey ||
            Base64.getEncoder().encodeToString(snapshot.copyOfRange(1, 33)) != serverPublicKey
        ) {
            return refused()
        }
        return when (val result = answer(snapshot)) {
            is Outcome.Failure -> refused()
            is Outcome.Success -> if (result.value.size in 30..PersonalVpnRendezvous.MAX_RESPONSE) {
                Outcome.Success(result.value.copyOf())
            } else {
                refused()
            }
        }
    }

    companion object {
        fun create(
            serverPublicKey: String,
            clientPublicKey: String,
            credential: Secret,
        ): Outcome<PersonalVpnRendezvousAdmission> {
            val digest = tokenDigest(credential) ?: return refused()
            if (WireGuardKeys.canonical(serverPublicKey) != serverPublicKey ||
                WireGuardKeys.canonical(clientPublicKey) != clientPublicKey || serverPublicKey == clientPublicKey
            ) {
                return refused()
            }
            return Outcome.Success(PersonalVpnRendezvousAdmission(serverPublicKey, clientPublicKey, digest))
        }

        private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "допуск rendezvous не подтверждён")
    }
}

/** D-178: one HTTPS origin, one credential, explicit bounded broker operations. */
class PersonalVpnRendezvousBrokerHttps internal constructor(
    private val origin: String,
    private val credential: Secret,
    private val clock: Clock = Clock.MONOTONIC,
    private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpsURLConnection },
) {
    fun session(): PersonalVpnRendezvousBrokerSession = session { true }

    fun session(current: () -> Boolean): PersonalVpnRendezvousBrokerSession =
        PersonalVpnRendezvousBrokerSession { path, body -> post(path, body, current) }

    internal fun post(path: String, body: ByteArray): PersonalVpnRendezvousBrokerApi.Reply =
        post(path, body) { true }

    private fun post(path: String, body: ByteArray, current: () -> Boolean): PersonalVpnRendezvousBrokerApi.Reply {
        val a = PersonalVpnRendezvousBrokerApi
        val bounds = when (path) {
            a.SUBMIT -> if (body.size == PersonalVpnRendezvous.REQUEST_BYTES) a.HANDLE_BYTES..a.HANDLE_BYTES else null
            a.RECEIVE -> if (body.size == a.HANDLE_BYTES) 30..PersonalVpnRendezvous.MAX_RESPONSE else null
            a.POLL -> if (body.size == a.KEY_BYTES) {
                val n = a.HANDLE_BYTES + PersonalVpnRendezvous.REQUEST_BYTES
                n..n
            } else {
                null
            }
            a.CANCEL -> if (body.size == a.HANDLE_BYTES) 0..0 else null
            a.RESPOND -> if (body.size in (a.KEY_BYTES + a.HANDLE_BYTES + 30)..a.MAX_BODY) 0..0 else null
            else -> null
        } ?: return PersonalVpnRendezvousBrokerApi.Reply(400)
        val root = originUri(origin) ?: return PersonalVpnRendezvousBrokerApi.Reply(0)
        return rendezvousPost(
            root.resolve(path).toURL(), credential, body, bounds.first, bounds.last,
            path != a.SUBMIT, clock, current, open,
        )
    }

    companion object {
        fun validConfiguration(origin: String, credential: Secret): Boolean =
            originUri(origin) != null && tokenDigest(credential) != null

        fun create(origin: String, credential: Secret): Outcome<PersonalVpnRendezvousBrokerHttps> =
            if (!validConfiguration(origin, credential)) {
                Outcome.failure(DiagCode.PAIRING_REFUSED, "адрес или полномочия брокера не подтверждены")
            } else {
                Outcome.Success(PersonalVpnRendezvousBrokerHttps(origin, credential))
            }

        /** Platform-selected physical network; TLS verification remains mandatory.
         * The platform opener must not override certificate or hostname checks. */
        fun createBound(
            origin: String,
            credential: Secret,
            open: (URL) -> HttpsURLConnection,
        ): Outcome<PersonalVpnRendezvousBrokerHttps> =
            if (originUri(origin) == null || tokenDigest(credential) == null) {
                Outcome.failure(DiagCode.PAIRING_REFUSED, "адрес или полномочия брокера не подтверждены")
            } else {
                Outcome.Success(PersonalVpnRendezvousBrokerHttps(origin, credential, open = open))
            }

        internal fun originUri(text: String): URI? {
            if (text.length !in 1..2048) return null
            return try {
                val uri = URI(text)
                uri.takeIf {
                    it.scheme == "https" && !it.host.isNullOrEmpty() &&
                        it.rawUserInfo == null && it.rawQuery == null && it.rawFragment == null &&
                        it.port in -1..65535 && it.port != 0 &&
                        (it.rawPath.isNullOrEmpty() || it.rawPath == "/")
                }
            } catch (_: Exception) {
                null
            }
        }
    }
}

private const val RENDEZVOUS_TIMEOUT_MS = 15_000
private val rendezvousDeadlines = ScheduledThreadPoolExecutor(1) { work ->
    Thread(work, "dppass-rendezvous-deadline").apply { isDaemon = true }
}.apply { removeOnCancelPolicy = true }

/** Shared D-174/D-178 HTTP boundary; status 0 is a local refusal, not HTTP. */
internal fun rendezvousPost(
    url: URL,
    credential: Secret,
    body: ByteArray,
    minResponse: Int,
    maxResponse: Int,
    allowEmpty: Boolean,
    clock: Clock,
    open: (URL) -> HttpURLConnection,
): PersonalVpnRendezvousBrokerApi.Reply =
    rendezvousPost(url, credential, body, minResponse, maxResponse, allowEmpty, clock, { true }, open)

/** Guarded variant for a pinned physical generation. Never retry a POST. */
internal fun rendezvousPost(
    url: URL,
    credential: Secret,
    body: ByteArray,
    minResponse: Int,
    maxResponse: Int,
    allowEmpty: Boolean,
    clock: Clock,
    current: () -> Boolean,
    open: (URL) -> HttpURLConnection,
): PersonalVpnRendezvousBrokerApi.Reply {
    fun refused() = PersonalVpnRendezvousBrokerApi.Reply(0)
    if (tokenDigest(credential) == null || body.size > PersonalVpnRendezvousBrokerApi.MAX_BODY ||
        minResponse < 0 || maxResponse < minResponse || !current() || Thread.currentThread().isInterrupted
    ) {
        return refused()
    }
    val start = clock.nowMillis()
    val deadline = PersonalVpnRelayOperationDeadline()
    fun check() {
        if (!deadline.pending || Thread.currentThread().isInterrupted || !current() ||
            clock.nowMillis() - start !in 0L until RENDEZVOUS_TIMEOUT_MS.toLong()
        ) {
            throw IOException("истёк срок rendezvous или изменилась сеть")
        }
    }
    val c = try { open(url) } catch (_: IOException) { return refused() }
    var timer: ScheduledFuture<*>? = null
    return try {
        check()
        val remaining = RENDEZVOUS_TIMEOUT_MS.toLong() - (clock.nowMillis() - start)
        if (remaining !in 1L..RENDEZVOUS_TIMEOUT_MS.toLong()) return refused()
        timer = rendezvousDeadlines.schedule({
            if (deadline.expire()) c.disconnect()
        }, remaining, TimeUnit.MILLISECONDS)
        check()
        c.instanceFollowRedirects = false
        c.useCaches = false
        c.connectTimeout = RENDEZVOUS_TIMEOUT_MS
        c.readTimeout = RENDEZVOUS_TIMEOUT_MS
        c.requestMethod = "POST"
        c.doOutput = true
        c.setFixedLengthStreamingMode(body.size)
        c.setRequestProperty("Authorization", "Bearer ${credential.reveal()}")
        c.setRequestProperty("Content-Type", PersonalVpnRendezvousHttps.MEDIA_TYPE)
        c.setRequestProperty("Accept", PersonalVpnRendezvousHttps.MEDIA_TYPE)
        c.setRequestProperty("Accept-Encoding", "identity")
        c.setRequestProperty("Cache-Control", "no-store")
        check()
        c.outputStream.use {
            check()
            it.write(body)
        }
        check()
        val status = c.responseCode
        check()
        if (c.getHeaderField("Content-Range") != null ||
            c.getHeaderField("Content-Encoding")?.trim()?.lowercase()?.let { it != "identity" } == true
        ) {
            return refused()
        }
        if (status == 204 && allowEmpty) {
            val length = c.getHeaderField("Content-Length")
            if (length != null && length != "0") return refused()
            check()
            return if (deadline.complete()) PersonalVpnRendezvousBrokerApi.Reply(204) else refused()
        }
        if (status != 200 || maxResponse == 0 ||
            c.getHeaderField("Content-Type")?.trim()?.lowercase() != PersonalVpnRendezvousHttps.MEDIA_TYPE
        ) {
            return refused()
        }
        val length = c.getHeaderField("Content-Length")
        if (length != null && length.toIntOrNull()?.let { it in minResponse..maxResponse } != true) return refused()
        check()
        val bytes = c.inputStream.use {
            check()
            HttpsSubscriptionFetcher.readLimited(it, maxResponse, ::check)
        } ?: return refused()
        check()
        if (bytes.size !in minResponse..maxResponse ||
            (length != null && length.toIntOrNull() != bytes.size) || !deadline.complete()
        ) {
            bytes.fill(0)
            refused()
        } else {
            PersonalVpnRendezvousBrokerApi.Reply(200, bytes)
        }
    } catch (_: IOException) {
        refused()
    } finally {
        deadline.complete()
        timer?.cancel(false)
        c.disconnect()
    }
}
