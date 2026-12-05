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
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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
        val token = credential.reveal()
        if (tokenDigest(credential) == null || PersonalVpnRendezvous.requestedClient(request) == null) return refused()
        val start = clock.nowMillis()
        val expired = AtomicBoolean(false)
        val c = try {
            open(url)
        } catch (_: IOException) {
            return refused()
        }
        val timer = deadlines.schedule({
            expired.set(true)
            c.disconnect()
        }, TIMEOUT_MS.toLong(), TimeUnit.MILLISECONDS)
        fun check() {
            if (expired.get() || Thread.currentThread().isInterrupted ||
                clock.nowMillis() - start !in 0L until TIMEOUT_MS.toLong()
            ) throw IOException("истёк срок rendezvous")
        }
        return try {
            check()
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = TIMEOUT_MS
            c.readTimeout = TIMEOUT_MS
            c.requestMethod = "POST"
            c.doOutput = true
            c.setFixedLengthStreamingMode(PersonalVpnRendezvous.REQUEST_BYTES)
            c.setRequestProperty("Authorization", "Bearer $token")
            c.setRequestProperty("Content-Type", MEDIA_TYPE)
            c.setRequestProperty("Accept", MEDIA_TYPE)
            c.setRequestProperty("Accept-Encoding", "identity")
            c.setRequestProperty("Cache-Control", "no-store")
            c.outputStream.use { it.write(request) }
            check()
            if (c.responseCode != 200 ||
                c.getHeaderField("Content-Type")?.trim()?.lowercase() != MEDIA_TYPE ||
                c.getHeaderField("Content-Range") != null ||
                c.getHeaderField("Content-Encoding")?.trim()?.lowercase()?.let { it != "identity" } == true
            ) return refused()
            val length = c.getHeaderField("Content-Length")
            if (length != null && length.toIntOrNull()?.let { it in 30..PersonalVpnRendezvous.MAX_RESPONSE } != true) return refused()
            val response = c.inputStream.use {
                HttpsSubscriptionFetcher.readLimited(it, PersonalVpnRendezvous.MAX_RESPONSE, ::check)
            } ?: return refused()
            check()
            if (response.size !in 30..PersonalVpnRendezvous.MAX_RESPONSE ||
                (length != null && length.toIntOrNull() != response.size)
            ) refused() else Outcome.Success(response)
        } catch (_: IOException) {
            // Адрес, токен, HTTP body и исключение провайдера не журналируются.
            refused()
        } finally {
            timer.cancel(false)
            c.disconnect()
        }
    }

    companion object {
        const val MEDIA_TYPE = "application/octet-stream"
        private const val TIMEOUT_MS = 15_000
        private val deadlines = ScheduledThreadPoolExecutor(1) { work ->
            Thread(work, "dppass-rendezvous-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }

        /** Только явная настройка владельца; никаких встроенных брокеров. */
        fun create(endpoint: String, credential: Secret): Outcome<PersonalVpnRendezvousHttps> =
            if (endpointUrl(endpoint) == null || tokenDigest(credential) == null) refused()
            else Outcome.Success(PersonalVpnRendezvousHttps(endpoint, credential))

        private fun endpointUrl(text: String): URL? {
            if (text.length !in 1..2048) return null
            return try {
                val u = URI(text)
                if (u.scheme != "https" || u.host.isNullOrEmpty() || u.rawUserInfo != null ||
                    u.rawQuery != null || u.rawFragment != null || u.port !in -1..65535 || u.port == 0 ||
                    u.rawPath != "/v1/exchange"
                ) null else u.toURL()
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
        ) null else MessageDigest.getInstance("SHA-256").digest(raw)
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
        ) return refused()
        return when (val result = answer(snapshot)) {
            is Outcome.Failure -> refused()
            is Outcome.Success -> if (result.value.size in 30..PersonalVpnRendezvous.MAX_RESPONSE) {
                Outcome.Success(result.value.copyOf())
            } else refused()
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
            ) return refused()
            return Outcome.Success(PersonalVpnRendezvousAdmission(serverPublicKey, clientPublicKey, digest))
        }

        private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "допуск rendezvous не подтверждён")
    }
}
