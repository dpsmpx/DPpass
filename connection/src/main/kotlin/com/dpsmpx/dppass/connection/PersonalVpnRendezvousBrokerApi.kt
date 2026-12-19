package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import java.util.Base64

/**
 * D-177: transport-independent binary POST API for an already provisioned
 * broker. No listener, TLS termination, or remote administration.
 * The HTTP boundary MUST limit body reads to MAX_BODY before allocating,
 * reject duplicate authorization/length headers and enforce TLS/deadlines.
 * All operations require an explicit credential; handles alone grant nothing.
 */
class PersonalVpnRendezvousBrokerApi(private val broker: PersonalVpnRendezvousBroker) {
    class Reply internal constructor(val status: Int, private val bytes: ByteArray = ByteArray(0)) {
        fun body(): ByteArray = bytes.copyOf()
    }

    fun post(path: String, credential: Secret, body: ByteArray): Reply {
        if (body.size > MAX_BODY) return Reply(400)
        val wire = body.copyOf()
        return when (path) {
            SUBMIT -> {
                if (wire.size != PersonalVpnRendezvous.REQUEST_BYTES) return Reply(400)
                val ticket = broker.submit(credential, wire) ?: return Reply(403)
                Reply(200, ticket.handle.encodeToByteArray())
            }
            RECEIVE -> {
                val handle = decodeHandle(wire) ?: return Reply(400)
                val response = broker.receiveByHandle(credential, handle) ?: return Reply(204)
                Reply(200, response)
            }
            CANCEL -> {
                val handle = decodeHandle(wire) ?: return Reply(400)
                Reply(if (broker.cancelByHandle(credential, handle)) 204 else 403)
            }
            POLL -> {
                val server = decodeServer(wire) ?: return Reply(400)
                val delivery = broker.poll(server, credential) ?: return Reply(204)
                Reply(200, delivery.handle.encodeToByteArray() + delivery.wire())
            }
            RESPOND -> {
                if (wire.size !in (KEY_BYTES + HANDLE_BYTES + 30)..MAX_BODY) return Reply(400)
                val server = decodeServer(wire.copyOfRange(0, KEY_BYTES)) ?: return Reply(400)
                val handle = decodeHandle(wire.copyOfRange(KEY_BYTES, KEY_BYTES + HANDLE_BYTES)) ?: return Reply(400)
                val response = wire.copyOfRange(KEY_BYTES + HANDLE_BYTES, wire.size)
                Reply(if (broker.respondByHandle(server, credential, handle, response)) 204 else 403)
            }
            else -> Reply(404)
        }
    }

    companion object {
        const val SUBMIT = "/v1/submit"
        const val RECEIVE = "/v1/receive"
        const val CANCEL = "/v1/cancel"
        const val POLL = "/v1/poll"
        const val RESPOND = "/v1/respond"
        const val KEY_BYTES = 32
        const val HANDLE_BYTES = 43
        const val MAX_BODY = KEY_BYTES + HANDLE_BYTES + PersonalVpnRendezvous.MAX_RESPONSE

        private fun decodeServer(bytes: ByteArray): String? {
            if (bytes.size != KEY_BYTES) return null
            val key = Base64.getEncoder().encodeToString(bytes)
            return key.takeIf { WireGuardKeys.canonical(it) == it }
        }

        internal fun decodeHandle(bytes: ByteArray): String? {
            if (bytes.size != HANDLE_BYTES) return null
            val text = bytes.decodeToString()
            if (!text.matches(Regex("[A-Za-z0-9_-]{43}"))) return null
            val decoded = try { Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { return null }
            if (decoded.size != 32 || Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != text) return null
            return text
        }
    }
}

/**
 * Explicit client/owner protocol operations. The caller supplies an
 * authenticated POST transport bound to one credential and broker origin.
 * No polling loop, background worker, default address, or secret in a URL.
 */
class PersonalVpnRendezvousBrokerSession(
    private val post: (String, ByteArray) -> PersonalVpnRendezvousBrokerApi.Reply,
) {
    class Receipt internal constructor(internal val bytes: ByteArray)
    class Request internal constructor(internal val handle: ByteArray, private val bytes: ByteArray) {
        fun wire(): ByteArray = bytes.copyOf()
    }

    fun submit(wire: ByteArray): Receipt? {
        if (wire.size != PersonalVpnRendezvous.REQUEST_BYTES) return null
        val reply = post(PersonalVpnRendezvousBrokerApi.SUBMIT, wire.copyOf())
        val body = reply.body()
        return if (reply.status == 200 && PersonalVpnRendezvousBrokerApi.decodeHandle(body) != null) Receipt(body) else null
    }

    sealed interface ReceiveResult {
        data object Pending : ReceiveResult
        data object Refused : ReceiveResult
        class Received internal constructor(private val bytes: ByteArray) : ReceiveResult {
            fun wire(): ByteArray = bytes.copyOf()
        }
    }

    fun receiveResult(receipt: Receipt): ReceiveResult {
        val reply = post(PersonalVpnRendezvousBrokerApi.RECEIVE, receipt.bytes.copyOf())
        val body = reply.body()
        return when {
            reply.status == 204 && body.isEmpty() -> ReceiveResult.Pending
            reply.status == 200 && body.size in 30..PersonalVpnRendezvous.MAX_RESPONSE -> ReceiveResult.Received(body)
            else -> ReceiveResult.Refused
        }
    }

    fun receive(receipt: Receipt): ByteArray? =
        (receiveResult(receipt) as? ReceiveResult.Received)?.wire()

    fun cancel(receipt: Receipt): Boolean =
        post(PersonalVpnRendezvousBrokerApi.CANCEL, receipt.bytes.copyOf()).let { it.status == 204 && it.body().isEmpty() }

    sealed interface PollResult {
        data object Empty : PollResult
        data object Refused : PollResult
        class Delivered internal constructor(val request: Request) : PollResult
    }

    fun poll(server: String): Request? = (pollResult(server) as? PollResult.Delivered)?.request

    fun pollResult(server: String): PollResult {
        val key = serverBytes(server) ?: return PollResult.Refused
        val reply = post(PersonalVpnRendezvousBrokerApi.POLL, key)
        val bytes = reply.body()
        val n = PersonalVpnRendezvousBrokerApi.HANDLE_BYTES
        if (reply.status == 204 && bytes.isEmpty()) return PollResult.Empty
        return if (reply.status == 200 && bytes.size == n + PersonalVpnRendezvous.REQUEST_BYTES &&
            PersonalVpnRendezvousBrokerApi.decodeHandle(bytes.copyOfRange(0, n)) != null &&
            PersonalVpnRendezvous.requestedClient(bytes.copyOfRange(n, bytes.size)) != null &&
            bytes.copyOfRange(n + 1, n + 33).contentEquals(key)
        ) {
            PollResult.Delivered(Request(bytes.copyOfRange(0, n), bytes.copyOfRange(n, bytes.size)))
        } else {
            PollResult.Refused
        }
    }

    fun respond(server: String, request: Request, response: ByteArray): Boolean {
        val key = serverBytes(server) ?: return false
        if (response.size !in 30..PersonalVpnRendezvous.MAX_RESPONSE) return false
        return post(PersonalVpnRendezvousBrokerApi.RESPOND, key + request.handle + response)
            .let { it.status == 204 && it.body().isEmpty() }
    }

    private fun serverBytes(server: String): ByteArray? =
        if (WireGuardKeys.canonical(server) == server) Base64.getDecoder().decode(server) else null
}
