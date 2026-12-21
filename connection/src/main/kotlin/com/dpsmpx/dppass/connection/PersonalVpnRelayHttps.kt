package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Secret
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Laboratory HTTPS POST contract. The local operator provisions capabilities
 * out of band. No client-supplied pair key, destination, or remote admin.
 * A listener must enforce TLS, exact path, unique headers and bounded reads
 * before invoking this API. Each request authenticates again.
 */
class PersonalVpnRelayApi(private val relay: PersonalVpnRelay) {
    fun post(path: String, credential: Secret, body: ByteArray): PersonalVpnRendezvousBrokerApi.Reply {
        if (path == PROBE) {
            if (body.size != PersonalVpnRelayProbe.REQUEST_BYTES || body[0] != 1.toByte()) {
                return PersonalVpnRendezvousBrokerApi.Reply(400)
            }
            val snapshot = relay.probe(credential) ?: return PersonalVpnRendezvousBrokerApi.Reply(403)
            return PersonalVpnRendezvousBrokerApi.Reply(
                200,
                body + byteArrayOf(
                    if (snapshot.attached) 1 else 0, if (snapshot.peerAttached) 1 else 0,
                ),
            )
        }
        if (path == RENEW) {
            if (!body.contentEquals(byteArrayOf(1))) return PersonalVpnRendezvousBrokerApi.Reply(400)
            val next = relay.renew(credential) ?: return PersonalVpnRendezvousBrokerApi.Reply(403)
            return PersonalVpnRendezvousBrokerApi.Reply(200, next.reveal().encodeToByteArray())
        }
        val frame = PersonalVpnRelayFrames
        if (path == ATTACH) {
            if (!body.contentEquals(byteArrayOf(1))) return PersonalVpnRendezvousBrokerApi.Reply(400)
            if (relay.remoteChannel(credential, true) == null) return PersonalVpnRendezvousBrokerApi.Reply(403)
            return PersonalVpnRendezvousBrokerApi.Reply(200, frame.encode(PersonalVpnRelayFrames.Kind.ACCEPTED))
        }
        if (path != EXCHANGE && path != BATCH) return PersonalVpnRendezvousBrokerApi.Reply(404)
        val max = if (path == BATCH) frame.MAX_BATCH_FRAME_BYTES else frame.MAX_FRAME_BYTES
        if (body.size !in frame.HEADER_BYTES..max) return PersonalVpnRendezvousBrokerApi.Reply(400)
        val decoded = frame.decode(body)
        if (path == BATCH && decoded?.kind != PersonalVpnRelayFrames.Kind.BATCH) return PersonalVpnRendezvousBrokerApi.Reply(400)
        if (path == EXCHANGE && decoded?.kind == PersonalVpnRelayFrames.Kind.BATCH) return PersonalVpnRendezvousBrokerApi.Reply(400)
        val channel = relay.remoteChannel(credential, false) ?: return PersonalVpnRendezvousBrokerApi.Reply(403)
        return PersonalVpnRendezvousBrokerApi.Reply(200, PersonalVpnRelayExchange(relay, channel).exchange(body))
    }

    companion object {
        const val PROBE = "/v1/relay/probe"
        const val RENEW = "/v1/relay/renew"
        const val ATTACH = "/v1/relay/attach"
        const val EXCHANGE = "/v1/relay/exchange"
        const val BATCH = "/v1/relay/batch"
    }
}

/** Explicit origin, one role, no automatic retry or fallback. A missing
 * response is ambiguous: an attach/send/detach may already have succeeded.
 * Call outside the UI thread. Not a WireGuard socket adapter.
 */
class PersonalVpnRelayHttps internal constructor(
    private val origin: String,
    private val credential: Secret,
    private val clock: Clock = Clock.MONOTONIC,
    private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpsURLConnection },
) {
    fun attach(): Boolean = attach { true }

    fun attach(current: () -> Boolean): Boolean = post(PersonalVpnRelayApi.ATTACH, byteArrayOf(1), current)?.kind ==
        PersonalVpnRelayFrames.Kind.ACCEPTED

    fun exchange(kind: PersonalVpnRelayFrames.Kind, payload: ByteArray = ByteArray(0)): PersonalVpnRelayFrames.Frame? =
        exchange(kind, payload) { true }

    fun exchange(
        kind: PersonalVpnRelayFrames.Kind,
        payload: ByteArray,
        current: () -> Boolean,
    ): PersonalVpnRelayFrames.Frame? {
        val permitted = when (kind) {
            PersonalVpnRelayFrames.Kind.SEND, PersonalVpnRelayFrames.Kind.SEND_RECEIVE ->
                payload.size in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES
            PersonalVpnRelayFrames.Kind.RECEIVE, PersonalVpnRelayFrames.Kind.DETACH -> payload.isEmpty()
            else -> false
        }
        if (!permitted) return null
        val reply = post(PersonalVpnRelayApi.EXCHANGE, PersonalVpnRelayFrames.encode(kind, payload), current) ?: return null
        return reply.takeIf {
            when (kind) {
                PersonalVpnRelayFrames.Kind.SEND_RECEIVE -> it.kind in setOf(
                    PersonalVpnRelayFrames.Kind.ACCEPTED, PersonalVpnRelayFrames.Kind.UNAVAILABLE,
                    PersonalVpnRelayFrames.Kind.ACCEPTED_DATAGRAM, PersonalVpnRelayFrames.Kind.DROPPED_DATAGRAM,
                )
                PersonalVpnRelayFrames.Kind.RECEIVE ->
                    it.kind == PersonalVpnRelayFrames.Kind.UNAVAILABLE ||
                        it.kind == PersonalVpnRelayFrames.Kind.DATAGRAM
                PersonalVpnRelayFrames.Kind.SEND, PersonalVpnRelayFrames.Kind.DETACH ->
                    it.kind == PersonalVpnRelayFrames.Kind.ACCEPTED || it.kind == PersonalVpnRelayFrames.Kind.UNAVAILABLE
                else -> false
            }
        }
    }

    private fun post(path: String, body: ByteArray, current: () -> Boolean): PersonalVpnRelayFrames.Frame? {
        val uri = PersonalVpnRendezvousBrokerHttps.originUri(origin) ?: return null
        val reply = rendezvousPost(
            uri.resolve(path).toURL(), credential, body, PersonalVpnRelayFrames.HEADER_BYTES,
            PersonalVpnRelayFrames.MAX_FRAME_BYTES, false, clock, current, open,
        )
        return if (reply.status == 200) PersonalVpnRelayFrames.decode(reply.body()) else null
    }

    companion object {
        fun create(origin: String, credential: Secret): PersonalVpnRelayHttps? =
            if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, credential)) {
                PersonalVpnRelayHttps(origin, credential)
            } else {
                null
            }

        /** Platform-selected physical network. The caller must keep normal
         * certificate and hostname verification and own network lifetime.
         * No default network fallback is performed here.
         */
        fun createBound(
            origin: String,
            credential: Secret,
            open: (URL) -> HttpsURLConnection,
        ): PersonalVpnRelayHttps? =
            if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, credential)) {
                PersonalVpnRelayHttps(origin, credential, open = open)
            } else {
                null
            }
    }
}
