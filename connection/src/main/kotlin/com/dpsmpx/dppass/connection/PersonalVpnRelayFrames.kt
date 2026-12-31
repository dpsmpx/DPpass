package com.dpsmpx.dppass.connection

/**
 * B5.24 laboratory transport body, bound to an already authenticated
 * relay channel. This is not a listener or an authentication mechanism.
 * One complete body per exchange; no routing address or credential in it.
 */
object PersonalVpnRelayFrames {
    const val HEADER_BYTES = 4
    const val MAX_FRAME_BYTES = HEADER_BYTES + PersonalVpnRelay.MAX_DATAGRAM_BYTES
    const val MAX_BATCH_FRAME_BYTES = HEADER_BYTES + PersonalVpnRelayBatch.MAX_PAYLOAD
    private const val VERSION = 1

    enum class Kind(val code: Int) {
        SEND(1),
        RECEIVE(2),
        DETACH(3),
        SEND_RECEIVE(4),
        BATCH(5),
        ACCEPTED(16),
        UNAVAILABLE(17),
        DATAGRAM(18),
        MALFORMED(19),
        ACCEPTED_DATAGRAM(20),
        DROPPED_DATAGRAM(21),
        BATCH_RESULT(22),
    }

    class Frame internal constructor(val kind: Kind, val payload: ByteArray)

    fun encode(kind: Kind, payload: ByteArray = ByteArray(0)): ByteArray {
        require(validSize(kind, payload.size))
        return ByteArray(HEADER_BYTES + payload.size).also {
            it[0] = VERSION.toByte()
            it[1] = kind.code.toByte()
            it[2] = (payload.size ushr 8).toByte()
            it[3] = payload.size.toByte()
            payload.copyInto(it, HEADER_BYTES)
        }
    }

    fun decode(body: ByteArray): Frame? {
        if (body.size !in HEADER_BYTES..MAX_BATCH_FRAME_BYTES || body[0].toInt() != VERSION) return null
        val kind = Kind.entries.firstOrNull { it.code == body[1].toInt() } ?: return null
        val length = ((body[2].toInt() and 255) shl 8) or (body[3].toInt() and 255)
        if (length != body.size - HEADER_BYTES || !validSize(kind, length)) return null
        return Frame(kind, body.copyOfRange(HEADER_BYTES, body.size))
    }

    /** Typed transport adapters must honor the same bounds as wire decoding. */
    internal fun valid(frame: Frame): Boolean = validSize(frame.kind, frame.payload.size)

    private fun validSize(kind: Kind, size: Int): Boolean = when (kind) {
        Kind.SEND, Kind.DATAGRAM, Kind.SEND_RECEIVE, Kind.ACCEPTED_DATAGRAM, Kind.DROPPED_DATAGRAM ->
            size in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES
        Kind.BATCH -> size in 1..PersonalVpnRelayBatch.MAX_PAYLOAD
        Kind.BATCH_RESULT -> size in 3..PersonalVpnRelayBatch.MAX_PAYLOAD
        else -> size == 0
    }
}

/**
 * Dispatch only for a locally supplied, authenticated channel.
 * No frame can select a different pair or role. Unavailable deliberately
 * conflates empty queue, rate limit, detached/expired channel and rejection.
 * A transport wrapper must bound allocation and authenticate before dispatch.
 */
class PersonalVpnRelayExchange(
    private val relay: PersonalVpnRelay,
    private val channel: PersonalVpnRelay.Channel,
) {
    fun exchange(body: ByteArray): ByteArray {
        val frame = PersonalVpnRelayFrames.decode(body)
        return when (frame?.kind) {
            PersonalVpnRelayFrames.Kind.SEND -> status(relay.send(channel, frame.payload))
            PersonalVpnRelayFrames.Kind.RECEIVE -> {
                val packet = relay.receive(channel)
                if (packet == null) {
                    status(false)
                } else {
                    PersonalVpnRelayFrames.encode(PersonalVpnRelayFrames.Kind.DATAGRAM, packet)
                }
            }
            PersonalVpnRelayFrames.Kind.SEND_RECEIVE -> {
                val result = relay.duplex(channel, frame.payload)
                val incoming = result.incoming
                if (incoming == null) {
                    status(result.sent)
                } else {
                    PersonalVpnRelayFrames.encode(
                        if (result.sent) {
                            PersonalVpnRelayFrames.Kind.ACCEPTED_DATAGRAM
                        } else {
                            PersonalVpnRelayFrames.Kind.DROPPED_DATAGRAM
                        },
                        incoming,
                    )
                }
            }
            PersonalVpnRelayFrames.Kind.BATCH -> {
                val packets = PersonalVpnRelayBatch.parseRequest(frame.payload)
                if (packets == null) {
                    PersonalVpnRelayFrames.encode(PersonalVpnRelayFrames.Kind.MALFORMED)
                } else {
                    PersonalVpnRelayFrames.encode(
                        PersonalVpnRelayFrames.Kind.BATCH_RESULT,
                        PersonalVpnRelayBatch.reply(relay.batch(channel, packets)),
                    )
                }
            }
            PersonalVpnRelayFrames.Kind.DETACH -> status(relay.detach(channel))
            else -> PersonalVpnRelayFrames.encode(PersonalVpnRelayFrames.Kind.MALFORMED)
        }
    }

    private fun status(ok: Boolean): ByteArray = PersonalVpnRelayFrames.encode(
        if (ok) PersonalVpnRelayFrames.Kind.ACCEPTED else PersonalVpnRelayFrames.Kind.UNAVAILABLE,
    )
}
