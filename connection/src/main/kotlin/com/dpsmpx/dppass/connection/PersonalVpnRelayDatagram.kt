package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * B5.25 laboratory adapter. The caller supplies one exclusively owned,
 * already bound and connected IPv4 loopback UDP socket and an attached
 * relay session. No learned peer, external destination, VPN permission,
 * auto-start, retry, or fallback. One explicit step per direction.
 * Call on one worker thread, never the UI. No claim of WG authentication.
 */
class PersonalVpnRelayDatagram private constructor(
    private val socket: DatagramSocket,
    private val canDeliver: () -> Boolean,
    private val exchange: (Kind, ByteArray) -> PersonalVpnRelayFrames.Frame?,
) : AutoCloseable {
    enum class Result { FORWARDED, IDLE, DROPPED, FAILED, CLOSED }

    private val closed = AtomicBoolean(false)

    internal data class BatchStep(
        val upload: Result,
        val download: Result?,
        val sent: Int = 0,
        val received: Int = 0,
        val dropped: Int = 0,
    )
    private val pace = PersonalVpnRelayPollPace()

    private val packet = DatagramPacket(ByteArray(PersonalVpnRelay.MAX_DATAGRAM_BYTES + 1), PersonalVpnRelay.MAX_DATAGRAM_BYTES + 1)

    private fun readLocal(): Pair<Result, ByteArray?> {
        if (closed.get()) return Result.CLOSED to null
        packet.length = packet.data.size
        try {
            socket.receive(packet)
        } catch (_: SocketTimeoutException) {
            return Result.IDLE to null
        } catch (_: IOException) {
            return failed() to null
        }
        if (closed.get()) return Result.CLOSED to null
        if (packet.length !in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES) return Result.DROPPED to null
        return Result.FORWARDED to packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
    }

    @Synchronized fun upload(): Result {
        val (result, wire) = readLocal()
        if (wire == null) return result
        val reply = request(Kind.SEND, wire)
        if (closed.get()) return Result.CLOSED
        return when (reply?.kind) {
            Kind.ACCEPTED -> Result.FORWARDED
            Kind.UNAVAILABLE -> Result.DROPPED
            else -> failed()
        }
    }

    @Synchronized fun download(): Result {
        if (closed.get()) return Result.CLOSED
        val reply = request(Kind.RECEIVE, ByteArray(0))
        if (closed.get()) return Result.CLOSED
        val frame = reply ?: return failed()
        if (frame.kind == Kind.UNAVAILABLE) return Result.IDLE
        if (frame.kind != Kind.DATAGRAM ||
            frame.payload.size !in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES
        ) {
            return failed()
        }
        return deliver(frame.payload)
    }

    /** One HTTP exchange when there is a local datagram, otherwise RECEIVE.
     * Failure is terminal: do not retry the upload with the old command.
     */
    @Synchronized internal fun duplexStep(): Pair<Result, Result?> {
        val (local, wire) = readLocal()
        if (local == Result.CLOSED || local == Result.FAILED) return local to null
        if (wire == null) return local to download()
        val frame = request(Kind.SEND_RECEIVE, wire)
        if (closed.get()) return Result.CLOSED to null
        return when (frame?.kind) {
            Kind.ACCEPTED -> Result.FORWARDED to Result.IDLE
            Kind.UNAVAILABLE -> Result.DROPPED to Result.IDLE
            Kind.ACCEPTED_DATAGRAM -> Result.FORWARDED to deliver(frame.payload)
            Kind.DROPPED_DATAGRAM -> Result.DROPPED to deliver(frame.payload)
            else -> failed() to null
        }
    }

    /** At most four datagrams each way. Adaptive first wait 1–40 ms,
     * subsequent reads 1 ms. No buffering or replay on ambiguous failure.
     * Counts reflect confirmed acceptance and successful local delivery only.
     */
    @Synchronized internal fun batchStep(): BatchStep {
        val packets = ArrayList<ByteArray>(PersonalVpnRelayBatch.MAX_PACKETS)
        var invalid = 0
        try {
            for (index in 0 until PersonalVpnRelayBatch.MAX_PACKETS) {
                socket.soTimeout = if (index == 0) pace.waitMillis else 1
                val (result, wire) = readLocal()
                if (result == Result.FAILED || result == Result.CLOSED) return BatchStep(result, null, dropped = invalid)
                if (result == Result.IDLE) break
                if (wire != null) packets.add(wire) else invalid++
            }
        } catch (_: IOException) {
            return BatchStep(failed(), null, dropped = invalid)
        }
        val frame = request(Kind.BATCH, PersonalVpnRelayBatch.request(packets))
        if (closed.get()) return BatchStep(Result.CLOSED, null, dropped = invalid)
        if (frame?.kind != Kind.BATCH_RESULT) return BatchStep(failed(), null, dropped = invalid)
        val reply = PersonalVpnRelayBatch.parseReply(frame.payload) ?: return BatchStep(failed(), null, dropped = invalid)
        if (reply.count != packets.size) return BatchStep(failed(), null, dropped = invalid)
        val sent = Integer.bitCount(reply.accepted)
        val dropped = invalid + packets.size - sent
        val up = when {
            sent > 0 -> Result.FORWARDED
            dropped > 0 -> Result.DROPPED
            else -> Result.IDLE
        }
        var down = Result.IDLE
        var received = 0
        for (payload in reply.incoming) {
            down = deliver(payload)
            if (down != Result.FORWARDED) break
            received++
        }
        pace.observe(packets.size + invalid, reply.incoming.size)
        return BatchStep(up, down, sent, received, dropped)
    }

    private fun deliver(payload: ByteArray): Result {
        if (closed.get()) return Result.CLOSED
        if (payload.size !in PersonalVpnRelay.MIN_DATAGRAM_BYTES..PersonalVpnRelay.MAX_DATAGRAM_BYTES) return failed()
        return try {
            // A batch can outlive its network generation between two sends.
            if (!canDeliver() || closed.get()) {
                close()
                return Result.CLOSED
            }
            socket.send(DatagramPacket(payload, payload.size, socket.remoteSocketAddress))
            Result.FORWARDED
        } catch (_: IOException) {
            failed()
        }
    }

    private fun request(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = try {
        exchange(kind, payload)?.takeIf(PersonalVpnRelayFrames::valid)
    } catch (_: IOException) {
        null
    }

    private fun failed(): Result = if (closed.compareAndSet(false, true)) {
        socket.close()
        Result.FAILED
    } else {
        Result.CLOSED
    }

    /** Local close only: the session owner must explicitly detach/revoke.
     * Socket timeout is bounded, HTTPS calls have their own deadline.
     */
    override fun close() {
        if (closed.compareAndSet(false, true)) socket.close()
    }

    companion object {
        const val READ_TIMEOUT_MS = 50
        private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

        /** Socket ownership transfers only on success. Never rebind or
         * reconnect it while the adapter owns it.
         */
        fun create(
            socket: DatagramSocket,
            exchange: (Kind, ByteArray) -> PersonalVpnRelayFrames.Frame?,
        ): PersonalVpnRelayDatagram? = createLocal(socket, loopback, exchange)

        /** Trusted server-only local handoff. Both ends must use the
         * exact same explicitly selected address; no learned endpoint.
         */
        internal fun createLocal(
            socket: DatagramSocket, address: InetAddress?,
            exchange: (Kind, ByteArray) -> PersonalVpnRelayFrames.Frame?,
            canDeliver: () -> Boolean = { true },
        ): PersonalVpnRelayDatagram? {
            val remote = socket.remoteSocketAddress as? InetSocketAddress ?: return null
            if (socket.isClosed || !socket.isBound || !socket.isConnected ||
                socket.localAddress != (address ?: loopback) || remote.address != socket.localAddress ||
                remote.port !in 1..65535 || socket.localPort !in 1..65535 ||
                remote.port == socket.localPort
            ) {
                return null
            }
            return try {
                socket.soTimeout = READ_TIMEOUT_MS
                PersonalVpnRelayDatagram(socket, canDeliver, exchange)
            } catch (_: IOException) {
                null
            }
        }
    }
}
