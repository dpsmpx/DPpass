package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Secret
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Explicit physical socket and DNS selection; normal TLS hostname verification.
 * One worker, no pipelining or automatic replay. close() may interrupt
 * blocking I/O from another thread. Caller supplies a trusted TLS factory
 * and generation-bound unconnected socket; no default-network fallback.
 */
class PersonalVpnRelayPersistent private constructor(
    private val host: String,
    private val port: Int,
    private val credential: Secret,
    private val factory: SSLSocketFactory,
    private val resolve: (String) -> InetAddress,
    private val newSocket: () -> Socket,
    private val current: () -> Boolean,
    private val lowLatency: Boolean,
) : PersonalVpnRelaySession.Transport, AutoCloseable {
    override val duplex = true
    override val batching = true
    private val raw = AtomicReference<Socket?>(null)
    private var tls: SSLSocket? = null
    private var input: BufferedInputStream? = null
    private val retired = AtomicBoolean(false)
    private var openedAt = 0L
    private fun live(): Boolean {
        if (retired.get()) return false
        return try {
            if (!current()) {
                close()
                false
            } else {
                !retired.get()
            }
        } catch (failure: RuntimeException) {
            // The predicate may fail before post() has installed its
            // cleanup guard. Never leave a reusable transport in that case.
            close()
            throw failure
        }
    }
    private var attached = false

    override fun attach(): Boolean {
        if (!live()) {
            retireWorker()
            return false
        }
        if (attached) return false
        val accepted = post(PersonalVpnRelayApi.ATTACH, byteArrayOf(1))?.kind == Kind.ACCEPTED && live()
        if (!accepted) retireWorker() else attached = true
        return accepted
    }

    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
        if (!live()) {
            retireWorker()
            return null
        }
        if (!attached) return null
        val allowed = when (kind) {
            Kind.SEND, Kind.SEND_RECEIVE -> payload.size in 32..2048
            Kind.RECEIVE, Kind.DETACH -> payload.isEmpty()
            Kind.BATCH -> PersonalVpnRelayBatch.parseRequest(payload) != null
            else -> false
        }
        if (!allowed) return null
        val reply = post(
            if (kind == Kind.BATCH) PersonalVpnRelayApi.BATCH else PersonalVpnRelayApi.EXCHANGE,
            PersonalVpnRelayFrames.encode(kind, payload),
        )
        val valid = when (kind) {
            Kind.BATCH ->
                reply?.kind == Kind.BATCH_RESULT &&
                    PersonalVpnRelayBatch.parseReply(reply.payload)?.count == PersonalVpnRelayBatch.parseRequest(payload)?.size
            Kind.SEND_RECEIVE -> reply?.kind in setOf(Kind.ACCEPTED, Kind.UNAVAILABLE, Kind.ACCEPTED_DATAGRAM, Kind.DROPPED_DATAGRAM)
            Kind.RECEIVE -> reply?.kind in setOf(Kind.UNAVAILABLE, Kind.DATAGRAM)
            Kind.SEND, Kind.DETACH -> reply?.kind in setOf(Kind.ACCEPTED, Kind.UNAVAILABLE)
            else -> false
        }
        val owned = valid && live()
        if (!owned || kind == Kind.DETACH) retireWorker()
        return reply.takeIf { owned }
    }

    private fun connect(): SSLSocket {
        tls?.let { return it }
        if (!live()) throw IOException("stale relay")
        val address = resolve(host)
        if (!live()) throw IOException("stale relay")
        val socket = newSocket()
        if (!raw.compareAndSet(null, socket)) {
            socket.close()
            throw IOException("relay socket already owned")
        }
        if (!live() || socket.isConnected || socket.isClosed) throw IOException("invalid relay socket")
        openedAt = Clock.MONOTONIC.nowMillis()
        socket.connect(InetSocketAddress(address, port), 3_000)
        if (!live()) throw IOException("stale relay")
        socket.tcpNoDelay = lowLatency
        socket.soTimeout = 12_000
        val layered = factory.createSocket(socket, host, port, true)
        val ssl = layered as? SSLSocket ?: run {
            layered.close()
            throw IOException("TLS socket required")
        }
        // Publish to the worker before any potentially failing TLS setup.
        tls = ssl
        if (!live()) throw IOException("stale relay")
        ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        ssl.enabledProtocols = ssl.supportedProtocols.filter { it == "TLSv1.2" || it == "TLSv1.3" }.toTypedArray()
        ssl.startHandshake()
        if (!live()) throw IOException("stale relay")
        input = BufferedInputStream(ssl.inputStream)
        return ssl
    }

    private fun post(path: String, body: ByteArray): PersonalVpnRelayFrames.Frame? {
        if (!live()) {
            retireWorker()
            return null
        }
        // Rotate at a confirmed operation boundary before the server's 10s
        // hard connection lifetime, not after a failed in-flight operation.
        if (tls != null && Clock.MONOTONIC.nowMillis() - openedAt >= TimeUnit.SECONDS.toMillis(6)) disconnect()
        val deadline = PersonalVpnRelayOperationDeadline()
        val timer = deadlines.schedule({
            if (deadline.expire()) close()
        }, 8, TimeUnit.SECONDS)
        var completed = false
        return try {
            val ssl = connect()
            if (!live() || !deadline.pending) throw IOException("stale relay")
            val header = "POST $path HTTP/1.1\r\nHost: $host:$port\r\n" +
                "Authorization: Bearer ${credential.reveal()}\r\nContent-Type: application/octet-stream\r\n" +
                "Content-Length: ${body.size}\r\nConnection: keep-alive\r\nX-DPpass-Relay-Reuse: 1\r\n\r\n"
            ssl.outputStream.apply {
                if (lowLatency) {
                    write(header.encodeToByteArray() + body)
                } else {
                    write(header.encodeToByteArray())
                    write(body)
                }
                flush()
            }
            val reply = readPersistentReply(checkNotNull(input)) ?: throw IOException("invalid relay reply")
            if (!live() || !deadline.complete()) throw IOException("stale relay")
            if (!reply.keep) disconnect()
            completed = true
            reply.frame
        } catch (_: IOException) {
            null
        } finally {
            // Disarm before cancelling: a scheduled callback may already
            // have started and must not retire a completed operation.
            deadline.complete()
            timer.cancel(false)
            if (!completed) retireWorker()
        }
    }

    private fun disconnect() {
        // Close raw first to interrupt I/O without a TLS close-notify wait.
        try { raw.getAndSet(null)?.close() } catch (_: IOException) { }
        val ssl = tls
        tls = null
        input = null
        try { ssl?.close() } catch (_: IOException) { }
    }

    private fun retireWorker() {
        close()
        disconnect()
    }

    override fun close() {
        retired.set(true)
        // Do not touch worker-owned TLS/reader references from a callback.
        try { raw.getAndSet(null)?.close() } catch (_: IOException) { }
    }

    companion object {
        private val deadlines = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "dppass-relay-persistent-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }

        /** Socket must be new, unconnected and bound to the selected physical
         * network. Resolver must use that same network; no alternate address
         * retry. TLS factory must preserve normal trust verification.
         */
        fun createBound(
            origin: String, credential: Secret, resolve: (String) -> InetAddress,
            newSocket: () -> Socket, current: () -> Boolean,
            factory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
            lowLatency: Boolean = true,
        ): PersonalVpnRelayPersistent? {
            val uri = PersonalVpnRendezvousBrokerHttps.originUri(origin) ?: return null
            if (tokenDigest(credential) == null || uri.host.contains(':') || !current()) return null
            return PersonalVpnRelayPersistent(
                uri.host, if (uri.port == -1) 443 else uri.port,
                credential, factory, resolve, newSocket, current, lowLatency,
            )
        }
    }
}

/** One operation owns its timeout. Completion and expiry are mutually
 * exclusive even when a scheduled callback has already begun running.
 */
internal class PersonalVpnRelayOperationDeadline {
    private enum class State { PENDING, COMPLETED, EXPIRED }

    private val state = AtomicReference(State.PENDING)
    val pending: Boolean get() = state.get() == State.PENDING

    fun complete(): Boolean = state.compareAndSet(State.PENDING, State.COMPLETED)

    fun expire(): Boolean = state.compareAndSet(State.PENDING, State.EXPIRED)
}

internal class PersistentReply(val frame: PersonalVpnRelayFrames.Frame, val keep: Boolean)

/** Strict response parser for the dedicated CLI listener, not a generic HTTP client. */
internal fun readPersistentReply(input: InputStream): PersistentReply? {
    var remaining = 8192
    fun line(): String? {
        val bytes = ByteArrayOutputStream()
        while (remaining > 0) {
            val value = input.read()
            remaining--
            if (value == 13) {
                if (remaining <= 0 || input.read() != 10) return null
                remaining--
                return bytes.toByteArray().decodeToString()
            }
            if (value !in 32..126) return null
            bytes.write(value)
        }
        return null
    }
    if (line() != "HTTP/1.1 200 OK") return null
    val headers = HashMap<String, String>()
    repeat(32) {
        val header = line() ?: return null
        if (header.isEmpty()) {
            val length = headers["content-length"]?.takeIf { it.matches(Regex("[1-9][0-9]{0,3}")) }?.toIntOrNull() ?: return null
            if (length !in PersonalVpnRelayFrames.HEADER_BYTES..PersonalVpnRelayFrames.MAX_BATCH_FRAME_BYTES ||
                headers["content-type"] != "application/octet-stream" ||
                headers["transfer-encoding"] != null || headers["content-encoding"] != null
            ) {
                return null
            }
            val connection = headers["connection"]
            if (connection != "close" && connection != "keep-alive") return null
            val wire = ByteArray(length)
            var offset = 0
            while (offset < length) {
                val n = input.read(wire, offset, length - offset)
                if (n <= 0) return null
                offset += n
            }
            val frame = PersonalVpnRelayFrames.decode(wire) ?: return null
            return PersistentReply(frame, connection == "keep-alive")
        }
        val colon = header.indexOf(':')
        if (colon < 1) return null
        val name = header.substring(0, colon).lowercase()
        if (!name.matches(Regex("[a-z0-9-]+")) || headers.put(name, header.substring(colon + 1).trim(' ')) != null) return null
    }
    return null
}
