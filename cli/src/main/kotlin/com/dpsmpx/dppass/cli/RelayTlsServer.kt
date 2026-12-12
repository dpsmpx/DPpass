package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelayApi
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousHttps
import com.dpsmpx.dppass.diagnostics.Secret
import com.sun.net.httpserver.Headers
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Bounded HTTP/1.1 requests per TLS connection; explicit role-bound reuse. Deadline starts at
 * accept, includes handshake/read/write, and closes the underlying TCP
 * socket (not an SSL close_notify that could itself wait on the peer).
 * Default loopback; explicit owned IPv4 only. No remote administration.
 */
internal class RelayTlsServer private constructor(
    private val listener: ServerSocket,
    private val context: SSLContext,
    private val api: PersonalVpnRelayApi,
    private val deadlineMillis: Long,
    private val lowLatency: Boolean,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)
    private val slots = Semaphore(MAX_CONNECTIONS)
    private val sourceSlots = RelaySourceSlots()
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()
    private val workers = Executors.newFixedThreadPool(MAX_CONNECTIONS) { task ->
        Thread(task, "dppass-relay-tls").apply { isDaemon = true }
    }
    private val deadlines = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "dppass-relay-deadline").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }
    private val acceptor = Thread(::acceptLoop, "dppass-relay-accept").apply { isDaemon = true }
    val port: Int get() = listener.localPort
    private val handshakes = AtomicInteger()
    internal val completedHandshakes: Int get() = handshakes.get()

    private fun acceptLoop() {
        while (!closed.get()) {
            val raw = try { listener.accept() } catch (_: IOException) { break }
            if (!slots.tryAcquire()) {
                closeSocket(raw)
                continue
            }
            if (!sourceSlots.acquire(raw.inetAddress)) {
                slots.release()
                closeSocket(raw)
                continue
            }
            sockets.add(raw)
            if (closed.get()) {
                release(raw)
                break
            }
            try {
                val timer = deadlines.schedule({ closeSocket(raw) }, deadlineMillis, TimeUnit.MILLISECONDS)
                try {
                    workers.execute {
                        try { handle(raw) } finally {
                            timer.cancel(false)
                            release(raw)
                        }
                    }
                } catch (_: RejectedExecutionException) {
                    timer.cancel(false)
                    release(raw)
                }
            } catch (_: RejectedExecutionException) {
                release(raw)
            }
        }
    }

    private fun release(raw: Socket) {
        closeSocket(raw)
        sockets.remove(raw)
        sourceSlots.release(raw.inetAddress)
        slots.release()
    }

    private fun handle(raw: Socket) {
        try {
            raw.tcpNoDelay = lowLatency
            val ssl = context.socketFactory.createSocket(raw, raw.inetAddress.hostAddress, raw.port, true) as SSLSocket
            // The raw socket is always closed by the outer owner.
            ssl.useClientMode = false
            ssl.enabledProtocols = ssl.supportedProtocols.filter { it == "TLSv1.2" || it == "TLSv1.3" }.toTypedArray()
            ssl.soTimeout = deadlineMillis.toInt()
            ssl.startHandshake()
            handshakes.incrementAndGet()
            val input = BufferedInputStream(ssl.inputStream, MAX_HEADER_BYTES)
            var role: Secret? = null
            repeat(MAX_REQUESTS) { index ->
                val request = readRelayRequest(input)
                if (request == null) {
                    respond(ssl, 400, ByteArray(0))
                    return
                }
                // Connection reuse is explicitly requested and bound to
                // the first role; every operation still authenticates.
                if (role != null && !checkNotNull(role).matchesCredential(request.credential)) {
                    respond(ssl, 403, ByteArray(0))
                    return
                }
                val body = input.readNBytes(request.length)
                if (body.size != request.length || raw.isClosed || closed.get()) return
                val result = api.post(request.path, request.credential, body)
                val response = result.body()
                val maxResponse = if (request.path == PersonalVpnRelayApi.BATCH) {
                    PersonalVpnRelayFrames.MAX_BATCH_FRAME_BYTES
                } else {
                    PersonalVpnRelayFrames.MAX_FRAME_BYTES
                }
                if (response.size > maxResponse) return
                val keep = request.path != PersonalVpnRelayApi.RENEW && request.path != PersonalVpnRelayApi.PROBE &&
                    request.reuse && result.status == 200 && index + 1 < MAX_REQUESTS
                respond(ssl, result.status, response, keep)
                if (!keep) return
                role = request.credential
            }
        } catch (_: IOException) {
            // No request, token or peer address in diagnostics.
        }
    }

    private fun respond(socket: SSLSocket, status: Int, body: ByteArray, keep: Boolean = false) {
        val phrase = when (status) {
            200 -> "OK"
            400 -> "Bad Request"
            403 -> "Forbidden"
            404 -> "Not Found"
            else -> return
        }
        val connection = if (keep) "keep-alive" else "close"
        val header = "HTTP/1.1 $status $phrase\r\nConnection: $connection\r\nCache-Control: no-store\r\n" +
            "Content-Type: ${PersonalVpnRendezvousHttps.MEDIA_TYPE}\r\nContent-Length: ${body.size}\r\n\r\n"
        socket.outputStream.apply {
            if (lowLatency) {
                write(header.encodeToByteArray() + body)
            } else {
                write(header.encodeToByteArray())
                write(body)
            }
            flush()
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try { listener.close() } catch (_: IOException) { }
        sockets.forEach(::closeSocket)
        deadlines.shutdownNow()
        workers.shutdownNow()
    }

    companion object {
        const val MAX_CONNECTIONS = 8
        const val MAX_SOURCE_CONNECTIONS = 4
        const val MAX_HEADER_BYTES = 8192
        const val MAX_HEADER_LINES = 32
        const val MAX_REQUESTS = 32
        const val REUSE_HEADER = "X-DPpass-Relay-Reuse"
        fun start(
            port: Int, context: SSLContext, api: PersonalVpnRelayApi, deadlineMillis: Long = 10_000,
            lowLatency: Boolean = true, bindAddress: InetAddress = RelayListenAddress.loopback,
        ): RelayTlsServer {
            require(port in 0..65535 && deadlineMillis in 250..15_000)
            require(
                bindAddress == RelayListenAddress.loopback ||
                    (RelayListenAddress.parse(bindAddress.hostAddress) == bindAddress && RelayListenAddress.owned(bindAddress)),
            )
            val listener = ServerSocket()
            try {
                listener.bind(InetSocketAddress(bindAddress, port), MAX_CONNECTIONS)
                return RelayTlsServer(listener, context, api, deadlineMillis, lowLatency).also { it.acceptor.start() }
            } catch (e: Exception) {
                listener.close()
                throw e
            }
        }

        private fun closeSocket(socket: Socket) {
            try { socket.close() } catch (_: IOException) { }
        }
    }
}

/** Only active admitted connections occupy entries, bounded by the
 * listener-wide semaphore. No growing IP history or persistent logging.
 */
internal class RelaySourceSlots {
    private val counts = HashMap<InetAddress, Int>()

    @Synchronized fun acquire(address: InetAddress): Boolean {
        val count = counts[address] ?: 0
        if (count >= RelayTlsServer.MAX_SOURCE_CONNECTIONS || counts.values.sum() >= RelayTlsServer.MAX_CONNECTIONS) return false
        counts[address] = count + 1
        return true
    }

    @Synchronized fun release(address: InetAddress) {
        val count = counts[address] ?: return
        if (count <= 1) counts.remove(address) else counts[address] = count - 1
    }
}

/** Strict bounded ASCII request headers. No folded headers, chunking,
 * ambiguous Content-Length, absolute URI, Expect or Upgrade.
 * Reuse is opt-in; every next request is parsed and authenticated anew.
 */
internal fun readRelayRequest(input: InputStream): BrokerHttpRequest? {
    var remaining = RelayTlsServer.MAX_HEADER_BYTES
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
    val first = line()?.split(' ') ?: return null
    if (first.size != 3 || first[0] != "POST" || first[2] != "HTTP/1.1") return null
    val uri = try { URI(first[1]) } catch (_: java.net.URISyntaxException) { return null }
    val headers = Headers()
    repeat(RelayTlsServer.MAX_HEADER_LINES) {
        val header = line() ?: return null
        if (header.isEmpty()) {
            val host = headers["Host"]?.singleOrNull()
            if (host.isNullOrBlank() || headers["Expect"] != null || headers["Upgrade"] != null ||
                headers["Content-Length"]?.singleOrNull()?.matches(Regex("[1-9][0-9]{0,3}")) != true
            ) {
                return null
            }
            val reuse = headers[RelayTlsServer.REUSE_HEADER]
            if (reuse != null && reuse.singleOrNull() != "1") return null
            val connection = headers["Connection"]
            if (connection != null && connection.singleOrNull()?.lowercase() !in setOf("close", "keep-alive")) return null
            val request = relayHttpRequest(first[0], uri, headers) ?: return null
            return BrokerHttpRequest(
                request.path, request.credential, request.length,
                reuse != null && connection?.singleOrNull()?.lowercase() != "close",
            )
        }
        val colon = header.indexOf(':')
        if (colon < 1) return null
        val name = header.substring(0, colon)
        if (!name.matches(Regex("[A-Za-z0-9-]+"))) return null
        headers.add(name, header.substring(colon + 1).trim(' '))
    }
    return null
}
