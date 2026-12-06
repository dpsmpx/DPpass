package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelayApi
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import com.dpsmpx.dppass.diagnostics.Secret
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * CLI-only experimental TLS reuse. Explicit fixed loopback origin, TLS
 * certificate/hostname verification, no retry after an ambiguous reply.
 * A new socket may be opened only before an operation when the previous
 * server reply explicitly closed its connection. No Android integration.
 * Single worker, no pipelining; caller owns lifetime.
 */
internal class RelayPersistentTransport(
    private val port: Int,
    private val credential: Secret,
    private val context: SSLContext,
    private val lowLatency: Boolean = true,
) : PersonalVpnRelaySession.Transport, AutoCloseable {
    override val duplex = true
    private var raw: Socket? = null
    private var tls: SSLSocket? = null
    private var input: BufferedInputStream? = null
    private var retired = false
    private var attached = false

    init { require(port in 1..65535) }

    override fun attach(): Boolean {
        if (retired || attached) return false
        val accepted = post(PersonalVpnRelayApi.ATTACH, byteArrayOf(1))?.kind == Kind.ACCEPTED
        if (!accepted) close() else attached = true
        return accepted
    }

    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
        if (!attached || retired) return null
        val allowed = when (kind) {
            Kind.SEND, Kind.SEND_RECEIVE -> payload.size in 32..2048
            Kind.RECEIVE, Kind.DETACH -> payload.isEmpty()
            else -> false
        }
        if (!allowed) return null
        val reply = post(PersonalVpnRelayApi.EXCHANGE, PersonalVpnRelayFrames.encode(kind, payload))
        val valid = when (kind) {
            Kind.SEND_RECEIVE -> reply?.kind in setOf(Kind.ACCEPTED, Kind.UNAVAILABLE, Kind.ACCEPTED_DATAGRAM, Kind.DROPPED_DATAGRAM)
            Kind.RECEIVE -> reply?.kind in setOf(Kind.UNAVAILABLE, Kind.DATAGRAM)
            Kind.SEND, Kind.DETACH -> reply?.kind in setOf(Kind.ACCEPTED, Kind.UNAVAILABLE)
            else -> false
        }
        if (!valid || kind == Kind.DETACH) close()
        return reply.takeIf { valid }
    }

    private fun connect(): SSLSocket {
        tls?.let { return it }
        val socket = Socket()
        raw = socket
        socket.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port), 3_000)
        socket.tcpNoDelay = lowLatency
        socket.soTimeout = 12_000
        val ssl = context.socketFactory.createSocket(socket, "127.0.0.1", port, true) as SSLSocket
        ssl.sslParameters = ssl.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        ssl.enabledProtocols = ssl.supportedProtocols.filter { it == "TLSv1.2" || it == "TLSv1.3" }.toTypedArray()
        ssl.startHandshake()
        tls = ssl
        input = BufferedInputStream(ssl.inputStream)
        return ssl
    }

    private fun post(path: String, body: ByteArray): PersonalVpnRelayFrames.Frame? {
        if (retired || !credential.reveal().matches(Regex("[A-Za-z0-9_-]{43}"))) return null
        return try {
            val ssl = connect()
            val header = "POST $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n" +
                "Authorization: Bearer ${credential.reveal()}\r\nContent-Type: application/octet-stream\r\n" +
                "Content-Length: ${body.size}\r\nConnection: keep-alive\r\n${RelayTlsServer.REUSE_HEADER}: 1\r\n\r\n"
            ssl.outputStream.apply {
                if (lowLatency) write(header.encodeToByteArray() + body)
                else {
                    write(header.encodeToByteArray())
                    write(body)
                }
                flush()
            }
            val reply = readPersistentReply(checkNotNull(input)) ?: throw IOException("invalid relay reply")
            if (!reply.keep) disconnect()
            reply.frame
        } catch (_: IOException) {
            close()
            null
        }
    }

    private fun disconnect() {
        try { raw?.close() } catch (_: IOException) { }
        raw = null
        tls = null
        input = null
    }

    override fun close() {
        retired = true
        disconnect()
    }
}

internal class PersistentReply(val frame: PersonalVpnRelayFrames.Frame, val keep: Boolean)

/** Strict response parser for the dedicated CLI listener, not a generic HTTP client. */
internal fun readPersistentReply(input: InputStream): PersistentReply? {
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
    if (line() != "HTTP/1.1 200 OK") return null
    val headers = HashMap<String, String>()
    repeat(RelayTlsServer.MAX_HEADER_LINES) {
        val header = line() ?: return null
        if (header.isEmpty()) {
            val length = headers["content-length"]?.takeIf { it.matches(Regex("[1-9][0-9]{0,3}")) }?.toIntOrNull() ?: return null
            if (length !in PersonalVpnRelayFrames.HEADER_BYTES..PersonalVpnRelayFrames.MAX_FRAME_BYTES ||
                headers["content-type"] != "application/octet-stream" ||
                headers["transfer-encoding"] != null || headers["content-encoding"] != null
            ) return null
            val connection = headers["connection"]
            if (connection != "close" && connection != "keep-alive") return null
            val wire = input.readNBytes(length)
            if (wire.size != length) return null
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
