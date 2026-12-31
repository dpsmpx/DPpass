package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRelayPersistent
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import com.dpsmpx.dppass.diagnostics.Secret
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLContext

/** Loopback adapter for CLI regression and A/B controls. */
internal class RelayPersistentTransport private constructor(
    private val delegate: PersonalVpnRelayPersistent,
) : PersonalVpnRelaySession.Transport by delegate, AutoCloseable {
    constructor(port: Int, credential: Secret, context: SSLContext, lowLatency: Boolean = true) : this(
        checkNotNull(
            PersonalVpnRelayPersistent.createBound(
                "https://127.0.0.1:$port", credential,
                { InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)) }, { Socket() }, { true },
                context.socketFactory, lowLatency,
            ),
        ),
    )
    override fun close() = delegate.close()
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
            if (length !in PersonalVpnRelayFrames.HEADER_BYTES..PersonalVpnRelayFrames.MAX_FRAME_BYTES ||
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
