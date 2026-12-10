package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.engine.PersonalVpnRelaySocketProtector
import com.dpsmpx.dppass.engine.SocketProtector
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException

/**
 * Reserves the exact relay destination before Xray starts. Native callback
 * connects this socket to the actually bound WG source before its first
 * send. Only local socket operations occur here, not HTTPS or engine calls.
 * A trusted platform supplies protection and current generation.
 * This is a staged handoff, not an automatically started relay session.
 */
class PersonalVpnRelayPortHandoff private constructor(
    private val socket: DatagramSocket,
    private val protection: SocketProtector,
    private val current: () -> Boolean,
) : PersonalVpnRelaySocketProtector, AutoCloseable {
    override val relayPort: Int = socket.localPort
    private var bound = false
    private var taken = false
    private var closed = false

    @Synchronized override fun protect(socketFd: Int): Boolean =
        !closed && current() && !closed && protection.protect(socketFd) && current() && !closed

    @Synchronized override fun relaySocketBound(sourcePort: Int): Boolean {
        if (closed || bound || sourcePort !in 1024..65535 || sourcePort == relayPort || !current() || closed || bound) return false
        return try {
            socket.connect(InetSocketAddress(LOOP, sourcePort))
            if (!socket.isConnected || !current() || closed || socket.isClosed) {
                close()
                false
            } else {
                bound = true
                true
            }
        } catch (_: SocketException) {
            close()
            false
        }
    }

    /** Ownership transfers exactly once. Caller owns close thereafter. */
    @Synchronized fun takeSocket(): DatagramSocket? {
        if (closed || taken || !bound || !current() || closed || taken || socket.isClosed) return null
        taken = true
        return socket
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        if (!taken) socket.close()
    }

    /** Runtime owner also owns the transferred session socket. Retire it
     * during the handoff-to-session gap, without changing ordinary close(). */
    @Synchronized internal fun retireRuntimeSocket() {
        closed = true
        socket.close()
    }

    companion object {
        private val LOOP = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        fun create(protection: SocketProtector, current: () -> Boolean): PersonalVpnRelayPortHandoff? {
            if (!current()) return null
            return try {
                val socket = DatagramSocket(InetSocketAddress(LOOP, 0))
                var retained = false
                try {
                    if (socket.localPort < 1024 || !current()) return null
                    PersonalVpnRelayPortHandoff(socket, protection, current).also { retained = true }
                } finally {
                    if (!retained) socket.close()
                }
            } catch (_: SocketException) {
                null
            }
        }
    }
}
