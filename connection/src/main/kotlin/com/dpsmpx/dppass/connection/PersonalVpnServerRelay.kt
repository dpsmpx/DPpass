package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketException

/** Local counterpart to the client runtime. The protected worker must
 * already own the exact loopback listener. No LAN or arbitrary peer.
 * The caller owns the worker, physical network and pump lifetime.
 */
object PersonalVpnServerRelay {
    fun open(
        workerPort: Int, transport: PersonalVpnRelayHttps, current: () -> Boolean,
    ): PersonalVpnRelaySession? = open(
        workerPort,
        object : PersonalVpnRelaySession.Transport {
            override val duplex = true
            override fun attach() = transport.attach()
            override fun exchange(kind: Kind, payload: ByteArray) = transport.exchange(kind, payload)
        },
        current,
    )

    fun open(
        workerPort: Int, transport: PersonalVpnRelaySession.Transport, current: () -> Boolean,
    ): PersonalVpnRelaySession? = openLocal(workerPort, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), transport, current)

    /** Explicit dual-ingress server only. The caller must pin and verify
     * the selected physical interface and its exact owned LAN address.
     * Numeric local-to-self socket, never a remote LAN destination.
     */
    fun openLan(
        workerPort: Int, listenIpv4: String, transport: PersonalVpnRelaySession.Transport,
        current: () -> Boolean,
    ): PersonalVpnRelaySession? {
        if (!PersonalVpnProtectedEgressCompiler.isLanIpv4(listenIpv4) || !current()) return null
        val address = InetAddress.getByAddress(listenIpv4.split('.').map { it.toInt().toByte() }.toByteArray())
        fun owned(): Boolean = current() && try {
            NetworkInterface.getByInetAddress(address)?.isUp == true
        } catch (_: SocketException) { false }
        if (!owned()) return null
        return openLocal(workerPort, address, transport, ::owned)
    }

    private fun openLocal(
        workerPort: Int, address: InetAddress, transport: PersonalVpnRelaySession.Transport,
        current: () -> Boolean,
    ): PersonalVpnRelaySession? {
        if (workerPort !in 1024..65535 || !current()) return null
        val socket = try { DatagramSocket(InetSocketAddress(address, 0)) } catch (_: SocketException) { return null }
        var retained = false
        try {
            if (socket.localPort == workerPort || !current()) return null
            socket.connect(InetSocketAddress(address, workerPort))
            val session = PersonalVpnRelaySession.startLocalServer(socket, address, transport, current) ?: return null
            retained = true
            return session
        } catch (_: SocketException) {
            return null
        } finally {
            if (!retained) socket.close()
        }
    }
}
