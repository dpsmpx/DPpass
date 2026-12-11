package com.dpsmpx.dppass.app

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnStun
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** A fixed validated physical default network. LAN ingress is an exact
 * observed Wi-Fi address, not a wildcard or a public listener. */
internal class PersonalVpnPhysicalNetwork private constructor(
    private val manager: ConnectivityManager,
    private val network: Network,
    private val listener: String?,
    private val targets: List<InetAddress>,
) {
    internal val identity: Network get() = network

    fun current(): Boolean = try {
        val caps = manager.getNetworkCapabilities(network)
        val links = manager.getLinkProperties(network)
        manager.activeNetwork == network && allowed(caps) && links != null &&
            (
                listener == null || (
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
                        links.linkAddresses.any { it.address is Inet4Address && it.address.hostAddress == listener }
                    )
                ) &&
            targets.none { target ->
                links.linkAddresses.any { it.address == target } ||
                    links.routes.any { !it.isDefaultRoute && it.destination.contains(target) }
            }
    } catch (_: Exception) {
        false
    }

    /** No default-network fallback or TLS override. Server callbacks use
     * the generation predicate for every physical observation, including
     * observations inside socket acquisition and native binding.
     */
    fun openHttps(url: URL): HttpsURLConnection = openHttps(url, ::current)

    fun openHttps(url: URL, admitted: () -> Boolean): HttpsURLConnection {
        if (url.protocol != "https") throw IOException("HTTPS required")
        return guardedPersonalVpnPhysicalCall(admitted, HttpsURLConnection::disconnect) {
            network.openConnection(url) as? HttpsURLConnection ?: throw IOException("HTTPS required")
        }
    }

    fun resolveRelay(host: String): InetAddress = resolveRelay(host, ::current)

    fun resolveRelay(host: String, admitted: () -> Boolean): InetAddress =
        resolveRelayOrigin(network, host, admitted)

    fun relaySocket(): Socket = relaySocket(::current)

    fun relaySocket(admitted: () -> Boolean): Socket =
        guardedPersonalVpnPhysicalCall(admitted, Socket::close) { network.socketFactory.createSocket() }

    private fun bind(fd: Int): Boolean = try {
        ParcelFileDescriptor.fromFd(fd).use { copy ->
            network.bindSocket(copy.fileDescriptor)
        }
        true
    } catch (_: Exception) {
        false
    }

    fun protector(): SocketProtector = SocketProtector { fd ->
        if (fd < 0 || !current()) {
            false
        } else {
            val bound = bind(fd)
            current() && bound
        }
    }

    fun protector(generation: PersonalVpnServerGeneration): SocketProtector =
        SocketProtector { fd -> generation.protect(fd, ::bind) }

    /** Separate socket: diagnostic mapping must never be published as a
     * WireGuard endpoint. Numeric observers and explicit platform binding. */
    fun diagnoseStun(observers: List<PersonalVpnProtectedEgressCompiler.Target>): PersonalVpnStun.Result? {
        if (!current() || observers.size !in 1..3 ||
            observers.any { it.transport != PersonalVpnProtectedEgressCompiler.Transport.UDP || !PersonalVpnProtectedEgressCompiler.isPublicIpv4(it.ip) }
        ) {
            return null
        }
        return try {
            val addresses = observers.map {
                InetAddress.getByAddress(it.ip.split('.').map { n -> n.toInt().toByte() }.toByteArray())
            }
            if (addresses.distinct() != targets) return null
            val local = manager.getLinkProperties(network)?.linkAddresses
                ?.mapNotNull { it.address as? Inet4Address }?.distinct()?.singleOrNull() ?: return null
            DatagramSocket(null).use { socket ->
                socket.bind(InetSocketAddress(local, 0))
                network.bindSocket(socket)
                if (!current()) return null
                val result = PersonalVpnStun.probe(socket, observers.zip(addresses).map { (target, ip) -> InetSocketAddress(ip, target.port) })
                if (current()) result else null
            }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        /** D-196: only the configured relay origin, on the pinned physical
         * network. Never use this for application or tunnel DNS. */
        fun resolveRelayOrigin(network: Network, host: String, current: () -> Boolean): InetAddress {
            val addresses = guardedPersonalVpnPhysicalCall(current) { network.getAllByName(host) }
            return addresses.firstOrNull() ?: throw IOException("relay DNS unavailable")
        }

        fun wifiAddress(manager: ConnectivityManager): String? = try {
            val network = manager.activeNetwork
            val caps = network?.let { manager.getNetworkCapabilities(it) }
            if (network == null || !allowed(caps) || caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) != true) {
                null
            } else {
                manager.getLinkProperties(network)?.linkAddresses
                    ?.mapNotNull { (it.address as? Inet4Address)?.hostAddress }
                    ?.filter(PersonalVpnProtectedEgressCompiler::isLanIpv4)?.distinct()?.singleOrNull()
            }
        } catch (_: Exception) {
            null
        }

        fun select(
            manager: ConnectivityManager, listener: String? = null,
            targets: List<PersonalVpnProtectedEgressCompiler.Target> = emptyList(),
        ): PersonalVpnPhysicalNetwork? = try {
            val network = manager.activeNetwork
            if (network == null || !allowed(manager.getNetworkCapabilities(network)) ||
                (listener != null && !PersonalVpnProtectedEgressCompiler.isLanIpv4(listener)) ||
                targets.any { !PersonalVpnProtectedEgressCompiler.isPublicIpv4(it.ip) }
            ) {
                null
            } else {
                val addresses = targets.map { t ->
                    InetAddress.getByAddress(t.ip.split('.').map { it.toInt().toByte() }.toByteArray())
                }.distinct()
                PersonalVpnPhysicalNetwork(manager, network, listener, addresses).takeIf { it.current() }
            }
        } catch (_: Exception) {
            null
        }

        private fun allowed(c: NetworkCapabilities?): Boolean = c != null &&
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
    }
}
