package com.dpsmpx.dppass.app

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import java.net.InetAddress
import java.net.Inet4Address

/** A fixed validated physical default network. LAN ingress is an exact
 * observed Wi-Fi address, not a wildcard or a public listener. */
internal class PersonalVpnPhysicalNetwork private constructor(
    private val manager: ConnectivityManager,
    private val network: Network,
    private val listener: String?,
    private val targets: List<InetAddress>,
) {
    fun current(): Boolean = try {
        val caps = manager.getNetworkCapabilities(network)
        val links = manager.getLinkProperties(network)
        manager.activeNetwork == network && allowed(caps) && links != null &&
            (listener == null || (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true &&
                links.linkAddresses.any { it.address is Inet4Address && it.address.hostAddress == listener })) &&
            targets.none { target ->
                links.linkAddresses.any { it.address == target } ||
                    links.routes.any { !it.isDefaultRoute && it.destination.contains(target) }
            }
    } catch (_: Exception) {
        false
    }

    fun protector(): SocketProtector = SocketProtector { fd ->
        if (fd < 0 || !current()) false else try {
            ParcelFileDescriptor.fromFd(fd).use { copy ->
                network.bindSocket(copy.fileDescriptor)
                current()
            }
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        fun wifiAddress(manager: ConnectivityManager): String? = try {
            val network = manager.activeNetwork
            val caps = network?.let { manager.getNetworkCapabilities(it) }
            if (network == null || !allowed(caps) || caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) != true) null
            else manager.getLinkProperties(network)?.linkAddresses
                ?.mapNotNull { (it.address as? Inet4Address)?.hostAddress }
                ?.filter(PersonalVpnProtectedEgressCompiler::isLanIpv4)?.distinct()?.singleOrNull()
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
            ) null else {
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
