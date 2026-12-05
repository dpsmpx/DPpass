package com.dpsmpx.dppass.app

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import com.dpsmpx.dppass.engine.SocketProtector

/** Bind a borrowed, fresh socket to the exact validated physical default
 * network. No fallback to a VPN or to another network on a failed bind.
 * This is not a VpnService.protect implementation; simultaneous VPN roles
 * are deliberately not admitted by this candidate. */
internal class PersonalVpnPhysicalNetwork private constructor(
    private val manager: ConnectivityManager,
    private val network: Network,
) {
    fun current(): Boolean = try {
        manager.activeNetwork == network && allowed(manager.getNetworkCapabilities(network))
    } catch (_: Exception) {
        false
    }

    fun protector(): SocketProtector = SocketProtector { fd ->
        if (fd < 0 || !current()) false else try {
            // fromFd duplicates; closing the duplicate never closes the
            // descriptor borrowed from the native protection broker.
            ParcelFileDescriptor.fromFd(fd).use { copy ->
                network.bindSocket(copy.fileDescriptor)
                current()
            }
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        fun select(manager: ConnectivityManager): PersonalVpnPhysicalNetwork? = try {
            val network = manager.activeNetwork
            if (network == null || !allowed(manager.getNetworkCapabilities(network))) null
            else PersonalVpnPhysicalNetwork(manager, network).takeIf { it.current() }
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
