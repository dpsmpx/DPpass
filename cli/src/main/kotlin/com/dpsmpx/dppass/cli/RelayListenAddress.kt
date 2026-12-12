package com.dpsmpx.dppass.cli

import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketException

/** No hostname resolution, wildcard, multicast or unassigned address.
 * External ingress is an explicit operator decision, not a discovery.
 */
internal object RelayListenAddress {
    val loopback: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    fun parse(text: String): InetAddress? {
        val fields = text.split('.')
        if (fields.size != 4) return null
        val bytes = ByteArray(4)
        for ((index, field) in fields.withIndex()) {
            val value = field.toIntOrNull() ?: return null
            if (value !in 0..255 || value.toString() != field) return null
            bytes[index] = value.toByte()
        }
        val address = InetAddress.getByAddress(bytes)
        val first = bytes[0].toInt() and 255
        if (first !in 1..223 || first == 127 || address.isLinkLocalAddress ||
            address.isAnyLocalAddress || address.isMulticastAddress
        ) {
            return null
        }
        return address
    }

    fun owned(address: InetAddress): Boolean = try {
        NetworkInterface.getByInetAddress(address)?.isUp == true
    } catch (_: SocketException) { false }

    fun external(text: String): InetAddress? = parse(text)?.takeIf(::owned)
}
