package com.dpsmpx.dppass.app

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import java.net.Inet4Address
import java.net.Inet6Address

/** Read permission/capability state only. Never requests permission,
 * reads location, enables Wi-Fi, creates an AP or changes system settings. */
internal object RootHotspotWifiReadiness {
    private const val NEARBY_WIFI_DEVICES = "android.permission.NEARBY_WIFI_DEVICES"

    enum class Check { WIFI_HARDWARE, WIFI_SERVICE, WIFI_PERMISSION, LOCATION_ENABLED }
    data class Facts(
        val sdk: Int, val hardware: Boolean, val service: Boolean,
        val granted: Set<String>, val locationEnabled: Boolean,
    )
    data class Report(val failed: Set<Check>, val missingPermissions: Set<String>)

    fun requiredPermissions(sdk: Int): Set<String> = if (sdk >= 33) {
        setOf(NEARBY_WIFI_DEVICES)
    } else {
        setOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
    }

    fun evaluate(facts: Facts): Report {
        val missing = requiredPermissions(facts.sdk) - facts.granted
        val failed = buildSet {
            if (!facts.hardware) add(Check.WIFI_HARDWARE)
            if (!facts.service) add(Check.WIFI_SERVICE)
            if (missing.isNotEmpty()) add(Check.WIFI_PERMISSION)
            if (facts.sdk < 33 && !facts.locationEnabled) add(Check.LOCATION_ENABLED)
        }
        return Report(failed, missing)
    }

    fun inspect(context: Context): Report {
        val app = context.applicationContext
        val sdk = Build.VERSION.SDK_INT
        val hardware = runCatching {
            app.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI)
        }.getOrDefault(false)
        val service = runCatching {
            app.getSystemService(WifiManager::class.java) != null
        }.getOrDefault(false)
        val granted = requiredPermissions(sdk).filterTo(mutableSetOf()) {
            app.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
        val location = if (sdk >= 33) {
            true
        } else {
            runCatching {
                val manager = app.getSystemService(LocationManager::class.java) ?: return@runCatching false
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    manager.isLocationEnabled
                } else {
                    manager.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                        manager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
                }
            }.getOrDefault(false)
        }
        return evaluate(Facts(sdk, hardware, service, granted, location))
    }
}

/** Historical default-network evidence, never a proof of client reachability.
 * Only coarse flags leave the Android sampling boundary. No probes or binds. */
internal object RootHotspotUplinkReadiness {
    enum class Kind { NONE, WIFI, MOBILE, ETHERNET, OTHER, VPN, UNKNOWN }
    data class Report(
        val kind: Kind,
        val internet: Boolean? = null,
        val validated: Boolean? = null,
        val ipv4Default: Boolean? = null,
        val ipv6Default: Boolean? = null,
        val dnsConfigured: Boolean? = null,
    )
    data class Facts(
        val wifi: Boolean, val mobile: Boolean, val ethernet: Boolean,
        val vpn: Boolean, val notVpn: Boolean,
        val internet: Boolean, val validated: Boolean,
        val ipv4Default: Boolean?, val ipv6Default: Boolean?, val dnsConfigured: Boolean?,
    )

    fun evaluate(facts: Facts): Report {
        if (facts.vpn) return Report(Kind.VPN)
        if (!facts.notVpn) return Report(Kind.UNKNOWN)
        val kinds = listOfNotNull(
            Kind.WIFI.takeIf { facts.wifi },
            Kind.MOBILE.takeIf { facts.mobile },
            Kind.ETHERNET.takeIf { facts.ethernet },
        )
        val kind = kinds.singleOrNull() ?: Kind.OTHER
        return Report(
            kind, facts.internet, facts.validated, facts.ipv4Default,
            facts.ipv6Default, facts.dnsConfigured,
        )
    }

    /** Compare identities internally but never include them in a report. */
    fun <T> stable(first: Pair<T?, Report>?, second: Pair<T?, Report>?): Report =
        first?.second?.takeIf { first == second } ?: Report(Kind.UNKNOWN)

    fun inspect(context: Context): Report = try {
        val manager = context.applicationContext.getSystemService(ConnectivityManager::class.java)
        if (manager == null) Report(Kind.UNKNOWN) else stable(sample(manager), sample(manager))
    } catch (_: Exception) { Report(Kind.UNKNOWN) }

    private fun sample(manager: ConnectivityManager): Pair<Network?, Report>? {
        val network = manager.activeNetwork ?: return (null as Network?) to Report(Kind.NONE)
        val cap = manager.getNetworkCapabilities(network) ?: return null
        val link = manager.getLinkProperties(network)
        val report = evaluate(
            Facts(
                wifi = cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                mobile = cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                ethernet = cap.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                vpn = cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                notVpn = cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN),
                internet = cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                validated = cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                ipv4Default = link?.routes?.any { it.isDefaultRoute && it.destination.address is Inet4Address },
                ipv6Default = link?.routes?.any { it.isDefaultRoute && it.destination.address is Inet6Address },
                dnsConfigured = link?.dnsServers?.isNotEmpty(),
            ),
        )
        return (network to report).takeIf { manager.activeNetwork == network }
    }
}
