package com.dpsmpx.dppass.app

import android.Manifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootHotspotWifiReadinessTest {
    private val nearby = Manifest.permission.NEARBY_WIFI_DEVICES
    private val fine = Manifest.permission.ACCESS_FINE_LOCATION
    private val coarse = Manifest.permission.ACCESS_COARSE_LOCATION
    private val modern = RootHotspotWifiReadiness.Facts(33, true, true, setOf(nearby), false)
    private val legacy = modern.copy(sdk = 32, granted = setOf(fine, coarse), locationEnabled = true)

    @Test fun modernDoesNotRequireLocationPermissionOrLocationService() {
        assertTrue(RootHotspotWifiReadiness.evaluate(modern).failed.isEmpty())
        assertEquals(setOf(nearby), RootHotspotWifiReadiness.requiredPermissions(35))
    }

    @Test fun legacyRequiresBothPermissionsAndLocationEnabled() {
        assertTrue(RootHotspotWifiReadiness.evaluate(legacy).failed.isEmpty())
        val report = RootHotspotWifiReadiness.evaluate(legacy.copy(granted = setOf(coarse), locationEnabled = false))
        assertEquals(setOf(fine), report.missingPermissions)
        assertEquals(
            setOf(
                RootHotspotWifiReadiness.Check.WIFI_PERMISSION,
                RootHotspotWifiReadiness.Check.LOCATION_ENABLED,
            ),
            report.failed,
        )
    }

    @Test fun missingHardwareAndServiceAreIndependentFailures() {
        val report = RootHotspotWifiReadiness.evaluate(modern.copy(hardware = false, service = false))
        assertEquals(
            setOf(
                RootHotspotWifiReadiness.Check.WIFI_HARDWARE,
                RootHotspotWifiReadiness.Check.WIFI_SERVICE,
            ),
            report.failed,
        )
    }

    @Test fun uplinkReportsPhysicalCapabilitiesSeparately() {
        val wifi = RootHotspotUplinkReadiness.Facts(
            true, false, false, false, true,
            true, false, true, false, true,
        )
        val report = RootHotspotUplinkReadiness.evaluate(wifi)
        assertEquals(RootHotspotUplinkReadiness.Kind.WIFI, report.kind)
        assertEquals(true, report.internet)
        assertEquals(false, report.validated)
        assertEquals(true, report.ipv4Default)
        assertEquals(false, report.ipv6Default)
        assertEquals(true, report.dnsConfigured)
        val mobile = RootHotspotUplinkReadiness.evaluate(
            wifi.copy(
                wifi = false, mobile = true,
                ipv4Default = null, ipv6Default = null, dnsConfigured = null,
            ),
        )
        assertEquals(RootHotspotUplinkReadiness.Kind.MOBILE, mobile.kind)
        assertEquals(null, mobile.ipv4Default)
        assertEquals(null, mobile.dnsConfigured)
    }

    @Test fun vpnAndUnconfirmedPhysicalNetworkDoNotExposeRouteFlags() {
        val facts = RootHotspotUplinkReadiness.Facts(
            true, false, false, true, false,
            true, true, true, true, true,
        )
        assertEquals(
            RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.VPN),
            RootHotspotUplinkReadiness.evaluate(facts),
        )
        assertEquals(
            RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.UNKNOWN),
            RootHotspotUplinkReadiness.evaluate(facts.copy(vpn = false)),
        )
        assertEquals(
            RootHotspotUplinkReadiness.Kind.OTHER,
            RootHotspotUplinkReadiness.evaluate(facts.copy(vpn = false, notVpn = true, mobile = true)).kind,
        )
    }

    @Test fun unstableNetworkOrCapabilitiesDiscardTheWholeObservation() {
        val report = RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.WIFI, validated = true)
        val first = "network-one" to report
        assertEquals(report, RootHotspotUplinkReadiness.stable(first, first))
        val unknown = RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.UNKNOWN)
        assertEquals(unknown, RootHotspotUplinkReadiness.stable(first, "network-two" to report))
        assertEquals(unknown, RootHotspotUplinkReadiness.stable(first, "network-one" to report.copy(validated = false)))
        assertEquals(unknown, RootHotspotUplinkReadiness.stable(first, null))
        val none = RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.NONE)
        assertEquals(none, RootHotspotUplinkReadiness.stable<String>(null to none, null to none))
    }

    @Test fun legacyPermissionsCannotReplaceNearbyPermissionOnModernAndroid() {
        val report = RootHotspotWifiReadiness.evaluate(modern.copy(granted = setOf(fine, coarse)))
        assertEquals(setOf(nearby), report.missingPermissions)
        assertEquals(setOf(RootHotspotWifiReadiness.Check.WIFI_PERMISSION), report.failed)
    }
}
