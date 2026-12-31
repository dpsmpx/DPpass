package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootHotspotSurveyTest {
    private val wifi = RootHotspotWifiReadiness.Report(emptySet(), emptySet())
    private val root = RootHotspotReadiness.Report(
        RootHotspotReadiness.Check.entries.toSet(), emptySet(),
        RootHotspotReadiness.ClaimStatus.ABSENT,
        RootHotspotReadiness.TetherActivity.IDLE,
        RootHotspotOffloadEvidence.Hardware.DISABLED,
        RootHotspotOffloadEvidence.Bpf.DISABLED,
    )
    private val uplink = RootHotspotUplinkReadiness.Report(
        RootHotspotUplinkReadiness.Kind.WIFI, true, true, true, false, true,
    )

    @Test fun nonRootSurveyNeverCallsRootObserver() {
        val report = RootHotspotSurvey.inspect(
            RootHotspotSurvey.Mode.WITHOUT_ROOT,
            { wifi }, { error("ROOT was invoked") }, { uplink },
        )
        assertNull(report.root)
        assertEquals(
            setOf(
                RootHotspotSurvey.Finding.ROOT_NOT_CHECKED,
                RootHotspotSurvey.Finding.OWNER_AND_TRAFFIC_PROOF_REQUIRED,
            ),
            report.findings,
        )
        assertFalse(report.activationAllowed)
    }

    @Test fun positiveRootSurveyStillRequiresIndependentProof() {
        var calls = 0
        val report = RootHotspotSurvey.inspect(
            RootHotspotSurvey.Mode.WITH_ROOT,
            { wifi }, { calls++; root }, { uplink },
        )
        assertEquals(1, calls)
        assertEquals(setOf(RootHotspotSurvey.Finding.OWNER_AND_TRAFFIC_PROOF_REQUIRED), report.findings)
        assertFalse(report.activationAllowed)
    }

    @Test fun missingOrConflictingEvidenceProducesSeparateFindings() {
        val report = RootHotspotSurvey.Report(
            RootHotspotSurvey.Mode.WITH_ROOT,
            wifi.copy(failed = setOf(RootHotspotWifiReadiness.Check.WIFI_PERMISSION)),
            root.copy(
                claim = RootHotspotReadiness.ClaimStatus.PRESENT,
                activity = RootHotspotReadiness.TetherActivity.TETHERED,
                hardware = RootHotspotOffloadEvidence.Hardware.STOPPED,
            ),
            RootHotspotUplinkReadiness.Report(RootHotspotUplinkReadiness.Kind.VPN),
        )
        assertEquals(
            setOf(
                RootHotspotSurvey.Finding.WIFI_PREREQUISITES,
                RootHotspotSurvey.Finding.CLAIM_NOT_ABSENT,
                RootHotspotSurvey.Finding.TETHER_NOT_IDLE,
                RootHotspotSurvey.Finding.OFFLOAD_NOT_DISABLED,
                RootHotspotSurvey.Finding.PHYSICAL_UPLINK_UNCONFIRMED,
                RootHotspotSurvey.Finding.INTERNET_UNCONFIRMED,
                RootHotspotSurvey.Finding.VALIDATION_UNCONFIRMED,
                RootHotspotSurvey.Finding.IPV4_ROUTE_UNCONFIRMED,
                RootHotspotSurvey.Finding.DNS_UNCONFIRMED,
                RootHotspotSurvey.Finding.OWNER_AND_TRAFFIC_PROOF_REQUIRED,
            ),
            report.findings,
        )
        assertFalse(report.activationAllowed)
    }

    @Test fun unconfirmedRootIsNotAnAbsenceOrDisabledOffloadProof() {
        val report = RootHotspotSurvey.Report(
            RootHotspotSurvey.Mode.WITH_ROOT, wifi,
            RootHotspotReadiness.Report(
                emptySet(), RootHotspotReadiness.Check.entries.toSet(),
                RootHotspotReadiness.ClaimStatus.UNKNOWN,
            ),
            uplink,
        )
        assertTrue(
            report.findings.containsAll(
                setOf(
                    RootHotspotSurvey.Finding.ROOT_BASELINE_UNCONFIRMED,
                    RootHotspotSurvey.Finding.CLAIM_NOT_ABSENT,
                    RootHotspotSurvey.Finding.TETHER_NOT_IDLE,
                    RootHotspotSurvey.Finding.INVENTORY_UNCONFIRMED,
                    RootHotspotSurvey.Finding.OFFLOAD_NOT_DISABLED,
                ),
            ),
        )
        assertFalse(report.activationAllowed)
    }
}
