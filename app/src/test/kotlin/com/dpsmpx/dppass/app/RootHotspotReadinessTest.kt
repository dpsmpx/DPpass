package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootHotspotReadinessTest {
    @Test fun failedRootBaselineNeverExecutesOtherQueries() {
        var calls = 0
        val root = RootHotspotRootAccess({ _, _ ->
            calls++
            RootCommandRunner.CompleteResult(1, "")
        })
        val report = RootHotspotReadiness(root).inspect()
        assertEquals(1, calls)
        assertEquals(RootHotspotReadiness.Check.entries.toSet(), report.failed)
        assertFalse(report.activationAllowed)
        assertEquals(RootHotspotReadiness.ClaimStatus.UNKNOWN, report.claim)
    }

    @Test fun savedClaimIsReportedWithoutExposingItsContents() {
        val record = RootHotspotOwnerRecord(
            9, RootHotspotAdmission.Mode.VPN, null,
            java.util.UUID.randomUUID(),
            RootHotspotOwner(
                RootOwnerIdentity(123, "456"),
                java.util.UUID.randomUUID(),
            ),
            RootHotspotNetworkFixture.slot,
        )
        val root = RootHotspotRootAccess({ args, _ ->
            val script = args.last()
            RootCommandRunner.CompleteResult(
                0,
                when {
                    "baseline_available" in script -> "baseline_available\n"
                    "printf 'present" in script -> "present\n" + record.line() + "\n"
                    else -> ""
                },
            )
        })
        val report = RootHotspotReadiness(root).inspect()
        assertEquals(RootHotspotReadiness.ClaimStatus.PRESENT, report.claim)
        assertFalse(report.observationsReady)
        assertFalse(report.toString().contains(record.token.toString()))
    }

    @Test fun fullReadOnlyObservationsStillNeverAuthorizeActivation() {
        val root = RootHotspotRootAccess({ args, _ ->
            val script = args.last()
            val output = when {
                "baseline_available" in script -> "baseline_available\n"
                "printf 'present" in script -> "absent\n"
                "dumpsys tethering --short" in script ->
                    "Tethering:\nTether state:\nUpstream wanted: false\n" +
                        "Current upstream interface(s): null\nHardware offload:\nOffload disabled\n" +
                        "BPF offload:\nmIsBpfEnabled: false\nPolling not started\nLog:\n<log removed for brevity>\n"
                "ip -o link show" in script -> "1: lo: <LOOPBACK> mtu 65536\n"
                "ip -4 -o addr show" in script -> "1: lo inet 127.0.0.1/8 scope host lo\n"
                else -> error("unexpected mutation")
            }
            RootCommandRunner.CompleteResult(0, output)
        })
        val report = RootHotspotReadiness(root).inspect()
        assertTrue(report.observationsReady)
        assertTrue(RootHotspotReadiness.Check.OFFLOAD_DISABLED in report.passed)
        assertEquals(RootHotspotReadiness.TetherActivity.IDLE, report.activity)
        assertEquals(RootHotspotReadiness.ClaimStatus.ABSENT, report.claim)
        assertFalse(report.activationAllowed)
    }

    @Test fun localOnlyNeighborCacheIsReadOnlyAndNeverClaimsClients() {
        var reads = 0
        var v6Reads = 0
        val root = RootHotspotRootAccess({ args, _ ->
            val script = args.last()
            val output = when {
                "baseline_available" in script -> "baseline_available\n"
                "printf 'present" in script -> "absent\n"
                "dumpsys tethering --short" in script ->
                    "Tethering:\nTether state:\nwlan7 - LocalHotspotState - lastError = 0\nUpstream wanted: false\n" +
                        "Current upstream interface(s): null\nHardware offload:\nOffload disabled\n" +
                        "BPF offload:\nmIsBpfEnabled: false\nPolling not started\nLog:\n<log removed for brevity>\n"
                "ip -o link show" in script -> "1: lo: <LOOPBACK> mtu 65536\n7: wlan7: <UP> mtu 1500\n"
                "ip -4 -o addr show" in script -> "1: lo inet 127.0.0.1/8 scope host lo\n7: wlan7 inet 192.168.43.1/24 scope global wlan7\n"
                "ip -4 neigh show" in script -> {
                    reads++
                    "192.168.43.2 dev wlan7 lladdr 02:00:00:00:00:02 REACHABLE\n"
                }
                "ip -6 neigh show" in script -> {
                    v6Reads++
                    "fe80::2 dev wlan7 lladdr 02:00:00:00:00:02 REACHABLE\n"
                }
                else -> error("unexpected mutation")
            }
            RootCommandRunner.CompleteResult(0, output)
        })
        val report = RootHotspotReadiness(root).inspect()
        assertEquals(2, reads)
        assertEquals(2, v6Reads)
        assertEquals(RootHotspotNeighborEvidence.Counts(1, 1), report.neighborCounts)
        assertEquals(RootHotspotNeighborEvidence.Counts(1, 1), report.neighborV6Counts)
        assertFalse(report.toString().contains("fe80"))
        assertFalse(report.toString().contains("192.168"))
        assertFalse(report.toString().contains("02:00"))
        assertFalse(report.observationsReady)
        assertFalse(report.activationAllowed)
    }

    @Test fun activeTetheringAndBpfVetoAreVisibleWithoutRawNetworkDetails() {
        val root = RootHotspotRootAccess({ args, _ ->
            val script = args.last()
            val output = when {
                "baseline_available" in script -> "baseline_available\n"
                "printf 'present" in script -> "absent\n"
                "dumpsys tethering --short" in script ->
                    "Tethering:\nTether state:\nwlan7 - TetheredState - lastError = 0\nUpstream wanted: true\n" +
                        "Current upstream interface(s): rmnet9\nHardware offload:\nOffload HALs not started\n" +
                        "BPF offload:\nmIsBpfEnabled: true\nLog:\n<log removed for brevity>\n"
                "ip -o link show" in script -> "1: lo: <LOOPBACK> mtu 65536\n"
                "ip -4 -o addr show" in script -> "1: lo inet 127.0.0.1/8 scope host lo\n"
                else -> error("unexpected mutation")
            }
            RootCommandRunner.CompleteResult(0, output)
        })
        val report = RootHotspotReadiness(root).inspect()
        assertEquals(RootHotspotReadiness.TetherActivity.TETHERED, report.activity)
        assertEquals(RootHotspotOffloadEvidence.Hardware.STOPPED, report.hardware)
        assertEquals(RootHotspotOffloadEvidence.Bpf.ENABLED, report.bpf)
        assertTrue(RootHotspotReadiness.Check.OFFLOAD_DISABLED in report.failed)
        assertTrue(RootHotspotReadiness.Check.TETHER_IDLE in report.failed)
        assertFalse(report.observationsReady)
        assertFalse(report.activationAllowed)
        assertFalse(report.toString().contains("wlan7"))
        assertFalse(report.toString().contains("rmnet9"))
    }
}
