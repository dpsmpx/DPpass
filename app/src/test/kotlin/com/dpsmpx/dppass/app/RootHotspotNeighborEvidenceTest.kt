package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootHotspotNeighborEvidenceTest {
    private val tether = RootHotspotTetherState.Snapshot(mapOf("wlan7" to RootHotspotTetherState.State.LOCAL_ONLY), false, "null")
    private fun topology(index: Int = 7) = requireNotNull(
        RootHotspotInterfaceEvidence.parse(
            "1: lo: <LOOPBACK> mtu 65536\n$index: wlan7: <UP> mtu 1500\n",
            "1: lo inet 127.0.0.1/8 scope host lo\n$index: wlan7 inet 192.168.43.1/24 scope global wlan7\n",
        ),
    )
    private val a = "192.168.43.2 dev wlan7 lladdr 02:00:00:00:00:02 REACHABLE\n"
    private val b = "192.168.43.3 dev wlan7 STALE\n"
    private val other = "10.0.0.1 dev rmnet0 lladdr 02:00:00:00:00:01 REACHABLE\n"

    private fun observe(
        first: String, second: String = first,
        after: RootHotspotTetherState.Snapshot? = tether,
        endTopology: RootHotspotInterfaceEvidence.Inventory? = topology(),
    ): RootHotspotNeighborEvidence.Counts? {
        var calls = 0
        return RootHotspotNeighborEvidence.observe(
            tether, topology(),
            { RootCommandRunner.CompleteResult(0, if (calls++ == 0) first else second) },
            { endTopology }, { after },
        )
    }

    @Test fun onlyAggregateDownstreamEntriesAndReachableStateAreReported() {
        val report = observe(a + b + other, other + b + a)
        assertEquals(RootHotspotNeighborEvidence.Counts(2, 1), report)
        assertTrue(report.toString().contains("192.168").not())
        assertEquals(RootHotspotNeighborEvidence.Counts(0, 0), observe(""))
        assertEquals(RootHotspotNeighborEvidence.Counts(0, 0), observe(other))
    }

    @Test fun equalCountsButChangedEntriesOrTopologyAreNotStable() {
        assertNull(observe(a, a.replace("43.2", "43.4")))
        assertNull(observe(a, a.replace("REACHABLE", "STALE")))
        assertNull(observe(a, after = tether.copy(upstreamWanted = true)))
        assertNull(observe(a, endTopology = topology(8)))
    }

    @Test fun malformedAndUnknownOutputIsNotZero() {
        for (bad in listOf(
            a.trimEnd(), a + a, a.replace("REACHABLE", "VENDOR_STATE"),
            a.replace(" lladdr 02:00:00:00:00:02", ""), "warning\n", "\u0000", "x".repeat(262145),
        )) {
            assertNull(observe(bad), bad.take(80))
        }
    }

    @Test fun unsupportedTetherAndFailedReadNeverYieldCounts() {
        val noAp = tether.copy(interfaces = emptyMap())
        assertNull(
            RootHotspotNeighborEvidence.observe(
                noAp, topology(),
                { error("must not read") }, { topology() }, { noAp },
            ),
        )
        assertNull(
            RootHotspotNeighborEvidence.observe(
                tether, topology(),
                { RootCommandRunner.CompleteResult(1, a) }, { topology() }, { tether },
            ),
        )
        try {
            assertNull(
                RootHotspotNeighborEvidence.observe(
                    tether, topology(),
                    { throw InterruptedException() }, { topology() }, { tether },
                ),
            )
            assertTrue(Thread.currentThread().isInterrupted)
        } finally { Thread.interrupted() }
    }
}
