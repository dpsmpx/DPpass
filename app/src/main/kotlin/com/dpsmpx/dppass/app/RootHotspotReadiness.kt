package com.dpsmpx.dppass.app

/** Read-only diagnostic model. Never initializes directories, acquires a
 * claim or dispatches Wi-Fi. Global observations do not authorize activation. */
internal class RootHotspotReadiness(private val root: RootHotspotRootAccess) {
    enum class Check { ROOT_BASELINE, CLAIM_ABSENT, TETHER_IDLE, INVENTORY, OFFLOAD_DISABLED }
    enum class ClaimStatus { ABSENT, PRESENT, UNKNOWN }
    enum class TetherActivity { IDLE, LOCAL_ONLY, TETHERED, OTHER, UNKNOWN }
    /** Coarse evidence only. No interface names, addresses or raw dumps. */
    data class Report(
        val passed: Set<Check>, val failed: Set<Check>, val claim: ClaimStatus,
        val activity: TetherActivity = TetherActivity.UNKNOWN,
        val hardware: RootHotspotOffloadEvidence.Hardware = RootHotspotOffloadEvidence.Hardware.UNKNOWN,
        val bpf: RootHotspotOffloadEvidence.Bpf = RootHotspotOffloadEvidence.Bpf.UNKNOWN,
    ) {
        val observationsReady: Boolean get() = failed.isEmpty()

        // Independent ownership/offload and physical acceptance are not
        // provided by this diagnostic.
        val activationAllowed: Boolean get() = false
    }

    fun inspect(): Report {
        val passed = linkedSetOf<Check>()
        var claim = ClaimStatus.UNKNOWN
        var activity = TetherActivity.UNKNOWN
        var hardware = RootHotspotOffloadEvidence.Hardware.UNKNOWN
        var bpf = RootHotspotOffloadEvidence.Bpf.UNKNOWN
        if (root.baseline()) {
            passed += Check.ROOT_BASELINE
            claim = when (root.inspect()) {
                RootHotspotRootAccess.ClaimState.Absent -> ClaimStatus.ABSENT
                RootHotspotRootAccess.ClaimState.Unknown -> ClaimStatus.UNKNOWN
                is RootHotspotRootAccess.ClaimState.Present -> ClaimStatus.PRESENT
            }
            if (claim == ClaimStatus.ABSENT) passed += Check.CLAIM_ABSENT
            val offload = root.offload().stable()
            // Use one coherent pair of observations for offload and AP
            // status. If the OEM dump lacks offload evidence, preserve
            // only independently confirmed tether status, not readiness.
            val tether = offload?.tether ?: root.tethering().stable()
            hardware = offload?.hardware ?: hardware
            bpf = offload?.bpf ?: bpf
            if (offload?.explicitlyDisabled == true) passed += Check.OFFLOAD_DISABLED
            activity = when {
                tether == null -> TetherActivity.UNKNOWN
                tether.idle -> TetherActivity.IDLE
                RootHotspotTetherState.State.TETHERED in tether.interfaces.values -> TetherActivity.TETHERED
                tether.isolatedLocalOnly != null -> TetherActivity.LOCAL_ONLY
                else -> TetherActivity.OTHER
            }
            if (activity == TetherActivity.IDLE) passed += Check.TETHER_IDLE
            if (root.inventory().stableInventory() != null) passed += Check.INVENTORY
        }
        return Report(passed.toSet(), Check.entries.toSet() - passed, claim, activity, hardware, bpf)
    }
}
