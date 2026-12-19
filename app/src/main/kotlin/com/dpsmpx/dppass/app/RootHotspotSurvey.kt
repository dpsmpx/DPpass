package com.dpsmpx.dppass.app

/**
 * Historical diagnostic only. Even all positive observations do not prove
 * ownership, packet capture, offload isolation or production eligibility.
 * A non-ROOT survey never calls the supplied ROOT observer.
 */
internal object RootHotspotSurvey {
    enum class Mode { WITHOUT_ROOT, WITH_ROOT }
    enum class Finding {
        WIFI_PREREQUISITES,
        ROOT_NOT_CHECKED,
        ROOT_BASELINE_UNCONFIRMED,
        CLAIM_NOT_ABSENT,
        TETHER_NOT_IDLE,
        INVENTORY_UNCONFIRMED,
        OFFLOAD_NOT_DISABLED,
        PHYSICAL_UPLINK_UNCONFIRMED,
        INTERNET_UNCONFIRMED,
        VALIDATION_UNCONFIRMED,
        IPV4_ROUTE_UNCONFIRMED,
        DNS_UNCONFIRMED,
        OWNER_AND_TRAFFIC_PROOF_REQUIRED,
    }

    data class Report(
        val mode: Mode,
        val wifi: RootHotspotWifiReadiness.Report,
        val root: RootHotspotReadiness.Report?,
        val uplink: RootHotspotUplinkReadiness.Report,
    ) {
        init { require((mode == Mode.WITH_ROOT) == (root != null)) }
        val findings: Set<Finding> get() = buildSet {
            if (wifi.failed.isNotEmpty()) add(Finding.WIFI_PREREQUISITES)
            if (root == null) {
                add(Finding.ROOT_NOT_CHECKED)
            } else {
                if (RootHotspotReadiness.Check.ROOT_BASELINE !in root.passed) add(Finding.ROOT_BASELINE_UNCONFIRMED)
                if (root.claim != RootHotspotReadiness.ClaimStatus.ABSENT ||
                    RootHotspotReadiness.Check.CLAIM_ABSENT !in root.passed
                ) {
                    add(Finding.CLAIM_NOT_ABSENT)
                }
                if (root.activity != RootHotspotReadiness.TetherActivity.IDLE ||
                    RootHotspotReadiness.Check.TETHER_IDLE !in root.passed
                ) {
                    add(Finding.TETHER_NOT_IDLE)
                }
                if (RootHotspotReadiness.Check.INVENTORY !in root.passed) add(Finding.INVENTORY_UNCONFIRMED)
                if (root.hardware != RootHotspotOffloadEvidence.Hardware.DISABLED ||
                    root.bpf != RootHotspotOffloadEvidence.Bpf.DISABLED ||
                    RootHotspotReadiness.Check.OFFLOAD_DISABLED !in root.passed
                ) {
                    add(Finding.OFFLOAD_NOT_DISABLED)
                }
            }
            if (uplink.kind !in setOf(
                    RootHotspotUplinkReadiness.Kind.WIFI,
                    RootHotspotUplinkReadiness.Kind.MOBILE, RootHotspotUplinkReadiness.Kind.ETHERNET,
                )
            ) {
                add(Finding.PHYSICAL_UPLINK_UNCONFIRMED)
            }
            if (uplink.internet != true) add(Finding.INTERNET_UNCONFIRMED)
            if (uplink.validated != true) add(Finding.VALIDATION_UNCONFIRMED)
            if (uplink.ipv4Default != true) add(Finding.IPV4_ROUTE_UNCONFIRMED)
            if (uplink.dnsConfigured != true) add(Finding.DNS_UNCONFIRMED)
            add(Finding.OWNER_AND_TRAFFIC_PROOF_REQUIRED)
        }
        val activationAllowed: Boolean get() = false
    }

    fun inspect(
        mode: Mode,
        wifi: () -> RootHotspotWifiReadiness.Report,
        root: () -> RootHotspotReadiness.Report,
        uplink: () -> RootHotspotUplinkReadiness.Report,
    ): Report = Report(mode, wifi(), if (mode == Mode.WITH_ROOT) root() else null, uplink())
}
