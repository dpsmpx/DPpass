package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Process-local admission, including the service's asynchronous destruction cleanup. */
internal class StorageRecoveryGate {
    sealed interface State {
        data object Open : State
        data object Resetting : State
        data class Finished(val result: Outcome<String>) : State
    }
    private val flow = MutableStateFlow<State>(State.Open)
    val state = flow.asStateFlow()
    private var owners = 0
    private var archiveImport = false
    private var personalServer = false
    private var personalClient = false
    private var hotspotOwner: Any? = null

    fun blocked(): Boolean = flow.value != State.Open

    @Synchronized fun acquireTunnel(): Boolean {
        if (blocked() || archiveImport || personalServer || personalClient || hotspotOwner != null) return false
        owners++
        return true
    }

    @Synchronized fun releaseTunnel() {
        check(owners > 0)
        owners--
    }

    @Synchronized fun acquirePersonalVpnServer(): Boolean {
        if (blocked() || archiveImport || owners != 0 || personalServer || personalClient || hotspotOwner != null) return false
        personalServer = true
        return true
    }

    @Synchronized fun releasePersonalVpnServer() {
        check(personalServer)
        personalServer = false
    }

    @Synchronized fun acquirePersonalVpnClient(): Boolean {
        if (blocked() || archiveImport || owners != 0 || personalServer || personalClient || hotspotOwner != null) return false
        personalClient = true
        return true
    }

    @Synchronized fun releasePersonalVpnClient() {
        check(personalClient)
        personalClient = false
    }

    /** Exclusive process-local admission for D-120. Keep this exact permit
     * through startup, health and uncertain cleanup. A delayed or duplicate
     * close cannot release a replacement. No Android or ROOT calls here. */
    @Synchronized fun acquireRootHotspot(status: TunnelStatus): AutoCloseable? {
        if (blocked() || archiveImport || personalServer || personalClient ||
            hotspotOwner != null || owners != 0 || status != TunnelStatus.Idle
        ) {
            return null
        }
        val token = Any()
        hotspotOwner = token
        return AutoCloseable { releaseRootHotspot(token) }
    }

    @Synchronized private fun releaseRootHotspot(token: Any) {
        if (hotspotOwner === token) hotspotOwner = null
    }

    // Local writes to the personal VPN registry share the same recovery exclusion.
    @Synchronized fun acquirePersonalVpn(): Boolean = acquireTunnel()

    @Synchronized fun releasePersonalVpn() = releaseTunnel()

    @Synchronized fun acquireArchiveImport(status: TunnelStatus): Boolean {
        if (blocked() || archiveImport || personalServer || personalClient || hotspotOwner != null ||
            owners != 0 || status.busy || status == TunnelStatus.Stopping
        ) {
            return false
        }
        archiveImport = true
        return true
    }

    @Synchronized fun releaseArchiveImport() {
        check(archiveImport)
        archiveImport = false
    }

    @Synchronized fun begin(status: TunnelStatus): Boolean {
        if (blocked() || archiveImport || personalServer || personalClient || hotspotOwner != null ||
            owners != 0 || status.busy || status == TunnelStatus.Stopping
        ) {
            return false
        }
        flow.value = State.Resetting
        return true
    }

    @Synchronized fun complete(result: Outcome<String>) {
        if (flow.value == State.Resetting) flow.value = State.Finished(result)
    }
}
