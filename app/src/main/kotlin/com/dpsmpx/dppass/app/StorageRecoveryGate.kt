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

    fun blocked(): Boolean = flow.value != State.Open

    @Synchronized fun acquireTunnel(): Boolean {
        if (blocked()) return false
        owners++
        return true
    }

    @Synchronized fun releaseTunnel() {
        check(owners > 0)
        owners--
    }

    @Synchronized fun begin(status: TunnelStatus): Boolean {
        if (blocked() || owners != 0 || status.busy || status == TunnelStatus.Stopping) return false
        flow.value = State.Resetting
        return true
    }

    @Synchronized fun complete(result: Outcome<String>) {
        if (flow.value == State.Resetting) flow.value = State.Finished(result)
    }
}
