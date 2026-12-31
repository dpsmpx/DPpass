package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.R

internal class RootPidfdUnavailable(val failure: Reason) : IllegalStateException("ROOT pidfd: ${failure.wire}") {
    enum class Reason(val wire: String, val explanation: Int) {
        UNSUPPORTED("unsupported", R.string.root_pidfd_unsupported),
        NAMESPACE_UNVERIFIED("namespace_unverified", R.string.root_pidfd_namespace_unverified),
        OPEN_DENIED("open_denied", R.string.root_pidfd_open_denied),
        OPEN_FAILED("open_failed", R.string.root_pidfd_open_failed),
        SIGNAL_DENIED("signal_denied", R.string.root_pidfd_signal_denied),
        SIGNAL_FAILED("signal_failed", R.string.root_pidfd_signal_failed),
        UNKNOWN("unknown", R.string.root_pidfd_unknown),
    }

    companion object {
        fun fromLaunchOutput(output: String): RootPidfdUnavailable? {
            val lines = output.trimEnd().lines()
            if (lines.last() != RootPidfdCleanup.LAUNCH_PROBE_REJECTED) return null
            val detail = lines.getOrNull(lines.lastIndex - 2)
            val reason = Reason.entries.firstOrNull { "pidfd_reason=${it.wire}" == detail } ?: Reason.UNKNOWN
            return RootPidfdUnavailable(reason)
        }
    }
}
