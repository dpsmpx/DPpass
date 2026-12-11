package com.dpsmpx.dppass.app

import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancel
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.withContext

/** Broker and relay must finish before native teardown or a replacement
 * network generation is admitted. Cleanup is process-owned and non-cancellable. */
internal suspend fun retirePersonalVpnWorkers(
    broker: Job?,
    relay: Job?,
    retireRelay: () -> Unit,
): Boolean = withContext(NonCancellable) {
    broker?.cancel()
    var retired = true
    try {
        retireRelay()
    } catch (_: Exception) {
        retired = false
    } finally {
        relay?.cancel()
    }
    try {
        listOfNotNull(broker, relay).distinct().joinAll()
    } catch (_: Exception) {
        retired = false
    }
    retired
}
