package com.dpsmpx.dppass.desktop

import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** The owner must not be one of the workers. Drain all before consuming final state. */
internal suspend fun drainSessionWorkers(vararg workers: Job?) = withContext(NonCancellable) {
    val live = workers.filterNotNull().distinct()
    live.forEach { it.cancel() }
    live.forEach { it.join() }
}
