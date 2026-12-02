package com.dpsmpx.dppass.desktop

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** The owner must not be one of the workers. Drain all before consuming final state. */
internal suspend fun drainSessionWorkers(vararg workers: Job?) = withContext(NonCancellable) {
    val live = workers.filterNotNull().distinct()
    live.forEach { it.cancel() }
    live.forEach { it.join() }
}


/** Main/session dispatcher ownership. Install before starting, release before watcher handoff. */
internal class RecoveryJobSlot {
    // shutdownNow() may cancel from the JVM shutdown hook, outside the session dispatcher.
    @Volatile
    private var job: Job? = null
    val occupied: Boolean get() = job?.isCompleted == false

    fun owns(owner: Job?): Boolean = owner != null && job === owner

    fun launch(scope: CoroutineScope, block: suspend CoroutineScope.() -> Unit): Job {
        check(!occupied)
        val next = scope.launch(start = CoroutineStart.LAZY, block = block)
        job = next
        next.start()
        return next
    }

    fun release(owner: Job?): Boolean {
        if (!owns(owner)) return false
        job = null
        return true
    }

    fun detach(): Job? = job.also { job = null }

    fun cancel() {
        job?.cancel()
    }
}
