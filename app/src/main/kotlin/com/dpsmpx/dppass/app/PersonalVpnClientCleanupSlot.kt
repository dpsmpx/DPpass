package com.dpsmpx.dppass.app

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Process-owned cleanup of an abandoned personal client. Exact ticket
 * and serialization prevent a delayed Stop from releasing a newer owner. */
internal class PersonalVpnClientCleanupSlot {
    class Pending internal constructor(
        internal val cleanup: suspend () -> Boolean,
        internal val finished: (Boolean) -> Unit,
        internal val release: () -> Unit,
    )

    private val lock = Mutex()

    @Volatile private var owner: Pending? = null

    fun pending(): Pending? = owner

    @Synchronized
    fun install(cleanup: suspend () -> Boolean, release: () -> Unit = {}, finished: (Boolean) -> Unit): Pending {
        check(owner == null)
        return Pending(cleanup, finished, release).also { owner = it }
    }

    suspend fun retry(expected: Pending): Boolean = withContext(NonCancellable) {
        lock.withLock {
            if (owner !== expected) return@withLock false
            val cleaned = try {
                expected.cleanup()
            } catch (_: Exception) {
                false
            }
            expected.finished(cleaned)
            if (cleaned) {
                clear(expected)
                expected.release()
            }
            cleaned
        }
    }

    @Synchronized
    private fun clear(expected: Pending) {
        check(owner === expected)
        owner = null
    }
}
