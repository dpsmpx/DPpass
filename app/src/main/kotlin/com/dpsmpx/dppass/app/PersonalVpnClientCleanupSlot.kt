package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** D-199. Ошибка моста сохраняет владельца для повторного отключения. */
internal suspend fun stopConfirmed(owned: EngineSession): Boolean = withContext(NonCancellable) {
    try {
        owned.stop()
        owned.state() == EngineState.STOPPED
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }
}

/** Process-owned cleanup of an abandoned client. Exact ticket
 * and serialization prevent a delayed Stop from releasing a newer owner. */
internal class PersonalVpnClientCleanupSlot {
    class Pending internal constructor(
        internal val cleanup: suspend () -> Boolean,
        internal val finished: (Boolean) -> Unit,
        internal val release: () -> Unit,
    ) {
        // Only accessed under the retry mutex. A failed observer must not
        // repeat a native cleanup that was already confirmed.
        internal var cleaned = false

        // A confirmed success publication and permit release are separate
        // stages. Retry only the stage that has not returned successfully.
        internal var published = false
    }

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
            if (!expected.cleaned) {
                expected.cleaned = try {
                    expected.cleanup()
                } catch (_: Exception) {
                    false
                } catch (_: LinkageError) {
                    // A missing native bridge does not prove retirement.
                    false
                }
            }
            try {
                if (!expected.published) {
                    expected.finished(expected.cleaned)
                    // Failure is observational only; a later native retry
                    // must still publish its own outcome.
                    expected.published = expected.cleaned
                }
                if (expected.cleaned) {
                    expected.release()
                    clear(expected)
                }
            } catch (_: Exception) {
                // Keep the exact ticket for a retry of publication/release.
                // The release callback must fail before mutating its permit.
                return@withLock false
            } catch (_: LinkageError) {
                // Preserve stage evidence and the exact permit on JNI failure.
                return@withLock false
            }
            expected.cleaned
        }
    }

    @Synchronized
    private fun clear(expected: Pending) {
        check(owner === expected)
        owner = null
    }
}
