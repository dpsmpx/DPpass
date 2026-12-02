package com.dpsmpx.dppass.desktop

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SessionWorkersTest {
    @Test
    fun cancelsEveryWorkerBeforeWaitingForCleanup() = runBlocking {
        withTimeout(5000) {
            val firstReady = CompletableDeferred<Unit>()
            val secondReady = CompletableDeferred<Unit>()
            val secondCancelled = CompletableDeferred<Unit>()
            val first = launch {
                try {
                    firstReady.complete(Unit)
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) { secondCancelled.await() }
                }
            }
            val second = launch {
                try {
                    secondReady.complete(Unit)
                    awaitCancellation()
                } finally {
                    secondCancelled.complete(Unit)
                }
            }
            firstReady.await()
            secondReady.await()
            drainSessionWorkers(first, null, second, first)
            assertTrue(first.isCompleted && second.isCompleted)
        }
    }

    @Test
    fun cancelledOwnerStillWaitsForInFlightWorkerCleanup() = runBlocking {
        withTimeout(5000) {
            val ready = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val worker = launch {
                try {
                    ready.complete(Unit)
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) {
                        cancelled.complete(Unit)
                        release.await()
                    }
                }
            }
            ready.await()
            val owner = launch { drainSessionWorkers(worker) }
            try {
                cancelled.await()
                owner.cancel()
                assertFalse(owner.isCompleted)
                assertFalse(worker.isCompleted)
            } finally {
                release.complete(Unit)
            }
            owner.join()
            assertTrue(worker.isCompleted)
        }
    }
}
