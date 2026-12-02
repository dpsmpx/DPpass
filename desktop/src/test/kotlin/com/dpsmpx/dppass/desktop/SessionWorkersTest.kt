package com.dpsmpx.dppass.desktop

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SessionWorkersTest {
    @Test
    fun recoveryOwnerIsInstalledBeforeImmediateStartAndReleasedBeforeSuccessor() = runBlocking {
        val slot = RecoveryJobSlot()
        val scope = CoroutineScope(coroutineContext + Dispatchers.Unconfined)
        val observed = mutableListOf<String>()
        val successor = CompletableDeferred<Job>()
        val first = slot.launch(scope) {
            val owner = currentCoroutineContext()[Job]
            assertTrue(slot.owns(owner))
            assertTrue(slot.occupied)
            assertTrue(slot.release(owner))
            assertFalse(slot.occupied)
            successor.complete(
                slot.launch(scope) {
                    assertTrue(slot.owns(currentCoroutineContext()[Job]))
                    observed += "new"
                    assertFalse(slot.release(owner))
                },
            )
            observed += "old finished"
        }
        first.join()
        successor.await().join()
        assertEquals(setOf("new", "old finished"), observed.toSet())
        assertFalse(slot.occupied)
    }

    @Test
    fun detachedRecoveryCannotReleaseReplacement() = runBlocking {
        val slot = RecoveryJobSlot()
        val scope = CoroutineScope(coroutineContext + Dispatchers.Unconfined)
        slot.launch(scope) { awaitCancellation() }
        val old = slot.detach()!!
        slot.launch(scope) { awaitCancellation() }
        try {
            assertFalse(slot.release(old))
            assertFalse(slot.owns(old))
            assertTrue(slot.occupied)
        } finally {
            val replacement = slot.detach()!!
            old.cancel()
            replacement.cancel()
            old.join()
            replacement.join()
        }
    }

    @Test
    fun cancelledRecoveryStaysOccupiedUntilCleanupCompletes() = runBlocking {
        withTimeout(5000) {
            val slot = RecoveryJobSlot()
            val ready = CompletableDeferred<Unit>()
            val cleaning = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val worker = slot.launch(this) {
                try {
                    ready.complete(Unit)
                    awaitCancellation()
                } finally {
                    withContext(NonCancellable) {
                        cleaning.complete(Unit)
                        release.await()
                    }
                }
            }
            ready.await()
            try {
                slot.cancel()
                cleaning.await()
                assertTrue(slot.occupied)
                assertTrue(slot.owns(worker))
            } finally {
                release.complete(Unit)
            }
            worker.join()
            assertFalse(slot.occupied)
            val replacement = slot.launch(this) { }
            replacement.join()
            assertFalse(slot.occupied)
        }
    }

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
