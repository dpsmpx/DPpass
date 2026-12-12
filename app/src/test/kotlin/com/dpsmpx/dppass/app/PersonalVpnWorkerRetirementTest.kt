package com.dpsmpx.dppass.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PersonalVpnWorkerRetirementTest {
    @Test
    fun recoveryBarrierWaitsForBrokerAndRelayBeforeReturning() = runBlocking {
        val brokerStopped = CompletableDeferred<Unit>()
        val relayStopped = CompletableDeferred<Unit>()
        val broker = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                brokerStopped.complete(Unit)
            }
        }
        val relay = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                relayStopped.complete(Unit)
            }
        }
        var invalidated = false
        assertTrue(
            retirePersonalVpnWorkers(broker, relay) {
                assertFalse(broker.isActive)
                assertTrue(relay.isActive)
                invalidated = true
            },
        )
        assertTrue(invalidated)
        assertTrue(brokerStopped.isCompleted)
        assertTrue(relayStopped.isCompleted)
        assertFalse(broker.isActive)
        assertFalse(relay.isActive)
    }

    @Test
    fun relayRetirementFailureStillCancelsAndJoinsBothWorkers() = runBlocking {
        val brokerStopped = CompletableDeferred<Unit>()
        val relayStopped = CompletableDeferred<Unit>()
        val broker = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                brokerStopped.complete(Unit)
            }
        }
        val relay = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                relayStopped.complete(Unit)
            }
        }
        assertFalse(
            retirePersonalVpnWorkers(broker, relay) {
                throw IOException("relay close failed")
            },
        )
        assertTrue(brokerStopped.isCompleted)
        assertTrue(relayStopped.isCompleted)
        assertFalse(broker.isActive)
        assertFalse(relay.isActive)
    }

    @Test
    fun callerCancellationCannotReleaseBarrierBeforeWorkersFinish() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val releaseBroker = CompletableDeferred<Unit>()
        val releaseRelay = CompletableDeferred<Unit>()
        val brokerStopped = CompletableDeferred<Unit>()
        val relayStopped = CompletableDeferred<Unit>()
        val broker = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                withContext(NonCancellable) {
                    releaseBroker.await()
                    brokerStopped.complete(Unit)
                }
            }
        }
        val relay = launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                withContext(NonCancellable) {
                    releaseRelay.await()
                    relayStopped.complete(Unit)
                }
            }
        }
        val retirement = launch {
            retirePersonalVpnWorkers(broker, relay) {
                entered.complete(Unit)
            }
        }
        entered.await()
        retirement.cancel()
        try {
            assertFalse(retirement.isCompleted)
        } finally {
            releaseBroker.complete(Unit)
            releaseRelay.complete(Unit)
        }
        retirement.join()
        assertTrue(brokerStopped.isCompleted)
        assertTrue(relayStopped.isCompleted)
        assertFalse(broker.isActive)
        assertFalse(relay.isActive)
    }

    @Test
    fun failedCloseCanBeRetriedAfterWorkerCompletion() = runBlocking {
        var calls = 0
        val broker = launch(start = CoroutineStart.UNDISPATCHED) { awaitCancellation() }
        val relay = launch(start = CoroutineStart.UNDISPATCHED) { awaitCancellation() }
        val closeRelay: () -> Unit = { if (++calls == 1) throw IOException("first close failed") }
        assertFalse(retirePersonalVpnWorkers(broker, relay, closeRelay))
        assertTrue(broker.isCompleted)
        assertTrue(relay.isCompleted)
        assertTrue(retirePersonalVpnWorkers(broker, relay, closeRelay))
        assertEquals(2, calls)
    }
}
