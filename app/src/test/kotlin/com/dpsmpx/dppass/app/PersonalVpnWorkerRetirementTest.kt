package com.dpsmpx.dppass.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PersonalVpnWorkerRetirementTest {
    @Test
    fun recoveryBarrierWaitsForBrokerAndRelayBeforeReturning() = runBlocking {
        val brokerStopped = CompletableDeferred<Unit>()
        val relayStopped = CompletableDeferred<Unit>()
        val broker = launch {
            try {
                awaitCancellation()
            } finally {
                brokerStopped.complete(Unit)
            }
        }
        val relay = launch {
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
        val broker = launch {
            try {
                awaitCancellation()
            } finally {
                brokerStopped.complete(Unit)
            }
        }
        val relay = launch {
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
        val broker = launch {
            try {
                awaitCancellation()
            } finally {
                withContext(NonCancellable) {
                    releaseBroker.await()
                    brokerStopped.complete(Unit)
                }
            }
        }
        val relay = launch {
            try {
                awaitCancellation()
            } finally {
                withContext(NonCancellable) {
                    releaseRelay.await()
                    relayStopped.complete(Unit)
                }
            }
        }
        val parent = Job()
        val retirement = launch(parent) {
            retirePersonalVpnWorkers(broker, relay) {
                entered.complete(Unit)
            }
        }
        entered.await()
        parent.cancel()
        assertFalse(retirement.isCompleted)
        releaseBroker.complete(Unit)
        releaseRelay.complete(Unit)
        retirement.join()
        assertTrue(brokerStopped.isCompleted)
        assertTrue(relayStopped.isCompleted)
        assertFalse(broker.isActive)
        assertFalse(relay.isActive)
    }
}
