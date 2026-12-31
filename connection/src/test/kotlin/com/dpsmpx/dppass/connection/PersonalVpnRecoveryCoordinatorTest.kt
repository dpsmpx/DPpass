package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRecoveryCoordinatorTest {
    private val clock = ManualClock()
    private val manager = PersonalVpnManagement(store(81))
    private val pairs = PersonalVpnClientPairStore(store(82))
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val roster = assertNotNull(manager.initialize().valueOrNull())
    private val old = PersonalVpnClientConfig.Assignment(
        roster.serverPublicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )
    private val next = old.copy(endpoint = "8.8.8.8", port = 51821)
    private val broker = PersonalVpnRendezvousBroker(clock)
    private val api = PersonalVpnRendezvousBrokerApi(broker)
    private val owner = assertNotNull(broker.register(old.serverPublicKey))
    private val grant = assertNotNull(broker.issue(old.serverPublicKey, owner, client.publicKey))

    private fun store(seed: Byte) =
        EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { seed }) })
    private fun session(secret: Secret) = PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, secret, body) }
    private fun pair() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
    }
    private fun reply() = PersonalVpnRendezvousOwnerStep(manager).step(session(owner), next.endpoint, next.port, next.dnsIpv4)
    private fun coordinator(action: () -> Unit = {}) = PersonalVpnRecoveryCoordinator(
        pairs, clock,
        PersonalVpnRendezvousCycle(pairs, clock) {
            clock.advance(it)
            assertEquals(PersonalVpnRendezvousOwnerStep.Result.ANSWERED, reply())
            action()
        },
    )

    @Test fun verifiedCommitProducesDirectAttemptAndOnlyAuthenticatedCompletionConnects() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        assertNull(recovery.next(generation, false))
        assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
        assertEquals(next, pairs.load().valueOrNull()?.assignment)
        val attempt = assertNotNull(recovery.next(generation, false))
        assertEquals(next, attempt.assignment)
        assertEquals(PersonalVpnRecoveryPlan.Route.DIRECT, attempt.route)
        assertTrue(recovery.complete(generation, attempt, true))
        assertEquals(PersonalVpnRecoveryPlan.State.CONNECTED, recovery.state(generation))
        assertFalse(recovery.refresh(generation, session(grant)).isSuccess)
        val fresh = recovery.beginNetwork()
        assertFalse(recovery.complete(generation, attempt, true))
        assertNull(recovery.next(fresh, false))
        assertNull(recovery.state(generation))
    }

    @Test fun sameClockNetworkChangeAndPhysicalLossRefuseLateCommit() = runBlocking {
        pair()
        lateinit var recovery: PersonalVpnRecoveryCoordinator
        recovery = coordinator { recovery.beginNetwork() }
        val generation = recovery.beginNetwork()
        assertFalse(recovery.refresh(generation, session(grant)).isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
        assertNull(recovery.next(generation, false))
        clock.advance(30_000)
        var physical = true
        val second = coordinator { physical = false }
        val current = second.beginNetwork()
        assertFalse(second.refresh(current, session(grant)) { physical }.isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
        assertNull(second.next(current, false))
    }

    @Test fun forgottenOrReplacedPairInvalidatesReadyPlanAndStopInvalidatesGeneration() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
        val attempt = assertNotNull(recovery.next(generation, true))
        assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
        assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
        assertFalse(recovery.complete(generation, attempt, true))
        assertNull(recovery.next(generation, true))
        recovery.stop()
        assertNull(recovery.state(generation))
        assertFalse(recovery.refresh(generation, session(grant)).isSuccess)
    }

    @Test
    fun staleGenerationDoesNotInvokePhysicalCallback() = runBlocking {
        pair()
        val recovery = coordinator()
        val oldGeneration = recovery.beginNetwork()
        val generation = recovery.beginNetwork()
        assertFalse(recovery.refresh(oldGeneration, session(grant)) { error("stale callback") }.isSuccess)
        assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
    }

    @Test
    fun reentrantStopDuringPhysicalAdmissionCannotSubmit() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        var checks = 0
        assertFalse(
            recovery.refresh(generation, counting) {
                if (++checks == 2) recovery.stop()
                true
            }.isSuccess,
        )
        assertNull(recovery.state(generation))
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun physicalLossRequiresFreshNetworkGeneration() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        assertFalse(recovery.refresh(generation, counting) { false }.isSuccess)
        assertNull(recovery.state(generation))
        assertFalse(recovery.refresh(generation, counting) { error("retired callback") }.isSuccess)
        assertTrue(recovery.refresh(recovery.beginNetwork(), session(grant)).isSuccess)
    }

    @Test
    fun oldPhysicalCallbackCannotRetireReplacementGeneration() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        var replacement: PersonalVpnRecoveryCoordinator.NetworkGeneration? = null
        assertFalse(
            recovery.refresh(generation, counting) {
                replacement = recovery.beginNetwork()
                false
            }.isSuccess,
        )
        assertNull(recovery.state(generation))
        assertTrue(recovery.refresh(assertNotNull(replacement), session(grant)).isSuccess)
    }

    @Test
    fun cancelledRefreshDoesNotReserveOrInvokePhysicalCallback() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            cancel()
            recovery.refresh(generation, counting) { error("cancelled callback") }
        }
        job.join()
        assertTrue(job.isCancelled)
        assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
    }

    @Test
    fun pairReplacementInFirstPhysicalCallbackCannotSubmit() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        assertFalse(
            recovery.refresh(generation, counting) {
                assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
                assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
                true
            }.isSuccess,
        )
        assertEquals(next, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun lostPhysicalNetworkAfterCommitCannotIssueDirectAttempt() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var physical = true
        assertTrue(recovery.refresh(generation, session(grant)) { physical }.isSuccess)
        physical = false
        assertNull(recovery.next(generation, true))
        physical = true
        assertNull(recovery.state(generation))
        assertFalse(recovery.refresh(generation, session(grant)) { error("retired callback") }.isSuccess)
    }

    @Test
    fun physicalLossAfterAttemptRejectsLateAuthenticatedCompletion() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var physical = true
        assertTrue(recovery.refresh(generation, session(grant)) { physical }.isSuccess)
        val attempt = assertNotNull(recovery.next(generation, true))
        physical = false
        assertFalse(recovery.complete(generation, attempt, true))
        physical = true
        assertFalse(recovery.complete(generation, attempt, true))
        assertNull(recovery.state(generation))
    }

    @Test
    fun connectedStateRetiresOnObservedPhysicalLoss() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var physical = true
        assertTrue(recovery.refresh(generation, session(grant)) { physical }.isSuccess)
        assertTrue(recovery.complete(generation, assertNotNull(recovery.next(generation, true)), true))
        assertEquals(PersonalVpnRecoveryPlan.State.CONNECTED, recovery.state(generation))
        physical = false
        assertNull(recovery.state(generation))
        physical = true
        assertNull(recovery.state(generation))
    }

    @Test
    fun stalePlanCallbackCannotRetireReplacementNetwork() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var callback: () -> Boolean = { true }
        assertTrue(recovery.refresh(generation, session(grant)) { callback() }.isSuccess)
        var replacement: PersonalVpnRecoveryCoordinator.NetworkGeneration? = null
        callback = {
            replacement = recovery.beginNetwork()
            false
        }
        assertNull(recovery.next(generation, true))
        assertEquals(PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT, recovery.state(assertNotNull(replacement)))
    }

    @Test
    fun pairReplacementInsideReadyCallbackCannotIssueAttempt() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var callback: () -> Boolean = { true }
        assertTrue(recovery.refresh(generation, session(grant)) { callback() }.isSuccess)
        callback = {
            assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
            assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
            true
        }
        assertNull(recovery.next(generation, true))
        assertEquals(PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT, recovery.state(generation))
    }

    @Test
    fun stalePlanDoesNotBlockRefreshAfterIdenticalRepair(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var checks = 0
        assertTrue(recovery.refresh(generation, session(grant)) { checks++; true }.isSuccess)
        val before = checks
        assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
        assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
        assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
        assertEquals(before, checks)
        assertNotNull(recovery.next(generation, true))
    }

    @Test
    fun stoppedReadyPlanNeverCallsRetainedPhysicalPredicate() = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var callback: () -> Boolean = { true }
        assertTrue(recovery.refresh(generation, session(grant)) { callback() }.isSuccess)
        val attempt = assertNotNull(recovery.next(generation, true))
        recovery.stop()
        callback = { error("retired callback") }
        assertNull(recovery.state(generation))
        assertNull(recovery.next(generation, true))
        assertFalse(recovery.complete(generation, attempt, true))
    }

    @Test
    fun blockedReadyPredicateDoesNotBlockStopOrNetworkReplacement(): Unit = runBlocking {
        for (replace in listOf(false, true)) {
            val recovery = coordinator()
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val executor = Executors.newFixedThreadPool(2)
            val generation = recovery.beginNetwork()
            try {
                if (!replace) pair()
                var block = false
                assertTrue(
                    recovery.refresh(generation, session(grant)) {
                        if (block) {
                            entered.countDown()
                            check(release.await(10, TimeUnit.SECONDS))
                        }
                        true
                    }.isSuccess,
                )
                block = true
                val attempt = executor.submit<PersonalVpnRecoveryPlan.Attempt?> { recovery.next(generation, true) }
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val replacement = executor.submit<PersonalVpnRecoveryCoordinator.NetworkGeneration?> {
                    if (replace) {
                        recovery.beginNetwork()
                    } else {
                        recovery.stop()
                        null
                    }
                }.get(5, TimeUnit.SECONDS)
                release.countDown()
                assertNull(attempt.get(5, TimeUnit.SECONDS))
                assertNull(recovery.state(generation))
                if (replace) {
                    assertEquals(PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT, recovery.state(assertNotNull(replacement)))
                }
            } finally {
                release.countDown()
                executor.shutdownNow()
            }
        }
    }

    @Test
    fun staleReadyCallbackCannotRetireNewPlanInSameNetwork(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        try {
            var block = false
            assertTrue(
                recovery.refresh(generation, session(grant)) {
                    if (block) {
                        entered.countDown()
                        check(release.await(10, TimeUnit.SECONDS))
                        false
                    } else {
                        true
                    }
                }.isSuccess,
            )
            block = true
            val stale = executor.submit<PersonalVpnRecoveryPlan.Attempt?> { recovery.next(generation, true) }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
            assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
            assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
            release.countDown()
            assertNull(stale.get(5, TimeUnit.SECONDS))
            assertEquals(PersonalVpnRecoveryPlan.State.DIRECT, recovery.state(generation))
            assertNotNull(recovery.next(generation, true))
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }

    @Test
    fun throwingRefreshPredicateRetiresOnlyItsGeneration(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        assertFailsWith<IllegalStateException> {
            recovery.refresh(generation, counting) { error("network check failed") }
        }
        assertNull(recovery.state(generation))
        assertFalse(recovery.refresh(generation, counting) { error("retired callback") }.isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
        assertTrue(recovery.refresh(recovery.beginNetwork(), session(grant)).isSuccess)
    }

    @Test
    fun throwingRefreshPredicateCannotRetireReplacement(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        lateinit var replacement: PersonalVpnRecoveryCoordinator.NetworkGeneration
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        assertFailsWith<IllegalStateException> {
            recovery.refresh(generation, counting) {
                replacement = recovery.beginNetwork()
                error("old network check failed")
            }
        }
        assertNull(recovery.state(generation))
        assertTrue(recovery.refresh(replacement, session(grant)).isSuccess)
    }

    @Test
    fun throwingReadyPredicateRejectsLateAuthenticatedCompletion(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        var fail = false
        assertTrue(
            recovery.refresh(generation, session(grant)) {
                if (fail) error("network check failed")
                true
            }.isSuccess,
        )
        val attempt = assertNotNull(recovery.next(generation, true))
        fail = true
        assertFailsWith<IllegalStateException> { recovery.complete(generation, attempt, true) }
        fail = false
        assertNull(recovery.state(generation))
        assertNull(recovery.next(generation, true))
        assertFalse(recovery.complete(generation, attempt, true))
    }

    @Test
    fun throwingStaleReadyPredicatePreservesReplacementPlanInSameEpoch(): Unit = runBlocking {
        pair()
        val recovery = coordinator()
        val generation = recovery.beginNetwork()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        try {
            var block = false
            assertTrue(
                recovery.refresh(generation, session(grant)) {
                    if (block) {
                        entered.countDown()
                        check(release.await(10, TimeUnit.SECONDS))
                        error("old plan check failed")
                    }
                    true
                }.isSuccess,
            )
            block = true
            val stale = executor.submit<Boolean> {
                try {
                    recovery.next(generation, true)
                    false
                } catch (_: IllegalStateException) {
                    true
                }
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
            assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
            assertTrue(recovery.refresh(generation, session(grant)).isSuccess)
            release.countDown()
            assertTrue(stale.get(5, TimeUnit.SECONDS))
            assertEquals(PersonalVpnRecoveryPlan.State.DIRECT, recovery.state(generation))
            assertNotNull(recovery.next(generation, true))
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }
}
