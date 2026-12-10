package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousCycleTest {
    private val clock = ManualClock()
    private val manager = PersonalVpnManagement(store(61))
    private val pairs = PersonalVpnClientPairStore(store(62))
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
    private val step = PersonalVpnRendezvousOwnerStep(manager)

    private fun store(seed: Byte) =
        EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { seed }) })
    private fun session(secret: Secret) = PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, secret, body) }
    private fun pair() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
    }
    private fun ownerStep() = step.step(session(owner), next.endpoint, next.port, next.dnsIpv4)

    @Test fun delayedOwnerUpdatesAddressWithoutChangingIdentity() = runBlocking {
        pair()
        var waits = 0
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) {
            clock.advance(it)
            waits++
            assertEquals(PersonalVpnRendezvousOwnerStep.Result.ANSWERED, ownerStep())
        }
        val result = assertNotNull(cycle.refresh(session(grant)).valueOrNull())
        assertEquals(1, waits)
        assertEquals(next, result.assignment)
        assertEquals(client.publicKey, result.identity.publicKey)
        assertEquals(next, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun absentPairAndNetworkRefusalNeverPollOrWrite() = runBlocking {
        val calls = mutableListOf<String>()
        val failed = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            if (path == PersonalVpnRendezvousBrokerApi.RECEIVE) {
                PersonalVpnRendezvousBrokerApi.Reply(0)
            } else {
                api.post(path, grant, body)
            }
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        assertFalse(cycle.refresh(failed).isSuccess)
        assertTrue(calls.isEmpty())
        pair()
        assertFalse(cycle.refresh(failed).isSuccess)
        assertEquals(listOf("/v1/submit", "/v1/receive", "/v1/cancel"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun boundedEmptyPollsCancelAndDoNotModifyPair() = runBlocking {
        pair()
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            api.post(path, grant, body)
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { clock.advance(it) }
        assertFalse(cycle.refresh(counting).isSuccess)
        assertEquals(1, calls.count { it == "/v1/submit" })
        assertEquals(PersonalVpnRendezvousCycle.MAX_RECEIVES, calls.count { it == "/v1/receive" })
        assertEquals(1, calls.count { it == "/v1/cancel" })
        assertEquals(PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST, ownerStep())
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun cancellationAndExpiredBudgetDoNotCommitOrStartCleanupIo() = runBlocking {
        pair()
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            api.post(path, grant, body)
        }
        // An explicitly cancelled coroutine must not issue cleanup I/O.
        val cancelled = PersonalVpnRendezvousCycle(pairs, clock) {
            throw CancellationException("fixture cancellation")
        }
        assertFailsWith<CancellationException> { cancelled.refresh(counting) }
        assertEquals(listOf("/v1/submit", "/v1/receive"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
        clock.advance(30_000)
        calls.clear()
        val expired = PersonalVpnRendezvousCycle(pairs, clock) {
            clock.advance(PersonalVpnRendezvousCycle.BUDGET_MS)
        }
        assertFalse(expired.refresh(counting).isSuccess)
        assertEquals(listOf("/v1/submit", "/v1/receive"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun identicalRepairAndLiveRevocationInvalidateOldCycle() = runBlocking {
        pair()
        val replaced = PersonalVpnRendezvousCycle(pairs, clock) {
            clock.advance(it)
            assertEquals(PersonalVpnRendezvousOwnerStep.Result.ANSWERED, ownerStep())
            assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
            assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
        }
        assertFalse(replaced.refresh(session(grant)).isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
        assertTrue(manager.revoke(client.publicKey).isSuccess)
        val revoked = PersonalVpnRendezvousCycle(pairs, clock) {
            clock.advance(it)
            ownerStep()
        }
        assertFalse(revoked.refresh(session(grant)).isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun lostOwnershipDuringSubmitPreventsReceiveAndCleanup() = runBlocking {
        pair()
        var active = true
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            api.post(path, grant, body).also { active = false }
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        val result = cycle.refreshGuarded(counting, { active }, pairs::refresh)
        assertFalse(result.isSuccess)
        assertEquals(listOf("/v1/submit"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun lostOwnershipDuringReceiveCannotPublishVerifiedAssignment() = runBlocking {
        pair()
        var active = true
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            if (path == "/v1/receive") {
                assertEquals(PersonalVpnRendezvousOwnerStep.Result.ANSWERED, ownerStep())
                active = false
            }
            api.post(path, grant, body)
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        val result = cycle.refreshGuarded(counting, { active }) { _, _ -> error("stale commit") }
        assertFalse(result.isSuccess)
        assertEquals(listOf("/v1/submit", "/v1/receive"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun budgetExpiryInsideOwnerCheckPreventsSubmit() = runBlocking {
        pair()
        var checks = 0
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("unexpected I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        val result = cycle.refreshGuarded(
            counting,
            {
                if (++checks == 2) clock.advance(PersonalVpnRendezvousCycle.BUDGET_MS)
                true
            },
            pairs::refresh,
        )
        assertFalse(result.isSuccess)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun clockRollbackAfterReceiveRetiresCycleWithoutCleanup() = runBlocking {
        pair()
        var time = 10_000L
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            if (path == "/v1/receive") time--
            api.post(path, grant, body)
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, Clock { time }) { error("unexpected wait") }
        assertFalse(cycle.refresh(counting).isSuccess)
        assertEquals(listOf("/v1/submit", "/v1/receive"), calls)
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun cancellationDuringOwnerCheckPreventsSubmit() = runBlocking {
        pair()
        var checks = 0
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("unexpected I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock)
        assertFailsWith<CancellationException> {
            cycle.refreshGuarded(
                counting,
                {
                    if (++checks == 2) throw CancellationException("fixture cancellation")
                    true
                },
                pairs::refresh,
            )
        }
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun forgottenPairDuringSubmitPreventsReceiveAndCancel() = runBlocking {
        pair()
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            api.post(path, grant, body).also {
                assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
            }
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        assertFalse(cycle.refresh(counting).isSuccess)
        assertEquals(listOf("/v1/submit"), calls)
        assertEquals(null, pairs.load().valueOrNull())
    }

    @Test
    fun identicalRepairInsideAdmissionCallbackPreventsSubmit() = runBlocking {
        pair()
        var checks = 0
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock)
        assertFalse(
            cycle.refreshGuarded(
                counting,
                {
                    if (++checks == 2) {
                        assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
                        assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
                    }
                    true
                },
                pairs::refresh,
            ).isSuccess,
        )
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun replacedPairDuringReceiveCannotCommitOrCancelOldReceipt() = runBlocking {
        pair()
        val calls = mutableListOf<String>()
        val counting = PersonalVpnRendezvousBrokerSession { path, body ->
            calls += path
            api.post(path, grant, body).also {
                if (path == "/v1/receive") {
                    assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
                    assertTrue(pairs.pair(client, next, next.serverId).isSuccess)
                }
            }
        }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock) { error("unexpected wait") }
        assertFalse(cycle.refreshGuarded(counting, { true }) { _, _ -> error("stale commit") }.isSuccess)
        assertEquals(listOf("/v1/submit", "/v1/receive"), calls)
        assertEquals(next, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun identicalRepairInFirstOwnerCheckCannotSubmit() = runBlocking {
        pair()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock)
        assertFalse(
            cycle.refreshGuarded(
                counting,
                {
                    assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
                    assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
                    true
                },
                pairs::refresh,
            ).isSuccess,
        )
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun firstOwnerCheckConsumesBudget() = runBlocking {
        pair()
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("expired I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, clock)
        assertFalse(
            cycle.refreshGuarded(
                counting,
                {
                    clock.advance(PersonalVpnRendezvousCycle.BUDGET_MS)
                    true
                },
                pairs::refresh,
            ).isSuccess,
        )
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test
    fun clockRollbackInFirstOwnerCheckCannotSubmit() = runBlocking {
        pair()
        var time = 10_000L
        val counting = PersonalVpnRendezvousBrokerSession { _, _ -> error("stale I/O") }
        val cycle = PersonalVpnRendezvousCycle(pairs, Clock { time })
        assertFalse(
            cycle.refreshGuarded(
                counting,
                {
                    time--
                    true
                },
                pairs::refresh,
            ).isSuccess,
        )
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }
}
