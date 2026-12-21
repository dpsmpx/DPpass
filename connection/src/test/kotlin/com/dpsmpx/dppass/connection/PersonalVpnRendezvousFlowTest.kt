package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousFlowTest {
    private val clock = ManualClock()
    private val serverStore = EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { 21 }) })
    private val clientRaw = InMemoryBlobStore()
    private val clientStore = EncryptingBlobStore(clientRaw, KeyProvider { Outcome.Success(ByteArray(32) { 22 }) })
    private val manager = PersonalVpnManagement(serverStore)
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val roster = assertNotNull(manager.initialize().valueOrNull())
    private val pairing = PersonalVpnClientPairStore(clientStore)
    private val old = PersonalVpnClientConfig.Assignment(roster.serverPublicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1")

    private fun begin(a: PersonalVpnClientConfig.Assignment = old) =
        assertNotNull(PersonalVpnRendezvous.begin(client, a, old.serverId, clock).valueOrNull())

    private fun answer(request: ByteArray, endpoint: String = "8.8.8.8") =
        manager.answerRendezvous(request, endpoint, 51821, old.dnsIpv4)

    @Test fun encryptedPairSurvivesRecreationAndRendezvousChangesOnlyEndpoint() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        assertTrue(pairing.pair(client, old, old.serverId).isSuccess)
        assertFalse(pairing.pair(client, old, old.serverId).isSuccess)
        val restored = assertNotNull(PersonalVpnClientPairStore(clientStore).load().valueOrNull())
        assertEquals(client.publicKey, restored.identity.publicKey)
        assertEquals(old, restored.assignment)
        val mailbox = PersonalVpnRendezvousMailbox(clock)
        val r = begin(restored.assignment)
        val ticket = assertNotNull(mailbox.submit(r.wire()))
        assertNull(mailbox.receive(ticket))
        val delivery = assertNotNull(mailbox.next(roster.serverPublicKey))
        assertNull(mailbox.next(roster.serverPublicKey))
        val reply = assertNotNull(answer(delivery.wire).valueOrNull())
        assertTrue(mailbox.respond(delivery, reply))
        assertFalse(mailbox.respond(delivery, reply))
        val verified = assertNotNull(r.complete(assertNotNull(mailbox.receive(ticket))).valueOrNull())
        assertNull(mailbox.receive(ticket))
        val updated = assertNotNull(pairing.refresh(verified).valueOrNull())
        assertEquals(old.copy(endpoint = "8.8.8.8", port = 51821), updated.assignment)
        assertFalse(pairing.refresh(verified).isSuccess)
        assertEquals(updated.assignment, PersonalVpnClientPairStore(clientStore).load().valueOrNull()?.assignment)
        assertTrue(clientRaw.rawSnapshot().values.none { it.decodeToString().contains(client.publicKey) })
        assertFalse(pairing.forget(client.publicKey, "wrong").isSuccess)
        assertTrue(pairing.forget(client.publicKey, old.serverId).isSuccess)
        assertNull(pairing.load().valueOrNull())
    }

    @Test fun revokedClientAndUnapprovedRequestGetNoAnswer() {
        assertFalse(answer(begin().wire()).isSuccess)
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        assertTrue(answer(begin().wire()).isSuccess)
        assertTrue(manager.revoke(client.publicKey).isSuccess)
        assertFalse(answer(begin().wire()).isSuccess)
    }

    @Test fun mailboxCapacityExpiryAndCancel() {
        val mailbox = PersonalVpnRendezvousMailbox(clock)
        val tickets = List(16) { assertNotNull(mailbox.submit(begin().wire())) }
        assertNull(mailbox.submit(begin().wire()))
        mailbox.cancel(tickets.first())
        assertNotNull(mailbox.submit(begin().wire()))
        clock.advance(30_000)
        assertNull(mailbox.next(roster.serverPublicKey))
        assertNotNull(mailbox.submit(begin().wire()))
        assertNull(mailbox.receive(tickets.last()))
    }

    @Test fun recoveryRejectsForeignTokenAndInvalidatesInFlightAttemptOnNetworkChange() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        val r = begin()
        val verified = assertNotNull(r.complete(assertNotNull(answer(r.wire()).valueOrNull())).valueOrNull())
        val recovery = PersonalVpnRecoveryPlan(old, clock)
        assertTrue(recovery.refresh(verified))
        val attempt = assertNotNull(recovery.next(true))
        val foreign = PersonalVpnRecoveryPlan.Attempt(attempt.generation, attempt.route, attempt.assignment)
        assertFalse(recovery.complete(foreign, authenticated = true))
        assertEquals(PersonalVpnRecoveryPlan.State.DIRECT, recovery.state)
        assertNull(recovery.next(true))

        recovery.networkChanged()
        assertFalse(recovery.complete(attempt, authenticated = true))
        assertNull(recovery.next(true))
        assertEquals(PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT, recovery.state)
        assertFalse(recovery.refresh(verified))

        val fresh = begin(verified.assignment)
        val next = assertNotNull(fresh.complete(assertNotNull(answer(fresh.wire(), "9.9.9.9").valueOrNull())).valueOrNull())
        assertTrue(recovery.refresh(next))
        val replacement = assertNotNull(recovery.next(true))
        assertTrue(replacement.generation > attempt.generation)
        assertFalse(recovery.complete(attempt, authenticated = true))
        assertTrue(recovery.complete(replacement, authenticated = true))
        assertEquals(PersonalVpnRecoveryPlan.State.CONNECTED, recovery.state)
    }

    @Test fun boundedRecoveryRequiresFreshAssignmentAndRejectsStaleAttempts() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        val r = begin()
        val verified = assertNotNull(r.complete(assertNotNull(answer(r.wire()).valueOrNull())).valueOrNull())
        val recovery = PersonalVpnRecoveryPlan(old, clock)
        assertNull(recovery.next(true))
        assertTrue(recovery.refresh(verified))
        val direct = assertNotNull(recovery.next(true))
        assertEquals(PersonalVpnRecoveryPlan.Route.DIRECT, direct.route)
        assertTrue(recovery.complete(direct, authenticated = false))
        val relay = assertNotNull(recovery.next(true))
        assertEquals(PersonalVpnRecoveryPlan.Route.RELAY, relay.route)
        assertFalse(recovery.complete(direct, authenticated = true))
        assertTrue(recovery.complete(relay, authenticated = false))
        assertNull(recovery.next(false))
        clock.advance(1_000)
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), authenticated = false))
        assertNull(recovery.next(false))
        clock.advance(4_000)
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), authenticated = false))
        assertNull(recovery.next(false))
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
        recovery.networkChanged()
        assertFalse(recovery.refresh(verified))
        val current = verified.assignment
        val fresh = begin(current)
        assertTrue(recovery.refresh(assertNotNull(fresh.complete(assertNotNull(answer(fresh.wire(), "9.9.9.9").valueOrNull())).valueOrNull())))
        val restored = assertNotNull(recovery.next(false))
        assertTrue(recovery.complete(restored, authenticated = true))
        assertEquals(PersonalVpnRecoveryPlan.State.CONNECTED, recovery.state)
    }

    private fun verifiedAssignment(): PersonalVpnRendezvous.VerifiedAssignment {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        val challenge = begin()
        return assertNotNull(challenge.complete(assertNotNull(answer(challenge.wire()).valueOrNull())).valueOrNull())
    }

    @Test
    fun rollbackBeforeDirectAdmissionRetiresPlan() {
        var time = 100L
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        assertTrue(recovery.refresh(verifiedAssignment()))
        time = 99
        assertNull(recovery.next(true))
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
        time = 200
        assertNull(recovery.next(true))
    }

    @Test
    fun rollbackRejectsAuthenticatedCompletion() {
        var time = 100L
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        assertTrue(recovery.refresh(verifiedAssignment()))
        val attempt = assertNotNull(recovery.next(false))
        time = 99
        assertFalse(recovery.complete(attempt, true))
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
        time = 100
        assertFalse(recovery.complete(attempt, true))
    }

    @Test
    fun rollbackDuringBackoffCannotAdmitAnotherAttempt() {
        var time = 100L
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        assertTrue(recovery.refresh(verifiedAssignment()))
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), false))
        assertNull(recovery.next(false))
        time = 99
        assertNull(recovery.next(false))
        time = 10_000
        assertNull(recovery.next(true))
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
    }

    @Test
    fun clockRetirementRequiresExplicitNetworkChange() {
        var time = 100L
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        val verified = verifiedAssignment()
        assertTrue(recovery.refresh(verified))
        time = 99
        assertNull(recovery.next(true))
        recovery.networkChanged()
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
        time = 100
        assertFalse(recovery.refresh(verified))
        recovery.networkChanged()
        assertEquals(PersonalVpnRecoveryPlan.State.WAITING_ASSIGNMENT, recovery.state)
        assertFalse(recovery.refresh(verified))
    }

    @Test
    fun backoffNearLongMaximumDoesNotWrapIntoImmediateRetry() {
        var time = Long.MAX_VALUE - 500
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        assertTrue(recovery.refresh(verifiedAssignment()))
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), false))
        assertNull(recovery.next(false))
        time = Long.MAX_VALUE
        assertNull(recovery.next(false))
        assertEquals(PersonalVpnRecoveryPlan.State.BACKOFF, recovery.state)
        time = Long.MIN_VALUE
        assertNull(recovery.next(false))
        assertEquals(PersonalVpnRecoveryPlan.State.UNREACHABLE, recovery.state)
    }

    @Test
    fun backoffUsesExactElapsedBoundary() {
        var time = 100L
        val recovery = PersonalVpnRecoveryPlan(old, Clock { time })
        assertTrue(recovery.refresh(verifiedAssignment()))
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), false))
        assertNull(recovery.next(false))
        time = 1_099
        assertNull(recovery.next(false))
        time = 1_100
        assertTrue(recovery.complete(assertNotNull(recovery.next(false)), false))
        assertNull(recovery.next(false))
        time = 5_099
        assertNull(recovery.next(false))
        time = 5_100
        assertNotNull(recovery.next(false))
    }
}
