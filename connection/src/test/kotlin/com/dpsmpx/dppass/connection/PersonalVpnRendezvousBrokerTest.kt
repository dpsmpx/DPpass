package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousBrokerTest {
    private val clock = ManualClock()
    private val broker = PersonalVpnRendezvousBroker(clock)
    private val a = identity()
    private val b = identity()
    private val client = identity()
    private val other = identity()

    private fun identity() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())

    private fun assignment(server: PersonalVpnIdentity, peer: PersonalVpnIdentity) =
        PersonalVpnClientConfig.Assignment(server.publicKey, peer.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1")

    private fun begin(server: PersonalVpnIdentity = a, peer: PersonalVpnIdentity = client) =
        assignment(server, peer).let { assertNotNull(PersonalVpnRendezvous.begin(peer, it, it.serverId, clock).valueOrNull()) }

    @Test fun crossOwnerAndCrossClientAccessIsRefused() {
        val ownerA = assertNotNull(broker.register(a.publicKey))
        val ownerB = assertNotNull(broker.register(b.publicKey))
        assertNull(broker.register(a.publicKey))
        assertNull(broker.issue(a.publicKey, ownerB, client.publicKey))
        val grant = assertNotNull(broker.issue(a.publicKey, ownerA, client.publicKey))
        val otherGrant = assertNotNull(broker.issue(a.publicKey, ownerA, other.publicKey))
        assertNull(broker.issue(a.publicKey, ownerA, client.publicKey))
        val request = begin()
        assertNull(broker.submit(ownerA, request.wire()))
        assertNull(broker.submit(otherGrant, request.wire()))
        assertNull(broker.submit(grant, begin(b).wire()))
        val ticket = assertNotNull(broker.submit(grant, request.wire()))
        assertNull(broker.poll(b.publicKey, ownerB))
        assertNull(broker.poll(a.publicKey, grant))
        val delivery = assertNotNull(broker.poll(a.publicKey, ownerA))
        assertContentEquals(request.wire(), delivery.wire())
        val changed = assignment(a, client).copy(endpoint = "8.8.8.8")
        val response = assertNotNull(PersonalVpnRendezvous.answer(a, changed, delivery.wire()).valueOrNull())
        assertFalse(broker.respond(b.publicKey, ownerB, delivery, response))
        assertFalse(broker.respond(a.publicKey, grant, delivery, response))
        assertTrue(broker.respond(a.publicKey, ownerA, delivery, response))
        assertFalse(broker.respond(a.publicKey, ownerA, delivery, response))
        assertNull(broker.receive(otherGrant, ticket))
        assertFalse(broker.cancel(otherGrant, ticket))
        val verified = assertNotNull(request.complete(assertNotNull(broker.receive(grant, ticket))).valueOrNull())
        assertEquals(changed, verified.assignment)
        assertNull(broker.receive(grant, ticket))
    }

    @Test fun revokeInvalidatesDeliveredAndQueuedRequestsAndReissueDoesNotRestoreThem() {
        val owner = assertNotNull(broker.register(a.publicKey))
        val grant = assertNotNull(broker.issue(a.publicKey, owner, client.publicKey))
        val request = begin()
        val ticket = assertNotNull(broker.submit(grant, request.wire()))
        val delivery = assertNotNull(broker.poll(a.publicKey, owner))
        val reply = assertNotNull(PersonalVpnRendezvous.answer(a, assignment(a, client), delivery.wire()).valueOrNull())
        assertTrue(broker.respond(a.publicKey, owner, delivery, reply))
        assertTrue(broker.revoke(a.publicKey, owner, client.publicKey))
        assertNull(broker.receive(grant, ticket))
        val replacement = assertNotNull(broker.issue(a.publicKey, owner, client.publicKey))
        assertNull(broker.receive(replacement, ticket))
        assertFalse(broker.respond(a.publicKey, owner, delivery, reply))
        assertNull(broker.submit(grant, begin().wire()))
        val queued = assertNotNull(broker.submit(replacement, begin().wire()))
        assertTrue(broker.removeOwner(a.publicKey, owner))
        assertNull(broker.poll(a.publicKey, owner))
        assertNull(broker.receive(replacement, queued))
        val newOwner = assertNotNull(broker.register(a.publicKey))
        assertNull(broker.poll(a.publicKey, newOwner))
        assertFalse(broker.removeOwner(a.publicKey, owner))
    }

    @Test fun oneOutstandingRateLimitAndExpiry() {
        val owner = assertNotNull(broker.register(a.publicKey))
        val grant = assertNotNull(broker.issue(a.publicKey, owner, client.publicKey))
        val first = assertNotNull(broker.submit(grant, begin().wire()))
        assertNull(broker.submit(grant, begin().wire()))
        assertTrue(broker.cancel(grant, first))
        repeat(PersonalVpnRendezvousBroker.MAX_SUBMISSIONS - 2) {
            assertTrue(broker.cancel(grant, assertNotNull(broker.submit(grant, begin().wire()))))
        }
        assertNull(broker.submit(grant, begin().wire()))
        clock.advance(PersonalVpnRendezvousBroker.WINDOW_MS)
        val ticket = assertNotNull(broker.submit(grant, begin().wire()))
        val delivery = assertNotNull(broker.poll(a.publicKey, owner))
        clock.advance(PersonalVpnRendezvous.LIFETIME_MS)
        assertFalse(broker.respond(a.publicKey, owner, delivery, ByteArray(30)))
        assertNull(broker.receive(grant, ticket))
        assertNotNull(broker.submit(grant, begin().wire()))
    }

    @Test fun registrationGrantAndPollBudgetsAreBounded() {
        val owner = assertNotNull(broker.register(a.publicKey))
        repeat(PersonalVpnRendezvousBroker.MAX_OWNERS - 1) {
            assertNotNull(broker.register(identity().publicKey))
        }
        assertNull(broker.register(b.publicKey))
        val grant = assertNotNull(broker.issue(a.publicKey, owner, client.publicKey))
        repeat(PersonalVpnRendezvousBroker.MAX_CLIENTS - 1) {
            assertNotNull(broker.issue(a.publicKey, owner, identity().publicKey))
        }
        assertNull(broker.issue(a.publicKey, owner, other.publicKey))
        repeat(PersonalVpnRendezvousBroker.MAX_POLLS) { assertNull(broker.poll(a.publicKey, owner)) }
        assertNotNull(broker.submit(grant, begin().wire()))
        assertNull(broker.poll(a.publicKey, owner))
        clock.advance(PersonalVpnRendezvousBroker.WINDOW_MS)
        assertNotNull(broker.submit(grant, begin().wire()))
        assertNotNull(broker.poll(a.publicKey, owner))
    }
}
