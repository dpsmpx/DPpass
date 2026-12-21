package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousBrokerApiTest {
    private val clock = ManualClock()
    private val broker = PersonalVpnRendezvousBroker(clock)
    private val api = PersonalVpnRendezvousBrokerApi(broker)
    private val server = identity()
    private val client = identity()
    private val stranger = identity()
    private val owner = assertNotNull(broker.register(server.publicKey))
    private val grant = assertNotNull(broker.issue(server.publicKey, owner, client.publicKey))
    private val other = assertNotNull(broker.issue(server.publicKey, owner, stranger.publicKey))
    private val assignment = PersonalVpnClientConfig.Assignment(
        server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )

    private fun identity() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private fun session(secret: Secret) = PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, secret, body) }
    private fun begin() = assertNotNull(PersonalVpnRendezvous.begin(client, assignment, assignment.serverId, clock).valueOrNull())

    @Test fun completeExchangeAcrossBinaryApiAndRejectCrossRoleHandles() {
        val c = session(grant)
        val s = session(owner)
        val outsider = session(other)
        val request = begin()
        val receipt = assertNotNull(c.submit(request.wire()))
        assertNull(c.receive(receipt))
        assertNull(outsider.receive(receipt))
        assertFalse(outsider.cancel(receipt))
        assertNull(c.poll(server.publicKey))
        val delivery = assertNotNull(s.poll(server.publicKey))
        assertContentEquals(request.wire(), delivery.wire())
        val changed = assignment.copy(endpoint = "8.8.8.8")
        val response = assertNotNull(PersonalVpnRendezvous.answer(server, changed, delivery.wire()).valueOrNull())
        assertFalse(c.respond(server.publicKey, delivery, response))
        assertTrue(s.respond(server.publicKey, delivery, response))
        assertFalse(s.respond(server.publicKey, delivery, response))
        assertEquals(changed, request.complete(assertNotNull(c.receive(receipt))).valueOrNull()?.assignment)
        assertNull(c.receive(receipt))
    }

    @Test fun staleWireHandlesAreInvalidAfterRevokeOrExpiry() {
        val c = session(grant)
        val s = session(owner)
        val first = assertNotNull(c.submit(begin().wire()))
        val delivery = assertNotNull(s.poll(server.publicKey))
        assertTrue(broker.revoke(server.publicKey, owner, client.publicKey))
        val replacement = session(assertNotNull(broker.issue(server.publicKey, owner, client.publicKey)))
        assertNull(replacement.receive(first))
        assertFalse(s.respond(server.publicKey, delivery, ByteArray(30)))
        val second = assertNotNull(replacement.submit(begin().wire()))
        clock.advance(PersonalVpnRendezvous.LIFETIME_MS)
        assertNull(replacement.receive(second))
        assertFalse(replacement.cancel(second))
        assertNotNull(replacement.submit(begin().wire()))
    }

    @Test fun invalidFramingAndUnexposedAdministrativePaths() {
        val a = PersonalVpnRendezvousBrokerApi
        assertEquals(404, api.post("/v1/register", owner, ByteArray(0)).status)
        assertEquals(404, api.post("/v1/issue", owner, ByteArray(0)).status)
        assertEquals(400, api.post(a.SUBMIT, grant, ByteArray(a.MAX_BODY + 1)).status)
        assertEquals(400, api.post(a.SUBMIT, grant, ByteArray(128)).status)
        assertEquals(400, api.post(a.POLL, owner, ByteArray(32)).status)
        assertEquals(400, api.post(a.RECEIVE, grant, ByteArray(43)).status)
        assertEquals(400, api.post(a.RESPOND, owner, ByteArray(20)).status)
        val handle = Base64.getUrlEncoder().withoutPadding().encode(ByteArray(32) { 5 })
        assertEquals(204, api.post(a.RECEIVE, grant, handle).status)
        val key = Base64.getDecoder().decode(server.publicKey)
        assertEquals(403, api.post(a.RESPOND, owner, key + handle + ByteArray(30)).status)
        val submit = api.post(a.SUBMIT, grant, begin().wire())
        assertEquals(200, submit.status)
        val original = submit.body()
        submit.body().fill(0)
        assertContentEquals(original, submit.body())
        assertEquals(204, api.post(a.CANCEL, grant, original).status)
        assertEquals(403, api.post(a.CANCEL, grant, original).status)
    }
}
