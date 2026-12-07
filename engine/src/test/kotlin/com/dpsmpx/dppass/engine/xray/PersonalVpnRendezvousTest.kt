package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.ManualClock
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousTest {
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val old = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1")
    private val next = old.copy(endpoint = "8.8.8.8", port = 51821)
    private val clock = ManualClock()
    private fun begin() = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, clock).valueOrNull())

    @Test fun authenticatesEndpointChangeAndConsumesChallenge() {
        val r = begin()
        val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, r.wire()).valueOrNull())
        val verified = assertNotNull(r.complete(response).valueOrNull())
        assertEquals(next, verified.assignment)
        assertEquals(old, verified.previous)
        assertTrue(verified.fresh())
        assertFalse(r.complete(response).isSuccess)
        clock.advance(30_000)
        assertFalse(verified.fresh())
    }

    @Test fun rejectsTamperingReplayExpiryWrongKeyAndPolicyChange() {
        val r = begin()
        val bad = r.wire().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        assertFalse(PersonalVpnRendezvous.answer(server, next, bad).isSuccess)
        val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, r.wire()).valueOrNull())
        assertFalse(begin().complete(response).isSuccess)
        assertFalse(r.complete(response.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }).isSuccess)
        val expired = begin()
        val late = assertNotNull(PersonalVpnRendezvous.answer(server, next, expired.wire()).valueOrNull())
        clock.advance(30_000)
        assertFalse(expired.complete(late).isSuccess)
        val changed = begin()
        val changedDns = assertNotNull(PersonalVpnRendezvous.answer(server, next.copy(dnsIpv4 = "9.9.9.9"), changed.wire()).valueOrNull())
        assertFalse(changed.complete(changedDns).isSuccess)
        assertFalse(PersonalVpnRendezvous.begin(client, old, "0".repeat(64), clock).isSuccess)
        assertFalse(PersonalVpnRendezvous.answer(client, next, begin().wire()).isSuccess)
    }
}
