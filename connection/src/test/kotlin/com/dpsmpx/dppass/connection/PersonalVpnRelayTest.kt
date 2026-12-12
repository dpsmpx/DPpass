package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayTest {
    private val clock = ManualClock()
    private val relay = PersonalVpnRelay(clock)
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
    private fun provision() = assertNotNull(relay.provision(key(), key()))
    private fun client(p: PersonalVpnRelay.Provision) = assertNotNull(
        relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability),
    )
    private fun server(p: PersonalVpnRelay.Provision) = assertNotNull(
        relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, p.serverCapability),
    )
    private fun packet(value: Int = 1) = ByteArray(64) { value.toByte() }

    @Test fun rolesAndPairsAreIsolatedAndOnlyBothAttachedCanTransfer() {
        val a = provision()
        val b = provision()
        assertNull(relay.attach(a.pair, PersonalVpnRelay.Role.CLIENT, a.serverCapability))
        assertNull(relay.attach(a.pair, PersonalVpnRelay.Role.CLIENT, b.clientCapability))
        assertNull(relay.attach(a.pair, PersonalVpnRelay.Role.SERVER, Secret("invalid")))
        val ac = client(a)
        assertFalse(relay.send(ac, packet()))
        assertNull(relay.attach(a.pair, PersonalVpnRelay.Role.CLIENT, a.clientCapability))
        val aserver = server(a)
        val bc = client(b)
        val bs = server(b)
        val original = packet()
        assertTrue(relay.send(ac, original))
        original.fill(0)
        assertNull(relay.receive(ac))
        assertNull(relay.receive(bs))
        assertContentEquals(packet(), relay.receive(aserver))
        assertNull(relay.receive(aserver))
        assertTrue(relay.send(aserver, packet(2)))
        assertContentEquals(packet(2), relay.receive(ac))
        assertNull(relay.receive(bc))
        assertFalse(relay.send(PersonalVpnRelay.Channel(a.pair, PersonalVpnRelay.Role.CLIENT), packet()))
    }

    @Test fun datagramBoundsFifoBackpressureAndExpiry() {
        val p = provision()
        val c = client(p)
        val s = server(p)
        assertFalse(relay.send(c, ByteArray(PersonalVpnRelay.MIN_DATAGRAM_BYTES - 1)))
        assertFalse(relay.send(c, ByteArray(PersonalVpnRelay.MAX_DATAGRAM_BYTES + 1)))
        repeat(PersonalVpnRelay.MAX_QUEUE) { assertTrue(relay.send(c, packet(it))) }
        assertFalse(relay.send(c, packet(99)))
        repeat(PersonalVpnRelay.MAX_QUEUE) { assertContentEquals(packet(it), relay.receive(s)) }
        assertNull(relay.receive(s))
        assertTrue(relay.send(c, ByteArray(PersonalVpnRelay.MAX_DATAGRAM_BYTES)))
        clock.advance(PersonalVpnRelay.DATAGRAM_TTL_MS)
        assertNull(relay.receive(s))
        assertTrue(relay.send(c, ByteArray(PersonalVpnRelay.MIN_DATAGRAM_BYTES)))
        assertEquals(PersonalVpnRelay.MIN_DATAGRAM_BYTES, relay.receive(s)?.size)
    }

    @Test fun operationsAreBoundedPerRoleAndRecoverAfterWindow() {
        val p = provision()
        val c = client(p)
        val s = server(p)
        repeat(PersonalVpnRelay.MAX_OPERATIONS_PER_WINDOW) { assertNull(relay.receive(c)) }
        assertFalse(relay.send(c, packet()))
        assertTrue(relay.send(s, packet(3)))
        assertNull(relay.receive(c))
        clock.advance(PersonalVpnRelay.WINDOW_MS)
        assertContentEquals(packet(3), relay.receive(c))
        assertTrue(relay.send(c, packet()))
    }

    @Test fun retirementExpiryAndCloseInvalidateBothRolesAndOldCapabilities() {
        val serverKey = key()
        val clientKey = key()
        val p = assertNotNull(relay.provision(serverKey, clientKey))
        assertNull(relay.provision(serverKey, clientKey))
        val c = client(p)
        val s = server(p)
        assertTrue(relay.send(c, packet()))
        assertTrue(relay.detach(s))
        assertNull(relay.receive(s))
        assertFalse(relay.send(c, packet()))
        assertFalse(relay.revoke(p.pair))
        val next = assertNotNull(relay.provision(serverKey, clientKey))
        assertNull(relay.attach(next.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
        val nc = client(next)
        val ns = server(next)
        assertTrue(relay.send(nc, packet()))
        assertTrue(relay.revoke(next.pair))
        assertNull(relay.receive(ns))
        val expiring = provision()
        val ec = client(expiring)
        val es = server(expiring)
        clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
        assertFalse(relay.send(ec, packet()))
        assertNull(relay.receive(es))
        val last = provision()
        val lc = client(last)
        relay.close()
        relay.close()
        assertFalse(relay.send(lc, packet()))
        assertNull(relay.provision(key(), key()))
    }

    @Test fun recoverableRoleRotatesWithoutChangingOtherRoleOrPairLifetime() {
        val p = assertNotNull(relay.provision(key(), key(), recoverable = true))
        val other = provision()
        val c = client(p)
        val s = server(p)
        val oc = client(other)
        val os = server(other)
        val recovery = assertNotNull(p.clientRecovery)
        val serverRecovery = assertNotNull(p.serverRecovery)
        assertNull(other.clientRecovery)
        assertNull(relay.renew(p.clientCapability))
        assertNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, recovery))
        assertTrue(relay.send(c, packet(2)))
        assertTrue(relay.send(s, packet(3)))
        assertTrue(relay.send(oc, packet(4)))
        val next = assertNotNull(relay.renew(recovery))
        assertNull(relay.renew(recovery))
        assertFalse(relay.send(c, packet()))
        assertNull(relay.receive(s))
        assertNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
        assertNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, next))
        val nc = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, next))
        assertNull(relay.receive(nc))
        assertContentEquals(packet(4), relay.receive(os))
        assertTrue(relay.send(nc, packet(5)))
        assertContentEquals(packet(5), relay.receive(s))
        clock.advance(PersonalVpnRelay.RENEW_INTERVAL_MS)
        val next2 = assertNotNull(relay.renew(recovery))
        assertNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, next))
        assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, next2))
        clock.advance(PersonalVpnRelay.RENEW_INTERVAL_MS)
        assertNotNull(relay.renew(recovery))
        clock.advance(PersonalVpnRelay.RENEW_INTERVAL_MS)
        assertNull(relay.renew(recovery))
        assertNotNull(relay.renew(serverRecovery))
        assertTrue(relay.contains(p.pair))
        clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
        assertNull(relay.renew(serverRecovery))
        assertNull(relay.renew(recovery))
    }

    @Test fun recoveryDoesNotResetRateBudgetAndRevokeDestroysGrant() {
        val p = assertNotNull(relay.provision(key(), key(), recoverable = true))
        val c = client(p)
        val s = server(p)
        repeat(PersonalVpnRelay.MAX_OPERATIONS_PER_WINDOW) { relay.receive(c) }
        val recovery = assertNotNull(p.clientRecovery)
        val next = assertNotNull(relay.renew(recovery))
        val nc = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, next))
        assertFalse(relay.send(nc, packet()))
        clock.advance(PersonalVpnRelay.WINDOW_MS)
        assertTrue(relay.send(nc, packet()))
        assertContentEquals(packet(), relay.receive(s))
        assertTrue(relay.revoke(p.pair))
        assertNull(relay.renew(recovery))
        assertNull(relay.renew(assertNotNull(p.serverRecovery)))
    }

    @Test fun explicitLongLifetimeDoesNotExtendUnusedAttachOrDefaultPairs() {
        val ordinary = provision()
        val p = assertNotNull(
            relay.provision(
                key(), key(), recoverable = true,
                lifetimeMillis = PersonalVpnRelay.MAX_PAIR_TTL_MS,
            ),
        )
        assertEquals(PersonalVpnRelay.MAX_PAIR_TTL_MS, p.lifetimeMillis)
        val c = client(p)
        assertEquals(PersonalVpnRelay.Admission.ATTACHED, relay.status(p.pair)?.client)
        assertEquals(PersonalVpnRelay.Admission.WAITING, relay.status(p.pair)?.server)
        clock.advance(PersonalVpnRelay.ATTACH_TTL_MS)
        assertNull(relay.status(ordinary.pair))
        assertNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, p.serverCapability))
        assertEquals(PersonalVpnRelay.Admission.EXPIRED, relay.status(p.pair)?.server)
        val fresh = assertNotNull(relay.renew(assertNotNull(p.serverRecovery)))
        val s = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, fresh))
        assertTrue(relay.send(c, packet()))
        assertContentEquals(packet(), relay.receive(s))
        assertEquals(1, relay.status(p.pair)?.serverRenewals)
        clock.advance(PersonalVpnRelay.MAX_PAIR_TTL_MS - PersonalVpnRelay.ATTACH_TTL_MS - 1)
        assertTrue(relay.send(s, packet(2)))
        assertContentEquals(packet(2), relay.receive(c))
        assertEquals(1L, relay.status(p.pair)?.remainingMillis)
        clock.advance(1)
        assertNull(relay.status(p.pair))
        assertNull(relay.renew(assertNotNull(p.serverRecovery)))
        assertFalse(relay.send(c, packet()))
    }

    @Test fun lifetimeBoundsAndRemoteAdmissionAreStrict() {
        assertNull(relay.provision(key(), key(), lifetimeMillis = 0))
        assertNull(relay.provision(key(), key(), lifetimeMillis = PersonalVpnRelay.MAX_PAIR_TTL_MS + 1))
        val p = assertNotNull(
            relay.provision(
                key(), key(), recoverable = true,
                lifetimeMillis = PersonalVpnRelay.MAX_PAIR_TTL_MS,
            ),
        )
        val api = PersonalVpnRelayApi(relay)
        assertEquals(200, api.post(PersonalVpnRelayApi.ATTACH, p.clientCapability, byteArrayOf(1)).status)
        clock.advance(PersonalVpnRelay.ATTACH_TTL_MS)
        assertEquals(403, api.post(PersonalVpnRelayApi.ATTACH, p.serverCapability, byteArrayOf(1)).status)
        val fresh = assertNotNull(relay.renew(assertNotNull(p.serverRecovery)))
        clock.advance(PersonalVpnRelay.ATTACH_TTL_MS)
        assertEquals(403, api.post(PersonalVpnRelayApi.ATTACH, fresh, byteArrayOf(1)).status)
        assertEquals(PersonalVpnRelay.Admission.ATTACHED, relay.status(p.pair)?.client)
        assertTrue(relay.revoke(p.pair))
        assertNull(relay.status(p.pair))
    }

    @Test fun registrationIsBoundedAndForeignRelayHandlesDoNotWork() {
        val same = key()
        assertNull(relay.provision(same, same))
        assertNull(relay.provision("invalid", key()))
        val foreign = PersonalVpnRelay(clock)
        val p = provision()
        assertNull(foreign.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
        assertFalse(foreign.revoke(p.pair))
        repeat(PersonalVpnRelay.MAX_PAIRS - 1) { provision() }
        assertNull(relay.provision(key(), key()))
        assertTrue(relay.revoke(p.pair))
        provision()
    }
}
