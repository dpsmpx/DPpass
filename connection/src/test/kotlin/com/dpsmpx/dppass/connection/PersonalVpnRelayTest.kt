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
