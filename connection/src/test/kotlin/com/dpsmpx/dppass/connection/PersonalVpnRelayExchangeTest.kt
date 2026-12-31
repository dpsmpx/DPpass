package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PersonalVpnRelayExchangeTest {
    private val clock = ManualClock()
    private val relay = PersonalVpnRelay(clock)
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
    private fun pair(): Pair<PersonalVpnRelayExchange, PersonalVpnRelayExchange> {
        val p = assertNotNull(relay.provision(key(), key()))
        val c = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.CLIENT, p.clientCapability))
        val s = assertNotNull(relay.attach(p.pair, PersonalVpnRelay.Role.SERVER, p.serverCapability))
        return PersonalVpnRelayExchange(relay, c) to PersonalVpnRelayExchange(relay, s)
    }

    private fun call(endpoint: PersonalVpnRelayExchange, kind: Kind, payload: ByteArray = ByteArray(0)) =
        assertNotNull(PersonalVpnRelayFrames.decode(endpoint.exchange(PersonalVpnRelayFrames.encode(kind, payload))))

    @Test fun boundedFrameRoundTripAndInvalidLengths() {
        for (size in listOf(PersonalVpnRelay.MIN_DATAGRAM_BYTES, PersonalVpnRelay.MAX_DATAGRAM_BYTES)) {
            val payload = ByteArray(size) { it.toByte() }
            val encoded = PersonalVpnRelayFrames.encode(Kind.SEND, payload)
            val decoded = assertNotNull(PersonalVpnRelayFrames.decode(encoded))
            assertEquals(Kind.SEND, decoded.kind)
            assertContentEquals(payload, decoded.payload)
            assertNull(PersonalVpnRelayFrames.decode(encoded.copyOf(encoded.size - 1)))
            assertNull(PersonalVpnRelayFrames.decode(encoded + byteArrayOf(0)))
            assertNull(PersonalVpnRelayFrames.decode(encoded.copyOf().also { it[0] = 2 }))
            assertNull(PersonalVpnRelayFrames.decode(encoded.copyOf().also { it[1] = 99 }))
        }
        assertNull(PersonalVpnRelayFrames.decode(ByteArray(3)))
        assertNull(PersonalVpnRelayFrames.decode(ByteArray(PersonalVpnRelayFrames.MAX_FRAME_BYTES + 1)))
        assertFailsWith<IllegalArgumentException> { PersonalVpnRelayFrames.encode(Kind.RECEIVE, byteArrayOf(1)) }
        assertFailsWith<IllegalArgumentException> { PersonalVpnRelayFrames.encode(Kind.SEND, ByteArray(31)) }
    }

    @Test fun bidirectionalExchangeIsPairScopedAndAtMostOnce() {
        val (client, server) = pair()
        val (otherClient, otherServer) = pair()
        val packet = ByteArray(64) { 42 }
        assertEquals(Kind.ACCEPTED, call(client, Kind.SEND, packet).kind)
        assertEquals(Kind.UNAVAILABLE, call(otherServer, Kind.RECEIVE).kind)
        assertEquals(Kind.UNAVAILABLE, call(otherClient, Kind.RECEIVE).kind)
        val delivered = call(server, Kind.RECEIVE)
        assertEquals(Kind.DATAGRAM, delivered.kind)
        assertContentEquals(packet, delivered.payload)
        assertEquals(Kind.UNAVAILABLE, call(server, Kind.RECEIVE).kind)
        assertEquals(Kind.ACCEPTED, call(server, Kind.SEND, packet).kind)
        assertContentEquals(packet, call(client, Kind.RECEIVE).payload)
        assertEquals(Kind.ACCEPTED, call(client, Kind.DETACH).kind)
        assertEquals(Kind.UNAVAILABLE, call(server, Kind.SEND, packet).kind)
        assertEquals(Kind.ACCEPTED, call(otherClient, Kind.SEND, packet).kind)
        assertContentEquals(packet, call(otherServer, Kind.RECEIVE).payload)
    }

    @Test fun duplexPreservesIndependentDirectionsAndLogicalRateBudget() {
        val (client, server) = pair()
        val (other, _) = pair()
        val first = ByteArray(64) { 1 }
        val second = ByteArray(2048) { 2 }
        assertEquals(Kind.ACCEPTED, call(client, Kind.SEND_RECEIVE, first).kind)
        val both = call(server, Kind.SEND_RECEIVE, second)
        assertEquals(Kind.ACCEPTED_DATAGRAM, both.kind)
        assertContentEquals(first, both.payload)
        assertContentEquals(second, call(client, Kind.RECEIVE).payload)
        assertEquals(Kind.UNAVAILABLE, call(other, Kind.RECEIVE).kind)
        repeat(PersonalVpnRelay.MAX_QUEUE) { assertEquals(Kind.ACCEPTED, call(client, Kind.SEND, first).kind) }
        assertEquals(Kind.ACCEPTED, call(server, Kind.SEND, second).kind)
        val rejected = call(client, Kind.SEND_RECEIVE, first)
        assertEquals(Kind.DROPPED_DATAGRAM, rejected.kind)
        assertContentEquals(second, rejected.payload)
        assertEquals(Kind.UNAVAILABLE, call(client, Kind.RECEIVE).kind)
        assertEquals(Kind.MALFORMED, call(server, Kind.ACCEPTED_DATAGRAM, second).kind)
        clock.advance(PersonalVpnRelay.DATAGRAM_TTL_MS)
        repeat(PersonalVpnRelay.MAX_OPERATIONS_PER_WINDOW / 2) {
            call(client, Kind.SEND_RECEIVE, first)
        }
        assertEquals(Kind.UNAVAILABLE, call(client, Kind.SEND_RECEIVE, first).kind)
        assertEquals(Kind.UNAVAILABLE, call(client, Kind.RECEIVE).kind)
    }

    @Test fun malformedResponsesCannotMutateQueueAndExpiredPacketsAreUnavailable() {
        val (client, server) = pair()
        val packet = ByteArray(64)
        assertEquals(Kind.ACCEPTED, call(client, Kind.SEND, packet).kind)
        assertEquals(Kind.MALFORMED, call(server, Kind.DATAGRAM, packet).kind)
        assertEquals(Kind.MALFORMED, call(server, Kind.ACCEPTED).kind)
        val malformed = assertNotNull(PersonalVpnRelayFrames.decode(server.exchange(byteArrayOf(1, 2, 0, 1))))
        assertEquals(Kind.MALFORMED, malformed.kind)
        assertContentEquals(packet, call(server, Kind.RECEIVE).payload)
        assertEquals(Kind.ACCEPTED, call(client, Kind.SEND, packet).kind)
        clock.advance(PersonalVpnRelay.DATAGRAM_TTL_MS)
        assertEquals(Kind.UNAVAILABLE, call(server, Kind.RECEIVE).kind)
        repeat(PersonalVpnRelay.MAX_QUEUE) { assertEquals(Kind.ACCEPTED, call(client, Kind.SEND, packet).kind) }
        assertEquals(Kind.UNAVAILABLE, call(client, Kind.SEND, packet).kind)
        clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
        assertEquals(Kind.UNAVAILABLE, call(server, Kind.RECEIVE).kind)
    }
}
