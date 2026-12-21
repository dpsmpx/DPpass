package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PersonalVpnRelayApiTest {
    private val clock = ManualClock()
    private val relay = PersonalVpnRelay(clock)
    private val api = PersonalVpnRelayApi(relay)
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
    private fun grant() = assertNotNull(relay.provision(key(), key()))
    private fun attach(secret: Secret) = api.post(PersonalVpnRelayApi.ATTACH, secret, byteArrayOf(1))
    private fun post(secret: Secret, kind: Kind, payload: ByteArray = ByteArray(0)) =
        api.post(PersonalVpnRelayApi.EXCHANGE, secret, PersonalVpnRelayFrames.encode(kind, payload))
    private fun kind(reply: PersonalVpnRendezvousBrokerApi.Reply): Kind =
        assertNotNull(PersonalVpnRelayFrames.decode(reply.body())).kind

    @Test fun remoteAdmissionIsOneShotAndCannotSelectAnotherPair() {
        val a = grant()
        val b = grant()
        val bad = Secret("invalid")
        assertEquals(403, attach(bad).status)
        assertEquals(403, post(a.clientCapability, Kind.RECEIVE).status)
        assertEquals(400, api.post(PersonalVpnRelayApi.ATTACH, a.clientCapability, byteArrayOf(2)).status)
        assertEquals(200, attach(a.clientCapability).status)
        assertEquals(403, attach(a.clientCapability).status)
        assertEquals(200, attach(a.serverCapability).status)
        assertEquals(200, attach(b.serverCapability).status)
        assertEquals(Kind.ACCEPTED, kind(post(a.clientCapability, Kind.SEND, ByteArray(64))))
        assertEquals(Kind.UNAVAILABLE, kind(post(b.serverCapability, Kind.RECEIVE)))
        assertEquals(403, post(bad, Kind.RECEIVE).status)
        assertEquals(Kind.DATAGRAM, kind(post(a.serverCapability, Kind.RECEIVE)))
        assertEquals(Kind.ACCEPTED, kind(post(a.serverCapability, Kind.DETACH)))
        assertEquals(403, post(a.clientCapability, Kind.RECEIVE).status)
        assertEquals(403, attach(a.serverCapability).status)
        assertEquals(Kind.UNAVAILABLE, kind(post(b.serverCapability, Kind.RECEIVE)))
        clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
        assertEquals(403, post(b.serverCapability, Kind.RECEIVE).status)
    }

    @Test fun diagnosticNeverConsumesAttachOrDatagramAndRespectsRolePacing() {
        val p = assertNotNull(relay.provision(key(), key(), recoverable = true))
        val other = grant()
        val nonce = ByteArray(PersonalVpnRelayProbe.REQUEST_BYTES) { 7 }.apply { this[0] = 1 }
        fun probe(secret: Secret) = api.post(PersonalVpnRelayApi.PROBE, secret, nonce)
        assertEquals(400, api.post(PersonalVpnRelayApi.PROBE, p.clientCapability, byteArrayOf(1)).status)
        assertEquals(403, probe(assertNotNull(p.clientRecovery)).status)
        val before = probe(p.clientCapability)
        assertEquals(200, before.status)
        kotlin.test.assertContentEquals(nonce + byteArrayOf(0, 0), before.body())
        assertEquals(403, probe(p.clientCapability).status)
        assertEquals(200, attach(p.clientCapability).status)
        assertEquals(200, attach(p.serverCapability).status)
        assertEquals(Kind.ACCEPTED, kind(post(p.clientCapability, Kind.SEND, ByteArray(64))))
        val server = probe(p.serverCapability)
        kotlin.test.assertContentEquals(nonce + byteArrayOf(1, 1), server.body())
        assertEquals(Kind.DATAGRAM, kind(post(p.serverCapability, Kind.RECEIVE)))
        assertEquals(Kind.UNAVAILABLE, kind(post(p.serverCapability, Kind.RECEIVE)))
        clock.advance(PersonalVpnRelay.PROBE_INTERVAL_MS)
        kotlin.test.assertContentEquals(nonce + byteArrayOf(1, 1), probe(p.clientCapability).body())
        kotlin.test.assertContentEquals(nonce + byteArrayOf(0, 0), probe(other.clientCapability).body())
        val fresh = assertNotNull(relay.renew(assertNotNull(p.clientRecovery)))
        assertEquals(403, probe(p.clientCapability).status)
        clock.advance(PersonalVpnRelay.PROBE_INTERVAL_MS)
        kotlin.test.assertContentEquals(nonce + byteArrayOf(0, 1), probe(fresh).body())
        assertEquals(200, attach(fresh).status)
        kotlin.test.assertTrue(relay.revoke(p.pair))
        assertEquals(403, probe(fresh).status)
        clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
        assertEquals(403, probe(other.clientCapability).status)
    }

    @Test fun invalidRequestsAreRefusedBeforeDispatch() {
        val p = grant()
        assertEquals(404, api.post("/v1/other", p.clientCapability, byteArrayOf(1)).status)
        assertEquals(400, api.post(PersonalVpnRelayApi.EXCHANGE, p.clientCapability, ByteArray(2053)).status)
        assertEquals(200, attach(p.clientCapability).status)
        assertEquals(Kind.MALFORMED, kind(post(p.clientCapability, Kind.ACCEPTED)))
        assertNull(PersonalVpnRelayHttps.create("http://example.test", p.clientCapability))
        assertNull(PersonalVpnRelayHttps.create("https://example.test/?token=bad", p.clientCapability))
        assertNull(PersonalVpnRelayHttps.create("https://example.test", Secret("invalid")))
        assertNull(PersonalVpnRelayHttps.createBound("http://example.test", p.clientCapability) { error("must not open") })
        assertNotNull(PersonalVpnRelayHttps.createBound("https://example.test", p.clientCapability) { error("must not open before use") })
    }
}
