package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.core.ManualClock
import com.sun.net.httpserver.Headers
import java.net.URI
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RelayCliTest {
    private fun headers(size: Int = 1) = Headers().apply {
        set("Authorization", "Bearer " + "A".repeat(42) + "E")
        set("Content-Length", size.toString())
        set("Content-Type", "application/octet-stream")
    }
    private fun key(n: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { n.toByte() })

    @Test fun onlyRelayDataPathsAndBoundedBodies() {
        assertNotNull(relayHttpRequest("POST", URI("/v1/relay/attach"), headers()))
        assertNotNull(relayHttpRequest("POST", URI("/v1/relay/renew"), headers()))
        assertNull(relayHttpRequest("POST", URI("/v1/relay/renew"), headers(2)))
        assertNotNull(relayHttpRequest("POST", URI("/v1/relay/exchange"), headers(PersonalVpnRelayFrames.MAX_FRAME_BYTES)))
        for (path in listOf("/v1/relay/issue", "/v1/relay/revoke", "/v1/receive", "/v1/relay/attach?x=1", "/v1/relay/%61ttach")) {
            assertNull(relayHttpRequest("POST", URI(path), headers()))
        }
        assertNull(relayHttpRequest("GET", URI("/v1/relay/attach"), headers()))
        assertNull(relayHttpRequest("POST", URI("/v1/relay/exchange"), headers(PersonalVpnRelayFrames.MAX_FRAME_BYTES + 1)))
        assertNull(relayHttpRequest("POST", URI("/v1/relay/attach"), headers().apply { add("Authorization", "Bearer invalid") }))
        assertNull(relayHttpRequest("POST", URI("/v1/relay/attach"), headers().apply { set("Transfer-Encoding", "chunked") }))
    }

    @Test fun explicitDurationAndSecretFreeStatusListing() {
        assertEquals(PersonalVpnRelay.PAIR_TTL_MS, relayLifetime(null))
        assertEquals(3_600_000L, relayLifetime("60"))
        assertEquals(PersonalVpnRelay.MAX_PAIR_TTL_MS, relayLifetime("480"))
        for (invalid in listOf("9", "481", "0", "060", "+60", "1.5", "999999999999999999999")) {
            assertNull(relayLifetime(invalid))
        }
        val clock = ManualClock()
        val relay = PersonalVpnRelay(clock)
        RelayOperator(relay).use { operator ->
            val (short, _) = assertNotNull(operator.issue(key(1), key(2)))
            val (long, pair) = assertNotNull(operator.issue(key(3), key(4), true, 3_600_000L))
            assertEquals(listOf(short, long), operator.statuses().map { it.first })
            assertNotNull(relay.attach(pair.pair, PersonalVpnRelay.Role.CLIENT, pair.clientCapability))
            clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
            val (id, status) = operator.statuses().single()
            assertEquals(long, id)
            assertEquals(3_000_000L, status.remainingMillis)
            assertEquals(PersonalVpnRelay.Admission.ATTACHED, status.client)
            assertEquals(PersonalVpnRelay.Admission.EXPIRED, status.server)
            assertFalse(operator.revoke(short))
            assertTrue(operator.revoke(long))
            assertTrue(operator.statuses().isEmpty())
        }
    }

    @Test fun localIssueRevokeAndExpiryDoNotReuseLabels() {
        val clock = ManualClock()
        val relay = PersonalVpnRelay(clock)
        RelayOperator(relay).use { operator ->
            assertNull(operator.issue(key(1), key(1)))
            val (first, pair) = assertNotNull(operator.issue(key(1), key(2)))
            assertNull(operator.issue(key(1), key(2)))
            assertNotNull(relay.attach(pair.pair, PersonalVpnRelay.Role.CLIENT, pair.clientCapability))
            assertTrue(operator.revoke(first))
            assertFalse(operator.revoke(first))
            assertNull(relay.attach(pair.pair, PersonalVpnRelay.Role.SERVER, pair.serverCapability))
            val (second, next) = assertNotNull(operator.issue(key(1), key(2)))
            assertTrue(second > first)
            clock.advance(PersonalVpnRelay.PAIR_TTL_MS)
            assertFalse(relay.contains(next.pair))
            val (third, _) = assertNotNull(operator.issue(key(1), key(2)))
            assertTrue(third > second)
            assertFalse(operator.revoke(second))
        }
    }
}
