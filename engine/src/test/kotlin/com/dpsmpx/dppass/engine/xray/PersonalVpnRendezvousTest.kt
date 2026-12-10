package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Clock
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

    @Test
    fun challengeRejectsRollbackAndOverflowWithoutRetry() {
        val cases = listOf(
            10_000L to 9_999L,
            Long.MAX_VALUE to Long.MIN_VALUE,
            Long.MIN_VALUE to Long.MAX_VALUE,
            -10_000L to 20_000L,
        )
        for ((issued, invalidTime) in cases) {
            var now = issued
            val request = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, Clock { now }).valueOrNull())
            val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, request.wire()).valueOrNull())
            now = invalidTime
            assertFalse(request.complete(response).isSuccess)
            now = issued
            assertFalse(request.complete(response).isSuccess)
        }
    }

    @Test
    fun verificationCannotFinishAfterBudgetOrClockRollback() {
        val cases = listOf(
            100L to 30_000L,
            100L to 99L,
            Long.MAX_VALUE to Long.MIN_VALUE,
        )
        for ((started, completed) in cases) {
            val issued = if (started == Long.MAX_VALUE) started else 0L
            val samples = listOf(issued, started, completed).iterator()
            val request = assertNotNull(
                PersonalVpnRendezvous.begin(client, old, old.serverId, Clock { samples.next() }).valueOrNull(),
            )
            val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, request.wire()).valueOrNull())
            assertFalse(request.complete(response).isSuccess)
            assertFalse(request.complete(response).isSuccess)
        }
    }

    @Test
    fun verifiedAssignmentCannotReviveAfterExpiryOrRollback() {
        for (invalidTime in listOf(30_000L, -1L, 9L, Long.MAX_VALUE)) {
            var now = 0L
            val request = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, Clock { now }).valueOrNull())
            val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, request.wire()).valueOrNull())
            now = 5L
            val verified = assertNotNull(request.complete(response).valueOrNull())
            now = 10L
            assertTrue(verified.fresh())
            now = invalidTime
            assertFalse(verified.fresh())
            now = 11L
            assertFalse(verified.fresh())
        }
    }

    @Test
    fun firstFreshCheckCannotPrecedeVerificationCompletion() {
        var now = 0L
        val request = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, Clock { now }).valueOrNull())
        val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, request.wire()).valueOrNull())
        now = 10L
        val verified = assertNotNull(request.complete(response).valueOrNull())
        now = 9L
        assertFalse(verified.fresh())
        now = 10L
        assertFalse(verified.fresh())
    }

    @Test
    fun negativeOriginAndExactLifetimeBoundaryAreSupported() {
        for (issued in listOf(Long.MIN_VALUE, -30_000L, 0L, Long.MAX_VALUE - PersonalVpnRendezvous.LIFETIME_MS)) {
            var now = issued
            val request = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, Clock { now }).valueOrNull())
            val response = assertNotNull(PersonalVpnRendezvous.answer(server, next, request.wire()).valueOrNull())
            now = issued + PersonalVpnRendezvous.LIFETIME_MS - 1
            val verified = assertNotNull(request.complete(response).valueOrNull())
            assertTrue(verified.fresh())
            assertTrue(verified.fresh())
            now++
            assertFalse(verified.fresh())
            now--
            assertFalse(verified.fresh())
        }
    }
}
