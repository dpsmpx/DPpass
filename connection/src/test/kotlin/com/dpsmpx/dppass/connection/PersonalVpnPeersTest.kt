package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnPeersTest {
    private fun key(n: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { (n + it).toByte() })
    private val server = key(1)
    private val client = key(2)
    private val other = key(3)
    private class Fixture(server: String) {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock()
        val store = PersonalVpnPeerStore(blobs)
        val service = PersonalVpnEnrollment(store, server, clock)
    }

    @Test fun invitationBoundToExactClientAndSingleUse() {
        val f = Fixture(server)
        val invite = assertNotNull(f.service.invite(client).valueOrNull())
        val token = invite.token.reveal()
        assertEquals(43, token.length)
        assertFalse(invite.toString().contains(token))
        assertFalse(f.service.invite(other).isSuccess)
        assertFalse(f.service.redeem(other, token).isSuccess)
        assertFalse(f.service.redeem(client, "wrong").isSuccess)
        val peer = assertNotNull(f.service.redeem(client, token).valueOrNull())
        assertEquals("10.214.128.2/32", peer.allowedIpv4)
        assertFalse(f.service.redeem(client, token).isSuccess)
        assertEquals(invite.serverId, f.service.current().valueOrNull()?.serverId)
        assertFalse(f.blobs.rawSnapshot().values.any { token in it.decodeToString() })
    }

    @Test fun timeoutAndCancelInvalidatePendingTokens() {
        val f = Fixture(server)
        val a = assertNotNull(f.service.invite(client, 1_000).valueOrNull())
        f.clock.advance(1_000)
        assertFalse(f.service.redeem(client, a.token.reveal()).isSuccess)
        val b = assertNotNull(f.service.invite(client).valueOrNull())
        f.service.cancelInvitation()
        assertFalse(f.service.redeem(client, b.token.reveal()).isSuccess)
    }

    @Test fun peerListPersistsButInvitationDoesNot() {
        val f = Fixture(server)
        val a = assertNotNull(f.service.invite(client).valueOrNull())
        assertTrue(f.service.redeem(client, a.token.reveal()).isSuccess)
        val b = assertNotNull(f.service.invite(other).valueOrNull())
        val recreated = PersonalVpnEnrollment(f.store, server, f.clock)
        assertFalse(recreated.redeem(other, b.token.reveal()).isSuccess)
        assertEquals(listOf(client), recreated.current().valueOrNull()?.peers?.map { it.publicKey })
        assertTrue(recreated.revoke(client).isSuccess)
        assertEquals(emptyList(), f.service.current().valueOrNull()?.peers)
        assertFalse(f.service.invite(server).isSuccess)
    }

    @Test fun identityMismatchAndCorruptionNeverOverwriteRecord() {
        val f = Fixture(server)
        val a = assertNotNull(f.service.invite(client).valueOrNull())
        assertTrue(f.service.redeem(client, a.token.reveal()).isSuccess)
        assertFalse(f.store.load(other).isSuccess)
        val malformed = "{}".encodeToByteArray()
        f.blobs.write(PersonalVpnPeerStore.KEY, malformed)
        assertFalse(f.service.invite(other).isSuccess)
        assertTrue(malformed.contentEquals(assertNotNull(f.blobs.read(PersonalVpnPeerStore.KEY).valueOrNull())))
    }

    @Test fun peerLimitAndUniqueAddresses() {
        val f = Fixture(server)
        repeat(PersonalVpnPeerStore.MAX_PEERS) { i ->
            val peerKey = key(i + 10)
            val a = assertNotNull(f.service.invite(peerKey).valueOrNull())
            assertTrue(f.service.redeem(peerKey, a.token.reveal()).isSuccess)
        }
        val peers = assertNotNull(f.service.current().valueOrNull()).peers
        assertEquals(PersonalVpnPeerStore.MAX_PEERS, peers.map { it.allowedIpv4 }.distinct().size)
        assertFalse(f.service.invite(other).isSuccess)
        assertTrue(f.service.revoke(peers.first().publicKey).isSuccess)
        assertNotNull(f.service.invite(other).valueOrNull())
    }

    @Test fun failedPersistenceDoesNotConsumeInvitationOrAdmitPeer() {
        val storage = InMemoryBlobStore()
        var fail = true
        val blobs = object : BlobStore by storage {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                if (fail) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test failure") else storage.write(key, bytes)
        }
        val service = PersonalVpnEnrollment(PersonalVpnPeerStore(blobs), server, ManualClock())
        val a = assertNotNull(service.invite(client).valueOrNull())
        assertFalse(service.redeem(client, a.token.reveal()).isSuccess)
        assertEquals(emptyList(), service.current().valueOrNull()?.peers)
        fail = false
        assertTrue(service.redeem(client, a.token.reveal()).isSuccess)
        fail = true
        assertFalse(service.revoke(client).isSuccess)
        assertEquals(listOf(client), service.current().valueOrNull()?.peers?.map { it.publicKey })
    }
}
