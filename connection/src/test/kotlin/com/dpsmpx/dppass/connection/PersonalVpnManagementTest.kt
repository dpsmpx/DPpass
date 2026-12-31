package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnManagementTest {
    private val raw = InMemoryBlobStore()
    private val encrypted = EncryptingBlobStore(raw, KeyProvider { Outcome.Success(ByteArray(32) { 21 }) })
    private val management = PersonalVpnManagement(encrypted)
    private fun key() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey

    @Test fun inspectionAndApprovalNeverImplicitlyCreateIdentity() {
        assertTrue(management.inspect().isSuccess)
        assertNull(management.inspect().valueOrNull())
        assertFalse(management.approveLocal(key()).isSuccess)
        assertTrue(raw.rawSnapshot().isEmpty())
    }

    @Test fun explicitApprovalAndRevocationPersistAcrossGraphRecreation() {
        val initial = assertNotNull(management.initialize().valueOrNull())
        val client = key()
        assertFalse(management.approveLocal(initial.serverPublicKey).isSuccess)
        assertFalse(management.approveLocal("wrong").isSuccess)
        val accepted = assertNotNull(management.approveLocal(client).valueOrNull())
        assertEquals(listOf(client), accepted.peers.map { it.publicKey })
        assertFalse(management.approveLocal(client).isSuccess)
        val next = PersonalVpnManagement(encrypted)
        assertEquals(accepted, next.inspect().valueOrNull())
        assertEquals(emptyList(), next.revoke(client).valueOrNull()?.peers)
        assertEquals(initial.serverId, next.inspect().valueOrNull()?.serverId)
        assertFalse(next.revoke(client).isSuccess)
    }

    @Test fun revokeSlotRetiresOnlyCommittedPeer() {
        assertNotNull(management.initialize().valueOrNull())
        val first = key()
        val second = key()
        assertTrue(management.approveLocal(first).isSuccess)
        val roster = assertNotNull(management.approveLocal(second).valueOrNull())
        val slot = roster.peers.single { it.publicKey == first }.slot
        val after = assertNotNull(management.revokeSlotAfterStop(slot).valueOrNull())
        assertEquals(listOf(second), after.peers.map { it.publicKey })
        assertFalse(management.revokeSlotAfterStop(slot).isSuccess)
    }

    @Test fun publicAssignmentRequiresCurrentApprovedClient() {
        assertNotNull(management.initialize().valueOrNull())
        val client = key()
        assertFalse(management.clientAssignment(client, "8.8.4.4", 51820, "1.1.1.1").isSuccess)
        assertTrue(management.approveLocal(client).isSuccess)
        assertTrue(management.clientAssignment(client, "8.8.4.4", 51820, "1.1.1.1").isSuccess)
        assertTrue(management.revoke(client).isSuccess)
        assertFalse(management.clientAssignment(client, "8.8.4.4", 51820, "1.1.1.1").isSuccess)
    }

    @Test fun failedOrMissingIdentityPreventsRosterChanges() {
        assertNotNull(management.initialize().valueOrNull())
        val client = key()
        assertTrue(management.approveLocal(client).isSuccess)
        val before = assertNotNull(raw.rawSnapshot()[PersonalVpnPeerStore.KEY])
        encrypted.delete(PersonalVpnIdentityStore.KEY)
        assertFalse(management.inspect().isSuccess)
        assertFalse(management.revoke(client).isSuccess)
        assertFalse(management.initialize().isSuccess)
        assertTrue(before.contentEquals(assertNotNull(raw.rawSnapshot()[PersonalVpnPeerStore.KEY])))
    }
}
