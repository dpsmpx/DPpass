package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousBrokerStoreTest {
    private val clock = ManualClock()
    private val server = identity()
    private val client = identity()
    private val assignment = PersonalVpnClientConfig.Assignment(
        server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )

    private fun identity() = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private fun store(raw: BlobStore, seed: Byte = 51) =
        EncryptingBlobStore(raw, KeyProvider { Outcome.Success(ByteArray(32) { seed }) })
    private fun open(blobs: EncryptingBlobStore) =
        assertNotNull(PersonalVpnRendezvousBroker.open(blobs, clock).valueOrNull())
    private fun begin() = assertNotNull(PersonalVpnRendezvous.begin(client, assignment, assignment.serverId, clock).valueOrNull())

    @Test fun diskRestartPreservesGrantsButNotOutstandingHandles() {
        val directory = Files.createTempDirectory("dppass-broker-registry").toFile()
        try {
            val raw = FileBlobStore(directory)
            val first = open(store(raw))
            val owner = assertNotNull(first.register(server.publicKey))
            val grant = assertNotNull(first.issue(server.publicKey, owner, client.publicKey))
            val ticket = assertNotNull(first.submit(grant, begin().wire()))
            val delivery = assertNotNull(first.poll(server.publicKey, owner))
            assertTrue(first.respond(server.publicKey, owner, delivery, ByteArray(30)))
            val disk = assertNotNull(raw.read(PersonalVpnRendezvousBroker.REGISTRY_KEY).valueOrNull())
            assertFalse(disk.decodeToString().contains(grant.reveal()))
            assertFalse(disk.decodeToString().contains(owner.reveal()))
            assertFalse(disk.decodeToString().contains(server.publicKey))

            // New instance represents restart under the same exclusive lease.
            val second = open(store(FileBlobStore(directory)))
            assertNull(second.register(server.publicKey))
            assertNull(second.receiveByHandle(grant, ticket.handle))
            assertFalse(second.respondByHandle(server.publicKey, owner, delivery.handle, ByteArray(30)))
            assertNull(second.poll(server.publicKey, owner))
            val request = begin()
            val fresh = assertNotNull(second.submit(grant, request.wire()))
            val polled = assertNotNull(second.poll(server.publicKey, owner))
            val response = assertNotNull(PersonalVpnRendezvous.answer(server, assignment, polled.wire()).valueOrNull())
            assertTrue(second.respond(server.publicKey, owner, polled, response))
            assertTrue(request.complete(assertNotNull(second.receive(grant, fresh))).isSuccess)
            assertTrue(second.revoke(server.publicKey, owner, client.publicKey))
            val third = open(store(FileBlobStore(directory)))
            assertNull(third.submit(grant, begin().wire()))
            val replacement = assertNotNull(third.issue(server.publicKey, owner, client.publicKey))
            assertNotNull(third.submit(replacement, begin().wire()))
            assertTrue(third.removeOwner(server.publicKey, owner))
            val fourth = open(store(FileBlobStore(directory)))
            assertNull(fourth.submit(replacement, begin().wire()))
            assertFalse(fourth.removeOwner(server.publicKey, owner))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun wrongKeyCorruptionAndMalformedPlaintextNeverOpenEmptyRegistry() {
        val raw = InMemoryBlobStore()
        val blobs = store(raw)
        assertNotNull(open(blobs).register(server.publicKey))
        assertFalse(PersonalVpnRendezvousBroker.open(store(raw, 52), clock).isSuccess)
        val ciphertext = assertNotNull(raw.read(PersonalVpnRendezvousBroker.REGISTRY_KEY).valueOrNull())
        ciphertext[ciphertext.lastIndex] = (ciphertext.last().toInt() xor 1).toByte()
        assertTrue(raw.write(PersonalVpnRendezvousBroker.REGISTRY_KEY, ciphertext).isSuccess)
        assertFalse(PersonalVpnRendezvousBroker.open(blobs, clock).isSuccess)
        for (invalid in listOf(
            byteArrayOf(0x44, 0x50, 0x52, 0x31, 17),
            byteArrayOf(0x44, 0x50, 0x52, 0x31, 1),
            byteArrayOf(0x44, 0x50, 0x52, 0x31, 0, 0),
        )) {
            assertTrue(blobs.write(PersonalVpnRendezvousBroker.REGISTRY_KEY, invalid).isSuccess)
            assertEquals(DiagCode.STORAGE_CORRUPTED, PersonalVpnRendezvousBroker.open(blobs, clock).errors.single().code)
        }
    }

    @Test fun failedRegistryWriteDisablesLiveBrokerAndPendingRequests() {
        val raw = InMemoryBlobStore()
        var deny = false
        val failing = object : BlobStore by raw {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                if (deny) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "fixture refusal") else raw.write(key, bytes)
        }
        val broker = open(store(failing))
        val owner = assertNotNull(broker.register(server.publicKey))
        val grant = assertNotNull(broker.issue(server.publicKey, owner, client.publicKey))
        val ticket = assertNotNull(broker.submit(grant, begin().wire()))
        val delivery = assertNotNull(broker.poll(server.publicKey, owner))
        deny = true
        assertFalse(broker.revoke(server.publicKey, owner, client.publicKey))
        assertNull(broker.receive(grant, ticket))
        assertFalse(broker.respond(server.publicKey, owner, delivery, ByteArray(30)))
        assertNull(broker.submit(grant, begin().wire()))
        assertNull(broker.register(identity().publicKey))
        deny = false
        assertNull(broker.register(server.publicKey))
        // Atomic store retained the last committed registry; failed revoke
        // is not durable and requires explicit operator retry after repair.
        val reopened = open(store(failing))
        assertTrue(reopened.revoke(server.publicKey, owner, client.publicKey))
        assertNull(open(store(failing)).submit(grant, begin().wire()))
    }
}
