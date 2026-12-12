package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentityCodec
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnIdentityStoreTest {
    private val raw = InMemoryBlobStore()
    private val keys = KeyProvider { Outcome.Success(ByteArray(32) { 17 }) }
    private val encrypted = EncryptingBlobStore(raw, keys)
    private val store = PersonalVpnIdentityStore(encrypted)

    @Test fun explicitInitializationPersistsEncryptedIdentity() {
        assertTrue(store.load().isSuccess)
        assertNull(store.load().valueOrNull())
        assertTrue(raw.rawSnapshot().isEmpty())
        val first = assertNotNull(store.initialize().valueOrNull())
        val rawBytes = assertNotNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])
        val plain = PersonalVpnIdentityCodec.encode(first)
        try {
            assertFalse(rawBytes.contentEquals(plain))
            assertFalse(rawBytes.decodeToString().contains(first.publicKey))
        } finally { plain.fill(0) }
        val next = PersonalVpnIdentityStore(EncryptingBlobStore(raw, keys))
        assertEquals(first.publicKey, next.load().valueOrNull()?.publicKey)
        assertEquals(first.publicKey, next.initialize().valueOrNull()?.publicKey)
    }

    @Test fun lostIdentityWithExistingRosterIsNotRegenerated() {
        val first = assertNotNull(store.initialize().valueOrNull())
        assertTrue(PersonalVpnPeerStore(encrypted).save(PersonalVpnRoster(first.publicKey, emptyList())).isSuccess)
        encrypted.delete(PersonalVpnIdentityStore.KEY)
        assertFalse(store.initialize().isSuccess)
        assertNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])
    }

    @Test fun mismatchedRosterAndCorruptionNeverOverwrite() {
        val first = assertNotNull(store.initialize().valueOrNull())
        val another = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        assertTrue(PersonalVpnPeerStore(encrypted).save(PersonalVpnRoster(another.publicKey, emptyList())).isSuccess)
        val before = assertNotNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])
        assertFalse(store.load().isSuccess)
        assertFalse(store.initialize().isSuccess)
        assertTrue(before.contentEquals(assertNotNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])))
        assertFalse(first.publicKey == another.publicKey)
        encrypted.write(PersonalVpnIdentityStore.KEY, "{}".encodeToByteArray())
        val broken = assertNotNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])
        assertFalse(store.initialize().isSuccess)
        assertTrue(broken.contentEquals(assertNotNull(raw.rawSnapshot()[PersonalVpnIdentityStore.KEY])))
    }

    @Test fun inaccessibleKeyAndFailedWriteDoNotPublishIdentity() {
        val unavailable = EncryptingBlobStore(
            raw,
            KeyProvider {
                Outcome.failure(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, "fixture")
            },
        )
        assertFalse(PersonalVpnIdentityStore(unavailable).initialize().isSuccess)
        assertTrue(raw.rawSnapshot().isEmpty())
        val broken = object : BlobStore by raw {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "fixture")
        }
        assertFalse(PersonalVpnIdentityStore(EncryptingBlobStore(broken, keys)).initialize().isSuccess)
        assertTrue(raw.rawSnapshot().isEmpty())
    }
}
