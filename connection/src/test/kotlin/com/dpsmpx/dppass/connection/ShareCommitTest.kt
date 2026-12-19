package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.Quarantine
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** D-217. Отзыв и выдача проверяются на том же хранилище после повторного открытия. */
class ShareCommitTest {
    private val raw = InMemoryBlobStore()
    private var mode = ""
    private var unreadable = false
    private val disk = object : BlobStore by raw {
        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key != ShareStore.KEY) return raw.write(key, bytes)
            if (mode == "drop") return Outcome.Success(Unit)
            if (mode != "fail") check(raw.write(key, bytes).isSuccess)
            if (mode == "unreadable") unreadable = true
            return when (mode) {
                "fail", "fail_after" -> Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
                else -> Outcome.Success(Unit)
            }
        }

        override fun read(key: String): Outcome<ByteArray?> =
            if (unreadable && key == ShareStore.KEY) {
                Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
            } else {
                raw.read(key)
            }
    }

    private fun open(blobs: BlobStore = disk) = ShareService(ShareStore(blobs, Quarantine(blobs, ManualClock(42))))

    private val service = open()

    @Test
    fun lostInitialWriteDoesNotCacheTemporaryKeys() {
        mode = "drop"
        assertIs<Outcome.Failure>(service.current())
        mode = ""
        val actual = service.current().valueOrNull()!!
        assertFalse(actual.enabled)
        assertEquals(actual, open().current().valueOrNull())
    }

    @Test
    fun lostPairWriteNeverReturnsCredentials() {
        val before = service.setEnabled(true).valueOrNull()!!
        mode = "drop"
        assertIs<Outcome.Failure>(service.pair("guest", 1))
        assertEquals(before, service.current().valueOrNull())
        assertEquals(before, open().current().valueOrNull())
    }

    @Test
    fun revokeFollowsStoredStateWhenStatusDisagrees() {
        service.setEnabled(true)
        val keep = service.pair("keep", 1).valueOrNull()!!
        val revoke = service.pair("revoke", 2).valueOrNull()!!
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/share-commit.tsv")
        for (row in cases.readLines().drop(1)) {
            val (fault, revoked) = row.split('\t')
            mode = fault
            val result = service.unpair(revoke.id)
            assertEquals(revoked.toBooleanStrict(), result.isSuccess, fault)
            if (result.isSuccess) assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.diagnostics.single().code)
            val actual = service.current().valueOrNull()!!
            assertEquals(if (result.isSuccess) listOf(keep) else listOf(keep, revoke), actual.paired)
            assertEquals(actual, open().current().valueOrNull())
        }
    }

    @Test
    fun failedReadAfterRevokeCannotRestoreGuestOnNextEdit() {
        service.setEnabled(true)
        val guest = service.pair("guest", 1).valueOrNull()!!
        val before = service.current().valueOrNull()!!
        mode = "unreadable"
        assertIs<Outcome.Failure>(service.unpair(guest.id))
        assertFalse(service.owns(before))
        mode = ""
        assertIs<Outcome.Failure>(service.current())
        assertIs<Outcome.Failure>(service.setEnabled(false))
        unreadable = false
        assertTrue(service.setEnabled(false).valueOrNull()!!.paired.isEmpty())
        assertTrue(open().current().valueOrNull()!!.paired.isEmpty())
    }

    @Test
    fun lateErrorOnNewKeysIsReportedWithoutKeepingOldOnes() {
        val before = service.setEnabled(true).valueOrNull()!!
        service.pair("guest", 1)
        mode = "fail_after"
        val result = service.regenerate()
        val actual = assertIs<Outcome.Success<ShareSettings>>(result).value
        assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.diagnostics.single().code)
        assertTrue(actual.user != before.user && actual.paired.isEmpty())
        assertEquals(actual, open().current().valueOrNull())
    }

    @Test
    fun concurrentPairCannotUndoRevocation() {
        service.setEnabled(true)
        val removed = service.pair("remove", 1).valueOrNull()!!
        val saving = CountDownLatch(1)
        val release = CountDownLatch(1)
        val attempted = CountDownLatch(1)
        val delayed = object : BlobStore by raw {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                if (key == ShareStore.KEY && saving.count > 0) {
                    saving.countDown()
                    check(release.await(10, TimeUnit.SECONDS))
                }
                return raw.write(key, bytes)
            }
        }
        val host = open(delayed)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val pairing = pool.submit<Outcome<PairedDevice>> { host.pair("keep", 2) }
            assertTrue(saving.await(5, TimeUnit.SECONDS))
            val revoking = pool.submit<Outcome<ShareSettings>> {
                attempted.countDown()
                host.unpair(removed.id)
            }
            assertTrue(attempted.await(5, TimeUnit.SECONDS))
            try {
                revoking.get(200, TimeUnit.MILLISECONDS)
            } catch (_: java.util.concurrent.TimeoutException) {
                // Отзыв ждёт подтверждения первого изменения.
            }
            release.countDown()
            val added = pairing.get(5, TimeUnit.SECONDS).valueOrNull()!!
            assertTrue(revoking.get(5, TimeUnit.SECONDS).isSuccess)
            assertEquals(listOf(added), open().current().valueOrNull()!!.paired)
            assertEquals(listOf(added), host.current().valueOrNull()!!.paired)
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun offerTextDoesNotExposeEitherKey() {
        val offer = Pairing.Offer(41234, "server-key", "client-key", "test")
        val link = RelayLink(IpAddress.parse("192.168.43.1")!!, offer.port, offer.user, offer.password, offer.name)
        for (text in listOf(offer.toString(), link.toString(), link.draft("test").toString())) {
            assertFalse(offer.user in text)
            assertFalse(offer.password in text)
        }
    }

    @Test
    fun changesWhileWaitingForConfirmationInvalidateOffer() {
        val original = service.setEnabled(true).valueOrNull()!!
        service.setEnabled(false)
        val again = service.setEnabled(true).valueOrNull()!!
        assertEquals(original, again)
        assertIs<Outcome.Failure>(service.issueOffer(original, "stale", 1, "host"))
        val rotated = service.regenerate().valueOrNull()!!
        assertIs<Outcome.Failure>(service.issueOffer(again, "stale", 2, "host"))
        val guest = service.pair("guest", 3).valueOrNull()!!
        val paired = service.current().valueOrNull()!!
        service.unpair(guest.id)
        assertIs<Outcome.Failure>(service.issueOffer(paired, "stale", 4, "host"))
        assertIs<Outcome.Failure>(service.issueOffer(rotated, "stale", 5, "host"))
        assertEquals(rotated, open().current().valueOrNull())
    }

    @Test
    fun disabledSharingAndUnknownCommitCannotIssueOffers() {
        val off = service.current().valueOrNull()!!
        assertIs<Outcome.Failure>(service.issueOffer(off, "guest", 1, "host"))
        val on = service.setEnabled(true).valueOrNull()!!
        mode = "unreadable"
        assertIs<Outcome.Failure>(service.issueOffer(on, "guest", 2, "host"))
        mode = ""
        unreadable = false
        assertIs<Outcome.Failure>(service.issueOffer(on, "guest", 3, "host"))
        assertEquals(1, service.current().valueOrNull()!!.paired.size)
    }

    @Test
    fun offerMatchesOnlyOneSavedGuestAndCannotBeReissued() {
        val on = service.setEnabled(true).valueOrNull()!!
        mode = "fail_after"
        val result = service.issueOffer(on, "guest", 1, "host")
        val offer = result.valueOrNull()!!
        assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.diagnostics.single().code)
        assertIs<Outcome.Failure>(service.issueOffer(on, "replay", 2, "host"))
        val stored = open().current().valueOrNull()!!
        assertEquals(stored.port, offer.port)
        assertTrue(stored.user.reveal() == offer.user)
        assertTrue(stored.paired.single().password.reveal() == offer.password)
        assertTrue(stored.password.reveal() != offer.password)
    }

    @Test
    fun duplicateClientKeyCannotMakeRevocationIneffective() {
        val on = service.setEnabled(true).valueOrNull()!!
        val fixedKey = java.util.Base64.getDecoder().decode(on.password.reveal())
        val repeated = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                if (bytes.size == fixedKey.size) fixedKey.copyInto(bytes) else super.nextBytes(bytes)
            }
        }
        val host = ShareService(ShareStore(disk, Quarantine(disk, ManualClock(42))), repeated)
        val snapshot = host.current().valueOrNull()!!
        val result = host.issueOffer(snapshot, "guest", 1, "host")
        assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.errors.single().code)
        assertEquals(on, open().current().valueOrNull())
    }

    @Test
    fun equivalentKeyEncodingsInStoredSettingsDisableSharingAndKeepOriginal() {
        service.setEnabled(true)
        val guest = service.pair("guest", 1).valueOrNull()!!
        val on = service.current().valueOrNull()!!
        val alias = Secret(on.password.reveal().trimEnd('='))
        val bad = on.copy(paired = listOf(guest.copy(password = alias)))
        val bytes = ShareCodec.write(bad).encodeToByteArray()
        raw.write(ShareStore.KEY, bytes)
        val restored = open().current()
        assertFalse(restored.valueOrNull()!!.enabled)
        assertTrue(restored.valueOrNull()!!.paired.isEmpty())
        assertEquals(DiagCode.STORAGE_CORRUPTED, restored.diagnostics.single().code)
        val saved = Quarantine(raw, ManualClock(42)).list().valueOrNull()!!.single()
        assertTrue(bytes.contentEquals(raw.read("$saved.data").valueOrNull()))
    }

    @Test
    fun duplicateServerAndClientKeysAreRejectedBeforeWriting() {
        val original = service.setEnabled(true).valueOrNull()!!
        val store = ShareStore(raw, Quarantine(raw, ManualClock(42)))
        assertIs<Outcome.Failure>(store.save(original.copy(password = original.user)))
        assertEquals(original, open().current().valueOrNull())
    }
}
