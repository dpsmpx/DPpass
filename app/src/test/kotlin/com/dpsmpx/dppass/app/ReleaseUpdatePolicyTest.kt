package com.dpsmpx.dppass.app

import java.io.ByteArrayInputStream
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class ReleaseUpdatePolicyTest {
    private val hash = "a".repeat(64)
    private val tag = "v0.8.3-rc.8"
    private val name = "DPpass-update-164-$hash-arm64-v8a.apk"
    private val url = "https://github.com/dpsmpx/DPpass/releases/download/$tag/$name"

    @Test fun acceptsOnlyNewerCompatibleAsset() {
        val update = ReleaseUpdatePolicy.candidate(tag, name, 42, url, 163)
        assertEquals(164L, update?.code)
        assertEquals(hash, update?.sha256)
        assertNull(ReleaseUpdatePolicy.candidate(tag, name, 42, url, 164))
        assertNull(ReleaseUpdatePolicy.candidate(tag, name, 42, url, 165))
        assertNull(ReleaseUpdatePolicy.candidate(tag, name, 0, url, 163))
        assertNull(ReleaseUpdatePolicy.candidate(tag, name, ReleaseUpdatePolicy.MAX_APK_BYTES + 1, url, 163))
        assertNull(ReleaseUpdatePolicy.candidate(tag, name, 42, url.replace("github.com", "example.com"), 163))
        assertNull(ReleaseUpdatePolicy.candidate(tag, name.replace("arm64-v8a", "x86"), 42, url, 163))
        assertNull(ReleaseUpdatePolicy.candidate("bad", name, 42, url, 163))
    }

    @Test fun deadlineIsSharedAcrossStepsAndRejectsExpiryOrClockRegression() {
        var time = 100L
        val deadline = ReleaseUpdatePolicy.Deadline({ time }, 60)
        deadline.check()
        time = 159
        deadline.check()
        time = 160
        assertFailsWith<IllegalArgumentException> { deadline.check() }
        time = 99
        assertFailsWith<IllegalArgumentException> { deadline.check() }
        assertFailsWith<IllegalArgumentException> { ReleaseUpdatePolicy.Deadline({ 0L }, 0) }
    }

    @Test fun listingBudgetIsSharedAndRejectsZeroOrExcessReads() {
        val budget = ReleaseUpdatePolicy.ListingBudget(5)
        budget.consume(2)
        assertFailsWith<IllegalArgumentException> { budget.consume(0) }
        assertFailsWith<IllegalArgumentException> { budget.consume(4) }
        budget.consume(3)
        assertFailsWith<IllegalArgumentException> { budget.consume(1) }
        assertFailsWith<IllegalArgumentException> { ReleaseUpdatePolicy.ListingBudget(0) }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.ListingBudget(ReleaseUpdatePolicy.MAX_LISTING_BYTES + 1)
        }
    }

    @Test fun pagedSelectionConsidersLaterPagesAndStopsAtShortPage() {
        val old = ReleaseUpdatePolicy.candidate(tag, name, 42, url, 163)!!
        val newer = old.copy(code = 165)
        val seen = mutableListOf<Int>()
        val selected = ReleaseUpdatePolicy.scanPages({}) { page ->
            seen += page
            when (page) {
                1 -> ReleaseUpdatePolicy.ReleasePage(100, listOf(old))
                2 -> ReleaseUpdatePolicy.ReleasePage(100, listOf(newer))
                3 -> ReleaseUpdatePolicy.ReleasePage(0, emptyList())
                else -> error("unexpected page")
            }
        }
        assertEquals(newer, selected)
        assertEquals(listOf(1, 2, 3), seen)
        assertNull(
            ReleaseUpdatePolicy.scanPages({}) {
                ReleaseUpdatePolicy.ReleasePage(0, emptyList())
            },
        )
    }

    @Test fun pagedSelectionRejectsAmbiguousHighestAcrossPages() {
        val update = ReleaseUpdatePolicy.candidate(tag, name, 42, url, 163)!!
        fun scan(other: ReleaseUpdate) = ReleaseUpdatePolicy.scanPages({}) { page ->
            if (page == 1) {
                ReleaseUpdatePolicy.ReleasePage(100, listOf(update))
            } else {
                ReleaseUpdatePolicy.ReleasePage(1, listOf(other))
            }
        }
        assertEquals(update, scan(update))
        assertFailsWith<IllegalArgumentException> {
            scan(update.copy(sha256 = "b".repeat(64)))
        }
    }

    @Test fun pagedSelectionNeverReturnsPartialResultAtLimitOrOnFailure() {
        val update = ReleaseUpdatePolicy.candidate(tag, name, 42, url, 163)!!
        var loads = 0
        assertFailsWith<IllegalStateException> {
            ReleaseUpdatePolicy.scanPages({}) {
                loads++
                ReleaseUpdatePolicy.ReleasePage(100, listOf(update))
            }
        }
        assertEquals(ReleaseUpdatePolicy.MAX_RELEASE_PAGES, loads)
        assertFailsWith<IllegalStateException> {
            ReleaseUpdatePolicy.scanPages({}) { page ->
                if (page == 1) {
                    ReleaseUpdatePolicy.ReleasePage(100, listOf(update))
                } else {
                    error("network failed")
                }
            }
        }
        for (count in listOf(-1, 101)) {
            assertFailsWith<IllegalArgumentException> {
                ReleaseUpdatePolicy.scanPages({}) { ReleaseUpdatePolicy.ReleasePage(count, emptyList()) }
            }
        }
    }

    @Test fun pagedSelectionChecksCancellationBeforeAndAfterLoading() {
        var loads = 0
        assertFailsWith<IllegalStateException> {
            ReleaseUpdatePolicy.scanPages({ error("cancelled") }) {
                loads++
                ReleaseUpdatePolicy.ReleasePage(0, emptyList())
            }
        }
        assertEquals(0, loads)
        assertFailsWith<IllegalStateException> {
            ReleaseUpdatePolicy.scanPages({ if (loads != 0) error("cancelled") }) {
                loads++
                ReleaseUpdatePolicy.ReleasePage(0, emptyList())
            }
        }
        assertEquals(1, loads)
    }

    @Test fun cachedApkVerifiesDigestWithAndWithoutKnownLength() {
        val bytes = "abc".toByteArray()
        val sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        for (size in listOf(null, 3L)) {
            ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(bytes), sha, size) {}
        }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(bytes), hash, 3L) {}
        }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(bytes), sha.uppercase(), 3L) {}
        }
    }

    @Test fun cachedApkRejectsEmptyTruncatedOversizedAndInvalidExpectedLengths() {
        val bytes = "abc".toByteArray()
        val sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        for (size in listOf(0L, 2L, 4L, ReleaseUpdatePolicy.MAX_APK_BYTES + 1)) {
            assertFailsWith<IllegalArgumentException> {
                ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(bytes), sha, size) {}
            }
        }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(byteArrayOf()), sha, null) {}
        }
        val stalled = object : InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.verifyApkBytes(stalled, sha, null) {}
        }
    }

    @Test fun cachedApkChecksCancellationDuringRead() {
        val bytes = "abc".toByteArray()
        var checks = 0
        assertFailsWith<IllegalStateException> {
            ReleaseUpdatePolicy.verifyApkBytes(ByteArrayInputStream(bytes), hash, 3L) {
                if (++checks == 2) error("cancelled")
            }
        }
        assertEquals(2, checks)
    }

    @Test fun highestCodeWinsAndAmbiguousCandidatesFailClosed() {
        val old = ReleaseUpdatePolicy.candidate(tag, name, 42, url, 163)!!
        val newer = old.copy(code = 165)
        assertEquals(newer, ReleaseUpdatePolicy.best(listOf(newer, old)))
        assertEquals(old, ReleaseUpdatePolicy.best(listOf(old, old)))
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.best(listOf(old, newer, newer.copy(sha256 = "b".repeat(64))))
        }
        assertFailsWith<IllegalArgumentException> {
            ReleaseUpdatePolicy.best(listOf(old, old.copy(size = 43)))
        }
        assertNull(ReleaseUpdatePolicy.best(emptyList()))
    }
}
