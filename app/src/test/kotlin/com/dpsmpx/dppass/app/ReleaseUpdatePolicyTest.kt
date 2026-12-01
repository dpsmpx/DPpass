package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertFailsWith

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
