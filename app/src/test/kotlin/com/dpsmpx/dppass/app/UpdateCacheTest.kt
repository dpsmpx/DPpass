package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.FileTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UpdateCacheTest {
    private val keep = "a".repeat(64)
    private val other = "b".repeat(64)
    private val third = "c".repeat(64)
    private val now = 100_000L
    private val grace = 1_000L

    private fun withCache(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("update-cache-test").toFile()
        try { block(dir) } finally { dir.deleteRecursively() }
    }

    private fun entry(dir: File, name: String, size: Int, modified: Long): File =
        File(dir, name).apply {
            writeBytes(ByteArray(size))
            Files.setLastModifiedTime(toPath(), FileTime.fromMillis(modified))
        }

    private fun reserve(
        dir: File, incoming: Long = 1, limit: Long = 20,
        check: () -> Unit = {},
    ) =
        UpdateCache.reserve(dir, keep, incoming, now, check, limit, grace)

    @Test fun staleManagedFilesRemovedAndSelectedRetained() = withCache { dir ->
        val selected = entry(dir, "$keep.apk", 4, now - grace)
        val old = entry(dir, "$other.apk", 8, now - grace)
        val temp = entry(dir, "download-123.apk", 8, now - grace - 1)
        val recent = entry(dir, "$third.apk", 4, now - grace + 1)
        reserve(dir, incoming = 12)
        assertTrue(selected.exists())
        assertFalse(old.exists())
        assertFalse(temp.exists())
        assertTrue(recent.exists())
    }

    @Test fun foreignNamesAndDirectoriesAreUntouched() = withCache { dir ->
        val foreign = entry(dir, "other.apk", 100, now - grace)
        val malformed = entry(dir, "download-abc.apk", 100, now - grace)
        val folder = File(dir, "$other.apk").apply { mkdir() }
        val nested = entry(folder, "download-123.apk", 100, now - grace)
        reserve(dir, incoming = 20)
        assertTrue(foreign.exists())
        assertTrue(malformed.exists())
        assertTrue(nested.exists())
    }

    @Test fun refusesToEvictRecentOrFutureTimestampFilesForSpace() = withCache { dir ->
        val recent = entry(dir, "$other.apk", 15, now)
        val future = entry(dir, "download-123.apk", 5, now + 1)
        assertFailsWith<IllegalArgumentException> { reserve(dir, incoming = 1) }
        assertTrue(recent.exists())
        assertTrue(future.exists())
    }

    @Test fun countsSelectedFileAndEntireIncomingTemporaryApk() = withCache { dir ->
        val selected = entry(dir, "$keep.apk", 11, now - grace)
        reserve(dir, incoming = 9)
        assertFailsWith<IllegalArgumentException> { reserve(dir, incoming = 10) }
        assertTrue(selected.exists())
    }

    @Test fun cancellationBeforeInspectionDoesNotDelete() = withCache { dir ->
        val old = entry(dir, "$other.apk", 8, now - grace)
        assertFailsWith<IllegalStateException> {
            reserve(dir, check = { error("cancelled") })
        }
        assertTrue(old.exists())
    }

    @Test fun touchRenewsInstallerGrace() = withCache { dir ->
        val old = entry(dir, "$other.apk", 8, now - grace)
        UpdateCache.touch(old, now)
        assertEquals(now, Files.getLastModifiedTime(old.toPath()).toMillis())
        reserve(dir)
        assertTrue(old.exists())
    }

    @Test fun linksAreNotFollowedOrDeleted() = withCache { dir ->
        val target = entry(dir, "foreign.apk", 40, now - grace)
        val link = File(dir, "$other.apk").toPath()
        // Windows developers may not have symlink permission. Linux CI exercises this path.
        if (runCatching { Files.createSymbolicLink(link, target.toPath()) }.isSuccess) {
            reserve(dir, incoming = 20)
            assertTrue(Files.isSymbolicLink(link))
            assertTrue(target.exists())
            assertFailsWith<IllegalArgumentException> { UpdateCache.touch(link.toFile(), now) }
        }
    }
}
