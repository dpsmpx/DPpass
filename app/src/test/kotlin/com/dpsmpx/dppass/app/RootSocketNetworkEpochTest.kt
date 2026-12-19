package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RootSocketNetworkEpochTest {
    @Test fun rankChangesSelectTheCurrentNetworkWithoutRotatingEvidence() {
        val directory = Files.createTempDirectory("dppass-root-socket-ranking-test").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            val allNetworks = 0b100111 // WIFI HTTP, MOBILE TLS, OTHER both
            epoch.publish("WIFI", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 1 WIFI 2\n", file.readText())
            val before = epoch.published
            epoch.publish("WIFI", networkChanged = false, passRanks = 0)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            assertEquals(before, epoch.published)
            epoch.publish("MOBILE", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 2 MOBILE 1\n", file.readText())
            epoch.publish("OTHER", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 3 OTHER 3\n", file.readText())
            epoch.publish("OTHER", networkChanged = true, passRanks = 0)
            assertEquals("v2 $token 4 OTHER 0\n", file.readText())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun repeatedEventsKeepGenerationAndNetworkLossInvalidatesIt() {
        val directory = Files.createTempDirectory("dppass-root-socket-epoch-test").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish(null, networkChanged = false)
            assertFalse(file.exists())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 1, "WIFI"), epoch.published)
            epoch.publish("WIFI", networkChanged = false)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            epoch.publish(null, networkChanged = true)
            assertEquals("v2 $token 2 NONE 0\n", file.readText())
            assertNull(epoch.published)
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 3 WIFI 0\n", file.readText())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 4 WIFI 0\n", file.readText())
            assertEquals(listOf("epoch"), directory.list().orEmpty().toList())
            epoch.clear()
            assertFalse(file.exists())
            assertNull(epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun failedRankingWriteRetiresEpochAndRetriesWithoutNetworkChange() {
        val directory = Files.createTempDirectory("dppass-root-socket-retry").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish("WIFI", networkChanged = true)
            assertEquals(RootSocketTrainingEpoch(token, 1, "WIFI"), epoch.published)

            val blocker = File(directory, "epoch.new")
            assertTrue(blocker.mkdir())
            File(blocker, "occupied").writeText("test")
            epoch.publish("WIFI", networkChanged = false, passRanks = 32)
            assertNull(epoch.published)
            assertFalse(file.exists())
            // Повторная ошибка не возрождает старое поколение.
            epoch.publish("WIFI", networkChanged = false, passRanks = 32)
            assertNull(epoch.published)
            assertTrue(blocker.deleteRecursively())
            epoch.publish("WIFI", networkChanged = false, passRanks = 32)
            assertEquals("v2 $token 2 WIFI 2\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 2, "WIFI"), epoch.published)
            epoch.publish("WIFI", networkChanged = false, passRanks = 32)
            assertEquals(RootSocketTrainingEpoch(token, 2, "WIFI"), epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun removedEpochIsRecreatedWithFreshGeneration() {
        val directory = Files.createTempDirectory("dppass-root-socket-removed").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish("MOBILE", networkChanged = true, passRanks = 4)
            assertTrue(file.delete())
            epoch.publish("MOBILE", networkChanged = false, passRanks = 4)
            assertEquals("v2 $token 2 MOBILE 1\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 2, "MOBILE"), epoch.published)
            epoch.publish(null, networkChanged = true)
            assertNull(epoch.published)
            assertTrue(file.delete())
            epoch.publish(null, networkChanged = false)
            assertFalse(file.exists())
            assertNull(epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun withEpoch(block: (File, RootSocketEpochFile, String) -> Unit) {
        val directory = Files.createTempDirectory("dppass-root-socket-integrity").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            block(file, epoch, token)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun changedCategoryInFileRetiresEvidence() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        val before = epoch.published
        file.writeText("v2 $token 1 OTHER 0\n")
        epoch.publish("WIFI", networkChanged = false)
        assertEquals("v2 $token 2 WIFI 0\n", file.readText())
        assertFalse(before == epoch.published)
    }

    @Test fun changedMaskInFileCannotPreserveGeneration() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        file.writeText("v2 $token 1 WIFI 3\n")
        epoch.publish("WIFI", networkChanged = false)
        assertEquals(RootSocketTrainingEpoch(token, 2, "WIFI"), epoch.published)
        assertEquals("v2 $token 2 WIFI 0\n", file.readText())
    }

    @Test fun changedSessionInFileIsNotAccepted() = withEpoch { file, epoch, token ->
        epoch.publish("MOBILE", networkChanged = true)
        file.writeText("v2 ${"0".repeat(32)} 1 MOBILE 0\n")
        epoch.publish("MOBILE", networkChanged = false)
        assertEquals(RootSocketTrainingEpoch(token, 2, "MOBILE"), epoch.published)
    }

    @Test fun appendedOrTruncatedWireRequiresNewGeneration() = withEpoch { file, epoch, token ->
        epoch.publish("OTHER", networkChanged = true)
        file.appendText("extra")
        epoch.publish("OTHER", networkChanged = false)
        assertEquals(RootSocketTrainingEpoch(token, 2, "OTHER"), epoch.published)
        file.writeText(file.readText().trimEnd())
        epoch.publish("OTHER", networkChanged = false)
        assertEquals(RootSocketTrainingEpoch(token, 3, "OTHER"), epoch.published)
    }

    @Test fun oversizedFileIsReplacedWithBoundedWire() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        file.writeText("x".repeat(100_000))
        epoch.publish("WIFI", networkChanged = false)
        assertEquals("v2 $token 2 WIFI 0\n", file.readText())
    }

    @Test fun symbolicLinkIsNotAcceptedAsConfirmedWire() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        val other = File(file.parentFile, "other")
        other.writeText(file.readText())
        assertTrue(file.delete())
        Files.createSymbolicLink(file.toPath(), other.toPath())
        epoch.publish("WIFI", networkChanged = false)
        assertFalse(Files.isSymbolicLink(file.toPath()))
        assertEquals("v2 $token 2 WIFI 0\n", file.readText())
        assertEquals("v2 $token 1 WIFI 0\n", other.readText())
    }

    @Test fun simultaneousNetworkChangeAndCorruptionRetireEpochOnce() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        file.writeText("invalid")
        epoch.publish("MOBILE", networkChanged = true, passRanks = 4)
        assertEquals("v2 $token 2 MOBILE 1\n", file.readText())
        assertEquals(RootSocketTrainingEpoch(token, 2, "MOBILE"), epoch.published)
    }

    @Test fun invalidCategoryDoesNotModifyConfirmedState() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        assertFailsWith<IllegalArgumentException> { epoch.publish("UNKNOWN", networkChanged = true) }
        assertEquals("v2 $token 1 WIFI 0\n", file.readText())
        assertEquals(RootSocketTrainingEpoch(token, 1, "WIFI"), epoch.published)
    }

    @Test fun corruptionFollowedByFailedWriteNeverReopensOldEpoch() = withEpoch { file, epoch, token ->
        epoch.publish("WIFI", networkChanged = true)
        file.writeText("invalid")
        val blocker = File(file.parentFile, "epoch.new")
        assertTrue(blocker.mkdir())
        File(blocker, "occupied").writeText("test")
        epoch.publish("WIFI", networkChanged = false)
        assertNull(epoch.published)
        assertFalse(file.exists())
        assertTrue(blocker.deleteRecursively())
        epoch.publish("WIFI", networkChanged = false)
        assertEquals("v2 $token 2 WIFI 0\n", file.readText())
        assertEquals(RootSocketTrainingEpoch(token, 2, "WIFI"), epoch.published)
    }

    @Test fun failedFirstPublicationDoesNotCreateEvidenceUntilRecovery() {
        val directory = Files.createTempDirectory("dppass-root-socket-first").toFile()
        try {
            val parent = File(directory, "missing")
            val file = File(parent, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish("OTHER", networkChanged = true, passRanks = 3)
            assertNull(epoch.published)
            assertTrue(parent.mkdir())
            epoch.publish("OTHER", networkChanged = false, passRanks = 3)
            assertEquals("v2 $token 1 OTHER 3\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 1, "OTHER"), epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }
}
