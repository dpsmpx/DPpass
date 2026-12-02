package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class RootPidfdInstallTest {
    @Test fun socketPublicationRequiresItsOwnVersionAndOnlyRunsVersionCheck() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-socket-install").toFile()
        val source = File(dir, "source")
        val target = File(dir, "dppass-root-socket")
        val pidfd = File(dir, "root-pidfd").apply { writeText("existing pidfd") }
        val calls = File(dir, "calls")
        fun install(version: String): Int {
            val contents = "#!/bin/sh\nprintf '%s\\n' \"\$1\" >> '${calls.path}'\necho '$version'\n"
            source.writeText(contents)
            val digest = MessageDigest.getInstance("SHA-256").digest(contents.encodeToByteArray())
                .joinToString("") { "%02x".format(it) }
            return RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    RootPidfdInstall.script(dir.path, source.path, digest, RootPackagedHelper.SOCKET),
                ),
                timeoutMillis = 5000,
            ).exitCode
        }
        try {
            assertFalse(install("dppass-root-pidfd/1") == 0)
            assertFalse(target.exists())
            assertEquals(0, install("dppass-root-socket/1"))
            assertTrue(target.canExecute())
            assertEquals(listOf("--version", "--version"), calls.readLines())
            assertEquals("existing pidfd", pidfd.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun verifiedPublicationRetainsOldHelperOnInvalidInput() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-pidfd-install").toFile()
        val source = File(dir, "source")
        val target = File(dir, "root-pidfd")
        val first = "#!/bin/sh\ncase \"\$1\" in --version) echo dppass-root-pidfd/1;; probe) echo supported;; *) exit 1;; esac\n"
        fun digest(data: String) = MessageDigest.getInstance("SHA-256").digest(data.toByteArray())
            .joinToString("") { "%02x".format(it) }
        fun run(hash: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", RootPidfdInstall.script(dir.path, source.path, hash)),
            timeoutMillis = 5000,
        )
        try {
            source.writeText(first)
            assertEquals(0, run(digest(first)).exitCode)
            assertEquals(first, target.readText())
            assertTrue(target.canExecute())
            source.writeText("invalid")
            assertFalse(run(digest(first)).exitCode == 0)
            assertEquals(first, target.readText())
            assertFalse(run(digest("invalid")).exitCode == 0)
            assertEquals(first, target.readText())
            assertTrue(target.delete())
            val outside = File(dir, "outside").apply { writeText("unchanged") }
            Files.createSymbolicLink(target.toPath(), outside.toPath())
            source.writeText(first)
            assertFalse(run(digest(first)).exitCode == 0)
            assertEquals("unchanged", outside.readText())
            assertTrue(dir.listFiles().orEmpty().none { it.name.startsWith(".root-pidfd.") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun installRejectsUnboundedOrNonregularSourcesWithoutReplacingHelper() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-helper-input").toFile()
        val source = File(dir, "source")
        val target = File(dir, "root-pidfd").apply { writeText("old helper") }
        val digest = "0".repeat(64)
        fun run() = RootCommandRunner.run(
            listOf(
                "/bin/sh", "-c",
                RootPidfdInstall.script(dir.path, source.path, digest),
            ),
            timeoutMillis = 5000,
        ).exitCode
        try {
            assertFalse(run() == 0)
            source.mkdir()
            assertFalse(run() == 0)
            assertTrue(source.delete())
            source.writeBytes(byteArrayOf())
            assertFalse(run() == 0)
            java.io.RandomAccessFile(source, "rw").use {
                it.setLength(RootPidfdCleanup.MAX_HELPER_BYTES.toLong() + 1)
            }
            assertFalse(run() == 0)
            assertTrue(source.delete())
            val outside = File(dir, "outside").apply { writeText("unchanged") }
            Files.createSymbolicLink(source.toPath(), outside.toPath())
            assertFalse(run() == 0)
            assertEquals("old helper", target.readText())
            assertEquals("unchanged", outside.readText())
            assertTrue(dir.listFiles().orEmpty().none { it.name.startsWith(".root-pidfd.") })
        } finally {
            dir.deleteRecursively()
        }
    }
}
