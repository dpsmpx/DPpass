package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class RootPidfdCleanupTest {
    @Test fun unpairedIdentityRequiresNoSignalGoneProofBeforeRetirement() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-unpaired-child").toFile()
        val generation = File(dir, "generation")
        val pid = File(dir, "pid")
        val identity = File(dir, "pid.identity")
        val marker = File(dir, "pidfd.required")
        val helper = File(dir, "root-pidfd")
        val calls = File(dir, "calls")
        val boot = "00000000-0000-0000-0000-000000000101"
        val record = "v1 owner 123 456 $boot\n"
        val stop = RootPidfdCleanup.stopExecutable(dir.path, "pid", "/fixture/daemon")
        fun run() = RootCommandRunner.run(
            listOf(
                "/bin/sh", "-c",
                "kill() { exit 99; }\n" + stop,
            ),
            timeoutMillis = 5000,
        ).exitCode
        fun install(result: Int) {
            helper.writeText(
                "#!/bin/sh\ncase \"\$1\" in --version) echo dppass-root-pidfd/1;; " +
                    "gone) printf '%s\\n' \"\$@\" > '${calls.path}'; exit $result;; *) exit 99;; esac\n",
            )
            assertTrue(helper.setExecutable(true))
        }
        try {
            generation.writeText("owner\n")
            marker.writeText("v1\n")
            assertEquals(0, run())
            identity.writeText(record)
            assertFalse(run() == 0)
            install(2)
            assertFalse(run() == 0)
            assertEquals(listOf("gone", "123", "456", boot), calls.readLines())
            assertEquals(record, identity.readText())
            assertFalse(pid.exists())
            install(0)
            calls.delete()
            identity.writeText("v1 stale 123 456 $boot\n")
            assertFalse(run() == 0)
            assertFalse(calls.exists())
            identity.writeText(record)
            marker.writeText("invalid\n")
            assertFalse(run() == 0)
            assertFalse(calls.exists())
            marker.writeText("v1\n")
            assertEquals(0, run())
            assertEquals(listOf("gone", "123", "456", boot), calls.readLines())
            // Only the enclosing lifecycle transaction retires the sidecar.
            assertEquals(record, identity.readText())
            assertFalse(pid.exists())
            marker.delete()
            helper.delete()
            assertFalse(run() == 0)
            assertEquals(record, identity.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun missingIdentityCanBeRetiredOnlyAfterNativeAbsenceProof() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-legacy-child").toFile()
        val pid = File(dir, "pid")
        val marker = File(dir, "pidfd.required")
        val helper = File(dir, "root-pidfd")
        val calls = File(dir, "calls")
        val bootFile = File("/proc/sys/kernel/random/boot_id")
        if (!bootFile.canRead()) {
            dir.deleteRecursively()
            return
        }
        val boot = bootFile.readText().trim()
        val stop = RootPidfdCleanup.stopExecutable(dir.path, "pid", "/fixture/daemon")
        fun run() = RootCommandRunner.run(
            listOf(
                "/bin/sh", "-c",
                "kill() { echo unexpected; exit 99; }\n" + stop,
            ),
            timeoutMillis = 5000,
        )
        fun install(result: Int) {
            helper.writeText(
                "#!/bin/sh\ncase \"\$1\" in --version) echo dppass-root-pidfd/1;; " +
                    "*) printf '%s\\n' \"\$@\" > '${calls.path}'; exit $result;; esac\n",
            )
            assertTrue(helper.setExecutable(true))
        }
        try {
            for (strict in listOf(false, true)) {
                if (strict) marker.writeText("v1\n")
                pid.writeText("123\n")
                install(2)
                assertFalse(run().exitCode == 0)
                assertEquals("123\n", pid.readText())
                assertEquals(listOf("absent", "123", boot), calls.readLines())
                install(0)
                assertEquals(0, run().exitCode)
                assertFalse(pid.exists())
                assertEquals(listOf("absent", "123", boot), calls.readLines())
                assertEquals(strict, marker.exists())
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun recordedCleanupNeverFallsBackAfterHelperFailure() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-recorded-cleanup").toFile()
        val generation = File(dir, "generation")
        val pid = File(dir, "pid")
        val identity = File(dir, "pid.identity")
        val strict = File(dir, "pidfd.required")
        val helper = File(dir, "root-pidfd")
        val call = File(dir, "call")
        val boot = "00000000-0000-0000-0000-000000000101"
        val saved = "v1 owner 123 456 $boot\n"
        val stop = RootPidfdCleanup.stopExecutable(dir.path, "pid", "/fixture/daemon")
        fun run() = RootCommandRunner.run(
            listOf(
                "/bin/sh", "-c",
                "kill() { echo unexpected; exit 99; }\n" + stop,
            ),
            timeoutMillis = 5000,
        )
        fun install(result: Int) {
            helper.writeText(
                "#!/bin/sh\ncase \"\$1\" in --version) echo dppass-root-pidfd/1;; " +
                    "gone) exit 2;; stop-executable) printf '%s\\n' \"\$@\" > '${call.path}'; exit $result;; *) exit 2;; esac\n",
            )
            assertTrue(helper.setExecutable(true))
        }
        try {
            generation.writeText("owner\n")
            pid.writeText("123\n")
            identity.writeText(saved)
            strict.writeText("v1\n")
            assertFalse(run().exitCode == 0)
            assertTrue(pid.exists())
            install(2)
            assertFalse(run().exitCode == 0)
            assertTrue(pid.exists())
            assertEquals(saved, identity.readText())
            assertEquals(listOf("stop-executable", "123", "456", boot, "/fixture/daemon", "2000"), call.readLines())
            call.delete()
            identity.writeText("v1 stale 123 456 $boot\n")
            assertFalse(run().exitCode == 0)
            assertFalse(call.exists())
            assertTrue(pid.exists())
            assertTrue(identity.delete())
            assertFalse(run().exitCode == 0)
            assertTrue(pid.exists())
            identity.writeText(saved)
            install(0)
            assertEquals(0, run().exitCode)
            assertFalse(pid.exists())
            assertEquals(saved, identity.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun launchRequiresTrustedHelperBeforePublishingMarker() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-pidfd-launch").toFile()
        val helper = File(dir, "root-pidfd")
        val marker = File(dir, "pidfd.required")
        val calls = File(dir, "probe")
        val launch = RootPidfdCleanup.requireForLaunch(dir.path)
        fun runScript() = RootCommandRunner.run(listOf("/bin/sh", "-c", launch), timeoutMillis = 5000)
        fun run() = runScript().exitCode
        fun install(version: String, probeResult: Int) {
            helper.writeText(
                "#!/bin/sh\ncase \"\$1\" in --version) echo $version;; " +
                    "probe) touch '${calls.path}'; if test $probeResult -ne 0; then " +
                    "echo 'pidfd_reason=namespace_unverified' >&2; echo unproven; fi; exit $probeResult;; *) exit 99;; esac\n",
            )
            Files.setPosixFilePermissions(
                helper.toPath(),
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"),
            )
        }
        try {
            assertFalse(run() == 0)
            assertFalse(marker.exists())
            install("unexpected", 0)
            assertFalse(run() == 0)
            assertFalse(calls.exists())
            install("dppass-root-pidfd/1", 0)
            Files.setPosixFilePermissions(
                helper.toPath(),
                java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"),
            )
            assertFalse(run() == 0)
            assertFalse(calls.exists())
            install("dppass-root-pidfd/1", 2)
            val refusal = runScript()
            assertFalse(refusal.exitCode == 0)
            assertEquals(RootPidfdUnavailable.Reason.NAMESPACE_UNVERIFIED, RootPidfdUnavailable.fromLaunchOutput(refusal.outputTail)?.failure)
            assertTrue(calls.delete())
            assertFalse(marker.exists())
            install("dppass-root-pidfd/1", 0)
            marker.writeText("unknown\n")
            assertFalse(run() == 0)
            assertEquals("unknown\n", marker.readText())
            assertFalse(calls.exists())
            assertTrue(marker.delete())
            val outside = File(dir, "outside").apply { writeText("unchanged") }
            Files.createSymbolicLink(marker.toPath(), outside.toPath())
            assertFalse(run() == 0)
            assertEquals("unchanged", outside.readText())
            assertFalse(calls.exists())
            assertTrue(marker.delete())
            assertEquals(0, run())
            assertEquals("v1\n", marker.readText())
            assertTrue(calls.exists())
            assertEquals(0, run())
            assertTrue(dir.listFiles().orEmpty().none { it.name.startsWith(".pidfd.required.") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun classifiesPidfdOnlyWhenTheLaunchProbeRejectedStartup() {
        val terminal = RootPidfdCleanup.LAUNCH_PROBE_REJECTED
        for (reason in RootPidfdUnavailable.Reason.entries) {
            assertEquals(reason, RootPidfdUnavailable.fromLaunchOutput("pidfd_reason=${reason.wire}\nunproven\n$terminal\n")?.failure)
        }
        assertEquals(RootPidfdUnavailable.Reason.UNKNOWN, RootPidfdUnavailable.fromLaunchOutput("unproven\n$terminal\n")?.failure)
        assertNull(RootPidfdUnavailable.fromLaunchOutput("pidfd_reason=open_denied\nROOT: pidfd unavailable\n"))
        assertNull(RootPidfdUnavailable.fromLaunchOutput("$terminal\nROOT: peer cleanup failed\n"))
    }

    @Test fun strictRecordedIdentityWithoutHelperNeverUsesLegacyCleanup() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-recorded-no-helper").toFile()
        val pid = File(dir, "pid")
        val identity = File(dir, "pid.identity")
        val generation = File(dir, "generation")
        val boot = "00000000-0000-0000-0000-000000000101"
        val record = "v1 owner 2147483647 456 $boot\n"
        val stop = RootPidfdCleanup.stopExecutable(dir.path, "pid", "/fixture/daemon")
        try {
            generation.writeText("owner\n")
            pid.writeText("2147483647\n")
            identity.writeText(record)
            File(dir, "pidfd.required").writeText("v1\n")
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    "kill() { exit 99; }\n" + stop,
                ),
                timeoutMillis = 5000,
            )
            assertFalse(result.exitCode == 0)
            assertEquals("2147483647\n", pid.readText())
            assertEquals(record, identity.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
