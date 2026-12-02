package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class RootProcessIdentityTest {
    @Test fun watchdogUsesExplicitResolvedInterpreterAndKeepsChildPid() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-watch-interpreter").toFile()
        val alias = File(dir, "system-shell")
        val script = File(dir, "watch script.sh")
        val log = File(dir, "watch.log")
        val pidFile = File(dir, "pid")
        try {
            Files.createSymbolicLink(alias.toPath(), File("/bin/sh").toPath())
            script.writeText("printf '%s\\n' \"\$\$\" \"\$0\"\n")
            val launch = RootProcessIdentity.detachedWatchdog(script.path, log.path, alias.path)
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    "set -eu\nsh() { exit 91; }\n" + launch +
                        "\nchild=\$!\nprintf '%s\\n' \"\$child\" > '" + pidFile.path + "'\nwait \"\$child\"",
                ),
                timeoutMillis = 5000,
            )
            assertEquals(0, result.exitCode)
            assertEquals(listOf(pidFile.readText().trim(), script.path), log.readLines())
            log.delete()
            val bad = RootProcessIdentity.detachedWatchdog(script.path, log.path, File(dir, "missing").path)
            assertFalse(RootCommandRunner.run(listOf("/bin/sh", "-c", bad)).exitCode == 0)
            assertFalse(log.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun lifecycleRejectsSymlinkDirectoriesAndNonregularLocks() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-lifecycle-paths").toFile()
        val outside = File(dir, "outside").apply { mkdir() }
        val target = File(outside, "untouched").apply { writeText("unchanged") }
        val shared = File(dir, "shared").apply { mkdir() }
        val adapter = File(dir, "adapter")
        val peer = File(dir, "peer")
        val action = File(dir, "action")
        val lock = File(shared, "lifecycle.lock")
        val tx = RootLifecycleTransaction(adapter.path, "next", shared.path, peer.path)
        val touch = "touch '" + action.path + "'"
        fun run(script: String) = RootCommandRunner.run(listOf("/bin/sh", "-c", script), timeoutMillis = 5000).exitCode
        try {
            Files.createSymbolicLink(adapter.toPath(), outside.toPath())
            assertFalse(run(tx.start(":", touch)) == 0)
            assertFalse(run(tx.stop(touch)) == 0)
            assertFalse(action.exists())
            assertFalse(File(outside, "generation").exists())
            Files.delete(adapter.toPath())
            Files.createSymbolicLink(peer.toPath(), outside.toPath())
            assertFalse(run(tx.start(":", touch)) == 0)
            assertFalse(action.exists())
            Files.delete(peer.toPath())
            lock.delete()
            Files.createSymbolicLink(lock.toPath(), target.toPath())
            assertFalse(run(tx.start(":", touch)) == 0)
            assertFalse(action.exists())
            assertEquals("unchanged", target.readText())
            Files.delete(lock.toPath())
            assertTrue(lock.mkdir())
            assertFalse(run(tx.start(":", touch)) == 0)
            assertFalse(action.exists())
            assertTrue(lock.delete())
            assertTrue(adapter.mkdir())
            val pid = File(adapter, "pid").apply { writeText("123\n") }
            assertFalse(run(tx.stop(touch)) == 0)
            assertTrue(pid.exists())
            assertFalse(action.exists())
            assertTrue(pid.delete())
            assertEquals(0, run(tx.start(":", touch)))
            assertTrue(action.exists())
            assertEquals(0, run(tx.stop(":")))
            assertEquals("unchanged", target.readText())
        } finally {
            // Remove links explicitly before recursive fixture cleanup.
            for (file in listOf(adapter, peer, lock)) {
                if (Files.isSymbolicLink(file.toPath())) Files.delete(file.toPath())
            }
            dir.deleteRecursively()
        }
    }

    @Test fun appHealthRejectsZombieMalformedAndReusedOwnerBeforeProbing() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-app-health").toFile()
        val stat = File(dir, "123/stat").apply { parentFile?.mkdirs() }
        val checked = File(dir, "checked")
        val command = RootProcessIdentity.appAlive(123, "456", dir.path)
        fun run(): Int {
            checked.delete()
            return RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    "kill() { test \"\$1 \$2\" = '-0 123' || exit 1; touch '${checked.path}'; }\n" + command,
                ),
            ).exitCode
        }
        fun write(state: String, ticks: String = "456", pid: Int = 123) {
            stat.writeText("$pid (owner ) name) $state " + List(18) { "0" }.joinToString(" ") + " $ticks 0")
        }
        try {
            write("S")
            assertEquals(0, run())
            assertTrue(checked.exists())
            for (state in listOf("Z", "X", "x", "?")) {
                write(state)
                assertFalse(run() == 0)
                assertFalse(checked.exists())
            }
            write("S", "789")
            assertFalse(run() == 0)
            assertFalse(checked.exists())
            write("S", pid = 124)
            assertFalse(run() == 0)
            assertFalse(checked.exists())
            stat.delete()
            assertFalse(run() == 0)
            assertFalse(checked.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun executableCleanupChecksNumericPidAndExactPath() {
        val command = RootProcessIdentity.stopExecutable("/root/pid", "/root/daemon")
        assertTrue(command.contains("[!0-9]"))
        assertTrue(command.contains("-gt 1"))
        assertTrue(command.contains("readlink /proc/"))
        assertTrue(command.contains("= '/root/daemon'"))
        assertTrue(command.indexOf("readlink") < command.indexOf("kill "))
        assertTrue(command.endsWith("rm -f '/root/pid' || exit 1"))
        assertFalse(command.contains("kill -9"))
    }

    @Test fun scriptCleanupUsesExactArgumentRatherThanSubstring() {
        val command = RootProcessIdentity.stopScript("/root/watch.pid", "/root/watch.sh")
        assertTrue(command.contains("[!0-9]"))
        assertTrue(command.contains("-gt 1"))
        assertTrue(command.contains("grep -Fxq '/root/watch.sh'"))
        assertTrue(command.indexOf("grep -Fxq") < command.indexOf("kill "))
        assertTrue(command.endsWith("rm -f '/root/watch.pid' || exit 1"))
    }

    @Test fun executableAliveRejectsUnrelatedOrInvalidPid() {
        if (!File("/bin/sh").canExecute() || !File("/proc/self/exe").exists()) return
        val sleep = listOf("/bin/sleep", "/usr/bin/sleep").firstOrNull { File(it).canExecute() } ?: return
        val child = ProcessBuilder("/bin/sh", "-c", "echo \$\$; exec \"\$1\" 15", "identity-test", sleep).start()
        val dir = Files.createTempDirectory("dppass-root-identity")
        val pidFile = dir.resolve("daemon.pid")
        try {
            val pid = child.inputStream.bufferedReader().readLine().toLong()
            val executable = File(sleep).canonicalPath
            // The shell prints its PID immediately before exec. Wait for
            // the same process to acquire the expected executable identity.
            val link = File("/proc/$pid/exe")
            val deadline = System.nanoTime() + 2_000_000_000L
            while (link.canonicalPath != executable && System.nanoTime() < deadline) {
                Thread.sleep(10)
            }
            assertEquals(executable, link.canonicalPath)
            fun status(expected: String): Int = RootCommandRunner.run(
                listOf("/bin/sh", "-c", RootProcessIdentity.executableAlive(pidFile.toString(), expected)),
                timeoutMillis = 5_000,
            ).exitCode
            assertFalse(status(executable) == 0)
            pidFile.toFile().writeText(pid.toString())
            assertEquals(0, status(executable))
            assertFalse(status(executable + "-unrelated") == 0)
            val optional = dir.resolve("optional.pid").toFile()
            val startTime = requireNotNull(RootProcessIdentity.startTime(File("/proc/$pid/stat").readText()))
            fun watchdogStatus(expected: String, appStart: String = startTime): Int = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    RootProcessIdentity.watchdogCondition(
                        pid.toInt(), appStart, pidFile.toString(), expected, optional.path,
                    ),
                ),
                timeoutMillis = 5_000,
            ).exitCode
            try {
                assertEquals(0, watchdogStatus(executable))
                assertFalse(watchdogStatus(executable, (startTime.toLong() + 1).toString()) == 0)
                assertFalse(watchdogStatus(executable + "-unrelated") == 0)
                optional.writeText("")
                assertFalse(watchdogStatus(executable) == 0)
                optional.writeText("1")
                assertFalse(watchdogStatus(executable) == 0)
                optional.writeText(pid.toString())
                assertEquals(0, watchdogStatus(executable))
            } finally {
                optional.delete()
            }
            for (invalid in listOf("", "0", "1", "-1", "abc", "123 456")) {
                pidFile.toFile().writeText(invalid)
                assertFalse(status(executable) == 0)
            }
            pidFile.toFile().writeText(pid.toString())
            child.destroyForcibly().waitFor()
            assertFalse(status(executable) == 0)
            assertFalse(watchdogStatus(executable) == 0)
        } finally {
            child.destroyForcibly()
            Files.deleteIfExists(pidFile)
            Files.deleteIfExists(dir)
        }
    }

    @Test fun failedSignalRetainsPidAndSuccessfulRetryRemovesIt() {
        if (!File("/bin/sh").canExecute() || !File("/proc/self/exe").exists()) return
        val sleep = listOf("/bin/sleep", "/usr/bin/sleep").firstOrNull { File(it).canExecute() } ?: return
        val child = ProcessBuilder("/bin/sh", "-c", "echo \$\$; exec \"\$1\" 15", "identity-test", sleep).start()
        val dir = Files.createTempDirectory("dppass-root-stop")
        val pidFile = dir.resolve("daemon.pid").toFile()
        try {
            val pid = child.inputStream.bufferedReader().readLine().toLong()
            val executable = File(sleep).canonicalPath
            val link = File("/proc/$pid/exe")
            val deadline = System.nanoTime() + 2_000_000_000L
            while (link.canonicalPath != executable && System.nanoTime() < deadline) Thread.sleep(10)
            assertEquals(executable, link.canonicalPath)
            pidFile.writeText(pid.toString())
            val command = RootProcessIdentity.stopExecutable(pidFile.path, executable)
            fun run(script: String) = RootCommandRunner.run(
                listOf("/bin/sh", "-c", script), timeoutMillis = 5_000,
            )
            val failure = run("kill() { return 1; }\n" + command)
            assertFalse(failure.exitCode == 0)
            assertTrue(failure.outputTail.contains("ROOT: process stop failed"))
            assertTrue(child.isAlive)
            assertEquals(pid.toString(), pidFile.readText())
            val noExit = run("kill() { return 0; }\n" + command)
            assertFalse(noExit.exitCode == 0)
            assertTrue(noExit.outputTail.contains("ROOT: process still active"))
            assertTrue(child.isAlive)
            assertTrue(pidFile.exists())
            val stopped = run(command)
            assertEquals(0, stopped.exitCode)
            assertTrue(child.waitFor(2, java.util.concurrent.TimeUnit.SECONDS))
            assertFalse(pidFile.exists())
        } finally {
            child.destroyForcibly().waitFor()
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun mismatchedExecutableNeverSignalsUnrelatedProcess() {
        if (!File("/bin/sh").canExecute() || !File("/proc/self/exe").exists()) return
        val sleep = listOf("/bin/sleep", "/usr/bin/sleep").firstOrNull { File(it).canExecute() } ?: return
        val child = ProcessBuilder("/bin/sh", "-c", "echo \$\$; exec \"\$1\" 15", "identity-test", sleep).start()
        val dir = Files.createTempDirectory("dppass-root-unrelated")
        val pidFile = dir.resolve("daemon.pid").toFile()
        try {
            val pid = child.inputStream.bufferedReader().readLine().toLong()
            pidFile.writeText(pid.toString())
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    "kill() { echo unexpected_signal; exit 42; }\n" +
                        RootProcessIdentity.stopExecutable(pidFile.path, "/not-the-owned-executable"),
                ),
                timeoutMillis = 5_000,
            )
            assertEquals(0, result.exitCode)
            assertTrue(child.isAlive)
            assertFalse(result.outputTail.contains("unexpected_signal"))
            assertFalse(pidFile.exists())
        } finally {
            child.destroyForcibly().waitFor()
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun statStartTimeHandlesCommandNamesAndMalformedFields() {
        val fields = (listOf("S") + List(18) { "0" }).joinToString(" ")
        assertEquals("98765", RootProcessIdentity.startTime("123 (a ) tricky name) $fields 98765 0"))
        assertNull(RootProcessIdentity.startTime("123 (name) S 1"))
        assertNull(RootProcessIdentity.startTime("123 (name) $fields -1"))
        assertNull(RootProcessIdentity.startTime("123 (name) $fields nope"))
        assertNull(RootProcessIdentity.startTime("no delimiter"))
    }

    @Test fun lockedTransactionSerializesAndFencesDeferredCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-root-lock")
        val lock = dir.resolve("lifecycle.lock").toString()
        val generation = dir.resolve("generation").toFile()
        val ready = dir.resolve("ready").toFile()
        val release = dir.resolve("release").toFile()
        val marker = dir.resolve("cleanup").toFile()
        generation.writeText("old")
        // Как Android 8.1 toybox: -w не поддерживается, но -n работает.
        val fixture = generateSequence(File(".").absoluteFile) { it.parentFile }
            .map { File(it, "tests/data/root/flock-without-w.sh") }
            .first { it.isFile }.readText()
        fun transaction(body: String, waitSeconds: Int = 5): String =
            fixture + "\n" + RootProcessIdentity.lockedTransaction(lock, body, waitSeconds)
        val holder = ProcessBuilder(
            "/bin/sh", "-c",
            transaction(
                "echo ready > '${ready.path}'; while ! test -e '${release.path}'; do sleep 0.05; done; echo new > '${generation.path}'",
            ),
        ).start()
        try {
            val deadline = System.nanoTime() + 3_000_000_000L
            while (!ready.exists() && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue(ready.exists())
            val blocked = RootCommandRunner.run(
                listOf("/bin/sh", "-c", transaction("echo bad > '${marker.path}'", 1)),
                timeoutMillis = 5_000,
            )
            assertFalse(blocked.exitCode == 0)
            assertFalse(marker.exists())
            release.writeText("release")
            assertTrue(holder.waitFor(5, java.util.concurrent.TimeUnit.SECONDS))
            assertEquals(0, holder.exitValue())
            fun guarded(expected: String): Int = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    transaction(
                        RootProcessIdentity.generationMatches(generation.path, expected) + " || exit 0\n echo cleaned > '${marker.path}'",
                    ),
                ),
                timeoutMillis = 5_000,
            ).exitCode
            assertEquals(0, guarded("old"))
            assertFalse(marker.exists())
            assertEquals(0, guarded("new"))
            assertTrue(marker.exists())
            assertTrue(File(lock).exists())
        } finally {
            release.writeText("release")
            if (!holder.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) holder.destroyForcibly().waitFor()
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun detachedChildDoesNotRetainLifecycleLock() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-root-child")
        val lock = dir.resolve("lifecycle.lock").toString()
        val ready = dir.resolve("ready").toFile()
        val release = dir.resolve("release").toFile()
        val done = dir.resolve("done").toFile()
        val child = dir.resolve("child.sh").toFile()
        val log = dir.resolve("child.log").toFile()
        child.writeText(
            "echo ready > '${ready.path}'\n" +
                "i=0; while ! test -e '${release.path}' && test \"\$i\" -lt 200; do " +
                "sleep 0.05; i=\$((i+1)); done\n" +
                "echo done > '${done.path}'\n",
        )
        try {
            val launch = RootProcessIdentity.detachedCommand("sh '${child.path}'", log.path)
            val result = RootCommandRunner.run(
                listOf("/bin/sh", "-c", RootProcessIdentity.lockedTransaction(lock, launch)),
                timeoutMillis = 5_000,
            )
            assertEquals(0, result.exitCode)
            val deadline = System.nanoTime() + 3_000_000_000L
            while (!ready.exists() && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue(ready.exists())
            assertFalse(done.exists())
            val second = RootCommandRunner.run(
                listOf("/bin/sh", "-c", RootProcessIdentity.lockedTransaction(lock, ":", 1)),
                timeoutMillis = 5_000,
            )
            assertEquals(0, second.exitCode)
            assertFalse(done.exists())
        } finally {
            release.writeText("release")
            val deadline = System.nanoTime() + 2_000_000_000L
            while (ready.exists() && !done.exists() && System.nanoTime() < deadline) Thread.sleep(10)
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun lockOpenFailureNeverRunsTransactionBody() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-root-lock-failure")
        val marker = dir.resolve("ran").toFile()
        try {
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    RootProcessIdentity.lockedTransaction(
                        dir.resolve("missing-parent").resolve("lock").toString(),
                        "echo ran > '${marker.path}'",
                    ),
                ),
                timeoutMillis = 5_000,
            )
            assertFalse(result.exitCode == 0)
            assertFalse(marker.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun failedTransactionReturnsOriginalStatusAndReleasesLock() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-root-lock-status")
        val lock = dir.resolve("lock with space").toString()
        try {
            fun run(body: String) = RootCommandRunner.run(
                listOf("/bin/sh", "-c", RootProcessIdentity.lockedTransaction(lock, body, 1)),
                timeoutMillis = 5_000,
            )
            val failed = run("echo cleanup_failed; exit 7")
            assertEquals(7, failed.exitCode)
            assertTrue(failed.outputTail.contains("cleanup_failed"))
            assertEquals(0, run(":").exitCode)
            assertTrue(File(lock).isFile)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun lifecycleTransactionFencesObsoleteOwnerAndPreservesFailedCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-lifecycle-transaction")
        val first = RootLifecycleTransaction(dir.toString(), "first")
        val second = RootLifecycleTransaction(dir.toString(), "second")
        val record = dir.resolve("generation").toFile()
        val marker = dir.resolve("marker").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            assertEquals(0, run(first.start("exit 0", "echo first > '${marker.path}'")))
            assertEquals("first", record.readText().trim())
            assertEquals(0, run(first.alive(":")))
            assertEquals(0, run(second.start("exit 0", "echo second > '${marker.path}'")))
            assertEquals("second", record.readText().trim())
            assertFalse(run(first.alive(":")) == 0)
            assertEquals(0, run(first.stop("exit 9")))
            assertEquals("second", marker.readText().trim())
            assertFalse(run(second.stop("exit 7")) == 0)
            assertEquals("second", record.readText().trim())
            assertEquals(0, run(second.stop("exit 0")))
            assertFalse(record.exists())
            assertTrue(dir.resolve("lifecycle.lock").toFile().exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun lifecycleStartupDoesNotLaunchAfterFailedInitialCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-lifecycle-start-failure")
        val lifecycle = RootLifecycleTransaction(dir.toString(), "owner")
        val marker = dir.resolve("started").toFile()
        try {
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    lifecycle.start("exit 7", "echo started > '${marker.path}'"),
                ),
                timeoutMillis = 10_000,
            )
            assertFalse(result.exitCode == 0)
            assertFalse(marker.exists())
            assertEquals("owner", dir.resolve("generation").toFile().readText().trim())
            assertEquals(
                0,
                RootCommandRunner.run(
                    listOf(
                        "/bin/sh", "-c",
                        lifecycle.stop("exit 0"),
                    ),
                    timeoutMillis = 10_000,
                ).exitCode,
            )
            assertFalse(dir.resolve("generation").toFile().exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun watchdogPollKeepsHealthyOwnerAndRetriesFailedCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-watchdog-poll")
        val lifecycle = RootLifecycleTransaction(dir.toString(), "owner")
        val marker = dir.resolve("cleaned").toFile()
        val record = dir.resolve("generation").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            assertEquals(0, run(lifecycle.start(":", ":")))
            val cleanup = "echo cleaned > '${marker.path}'"
            assertEquals(75, run(lifecycle.watchdogPoll(":", cleanup)))
            assertFalse(marker.exists())
            assertEquals("owner", record.readText().trim())
            assertFalse(run(lifecycle.watchdogPoll("false", "exit 7")) == 0)
            assertEquals("owner", record.readText().trim())
            assertEquals(0, run(lifecycle.watchdogPoll("false", cleanup)))
            assertTrue(marker.exists())
            assertFalse(record.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun obsoleteWatchdogExitsWithoutEvaluatingHealthOrCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-watchdog-obsolete")
        val old = RootLifecycleTransaction(dir.toString(), "old")
        val current = RootLifecycleTransaction(dir.toString(), "current")
        val marker = dir.resolve("unexpected").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            assertEquals(0, run(current.start(":", ":")))
            assertEquals(
                0,
                run(
                    old.watchdog(
                        "echo probe > '${marker.path}'; false",
                        "echo cleanup > '${marker.path}'",
                    ),
                ),
            )
            assertFalse(marker.exists())
            assertEquals("current", dir.resolve("generation").toFile().readText().trim())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun sharedLifecycleRejectsPeerUntilCleanupSucceeds() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-shared-lifecycle")
        val shared = dir.resolve("shared").toString()
        val aDir = dir.resolve("a").toString()
        val bDir = dir.resolve("b").toString()
        val a = RootLifecycleTransaction(aDir, "first", shared, bDir)
        val b = RootLifecycleTransaction(bDir, "second", shared, aDir)
        val aRecord = File(aDir, "generation")
        val bRecord = File(bDir, "generation")
        val marker = dir.resolve("unexpected").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            assertEquals(0, run(a.start(":", ":")).exitCode)
            val denied = b.start("echo cleanup > '${marker.path}'", "echo launch > '${marker.path}'")
            val failure = run(denied)
            assertFalse(failure.exitCode == 0)
            assertTrue(failure.outputTail.contains("other adapter cleanup pending or active"))
            assertFalse(marker.exists())
            assertFalse(bRecord.exists())
            assertEquals("first", aRecord.readText().trim())
            assertEquals(0, run(b.stop("exit 7")).exitCode)
            assertFalse(run(a.stop("exit 7")).exitCode == 0)
            assertFalse(run(denied).exitCode == 0)
            assertFalse(marker.exists())
            assertEquals(0, run(a.stop(":")).exitCode)
            assertEquals(0, run(b.start(":", ":")).exitCode)
            assertFalse(aRecord.exists())
            assertEquals("second", bRecord.readText().trim())
            assertTrue(File(shared, "lifecycle.lock").isFile)
            assertFalse(File(aDir, "lifecycle.lock").exists())
            assertFalse(File(bDir, "lifecycle.lock").exists())
            assertEquals(0, run(b.stop(":")).exitCode)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun sharedStartupWaitsForPreviousAdapterLockBeforeReplacingGeneration() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-legacy-lock")
        val adapter = dir.resolve("adapter").toString()
        val shared = dir.resolve("shared").toString()
        val previous = RootLifecycleTransaction(adapter, "previous")
        val next = RootLifecycleTransaction(adapter, "next", shared)
        val record = File(adapter, "generation")
        val lock = File(adapter, "lifecycle.lock")
        val ready = dir.resolve("ready").toFile()
        val release = dir.resolve("release").toFile()
        val marker = dir.resolve("action").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            assertEquals(0, run(previous.start(":", ":")).exitCode)
            val holder = ProcessBuilder(
                "/bin/sh", "-c",
                RootProcessIdentity.lockedTransaction(
                    lock.path,
                    "echo ready > '${ready.path}'; i=0; while ! test -e '${release.path}' && test \"\$i\" -lt 200; do " +
                        "sleep 0.05; i=\$((i+1)); done",
                ),
            ).start()
            try {
                val deadline = System.nanoTime() + 3_000_000_000L
                while (!ready.exists() && System.nanoTime() < deadline) Thread.sleep(10)
                assertTrue(ready.exists())
                val startup = next.start("echo cleanup > '${marker.path}'", "echo launch > '${marker.path}'")
                assertFalse(run(startup).exitCode == 0)
                assertFalse(marker.exists())
                assertEquals("previous", record.readText().trim())
                release.writeText("release")
                assertTrue(holder.waitFor(5, java.util.concurrent.TimeUnit.SECONDS))
                assertEquals(0, holder.exitValue())
                assertEquals(0, run(startup).exitCode)
                assertEquals("launch", marker.readText().trim())
                assertEquals("next", record.readText().trim())
                assertEquals(0, run(previous.watchdogPoll("false", "exit 7")).exitCode)
                assertEquals("next", record.readText().trim())
                assertTrue(lock.isFile)
                assertEquals(0, run(next.stop(":")).exitCode)
            } finally {
                release.writeText("release")
                if (!holder.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) holder.destroyForcibly().waitFor()
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun sharedStartupRefusesLegacyPeerRecordsWithoutGeneration() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-legacy-peer")
        val peer = dir.resolve("peer").toFile().apply { mkdir() }
        val adapter = dir.resolve("adapter").toString()
        val lifecycle = RootLifecycleTransaction(adapter, "next", dir.resolve("shared").toString(), peer.path)
        val marker = dir.resolve("action").toFile()
        val startup = lifecycle.start("echo cleanup > '${marker.path}'", "echo launch > '${marker.path}'")
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            for (name in listOf("pid", "pid6", "watch.pid")) {
                val record = File(peer, name).apply { writeText("123") }
                val denied = run(startup)
                assertFalse(denied.exitCode == 0)
                assertTrue(denied.outputTail.contains("previous adapter PID records remain"))
                assertEquals("123", record.readText())
                assertFalse(marker.exists())
                assertFalse(File(adapter, "generation").exists())
                assertTrue(record.delete())
            }
            assertEquals(0, run(startup).exitCode)
            assertEquals("launch", marker.readText().trim())
            assertEquals(0, run(lifecycle.stop(":")).exitCode)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun watchdogCleanupRetiresItsPidBeforeAllowingPeerStartup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-watchdog-retire")
        val shared = dir.resolve("shared").toString()
        val aDir = dir.resolve("a").toString()
        val bDir = dir.resolve("b").toString()
        val a = RootLifecycleTransaction(aDir, "first", shared, bDir)
        val b = RootLifecycleTransaction(bDir, "second", shared, aDir)
        val stale = RootLifecycleTransaction(aDir, "stale", shared, bDir)
        val watchPid = File(aDir, "watch.pid")
        val generation = File(aDir, "generation")
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            assertEquals(0, run(a.start(":", ":")))
            watchPid.writeText("123")
            assertEquals(0, run(stale.watchdogPoll("false", "exit 7")))
            assertEquals("123", watchPid.readText())
            assertEquals(75, run(a.watchdogPoll(":", ":")))
            assertEquals("123", watchPid.readText())
            assertFalse(run(a.watchdogPoll("false", "exit 7")) == 0)
            assertEquals("123", watchPid.readText())
            assertEquals("first", generation.readText().trim())
            assertFalse(run(b.start(":", ":")) == 0)
            // Simulate a PID-record removal error without privileged files.
            assertTrue(watchPid.delete())
            assertTrue(watchPid.mkdir())
            assertFalse(run(a.watchdogPoll("false", ":")) == 0)
            assertEquals("first", generation.readText().trim())
            assertFalse(run(b.start(":", ":")) == 0)
            assertTrue(watchPid.delete())
            watchPid.writeText("123")
            assertEquals(0, run(a.watchdogPoll("false", ":")))
            assertFalse(watchPid.exists())
            assertFalse(generation.exists())
            assertEquals(0, run(b.start(":", ":")))
            assertEquals(0, run(b.stop(":")))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun lifecyclePersistsOwnerIdentityAndRetainsItUntilCleanupSucceeds() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-owner-identity")
        val lifecycle = RootLifecycleTransaction(dir.toString(), "owner")
        val stale = RootLifecycleTransaction(dir.toString(), "stale")
        val record = dir.resolve("owner.identity").toFile()
        val generation = dir.resolve("generation").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            val identity = RootOwnerIdentity(123, "456")
            assertEquals(0, run(lifecycle.start(":", "test -s '${generation.path}'", identity)))
            val fields = generation.readText().trim().split(" ")
            assertEquals(5, fields.size)
            assertEquals(listOf("v2", "owner", "123", "456"), fields.take(4))
            assertTrue(fields[4].isNotEmpty())
            assertFalse(record.exists())
            assertEquals(0, run(stale.stop("exit 7")))
            assertEquals(fields, generation.readText().trim().split(" "))
            assertFalse(run(lifecycle.stop("exit 7")) == 0)
            assertEquals(fields, generation.readText().trim().split(" "))
            assertEquals(fields, generation.readText().trim().split(" "))
            assertEquals(0, run(lifecycle.stop(":")))
            assertFalse(record.exists())
            assertFalse(generation.exists())
            assertTrue(runCatching { RootOwnerIdentity(1, "456") }.isFailure)
            assertTrue(runCatching { RootOwnerIdentity(123, "bad") }.isFailure)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun persistedOwnerInspectionDistinguishesMatchStaleAndUnknown() {
        if (!File("/bin/sh").canExecute()) return
        val dir = Files.createTempDirectory("dppass-owner-status")
        val adapter = dir.resolve("adapter").toFile().apply { mkdir() }
        val proc = dir.resolve("proc").toFile().apply { mkdir() }
        val boot = File(proc, "sys/kernel/random/boot_id").apply { parentFile?.mkdirs() }
        val stat = File(proc, "123/stat").apply { parentFile?.mkdirs() }
        val generation = File(adapter, "generation").apply { writeText("owner") }
        val record = File(adapter, "owner.identity")
        val firstBoot = "00000000-0000-0000-0000-000000000101"
        val secondBoot = "00000000-0000-0000-0000-000000000105"
        fun writeStat(ticks: String, state: String = "S") {
            stat.writeText("123 (name with ) delimiter) $state " + List(18) { "0" }.joinToString(" ") + " $ticks 0")
        }
        fun inspect(): String {
            val result = RootCommandRunner.run(
                listOf(
                    "/bin/sh", "-c",
                    RootOwnerStatus.inspect(adapter.path, proc.path),
                ),
            )
            assertEquals(0, result.exitCode)
            return result.outputTail.trim()
        }
        try {
            boot.writeText(firstBoot)
            record.writeText("owner 123 456 $firstBoot\n")
            writeStat("456")
            assertEquals("ROOT: owner identity matches", inspect())
            for (state in listOf("Z", "X", "x")) {
                writeStat("456", state)
                assertEquals("ROOT: owner identity terminated (dead task)", inspect())
            }
            writeStat("456", "?")
            assertEquals("ROOT: owner identity unknown", inspect())
            writeStat("invalid", "S")
            assertEquals("ROOT: owner identity unknown", inspect())
            stat.writeText("124 (different PID) S " + List(18) { "0" }.joinToString(" ") + " 456 0")
            assertEquals("ROOT: owner identity unknown", inspect())
            writeStat("789", "Z")
            assertEquals("ROOT: owner identity stale (PID reused)", inspect())
            writeStat("789")
            assertEquals("ROOT: owner identity stale (PID reused)", inspect())
            assertTrue(stat.delete())
            assertEquals("ROOT: owner identity unknown", inspect())
            boot.writeText(secondBoot)
            assertEquals("ROOT: owner identity stale (boot changed)", inspect())
            record.writeText("owner 123 456 unknown\n")
            assertEquals("ROOT: owner identity unknown", inspect())
            record.writeText("other 123 456 $firstBoot\n")
            assertEquals("ROOT: owner identity unknown", inspect())
            record.writeText("owner 1 456 $firstBoot\n")
            assertEquals("ROOT: owner identity unknown", inspect())
            record.writeText("owner 0123 456 $firstBoot\n")
            assertEquals("ROOT: owner identity unknown", inspect())
            record.writeText("owner 123 invalid $firstBoot\n")
            assertEquals("ROOT: owner identity unknown", inspect())
            assertTrue(record.delete())
            assertEquals("ROOT: owner identity unknown", inspect())
            assertEquals("owner", generation.readText())
            generation.writeText("v2 owner 123 456 $firstBoot\n")
            boot.writeText(firstBoot)
            writeStat("456")
            assertEquals("ROOT: owner identity matches", inspect())
            boot.writeText(secondBoot)
            assertEquals("ROOT: owner identity stale (boot changed)", inspect())
            generation.writeText("v2 owner 123 invalid $firstBoot\n")
            assertEquals("ROOT: owner identity unknown", inspect())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun sharedStartupRetiresOnlyVerifiedPreviousBootPeerMetadata() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-previous-boot")
        val peer = dir.resolve("peer").toFile().apply { mkdir() }
        val adapter = dir.resolve("adapter").toString()
        val proc = dir.resolve("proc").toFile().apply { mkdir() }
        val boot = File(proc, "sys/kernel/random/boot_id").apply { parentFile?.mkdirs() }
        val generation = File(peer, "generation").apply { writeText("previous") }
        val identity = File(peer, "owner.identity")
        val pid = File(peer, "pid")
        val marker = dir.resolve("launched").toFile()
        val firstBoot = "00000000-0000-0000-0000-000000000101"
        val secondBoot = "00000000-0000-0000-0000-000000000105"
        val lifecycle = RootLifecycleTransaction(
            adapter, "next", dir.resolve("shared").toString(), peer.path, proc.path,
        )
        val startup = lifecycle.start(":", "echo launched > '${marker.path}'")
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        ).exitCode
        try {
            identity.writeText("previous 123 456 $firstBoot\n")
            boot.writeText(firstBoot)
            assertFalse(run(startup) == 0)
            assertTrue(identity.exists())
            assertTrue(generation.exists())
            assertFalse(marker.exists())
            boot.writeText(secondBoot)
            pid.writeText("123")
            val visible = File(proc, "123").apply { mkdir() }
            val otherPid = File(peer, "pid6").apply { writeText("234") }
            assertFalse(run(startup) == 0)
            assertTrue(pid.exists())
            assertTrue(otherPid.exists())
            assertTrue(identity.exists())
            assertFalse(marker.exists())
            assertTrue(visible.delete())
            val watch = File(peer, "watch.pid").apply { writeText("invalid") }
            assertFalse(run(startup) == 0)
            assertTrue(pid.exists())
            assertTrue(otherPid.exists())
            assertTrue(watch.exists())
            assertFalse(marker.exists())
            assertTrue(watch.delete())
            assertTrue(watch.mkdir())
            assertFalse(run(startup) == 0)
            assertTrue(pid.exists())
            assertTrue(otherPid.exists())
            assertFalse(marker.exists())
            assertTrue(watch.delete())
            watch.writeText("345")
            identity.writeText("other 123 456 $firstBoot\n")
            assertFalse(run(startup) == 0)
            assertTrue(generation.exists())
            assertFalse(marker.exists())
            identity.writeText("previous 123 456 unknown\n")
            assertFalse(run(startup) == 0)
            assertTrue(identity.exists())
            assertFalse(marker.exists())
            identity.writeText("previous 123 456 $firstBoot\n")
            assertEquals(0, run(startup))
            assertFalse(generation.exists())
            assertFalse(identity.exists())
            assertFalse(pid.exists())
            assertFalse(otherPid.exists())
            assertFalse(watch.exists())
            assertTrue(marker.exists())
            assertEquals(0, run(lifecycle.stop(":")))
            assertTrue(marker.delete())
            generation.writeText("v2 previous 123 456 $firstBoot\n")
            assertEquals(0, run(startup))
            assertFalse(generation.exists())
            assertFalse(identity.exists())
            assertTrue(marker.exists())
            assertEquals(0, run(lifecycle.stop(":")))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun invalidLifecycleMetadataTypesPreventStartupAndMatchingCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-metadata-type")
        val lifecycle = RootLifecycleTransaction(dir.toString(), "owner")
        val record = dir.resolve("generation").toFile()
        val identity = dir.resolve("owner.identity").toFile()
        val marker = dir.resolve("action").toFile()
        val target = dir.resolve("unrelated").toFile().apply { writeText("unchanged") }
        val owner = RootOwnerIdentity(123, "456")
        val startup = lifecycle.start("echo cleanup > '${marker.path}'", "echo launch > '${marker.path}'", owner)
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            for (name in listOf("generation", "owner.identity", "generation.owner.tmp", "owner.identity.owner.tmp")) {
                val invalid = dir.resolve(name)
                Files.createDirectory(invalid)
                val denied = run(startup)
                assertFalse(denied.exitCode == 0)
                assertTrue(denied.outputTail.contains("invalid lifecycle metadata file type"))
                assertTrue(Files.isDirectory(invalid))
                assertFalse(marker.exists())
                Files.delete(invalid)
                Files.createSymbolicLink(invalid, target.toPath())
                assertFalse(run(startup).exitCode == 0)
                assertTrue(Files.isSymbolicLink(invalid))
                assertEquals("unchanged", target.readText())
                assertFalse(marker.exists())
                Files.delete(invalid)
            }
            assertEquals(0, run(startup).exitCode)
            assertTrue(record.readText().startsWith("v2 owner "))
            assertTrue(marker.delete())
            assertFalse(identity.exists())
            assertTrue(identity.mkdir())
            val cleanup = lifecycle.stop("echo cleanup > '${marker.path}'")
            assertFalse(run(cleanup).exitCode == 0)
            assertFalse(marker.exists())
            assertTrue(record.readText().startsWith("v2 owner "))
            assertTrue(identity.delete())
            assertEquals(0, run(cleanup).exitCode)
            assertTrue(marker.exists())
            assertFalse(record.exists())
            assertFalse(identity.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun interruptedOwnerMetadataPreparationPreservesCommittedGeneration() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-owner-stage-failure")
        val first = RootLifecycleTransaction(dir.toString(), "first")
        val next = RootLifecycleTransaction(dir.toString(), "next")
        val record = dir.resolve("generation").toFile()
        val identity = dir.resolve("owner.identity").toFile()
        val marker = dir.resolve("action").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            val owner = RootOwnerIdentity(123, "456")
            assertEquals(0, run(first.start(":", ":", owner)).exitCode)
            val original = record.readText()
            // Simulate failure of the owner staging write, without privileged
            // files or relying on chmod to deny a privileged test runner.
            val startup = next.start("echo cleanup > '${marker.path}'", "echo launch > '${marker.path}'", owner)
            val failure = run("printf() { if test \"\$1\" = 'v2 %s %s %s %s\\n'; then return 7; fi; command printf \"\$@\"; }\n" + startup)
            assertFalse(failure.exitCode == 0)
            assertTrue(record.readText().startsWith("v2 first "))
            assertEquals(original, record.readText())
            assertFalse(marker.exists())
            assertEquals(0, run(next.stop("exit 7")).exitCode)
            assertEquals(original, record.readText())
            assertEquals(0, run(first.stop(":")).exitCode)
            assertFalse(identity.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun missingGenerationWithOwnerMetadataDoesNotReportSuccessfulCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-owner-unmatched")
        val lifecycle = RootLifecycleTransaction(dir.toString(), "owner")
        val record = dir.resolve("generation").toFile()
        val identity = dir.resolve("owner.identity").toFile()
        val marker = dir.resolve("action").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            // A legacy owner sidecar without a generation remains ambiguous.
            identity.writeText("owner 123 456 unknown\n")
            val saved = identity.readText()
            val cleanup = "echo cleanup > '${marker.path}'"
            val stop = run(lifecycle.stop(cleanup))
            assertFalse(stop.exitCode == 0)
            assertTrue(stop.outputTail.contains("unmatched owner metadata remains"))
            assertFalse(run(lifecycle.watchdogPoll("false", cleanup)).exitCode == 0)
            assertEquals(saved, identity.readText())
            assertFalse(marker.exists())
            record.writeText("owner\n")
            assertEquals(0, run(lifecycle.stop(cleanup)).exitCode)
            assertTrue(marker.exists())
            assertFalse(identity.exists())
            assertFalse(record.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun failedAtomicPublicationPreservesPreviousOwnerAndFencesLegacyPartialRecords() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-owner-publication-failure")
        val first = RootLifecycleTransaction(dir.toString(), "first")
        val next = RootLifecycleTransaction(dir.toString(), "next")
        val record = dir.resolve("generation").toFile()
        val identity = dir.resolve("owner.identity").toFile()
        val staged = dir.resolve("owner.identity.next.tmp").toFile()
        val marker = dir.resolve("action").toFile()
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            val owner = RootOwnerIdentity(123, "456")
            assertEquals(0, run(first.start(":", ":", owner)).exitCode)
            val saved = record.readText()
            val action = "echo action > '${marker.path}'"
            val startup = next.start(action, action, owner)
            val failed = run("mv() { return 7; }\n" + startup)
            assertFalse(failed.exitCode == 0)
            assertEquals(saved, record.readText())
            assertFalse(identity.exists())
            assertFalse(marker.exists())
            assertEquals(0, run(first.alive(":")).exitCode)
            assertFalse(run(next.alive(action)).exitCode == 0)
            assertEquals(0, run(next.stop(action)).exitCode)
            assertFalse(marker.exists())
            assertEquals(0, run(next.start(":", ":", owner)).exitCode)
            assertTrue(record.readText().startsWith("v2 next "))
            assertEquals(0, run(first.stop(action)).exitCode)
            assertFalse(marker.exists())
            assertEquals(0, run(next.stop(":")).exitCode)
            assertFalse(record.exists())

            // Initial publication failure also must not create a committed owner.
            assertFalse(run("mv() { return 7; }\n" + startup).exitCode == 0)
            assertFalse(record.exists())
            assertFalse(marker.exists())
            assertEquals(0, run(next.stop(action)).exitCode)
            assertFalse(marker.exists())

            // Simulate an interrupted publication from the preceding build.
            record.writeText("next\n")
            identity.writeText("first 123 456 unknown\n")
            assertFalse(run(next.alive(action)).exitCode == 0)
            assertFalse(run(next.stop(action)).exitCode == 0)
            assertFalse(run(next.watchdogPoll(action, action)).exitCode == 0)
            assertFalse(marker.exists())
            assertTrue(identity.delete())
            staged.writeText("next 123 456 unknown\n")
            assertFalse(run(next.stop(action)).exitCode == 0)
            assertFalse(marker.exists())
            // Explicit new startup supersedes the legacy state atomically.
            identity.writeText("first 123 456 unknown\n")
            assertEquals(0, run(next.start(":", ":", owner)).exitCode)
            assertEquals(0, run(next.alive(":")).exitCode)
            assertEquals(0, run(next.stop(":")).exitCode)
            assertFalse(record.exists())
            assertFalse(identity.exists())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun sameBootRecoveryRequiresPositiveV2ProofAndRetainsOwnerOnFailure() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-orphan-recovery")
        val adapter = dir.resolve("adapter").toFile().apply { mkdir() }
        val proc = dir.resolve("proc").toFile().apply { mkdir() }
        val boot = File(proc, "sys/kernel/random/boot_id").apply { parentFile?.mkdirs() }
        val stat = File(proc, "123/stat").apply { parentFile?.mkdirs() }
        val generation = File(adapter, "generation")
        val identity = File(adapter, "owner.identity")
        val pid = File(adapter, "pid")
        val marker = File(adapter, "action")
        val firstBoot = "00000000-0000-0000-0000-000000000101"
        val secondBoot = "00000000-0000-0000-0000-000000000105"
        val lifecycle = RootLifecycleTransaction(adapter.path, "next", procRoot = proc.path)
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        fun writeStat(ticks: String, state: String = "S") {
            stat.writeText("123 (owner) $state " + List(18) { "0" }.joinToString(" ") + " $ticks 0")
        }
        val action = "echo cleanup > '${marker.path}'"
        val recovery = lifecycle.recoverOrphan(action)
        val saved = "v2 old 123 456 $firstBoot\n"
        fun denied() {
            assertFalse(run(recovery).exitCode == 0)
            assertFalse(marker.exists())
        }
        try {
            boot.writeText(firstBoot)
            generation.writeText(saved)
            writeStat("456")
            denied()
            writeStat("456", "?")
            denied()
            writeStat("invalid", "Z")
            denied()
            assertTrue(stat.delete())
            denied()
            writeStat("789")
            boot.writeText(secondBoot)
            denied()
            boot.writeText(firstBoot)
            generation.writeText("v2 old 123 456 unknown\n")
            denied()
            generation.writeText("old\n")
            identity.writeText("old 123 456 $firstBoot\n")
            denied()
            assertTrue(identity.delete())
            generation.writeText(saved)

            // A positively reused PID allows only the supplied cleanup body.
            assertEquals(0, run(RootOwnerStatus.sameBootOrphaned(adapter.path, proc.path)).exitCode)
            assertTrue(pid.mkdir())
            denied()
            assertTrue(pid.delete())
            for (invalid in listOf("", "1", "0234", "bad", "2147483648")) {
                pid.writeText(invalid)
                denied()
                assertEquals(saved, generation.readText())
            }
            pid.writeText("234\n")
            assertFalse(run(lifecycle.recoverOrphan("$action\nexit 7")).exitCode == 0)
            assertEquals(saved, generation.readText())
            assertTrue(pid.exists())
            assertTrue(marker.delete())
            assertFalse(run(recovery).exitCode == 0)
            assertEquals(saved, generation.readText())
            assertTrue(pid.exists())
            assertTrue(marker.delete())

            // A matching zombie is also positive proof. Keep the old record
            // until all PID records are gone and cleanup succeeds.
            writeStat("456", "Z")
            assertEquals(0, run(lifecycle.recoverOrphan("$action\nrm -f '${pid.path}'")).exitCode)
            assertTrue(marker.exists())
            assertFalse(pid.exists())
            assertFalse(generation.exists())
            assertFalse(identity.exists())
            assertTrue(marker.delete())
            denied()
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun childSidecarsFollowLifecycleWithoutAuthorizingCleanup() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-child-lifecycle")
        val a = dir.resolve("a").toFile()
        val b = dir.resolve("b").toFile()
        val proc = dir.resolve("proc").toFile()
        val shared = dir.resolve("shared").toString()
        val boot = File(proc, "sys/kernel/random/boot_id").apply { parentFile?.mkdirs() }
        val task = File(proc, "123").apply { mkdirs() }
        val stat = File(task, "stat")
        val exe = File(task, "exe")
        val daemon = dir.resolve("daemon").toFile().apply { writeText("fixture") }
        val first = RootLifecycleTransaction(a.path, "first", shared, b.path, proc.path)
        val next = RootLifecycleTransaction(b.path, "next", shared, a.path, proc.path)
        val pid = File(a, "pid")
        val identity = File(a, "pid.identity")
        val generation = File(a, "generation")
        val owner = RootOwnerIdentity(234, "567")
        val firstBoot = "00000000-0000-0000-0000-000000000101"
        val secondBoot = "00000000-0000-0000-0000-000000000105"
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        val launch = "echo 123 > '${pid.path}'\n" + first.captureExecutable("pid", daemon.path)
        val cleanup = "rm -f '${pid.path}'"
        try {
            boot.writeText(firstBoot)
            stat.writeText("123 (daemon) S " + List(18) { "0" }.joinToString(" ") + " 456 0")
            Files.createSymbolicLink(exe.toPath(), daemon.toPath())
            assertEquals(0, run(first.start(":", launch, owner)).exitCode)
            assertEquals("v1 first 123 456 $firstBoot\n", identity.readText())
            val saved = identity.readText()
            assertFalse(run(first.stop("exit 7")).exitCode == 0)
            assertEquals(saved, identity.readText())
            assertFalse(run(first.stop(":")).exitCode == 0)
            assertTrue(generation.exists())
            assertEquals(saved, identity.readText())
            assertFalse(run(next.start(":", ":", owner)).exitCode == 0)
            assertEquals(0, run(first.stop(cleanup)).exitCode)
            assertFalse(identity.exists())
            assertFalse(generation.exists())

            // After a reboot, retire only validated prior-boot sidecars.
            assertEquals(0, run(first.start(":", launch, owner)).exitCode)
            boot.writeText(secondBoot)
            assertFalse(run(next.start(":", ":", owner)).exitCode == 0)
            assertTrue(identity.exists())
            assertTrue(task.deleteRecursively())
            identity.writeText("v1 other 123 456 $firstBoot\n")
            assertFalse(run(next.start(":", ":", owner)).exitCode == 0)
            assertTrue(generation.exists())
            identity.writeText(saved)
            assertEquals(0, run(next.start(":", ":", owner)).exitCode)
            assertFalse(identity.exists())
            assertFalse(pid.exists())
            assertFalse(generation.exists())
            assertEquals(0, run(next.stop(":")).exitCode)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test fun childIdentityRetirementChecksEverySidecarBeforeDeletingAny() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-child-retirement").toFile()
        val lifecycle = RootLifecycleTransaction(dir.path, "owner")
        val generation = File(dir, "generation")
        val primary = File(dir, "pid.identity")
        val ipv6 = File(dir, "pid6.identity")
        val watchdog = File(dir, "watch.pid.identity")
        val pid6 = File(dir, "pid6")
        val watchPid = File(dir, "watch.pid")
        val boot = "00000000-0000-0000-0000-000000000101"
        val records = listOf(primary, ipv6, watchdog)
        val values = records.mapIndexed { i, _ -> "v1 owner " + (123 + i) + " 456 $boot\n" }
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        fun assertPreserved() {
            assertTrue(generation.exists())
            assertEquals(values, records.map { it.readText() })
        }
        try {
            assertEquals(0, run(lifecycle.start(":", ":")).exitCode)
            records.zip(values).forEach { (file, value) -> file.writeText(value) }
            pid6.writeText("124\n")
            assertFalse(run(lifecycle.stop(":")).exitCode == 0)
            assertPreserved()
            assertTrue(pid6.delete())

            // A dangling symlink is still an outstanding PID record.
            Files.createSymbolicLink(watchPid.toPath(), File(dir, "absent").toPath())
            assertFalse(run(lifecycle.stop(":")).exitCode == 0)
            assertPreserved()
            Files.delete(watchPid.toPath())

            // Cleanup can itself leave an invalid later sidecar; check all
            // file types again after the callback, before any deletion.
            val invalid = "rm -f '${watchdog.path}'; mkdir '${watchdog.path}'"
            assertFalse(run(lifecycle.stop(invalid)).exitCode == 0)
            assertEquals(values[0], primary.readText())
            assertEquals(values[1], ipv6.readText())
            assertTrue(watchdog.isDirectory)
            assertTrue(generation.exists())
            assertTrue(watchdog.delete())
            watchdog.writeText(values[2])
            assertEquals(0, run(lifecycle.stop(":")).exitCode)
            assertTrue(records.none { it.exists() })
            assertFalse(generation.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun failedChildCaptureDoesNotInventIdentityOrAbortExistingLaunch() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-child-capture-failure").toFile()
        val proc = File(dir, "proc").apply { mkdir() }
        val adapter = File(dir, "adapter")
        val pid = File(adapter, "pid")
        val identity = File(adapter, "pid.identity")
        val marker = File(adapter, "launched")
        val lifecycle = RootLifecycleTransaction(adapter.path, "owner", procRoot = proc.path)
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10_000,
        )
        try {
            val launch = "echo 123 > '${pid.path}'\n" +
                lifecycle.captureExecutable("pid", "/fixture/daemon") +
                "\necho launched > '${marker.path}'"
            val result = run(lifecycle.start(":", launch, RootOwnerIdentity(234, "567")))
            assertEquals(0, result.exitCode)
            assertTrue(result.outputTail.contains("ROOT: child identity unavailable"))
            assertTrue(marker.exists())
            assertTrue(pid.exists())
            assertFalse(identity.exists())
            assertEquals(0, run(lifecycle.stop("rm -f '${pid.path}'")).exitCode)
            assertFalse(pid.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun preservingHandoverKeepsOldGenerationUntilCleanupSucceeds() {
        if (!File("/bin/sh").canExecute()) return
        if (RootCommandRunner.run(listOf("/bin/sh", "-c", "command -v flock")).exitCode != 0) return
        val dir = Files.createTempDirectory("dppass-root-handover").toFile()
        val old = RootLifecycleTransaction(dir.path, "old")
        val next = RootLifecycleTransaction(dir.path, "next")
        val record = File(dir, "generation")
        val sidecar = File(dir, "pid.identity")
        val pid = File(dir, "pid")
        val launched = File(dir, "launched")
        fun run(script: String) = RootCommandRunner.run(
            listOf("/bin/sh", "-c", script), timeoutMillis = 10000,
        )
        val oldCheck = "test \"\$(cat '${record.path}')\" = old || exit 8"
        val launch = "test \"\$(cat '${record.path}')\" = next || exit 9; touch '${launched.path}'"
        try {
            assertEquals(0, run(old.start(":", ":")).exitCode)
            sidecar.writeText("fixture")
            pid.writeText("123")
            assertFalse(run(next.start("$oldCheck; exit 7", launch, preservePreviousOwner = true)).exitCode == 0)
            assertEquals("old", record.readText().trim())
            assertTrue(sidecar.exists())
            assertFalse(launched.exists())
            assertEquals(0, run(next.stop("exit 7")).exitCode)
            assertEquals("old", record.readText().trim())
            assertFalse(run(next.start(oldCheck, launch, preservePreviousOwner = true)).exitCode == 0)
            assertEquals("old", record.readText().trim())
            assertTrue(sidecar.exists())
            assertEquals(
                0,
                run(
                    next.start(
                        "$oldCheck; rm -f '${pid.path}'", launch,
                        preservePreviousOwner = true,
                    ),
                ).exitCode,
            )
            assertEquals("next", record.readText().trim())
            assertFalse(sidecar.exists())
            assertTrue(launched.exists())
            assertEquals(0, run(old.stop("exit 7")).exitCode)
            assertEquals(0, run(next.stop(":")).exitCode)

            sidecar.writeText("unmatched")
            assertFalse(run(next.start(":", ":", preservePreviousOwner = true)).exitCode == 0)
            assertFalse(record.exists())
            assertEquals("unmatched", sidecar.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun lockAndGenerationGuardRejectInvalidInputs() {
        val invalidTimeout = runCatching { RootProcessIdentity.lockedTransaction("/tmp/lock", ":", 0) }
        assertTrue(invalidTimeout.isFailure)
        assertTrue(runCatching { RootProcessIdentity.generationMatches("/tmp/gen", "") }.isFailure)
        assertTrue(runCatching { RootProcessIdentity.generationMatches("/tmp/gen", "bad token") }.isFailure)
        val command = RootProcessIdentity.lockedTransaction("/tmp/lock", "echo action")
        assertTrue(command.contains("flock -x -n 9"))
        assertTrue(command.indexOf("flock -x -n 9") < command.indexOf("echo action"))
        assertFalse(command.contains("rm -f"))
    }
}
